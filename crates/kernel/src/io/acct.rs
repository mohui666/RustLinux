//! BSD process accounting. The kernel owns one append-only open file
//! description. Its lifetime is independent of the caller's fd table.
use super::*;

const SIZE: usize = 64;
const AFORK: u8 = 1;
const ASU: u8 = 2;
const ACORE: u8 = 8;
const AXSIG: u8 = 16;

// Native x86-64 acct_v3 uses AHZ units both for comp_t CPU times and
// the single-precision elapsed time. Keep floating point out of ring 0.
const _: () = assert!(HZ == 100);

fn compressed(mut value: u64) -> u16 {
    let mut exp = 0;
    let mut round = false;
    while value > 0x1fff {
        round = value & 4 != 0;
        value >>= 3;
        exp += 1;
    }
    if round {
        value += 1;
        if value > 0x1fff {
            value >>= 3;
            exp += 1;
        }
    }
    if exp > 7 {
        u16::MAX
    } else {
        exp << 13 | value as u16
    }
}

fn elapsed(ticks: u64) -> u32 {
    if ticks == 0 {
        return 0;
    }
    let shift = ticks.leading_zeros();
    let significand = ((ticks << shift) >> 40) as u32 & 0x7f_ffff;
    ((190 - shift) << 23) | significand
}

pub(super) struct Accounting {
    pub(super) index: usize,
    active: bool,
    next_check: usize,
}

impl Kernel<'_> {
    fn open_accounting(&mut self, ptr: usize) -> Result<Accounting> {
        let task = &self.tasks[self.current];
        let mut buf = [0; MAX_PATH];
        let path = task.space.cstr(ptr, &mut buf)?;
        let (node, name) = self.resolve_named(AT_FDCWD, path, 0, task.id)?;
        match self.fs.meta(node)?.mode & 0xf000 {
            DIR => return Err(EISDIR),
            FILE if !procfs::virtual_node(node) => {}
            _ => return Err(EACCES),
        }
        if crate::vfs::memfd(node) || self.fs.detached(node) {
            return Err(EINVAL);
        }
        let index = self.open_description(node, false, WRONLY | APPEND, &name)?;
        self.notify_file(index, inotify::IN_OPEN);
        Ok(Accounting {
            index,
            active: false,
            next_check: 0,
        })
    }

    pub fn account(&mut self, ptr: usize) -> Result<usize> {
        self.tasks[self.current].id.require(caps::SYS_PACCT)?;
        // Open first. A bad destination must leave the old log active.
        let next = if ptr == 0 {
            None
        } else {
            Some(self.open_accounting(ptr)?)
        };
        self.replace_accounting(next)?;
        Ok(0)
    }

    fn replace_accounting(&mut self, next: Option<Accounting>) -> Result<()> {
        // Linux also emits a final record for the process closing the log.
        if self.files.accounting.is_some() {
            let _ = self.append_account(self.current, None);
        }
        if let Some(old) = core::mem::replace(&mut self.files.accounting, next) {
            self.put_file(old.index, None)?;
        }
        Ok(())
    }

    pub(crate) fn unmount_accounting(&mut self, v: usize) -> Result<()> {
        if let Some(log) = &self.files.accounting
            && let Kind::Disk(node) = self.files.table[log.index].kind
            && (node >> 13) as usize == v
        {
            self.replace_accounting(None)?;
        }
        Ok(())
    }

    pub(crate) fn account_exit(&mut self, i: usize, status: i32) {
        if self.files.accounting.is_none() {
            return;
        }
        let group = self.tasks[i].tgid;
        if self
            .tasks
            .iter()
            .enumerate()
            .any(|(j, t)| j != i && t.tgid == group && t.alive())
        {
            return;
        }
        // An I/O failure must never prevent teardown of the exiting task.
        if (self.append_account(i, Some(status)).is_err() || group == 1)
            && let Some(old) = self.files.accounting.take()
        {
            let _ = self.put_file(old.index, None);
        }
    }

    fn account_record(&self, i: usize, status: Option<i32>) -> Result<[u8; SIZE]> {
        let task = &self.tasks[i];
        let head = self
            .tasks
            .iter()
            .find(|t| t.pid == task.tgid)
            .ok_or(ESRCH)?;
        let duration = self.ticks.saturating_sub(head.start_ticks);
        let birth = self
            .now()
            .saturating_sub(duration / HZ)
            .min(u32::MAX as usize);
        let mut record = [0u8; SIZE];
        record[1] = 3;
        if task.has_tty {
            record[2..4].copy_from_slice(&(procfs::tty(task.channel) as u16).to_le_bytes());
        }
        let mut code = 0;
        if let Some(status) = status {
            // A leader can be a zombie while other members are still
            // running. Its wait status and its retired workers survive.
            code = match head.state {
                State::Zombie(saved) => saved,
                _ => status,
            };
            if head.fork_no_exec {
                record[0] |= AFORK;
            }
            if head.superpriv || task.superpriv {
                record[0] |= ASU;
            }
            if code & 127 != 0 {
                record[0] |= AXSIG;
            }
            if code & 128 != 0 {
                record[0] |= ACORE;
            }
            let [mut minor, mut major] = head.perf.faults();
            let (mut user, mut system) = (head.ticks, head.system_ticks);
            if task.pid != head.pid {
                let extra = task.perf.faults();
                minor += extra[0];
                major += extra[1];
                user += task.ticks;
                system += task.system_ticks;
            }
            // All threads share this mm. Sample it once, before the last
            // member drops it. Linux leaves I/O and swap counters zero.
            let kb = task.space.pages(&self.mem)[3] * (PAGE / 1024);
            let counters = [user as u64, system as u64, kb as u64, 0, 0, minor, major, 0];
            for (part, n) in record[32..48]
                .as_chunks_mut::<2>()
                .0
                .iter_mut()
                .zip(counters)
            {
                *part = compressed(n).to_le_bytes();
            }
        }
        let fields = [
            code as u32,
            task.id.uid,
            task.id.gid,
            head.pid as u32,
            head.ppid as u32,
            birth as u32,
            elapsed(duration as u64),
        ];
        for (part, n) in record[4..32].as_chunks_mut::<4>().0.iter_mut().zip(fields) {
            *part = n.to_le_bytes();
        }
        let comm = procfs::comm(task).as_bytes();
        record[48..48 + comm.len()].copy_from_slice(comm);
        Ok(record)
    }

    fn append_account(&mut self, i: usize, status: Option<i32>) -> Result<()> {
        let log = self.files.accounting.as_mut().ok_or(EIO)?;
        let index = log.index;
        let Kind::Disk(node) = self.files.table[index].kind else {
            return Err(EIO);
        };
        let (disk, _) = self.fs.split(node);
        let [blocks, free, ..] = disk.counts();
        // Linux's default pause/resume thresholds are 2% and 4%, with
        // a thirty-second interval between checks. Avoid a partial record
        // even if the disk fills before the next scheduled check.
        if self.ticks >= log.next_check {
            log.active = if log.active {
                free > blocks * 2 / 100
            } else {
                free >= blocks * 4 / 100
            };
            log.next_check = self.ticks.saturating_add(30 * HZ);
        }
        if !log.active || free < 4 {
            return Ok(());
        }
        let data = self.account_record(i, status)?;
        let now = self.now() as u32;
        self.mem.flush_pages(&mut self.fs, Some(node), now)?;
        let offset = self.fs.len(node)?;
        if offset > MAX_FILE - SIZE {
            return Ok(());
        }
        // Accounting runs under the opener's credentials, independent
        // of the exiting process's file size limit or file descriptors.
        if self.fs.write(node, offset, &data)? != SIZE {
            return Err(EIO);
        }
        self.mem.refresh(&self.fs, node)?;
        let mut meta = self.fs.meta(node)?;
        if !self.files.opened_by[index].has(caps::FSETID) {
            clear_setid(&mut meta);
        }
        meta.time = now;
        meta.changed = now;
        self.fs.update(node, meta)?;
        self.notify_file(index, inotify::IN_MODIFY);
        Ok(())
    }
}
