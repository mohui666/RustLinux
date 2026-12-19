//! Advisory locks use the inode as the resource. Traditional record locks
//! belong to a descriptor table (shared by CLONE_FILES). OFD record locks
//! and BSD flock locks instead belong to an open description, so aliases
//! across fork and dup retain them until the last reference is gone.
use super::*;
use crate::process::SLOTS;

const GETLK: usize = 5;
const SETLK: usize = 6;
const SETLKW: usize = 7;
const OFD_GETLK: usize = 36;
const OFD_SETLK: usize = 37;
const OFD_SETLKW: usize = 38;
const READ_LOCK: i16 = 0;
const WRITE_LOCK: i16 = 1;
const UNLOCK: i16 = 2;
const SHARED: usize = 1;
const EXCLUSIVE: usize = 2;
const NB: usize = 4;
const RELEASE: usize = 8;
const RANGES: usize = 128;
// Half-open intervals can represent the final signed 64-bit file offset.
const END: u64 = 1 << 63;
const SIZE: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Resource {
    Inode(u16),
    Pipe(usize),
    Anonymous(usize),
}
fn resource(kind: Kind, index: usize) -> Resource {
    match kind {
        Kind::Disk(n) | Kind::Device(n, _) | Kind::Terminal(n, _) => Resource::Inode(n),
        Kind::Reader(p) | Kind::Writer(p) => Resource::Pipe(p),
        _ => Resource::Anonymous(index),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Owner {
    Table(usize),
    Description(usize),
}
#[derive(Clone, Copy)]
struct Record {
    key: Resource,
    owner: Owner,
    description: usize,
    pid: i32,
    write: bool,
    start: u64,
    end: u64,
}
impl Record {
    fn overlaps(self, other: Self) -> bool {
        self.key == other.key && self.start < other.end && other.start < self.end
    }
    fn conflicts(self, other: Self) -> bool {
        self.owner != other.owner && (self.write || other.write) && self.overlaps(other)
    }
    fn report(self, raw: &mut [u8; SIZE]) {
        let kind = if self.write { WRITE_LOCK } else { READ_LOCK };
        raw[..2].copy_from_slice(&kind.to_le_bytes());
        raw[2..4].fill(0); // SEEK_SET
        raw[8..16].copy_from_slice(&self.start.to_le_bytes());
        let len = if self.end == END {
            0
        } else {
            self.end - self.start
        };
        raw[16..24].copy_from_slice(&len.to_le_bytes());
        raw[24..28].copy_from_slice(&self.pid.to_le_bytes());
    }
}

#[derive(Clone, Copy)]
struct Waiter {
    request: Record,
    tid: usize,
    fd: usize,
    whole: bool,
    blocker: Owner,
}

pub(super) struct Locks {
    whole: [Option<Record>; FILES],
    records: [Option<Record>; RANGES],
    waiting: [Option<Waiter>; SLOTS],
}
impl Locks {
    pub(super) fn new() -> Self {
        Self {
            whole: [None; FILES],
            records: [None; RANGES],
            waiting: [None; SLOTS],
        }
    }
    pub(super) fn close(&mut self, table: usize, index: usize, kind: Kind, last: bool) {
        let key = resource(kind, index);
        if last {
            self.whole[index] = None;
        }
        for slot in &mut self.records {
            if slot.is_some_and(|r| {
                r.key == key
                    && (r.owner == Owner::Table(table)
                        || last && r.owner == Owner::Description(index))
            }) {
                *slot = None;
            }
        }
        for slot in &mut self.waiting {
            if slot.is_some_and(|w| {
                w.request.description == index && (last || w.request.owner == Owner::Table(table))
            }) {
                *slot = None;
            }
        }
    }

    // Grow through touching, compatible ranges. Then split older locks
    // around the replacement. Commit the new table only if every fragment
    // fits, so ENOLCK cannot remove part of an existing lock.
    fn change(&mut self, mut request: Record, remove: bool) -> Result<()> {
        if !remove {
            for r in self.records.iter().flatten() {
                if r.owner == request.owner
                    && r.key == request.key
                    && r.write == request.write
                    && r.start <= request.end
                    && request.start <= r.end
                {
                    request.start = request.start.min(r.start);
                    request.end = request.end.max(r.end);
                }
            }
        }
        let mut next = [None; RANGES];
        let mut free = next.iter_mut();
        let mut push = |record| -> Result<()> {
            *free.next().ok_or(ENOLCK)? = Some(record);
            Ok(())
        };
        for &old in self.records.iter().flatten() {
            if old.owner != request.owner || !old.overlaps(request) {
                push(old)?;
                continue;
            }
            if old.start < request.start {
                push(Record {
                    end: request.start,
                    ..old
                })?;
            }
            if old.end > request.end {
                push(Record {
                    start: request.end,
                    ..old
                })?;
            }
        }
        if !remove {
            push(request)?;
        }
        self.records = next;
        Ok(())
    }
}

// x86-64 struct flock: two signed shorts, four bytes of padding, two
// signed 64-bit offsets, a 32-bit pid and trailing alignment padding.
fn interval(raw: &[u8; SIZE], base: usize) -> Result<(u64, u64)> {
    let fields = raw.as_chunks::<8>().0;
    let anchor = base as i128 + i128::from(i64::from_le_bytes(fields[1]));
    let len = i128::from(i64::from_le_bytes(fields[2]));
    let (start, end) = match len.cmp(&0) {
        core::cmp::Ordering::Less => (anchor + len, anchor),
        core::cmp::Ordering::Equal => (anchor, i128::from(END)),
        core::cmp::Ordering::Greater => (anchor, anchor + len),
    };
    if start < 0 {
        return Err(EINVAL);
    }
    if anchor >= i128::from(END) || end > i128::from(END) {
        return Err(EOVERFLOW);
    }
    Ok((start as u64, end as u64))
}

impl Kernel<'_> {
    fn lock_sleep(
        &mut self,
        fd: usize,
        request: Record,
        blocker: Owner,
        whole: bool,
    ) -> Result<usize> {
        let task = &mut self.tasks[self.current];
        if task.pending_signal() {
            return Err(EINTR);
        }
        self.files.locks.waiting[self.current] = Some(Waiter {
            request,
            tid: task.pid,
            fd,
            blocker,
            whole,
        });
        task.state = State::Io;
        Ok(0)
    }

    pub fn flock(&mut self, fd: usize, operation: usize) -> Result<usize> {
        self.files.locks.waiting[self.current] = None;
        let index = self.file(fd)?;
        let file = self.files.table[index];
        if file.flags & O_PATH != 0 {
            return Err(EBADF);
        }
        let locks = &mut self.files.locks.whole;
        let exclusive = match operation & !NB {
            SHARED => false,
            EXCLUSIVE => true,
            RELEASE => {
                locks[index] = None;
                return Ok(0);
            }
            _ => return Err(EINVAL),
        };
        let request = Record {
            owner: Owner::Description(index),
            description: index,
            key: resource(file.kind, index),
            pid: self.tasks[self.current].tgid as i32,
            write: exclusive,
            start: 0,
            end: END,
        };
        // Linux flock conversion releases the prior lock before trying
        // the new mode, including for a nonblocking upgrade.
        locks[index] = None;
        if let Some(blocker) = locks
            .iter()
            .flatten()
            .find(|other| other.conflicts(request))
            .map(|r| r.owner)
        {
            if operation & NB != 0 {
                return Err(EAGAIN);
            }
            return self.lock_sleep(fd, request, blocker, true);
        }
        locks[index] = Some(request);
        Ok(0)
    }

    pub(super) fn record_lock(&mut self, fd: usize, op: usize, ptr: usize) -> Result<usize> {
        let i = self.current;
        self.files.locks.waiting[i] = None;
        let index = self.file(fd)?;
        let file = self.files.table[index];
        if file.flags & O_PATH != 0 {
            return Err(EBADF);
        }
        let ofd = matches!(op, OFD_GETLK | OFD_SETLK | OFD_SETLKW);
        let query = matches!(op, GETLK | OFD_GETLK);
        let mut raw = [0; SIZE];
        let task = &self.tasks[i];
        task.space.read(ptr, &mut raw)?;
        let kind = i16::from_le_bytes([raw[0], raw[1]]);
        let mode = file.flags & 3;
        if !matches!(kind, READ_LOCK | WRITE_LOCK | UNLOCK)
            || (query && kind == UNLOCK)
            || (ofd && raw[24..28] != [0; 4])
        {
            return Err(EINVAL);
        }
        if !query
            && ((kind == READ_LOCK && mode == WRONLY) || (kind == WRITE_LOCK && mode == RDONLY))
        {
            return Err(EBADF);
        }
        let key = resource(file.kind, index);
        let base = match i16::from_le_bytes([raw[2], raw[3]]) {
            0 => 0,
            1 => file.pos,
            2 => match key {
                Resource::Inode(n) => self.fs.len(n)?,
                _ => 0,
            },
            _ => return Err(EINVAL),
        };
        let (start, end) = interval(&raw, base)?;
        let request = Record {
            key,
            owner: if ofd {
                Owner::Description(index)
            } else {
                Owner::Table(task.files_id)
            },
            description: index,
            pid: if ofd { -1 } else { task.tgid as i32 },
            write: kind == WRITE_LOCK,
            start,
            end,
        };
        let remove = kind == UNLOCK;
        let conflict = self
            .files
            .locks
            .records
            .iter()
            .flatten()
            .filter(|r| r.conflicts(request))
            .min_by_key(|r| r.start)
            .copied();
        if query {
            if let Some(held) = conflict {
                held.report(&mut raw);
            } else {
                raw[..2].copy_from_slice(&UNLOCK.to_le_bytes());
            }
            self.tasks[i].space.write(&mut self.mem, ptr, &raw)?;
            return Ok(0);
        }
        if let Some(held) = conflict
            && !remove
        {
            if matches!(op, SETLK | OFD_SETLK) {
                return Err(EAGAIN);
            }
            if !ofd && self.record_deadlock(request) {
                return Err(EDEADLK);
            }
            return self.lock_sleep(fd, request, held.owner, false);
        }
        self.files.locks.change(request, remove)?;
        Ok(0)
    }

    fn active_waiter(&self, t: &crate::process::Task, w: &Waiter) -> bool {
        w.tid == t.pid
            && matches!(t.state, State::Io | State::Ready)
            && t.frame.rdi == w.fd
            && self.files.views[t.files_id].fds[w.fd] == Some(w.request.description)
            && (if w.whole {
                t.frame.rax == FLOCK
            } else {
                t.frame.rax == FCNTL && matches!(t.frame.rsi, SETLKW | OFD_SETLKW)
            })
    }

    // Only traditional POSIX record locks participate in deadlock
    // detection. Walk all current blockers, including shared readers.
    // Recheck saved syscall frames to discard interrupted waits and
    // requests whose descriptor table has since been changed.
    fn record_deadlock(&self, request: Record) -> bool {
        let locks = &self.files.locks;
        let mut reached = [false; SLOTS];
        let owner = self.tasks[self.current].files_id;
        let follow = |req: Record, seen: &mut [bool; SLOTS]| {
            let mut changed = false;
            for held in locks.records.iter().flatten() {
                if let Owner::Table(table) = held.owner
                    && !seen[table]
                    && req.conflicts(*held)
                {
                    seen[table] = true;
                    changed = true;
                }
            }
            changed
        };
        follow(request, &mut reached);
        loop {
            if reached[owner] {
                return true;
            }
            let mut changed = false;
            for (slot, t) in locks.waiting.iter().zip(self.tasks.iter()) {
                let Some(w) = slot else {
                    continue;
                };
                if reached[t.files_id]
                    && w.request.owner == Owner::Table(t.files_id)
                    && self.active_waiter(t, w)
                {
                    changed |= follow(w.request, &mut reached);
                }
            }
            if !changed {
                return false;
            }
        }
    }
}

// /proc/locks and /proc/<pid>/fdinfo share formatting. fdinfo identifies
// the description that installed a lock, not every open fd for the inode.
impl Kernel<'_> {
    pub fn proc_locks(
        &self,
        file: Option<(usize, usize)>,
        out: &mut impl core::fmt::Write,
    ) -> core::fmt::Result {
        let selection = if let Some((task, fd)) = file {
            let table = self.tasks[task].files_id;
            let Some(index) = self.files.views[table].fds.get(fd).copied().flatten() else {
                return Ok(());
            };
            Some((table, index))
        } else {
            None
        };
        let locks = &self.files.locks;
        let held = locks
            .whole
            .iter()
            .flatten()
            .map(|r| (r, true))
            .chain(locks.records.iter().flatten().map(|r| (r, false)));
        let mut reported = [false; SLOTS];
        let mut number = 0;
        for (record, whole) in held {
            if let Some((table, index)) = selection {
                if record.description != index || matches!(record.owner,Owner::Table(x) if x!=table)
                {
                    continue;
                }
                write!(out, "lock:\t")?;
            }
            number += 1;
            write!(out, "{number}: ")?;
            self.lock_status(out, *record, whole)?;
            if selection.is_some() {
                continue;
            }
            for (i, wait) in locks.waiting.iter().enumerate() {
                if let Some(w) = wait
                    && !reported[i]
                    && w.whole == whole
                    && w.blocker == record.owner
                    && w.request.conflicts(*record)
                    && self.active_waiter(&self.tasks[i], w)
                {
                    write!(out, "{number}: -> ")?;
                    self.lock_status(out, w.request, w.whole)?;
                    reported[i] = true;
                }
            }
        }
        Ok(())
    }
    fn lock_status(
        &self,
        out: &mut impl core::fmt::Write,
        r: Record,
        whole: bool,
    ) -> core::fmt::Result {
        let label = match (whole, r.owner) {
            (true, _) => "FLOCK",
            (_, Owner::Description(_)) => "OFDLCK",
            (_, Owner::Table(_)) => "POSIX",
        };
        let node = if let Resource::Inode(n) = r.key { n } else { 0 };
        let dev = self.fs.dev(node);
        let mode = if r.write { "WRITE" } else { "READ" };
        write!(
            out,
            "{label:<6} ADVISORY  {mode} {} {:02x}:{:02x}:{} {} ",
            r.pid,
            dev >> 8,
            dev & 255,
            crate::vfs::inode(node),
            r.start
        )?;
        if r.end == END {
            writeln!(out, "EOF")
        } else {
            writeln!(out, "{}", r.end - 1)
        }
    }
}
