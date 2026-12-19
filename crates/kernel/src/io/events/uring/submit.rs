//! Snapshot a whole link before publishing SQ head. Validate its queue
//! capacity and prepare all work that can outlive the submitting syscall
//! before the first operation can change a file or a user buffer.
mod filesystem;
mod prepare;
use super::*;
use chain::Guard;

const FIXED: usize = 1;
const LINK: usize = 4;
const HARDLINK: usize = 8;
const NOP: usize = 0;
const READ_VECTOR: usize = 1;
const WRITE_VECTOR: usize = 2;
const SYNC: usize = 3;
const POLL_ADD: usize = 6;
const POLL_REMOVE: usize = 7;
const TIMEOUT: usize = 11;
const TIMEOUT_REMOVE: usize = 12;
const CANCEL: usize = 14;
const LINK_TIMEOUT: usize = 15;
const CLOSE_FILE: usize = 19;
const READ_BYTES: usize = 22;
const WRITE_BYTES: usize = 23;

pub(super) fn supported(op: usize) -> bool {
    filesystem::supported(op)
        || network::supported(op)
        || matches!(
            op,
            NOP | READ_VECTOR
                | WRITE_VECTOR
                | SYNC
                | POLL_ADD
                | POLL_REMOVE
                | TIMEOUT
                | TIMEOUT_REMOVE
                | CANCEL
                | LINK_TIMEOUT
                | CLOSE_FILE
                | READ_BYTES
                | WRITE_BYTES
        )
}

pub(super) fn pipe_mode(op: usize) -> (bool, bool) {
    (
        matches!(op, WRITE_BYTES | WRITE_VECTOR),
        matches!(op, READ_VECTOR | WRITE_VECTOR),
    )
}

type Sqe = [usize; 8];

#[derive(Clone, Copy)]
enum Work {
    Sync(Sqe),
    Wait(Await),
    Guard(Guard),
}

#[derive(Clone, Copy)]
struct Entry {
    work: Work,
    data: usize,
    op: usize,
    hard: bool,
}

impl Entry {
    fn raw(mut sqe: Sqe) -> Self {
        let flags = sqe[0] >> 8;
        sqe[0] &= !((LINK | HARDLINK) << 8);
        Self {
            op: sqe[0] & 255,
            data: sqe[4],
            hard: flags & HARDLINK != 0,
            work: Work::Sync(sqe),
        }
    }

    fn discard(self, kernel: &mut Kernel<'_>) {
        if let Work::Wait(wait) = self.work {
            wait.release(kernel);
        }
    }
}

impl Kernel<'_> {
    #[inline(never)]
    pub(super) fn run_uring(&mut self, slot: usize, count: u32) -> Result<usize> {
        let ring = &self.files.events.uring.rings[slot];
        let limit = ring.pages.submitted().min(count) as usize;
        if limit == 0 {
            return Ok(0);
        }
        let all = ring.pages.flags & SUBMIT_ALL != 0;
        let mut submitted = 0;
        let mut entries = [Entry::raw([0; 8]); IN_FLIGHT];
        while submitted < limit {
            let ring = &self.files.events.uring.rings[slot];
            let mut n = 0;
            while submitted + n < limit {
                if n == entries.len() {
                    return if submitted > 0 {
                        Ok(submitted)
                    } else {
                        Err(E2BIG)
                    };
                }
                let Some(sqe) = ring.pages.peek(n as u32) else {
                    // Consume one bad SQ index, but never issue the incomplete
                    // prefix of a link targeting that index.
                    self.files.events.uring.rings[slot]
                        .pages
                        .consume(n as u32 + 1, true);
                    for entry in &entries[..n] {
                        self.complete_uring(slot, entry.data, CANCELLED, false);
                    }
                    return Ok(submitted + n);
                };
                if n >= ring.credits() as usize {
                    return if submitted > 0 {
                        Ok(submitted)
                    } else {
                        Err(EBUSY)
                    };
                }
                entries[n] = Entry::raw(sqe);
                n += 1;
                if sqe[0] & ((LINK | HARDLINK) << 8) == 0 {
                    break;
                }
            }
            let batch = &mut entries[..n];
            let prepared = self.prepare_chain(slot, batch);
            if let Ok(needed) = prepared
                && needed + self.files.events.uring.active > IN_FLIGHT
            {
                for e in batch {
                    e.discard(self);
                }
                return if submitted > 0 {
                    Ok(submitted)
                } else {
                    Err(EBUSY)
                };
            }
            self.files.events.uring.rings[slot]
                .pages
                .consume(n as u32, false);
            submitted += n;
            if let Err((bad, error)) = prepared {
                for (i, entry) in batch.iter().enumerate() {
                    entry.discard(self);
                    self.complete_uring(
                        slot,
                        entry.data,
                        if i == bad { error } else { CANCELLED },
                        false,
                    );
                }
                if !all {
                    break;
                }
            } else {
                self.issue_chain(slot, batch);
            }
        }
        Ok(submitted)
    }

    fn issue_chain(&mut self, slot: usize, entries: &[Entry]) {
        let mut after = 0;
        let mut cancel = false;
        for (i, &entry) in entries.iter().enumerate() {
            if matches!(entry.work, Work::Guard(_)) {
                continue;
            }
            let guard = match entries.get(i + 1).map(|e| e.work) {
                Some(Work::Guard(guard)) => Some(guard),
                _ => None,
            };
            if cancel {
                entry.discard(self);
                self.complete_uring(slot, entry.data, CANCELLED, false);
                if let Some(g) = guard {
                    self.complete_uring(slot, g.data, CANCELLED, true);
                }
                continue;
            }
            match entry.work {
                Work::Guard(_) => continue,
                Work::Sync(sqe) => {
                    let (result, short) = loop {
                        match self.issue_sync(slot, sqe) {
                            Ok((n, short)) => break (n as isize, short),
                            Err(EFAULT) if self.retry_uring_fault() => continue,
                            Err(e) => break (e, false),
                        }
                    };
                    self.complete_uring(slot, entry.data, result, false);
                    if let Some(g) = guard {
                        self.complete_uring(slot, g.data, CANCELLED, true);
                    }
                    cancel = (result < 0 || short) && !entry.hard;
                }
                Work::Wait(wait) => {
                    let uring = &mut self.files.events.uring;
                    uring.next = uring.next.wrapping_add(1).max(1);
                    let mut p = Pending {
                        owner: self.current,
                        pkru: self.tasks[self.current].pkru(),
                        slot,
                        data: entry.data,
                        op: entry.op,
                        key: uring.next,
                        after,
                        hard: entry.hard,
                        guard,
                        wait,
                    };
                    if after == 0 {
                        p.activate(uring.rings[slot].sequence);
                        if let Some(result) = p.poll(self) {
                            cancel = p.complete(self, result, End::Normal);
                            continue;
                        }
                    }
                    if self.files.events.uring.queue(p) {
                        after = p.key;
                    } else {
                        cancel = p.complete(self, EAGAIN, End::Teardown);
                    }
                }
            }
        }
    }

    fn retry_uring_fault(&mut self) -> bool {
        self.tasks[self.current]
            .space
            .missing
            .take()
            .is_some_and(|va| self.page_in(va).is_ok())
    }

    fn issue_sync(
        &mut self,
        slot: usize,
        sqe @ [word, off, addr, length, _, extra, ..]: Sqe,
    ) -> Result<(usize, bool)> {
        let op = word & 0xff;
        let fixed = word & 0x100 != 0;
        let fd = word >> 32;
        let len = length as u32 as usize;
        let opt = length >> 32;
        let n = match op {
            op if filesystem::supported(op) => self.uring_filesystem(slot, sqe)?,
            network::CREATE => self.uring_socket(slot, sqe)?,
            CLOSE_FILE => {
                if extra == 0 {
                    let idx = self.file(fd)?;
                    if matches!(self.files.events.objects[idx], Some(Event::Uring(_))) {
                        return Err(EBADF);
                    }
                    self.close(self.current, fd)?;
                } else {
                    let idx = self.files.events.uring.rings[slot]
                        .fixed
                        .get_mut((extra >> 32) - 1)
                        .and_then(Option::take)
                        .ok_or(EBADF)?;
                    self.put_file(idx, None)?;
                }
                0
            }
            CANCEL | POLL_REMOVE => self.cancel_uring(slot, sqe, op == POLL_REMOVE)?,
            TIMEOUT_REMOVE => self.control_timeout(slot, sqe)?,
            _ => {
                let index = self.uring_target(slot, fd, fixed)?;
                let f = self.files.table[index];
                if f.flags & O_PATH != 0 {
                    return Err(EBADF);
                }
                if op == SYNC {
                    if opt & !1 != 0 || addr != 0 || !matches!(f.kind, Kind::Disk(_)) {
                        return Err(EINVAL);
                    }
                    self.flush_maps()?;
                    self.fs.sync()?;
                    return Ok((0, false));
                }
                if !matches!(f.kind, Kind::Disk(_) | Kind::Device(_, _)) {
                    return Err(EOPNOTSUPP);
                }
                let operation = match op {
                    READ_BYTES if off == usize::MAX => READ,
                    WRITE_BYTES if off == usize::MAX => WRITE,
                    READ_BYTES => PREAD64,
                    WRITE_BYTES => PWRITE64,
                    READ_VECTOR => PREADV2,
                    WRITE_VECTOR => PWRITEV2,
                    _ => return Err(EOPNOTSUPP),
                };
                let expected = if pipe_mode(op).1 {
                    self.uring_vector_size(addr, len)?
                } else {
                    len
                };
                let n = self.io_by_index(operation, [index, addr, len, off, fd], opt)?;
                return Ok((n, n != expected));
            }
        };
        Ok((n, false))
    }

    #[inline(never)]
    fn uring_vector_size(&self, addr: usize, len: usize) -> Result<usize> {
        let mut storage = [[0; 16]; MAX_IOV];
        self.import_iov(addr, storage.get_mut(..len).ok_or(EINVAL)?)
    }
}
