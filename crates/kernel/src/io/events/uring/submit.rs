//! Read each SQE once. Completion records contain the original 64-bit
//! user_data, a signed result and zero flags.
mod filesystem;
use super::*;

const FIXED: usize = 1;
const NOP: usize = 0;
const READ_VECTOR: usize = 1;
const WRITE_VECTOR: usize = 2;
const SYNC: usize = 3;
const POLL_ADD: usize = 6;
const POLL_REMOVE: usize = 7;
const TIMEOUT: usize = 11;
const TIMEOUT_REMOVE: usize = 12;
const CANCEL: usize = 14;
const CLOSE_FILE: usize = 19;
const READ_BYTES: usize = 22;
const WRITE_BYTES: usize = 23;

pub(super) fn supported(op: usize) -> bool {
    filesystem::supported(op)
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

impl Kernel<'_> {
    pub(super) fn run_uring(&mut self, slot: usize, count: u32) -> Result<usize> {
        let ring = &self.files.events.uring.rings[slot];
        let limit = ring.pages.submitted().min(count);
        let all = ring.pages.flags & SUBMIT_ALL != 0;
        let mut submitted = 0;
        for _ in 0..limit {
            let ring = &mut self.files.events.uring.rings[slot];
            // Every pending poll/timer also owns a credit. A full CQ
            // stops consumption before any file operation is performed.
            if ring.full() {
                if submitted == 0 {
                    return Err(EBUSY);
                }
                break;
            }
            let Some(sqe) = ring.pages.take() else { break };
            submitted += 1;
            let result = loop {
                let result = self.issue_uring(slot, sqe);
                if matches!(result, Err(EFAULT))
                    && let Some(va) = self.tasks[self.current].space.missing.take()
                    && self.page_in(va).is_ok()
                {
                    continue;
                }
                break result;
            };
            match result {
                Ok(Some(wait)) => {
                    let accepted = self.files.events.uring.queue(Pending {
                        owner: self.current,
                        slot,
                        data: sqe[4],
                        wait,
                    });
                    if !accepted {
                        if let Await::Pipe(io) = wait {
                            io.release(&mut self.mem);
                        }
                        self.complete_uring(slot, sqe[4], EAGAIN);
                        if !all {
                            break;
                        }
                        continue;
                    }
                    if let Some(target) = wait.target() {
                        self.files.retain(target);
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    self.complete_uring(slot, sqe[4], e);
                    if !all {
                        break;
                    }
                }
            }
        }
        Ok(submitted)
    }

    fn issue_uring(
        &mut self,
        slot: usize,
        sqe @ [word, off, addr, length, data, extra, attr, attrmask]: [usize; 8],
    ) -> Result<Option<Await>> {
        let op = word & 0xff;
        let flags = (word >> 8) & 0xff;
        let fd = word >> 32;
        let len = length as u32 as usize;
        let opt = length >> 32;
        if !supported(op)
            || flags & !FIXED != 0
            || (word as u32 >> 16 != 0
                && !matches!(op, READ_BYTES | WRITE_BYTES | READ_VECTOR | WRITE_VECTOR))
            || (extra != 0 && op != CLOSE_FILE && !filesystem::direct(op))
            || attr != 0
            || attrmask != 0
        {
            return Err(EOPNOTSUPP);
        }
        if filesystem::supported(op) {
            let result = self.uring_filesystem(slot, sqe)?;
            self.complete_uring(slot, data, result as isize);
            return Ok(None);
        }
        if op == CLOSE_FILE {
            if flags != 0 {
                return Err(EBADF);
            }
            if off != 0 || addr != 0 || length != 0 || extra as u32 != 0 || (extra != 0 && fd != 0)
            {
                return Err(EINVAL);
            }
            if extra == 0 {
                let idx = self.file(fd)?;
                if matches!(self.files.events.objects[idx], Some(Event::Uring(_))) {
                    return Err(EBADF);
                }
                self.close(self.current, fd)?;
            } else {
                // The direct-close ABI uses a one-based fixed slot.
                let slot_index = (extra >> 32) - 1;
                let place = self.files.events.uring.rings[slot]
                    .fixed
                    .get_mut(slot_index)
                    .ok_or(EBADF)?;
                let idx = place.take().ok_or(EBADF)?;
                self.put_file(idx, None)?;
            }
            self.complete_uring(slot, data, 0);
            return Ok(None);
        }
        let needs_file = matches!(
            op,
            READ_VECTOR | WRITE_VECTOR | SYNC | POLL_ADD | READ_BYTES | WRITE_BYTES
        );
        let index = if !needs_file {
            if flags != 0 {
                return Err(EINVAL);
            }
            0
        } else if flags & FIXED != 0 {
            self.files.events.uring.rings[slot]
                .fixed
                .get(fd)
                .copied()
                .flatten()
                .ok_or(EBADF)?
        } else {
            self.file(fd)?
        };
        if needs_file && self.files.table[index].flags & O_PATH != 0 {
            return Err(EBADF);
        }
        let result = match op {
            NOP => {
                if opt != 0 {
                    return Err(EOPNOTSUPP);
                }
                Ok(0)
            }
            READ_BYTES | WRITE_BYTES | READ_VECTOR | WRITE_VECTOR => {
                let priority = self.tasks[self.current].request_priority((word >> 16) as u16)?;
                if matches!(
                    self.files.table[index].kind,
                    Kind::Reader(_) | Kind::Writer(_)
                ) {
                    return self.submit_pipe(slot, index, sqe, priority);
                }
                if !matches!(
                    self.files.table[index].kind,
                    Kind::Disk(_) | Kind::Device(_, _)
                ) {
                    return Err(EOPNOTSUPP);
                }
                let operation = match op {
                    READ_BYTES if off == usize::MAX => READ,
                    WRITE_BYTES if off == usize::MAX => WRITE,
                    READ_BYTES => PREAD64,
                    WRITE_BYTES => PWRITE64,
                    READ_VECTOR => PREADV2,
                    _ => PWRITEV2,
                };
                self.io_by_index(operation, [index, addr, len, off, fd], opt)
            }
            SYNC => {
                if opt & !1 != 0
                    || addr != 0
                    || !matches!(self.files.table[index].kind, Kind::Disk(_))
                {
                    return Err(EINVAL);
                }
                self.flush_maps()?;
                self.fs.sync()?;
                Ok(0)
            }
            POLL_ADD => {
                if len != 0 || off != 0 || addr != 0 || opt & !0x23ff != 0 {
                    return Err(EOPNOTSUPP);
                }
                if matches!(self.files.events.objects[index], Some(Event::Uring(_))) {
                    return Err(EOPNOTSUPP);
                }
                let mask = opt as u32 | ready::ERR | ready::HUP;
                let bits = self.readiness(index)? & mask;
                if bits == 0 {
                    return Ok(Some(Await::Poll {
                        target: index,
                        mask,
                    }));
                }
                Ok(bits as usize)
            }
            TIMEOUT => {
                if len != 1 || off > u32::MAX as usize || opt & !0x21 != 0 {
                    return Err(EINVAL);
                }
                let mut raw = [0; 16];
                self.tasks[self.current].space.read(addr, &mut raw)?;
                let ns = crate::time::decode(raw)?;
                let deadline = if opt & 1 == 0 {
                    self.clock_ns(1)?.saturating_add(ns)
                } else {
                    ns
                };
                let start = self.files.events.uring.rings[slot].pages.tail;
                return Ok(Some(Await::Timer {
                    deadline,
                    start,
                    count: off as u32,
                    success: opt & 32 != 0,
                }));
            }
            POLL_REMOVE | TIMEOUT_REMOVE | CANCEL => {
                if len != 0 || off != 0 || opt != 0 {
                    return Err(EOPNOTSUPP);
                }
                let pos = self
                    .files
                    .events
                    .uring
                    .waits
                    .iter()
                    .position(|p| {
                        p.is_some_and(|p| {
                            p.slot == slot
                                && p.data == addr
                                && match p.wait {
                                    Await::Poll { .. } => op != TIMEOUT_REMOVE,
                                    Await::Pipe(_) => op == CANCEL,
                                    Await::Timer { .. } => op != POLL_REMOVE,
                                }
                        })
                    })
                    .ok_or(ENOENT)?;
                self.finish_uring(pos, CANCELLED);
                Ok(0)
            }
            _ => return Err(EOPNOTSUPP),
        };
        self.complete_uring(slot, data, result? as isize);
        Ok(None)
    }
}
