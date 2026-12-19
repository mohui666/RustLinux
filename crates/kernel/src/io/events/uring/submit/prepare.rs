//! No file operation runs while a chain is prepared. A delayed successor
//! needs an owned file reference and a stable input snapshot. Operations
//! needing the caller's live pathname/credential context remain synchronous.
use super::*;
use chain::Deadline;

impl Kernel<'_> {
    pub(super) fn prepare_chain(
        &mut self,
        slot: usize,
        entries: &mut [Entry],
    ) -> core::result::Result<usize, (usize, isize)> {
        let mut delayed = false;
        let mut can_guard = false;
        let mut needed = 0;
        for (i, entry) in entries.iter_mut().enumerate() {
            let Work::Sync(sqe) = entry.work else {
                return Err((i, EINVAL));
            };
            let work = loop {
                match self.prepare_uring(slot, sqe) {
                    Ok(work) => break work,
                    Err(EFAULT) if self.retry_uring_fault() => continue,
                    Err(e) => return Err((i, e)),
                }
            };
            match work {
                Work::Guard(_) if !can_guard => return Err((i, EINVAL)),
                Work::Sync(_) if delayed => return Err((i, EOPNOTSUPP)),
                Work::Wait(wait) => {
                    if let Some(target) = wait.target() {
                        self.files.retain(target);
                    }
                    delayed |= match wait {
                        Await::Immediate(_) => false,
                        Await::Pipe(io) => !io.nowait,
                        Await::Socket(io) => !io.nowait,
                        _ => true,
                    };
                    if delayed {
                        needed += 1;
                    }
                }
                _ => {}
            }
            entry.work = work;
            can_guard = !matches!(work, Work::Guard(_));
        }
        Ok(needed)
    }

    fn prepare_uring(
        &mut self,
        slot: usize,
        sqe @ [word, off, addr, length, data, extra, attr, attrmask]: Sqe,
    ) -> Result<Work> {
        let op = word & 255;
        let flags = (word >> 8) & 255;
        let fd = word >> 32;
        let len = length as u32 as usize;
        let opt = length >> 32;
        let rw = matches!(op, READ_BYTES | WRITE_BYTES | READ_VECTOR | WRITE_VECTOR);
        if !supported(op) || flags & !FIXED != 0 || attr != 0 || attrmask != 0 {
            return Err(EOPNOTSUPP);
        }
        if network::supported(op) {
            return Ok(match self.prepare_network(slot, sqe)? {
                Some(wait) => Work::Wait(wait),
                None => Work::Sync(sqe),
            });
        }
        if (word as u32 >> 16 != 0 && !rw)
            || (extra != 0 && op != CLOSE_FILE && !filesystem::direct(op))
        {
            return Err(EOPNOTSUPP);
        }
        if filesystem::supported(op) || matches!(op, SYNC | CANCEL) {
            return Ok(Work::Sync(sqe));
        }
        if flags != 0 && !rw && op != POLL_ADD {
            return Err(if op == CLOSE_FILE { EBADF } else { EINVAL });
        }
        match op {
            NOP => {
                if opt != 0 {
                    return Err(EOPNOTSUPP);
                }
                Ok(Work::Wait(Await::Immediate(0)))
            }
            CLOSE_FILE => {
                if off != 0
                    || addr != 0
                    || length != 0
                    || extra as u32 != 0
                    || (extra != 0 && fd != 0)
                {
                    return Err(EINVAL);
                }
                Ok(Work::Sync(sqe))
            }
            POLL_REMOVE | TIMEOUT_REMOVE => Ok(Work::Sync(sqe)),
            TIMEOUT | LINK_TIMEOUT => {
                if len != 1 || off > u32::MAX as usize || (op == LINK_TIMEOUT && off != 0) {
                    return Err(EINVAL);
                }
                let deadline = Deadline::load(self, addr, opt)?;
                if op == LINK_TIMEOUT {
                    Ok(Work::Guard(Guard { data, deadline }))
                } else {
                    Ok(Work::Wait(Await::Timer {
                        deadline,
                        start: 0,
                        count: off as u32,
                    }))
                }
            }
            _ => {
                let priority = self.tasks[self.current].request_priority((word >> 16) as u16)?;
                let Ok(target) = self.uring_target(slot, fd, flags & FIXED != 0) else {
                    return Ok(if rw {
                        Work::Sync(sqe)
                    } else {
                        Work::Wait(Await::Immediate(EBADF))
                    });
                };
                if self.files.table[target].flags & O_PATH != 0 {
                    return Ok(Work::Wait(Await::Immediate(EBADF)));
                }
                if op == POLL_ADD {
                    if len != 0
                        || off != 0
                        || addr != 0
                        || opt & !0x23ff != 0
                        || matches!(self.files.events.objects[target], Some(Event::Uring(_)))
                    {
                        return Err(EOPNOTSUPP);
                    }
                    let mask = opt as u32 | ready::ERR | ready::HUP;
                    return Ok(Work::Wait(Await::Poll { target, mask }));
                }
                if matches!(
                    self.files.table[target].kind,
                    Kind::Reader(_) | Kind::Writer(_)
                ) {
                    return self.prepare_pipe(target, sqe, priority).map(Work::Wait);
                }
                Ok(Work::Sync(sqe))
            }
        }
    }
}
