//! Cancel only requests issued on this ring. File selectors compare
//! retained open descriptions, not fd numbers that may have been reused.
use super::*;
use chain::Deadline;

const ALL: usize = 1;
const FD: usize = 2;
const ANY: usize = 4;
const FD_FIXED: usize = 8;
const USERDATA: usize = 16;
const OP: usize = 32;
const UPDATE: usize = 2;
const LINK_UPDATE: usize = 16;

impl Kernel<'_> {
    pub(super) fn uring_target(&self, slot: usize, fd: usize, fixed: bool) -> Result<usize> {
        if fixed {
            self.files.events.uring.rings[slot]
                .fixed
                .get(fd)
                .copied()
                .flatten()
                .ok_or(EBADF)
        } else {
            self.file(fd)
        }
    }

    pub(super) fn cancel_uring(
        &mut self,
        slot: usize,
        [word, off, data, length, ..]: [usize; 8],
        poll: bool,
    ) -> Result<usize> {
        let flags = length >> 32;
        let op = length as u32 as usize;
        let fixed = word & 0x100 != 0 || flags & FD_FIXED != 0;
        if poll && (length != 0 || off != 0) {
            return Err(EOPNOTSUPP);
        }
        if off != 0
            || flags & !(ALL | FD | ANY | FD_FIXED | USERDATA | OP) != 0
            || (fixed && flags & FD == 0)
            || (flags & ANY != 0 && flags & (FD | OP) != 0)
            || (op != 0 && flags & OP == 0)
        {
            return Err(EINVAL);
        }
        let target = if flags & FD != 0 {
            Some(self.uring_target(slot, word >> 32, fixed)?)
        } else {
            None
        };
        let match_data = flags & ANY == 0 && (flags & USERDATA != 0 || flags & (FD | OP) == 0);
        let all = flags & (ANY | ALL) != 0;
        let mut count = 0;
        loop {
            let pos = self.files.events.uring.waits.iter().position(|w| {
                w.is_some_and(|p| {
                    p.slot == slot
                        && p.after == 0
                        && (!poll || matches!(p.wait, Await::Poll { .. }))
                        && (target.is_none() || p.wait.target() == target)
                        && (flags & OP == 0 || p.op == op)
                        && (!match_data || p.data == data)
                })
            });
            let Some(pos) = pos else { break };
            self.finish_uring(pos, CANCELLED, End::Normal);
            if !all {
                return Ok(0);
            }
            count += 1;
        }
        if all { Ok(count) } else { Err(ENOENT) }
    }

    pub(super) fn control_timeout(
        &mut self,
        slot: usize,
        [_, ptr, data, length, ..]: [usize; 8],
    ) -> Result<usize> {
        let flags = length >> 32;
        let update = flags & (UPDATE | LINK_UPDATE);
        if length as u32 != 0
            || flags & !(UPDATE | LINK_UPDATE | 1) != 0
            || (update == 0 && (ptr != 0 || flags != 0))
            || update == UPDATE | LINK_UPDATE
        {
            return Err(EINVAL);
        }
        let new = if update != 0 {
            Some(Deadline::load(self, ptr, flags & 1)?)
        } else {
            None
        };
        let uring = &mut self.files.events.uring;
        for (pos, p) in uring.waits.iter_mut().enumerate() {
            let Some(p) = p else { continue };
            if p.slot != slot || p.after != 0 {
                continue;
            }
            if update != LINK_UPDATE
                && p.data == data
                && let Await::Timer {
                    deadline, count, ..
                } = &mut p.wait
            {
                if let Some(d) = new {
                    deadline.replace(d);
                    *count = 0;
                } else {
                    self.finish_uring(pos, CANCELLED, End::Normal);
                }
                return Ok(0);
            }
            if update != UPDATE
                && let Some(guard) = &mut p.guard
                && guard.data == data
            {
                if let Some(d) = new {
                    guard.deadline.replace(d);
                } else {
                    p.guard = None;
                    uring.rings[slot].pending -= 1;
                    self.complete_uring(slot, data, CANCELLED, true);
                }
                return Ok(0);
            }
        }
        Err(ENOENT)
    }
}
