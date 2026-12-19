//! Save the number submitted across blocking ENTER retries. A signal
//! returns that prefix instead of submitting the same operations twice.
use super::*;

const GETEVENTS: u32 = 1;
const EXT_ARG: u32 = 8;

impl Kernel<'_> {
    pub(super) fn enter_uring(
        &mut self,
        slot: usize,
        [_, count, min, flags, ptr, size]: [usize; 6],
    ) -> Result<usize> {
        let flags = flags as u32;
        let count = count as u32;
        if flags & !(GETEVENTS | EXT_ARG) != 0 {
            return Err(EINVAL);
        }
        let task = &self.tasks[self.current];
        let ring = &mut self.files.events.uring.rings[slot];
        if ring.pages.flags & SINGLE_ISSUER != 0 && ring.issuer != task.pid {
            return Err(EEXIST);
        }
        let id = ring.id;
        let min = (min as u32).min(ring.pages.cq);
        let retry = task.uring_wait;
        if retry.is_some_and(|(saved, _)| saved != id) {
            return Err(EBADF);
        }
        ring.pages.sync()?;
        let waiting = flags & GETEVENTS != 0 && min != 0;
        let until = if waiting {
            self.uring_timeout(flags, ptr, size)?
        } else {
            usize::MAX
        };
        let submitted = if let Some((_, n)) = retry {
            n
        } else {
            self.run_uring(slot, count)?
        };
        self.poll_uring();
        if waiting
            && submitted == count as usize
            && self.files.events.uring.rings[slot].pages.available() < min
        {
            self.tasks[self.current].uring_wait = Some((id, submitted));
            if self.wait_if_empty(0, until)? {
                return Ok(0);
            }
            if submitted == 0 {
                return Err(TIME_EXPIRED);
            }
        }
        Ok(submitted)
    }

    fn uring_timeout(&mut self, flags: u32, ptr: usize, size: usize) -> Result<usize> {
        let task = &self.tasks[self.current];
        if let Some(saved) = task.select_until {
            return Ok(saved);
        }
        let (mask, len, until) = if flags & EXT_ARG == 0 {
            (ptr, size, usize::MAX)
        } else {
            if size != 24 {
                return Err(EINVAL);
            }
            let mut raw = [[0; 8]; 3];
            task.space.read(ptr, raw.as_flattened_mut())?;
            let [mask, len, time] = raw.map(usize::from_le_bytes);
            if len >> 32 != 0 {
                return Err(EOPNOTSUPP);
            }
            let until = if time == 0 {
                usize::MAX
            } else {
                let mut ts = [0; 16];
                task.space.read(time, &mut ts)?;
                self.clock_ns(1)?.saturating_add(crate::time::decode(ts)?) as usize
            };
            (mask, len, until)
        };
        self.tasks[self.current].begin_signal_wait(mask, len)?;
        Ok(until)
    }
}
