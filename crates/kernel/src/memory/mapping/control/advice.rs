//! Vector memory advice through a PID handle. A different address space
//! accepts only nondestructive hints with read-credentials and SYS_NICE.
use super::*;
use crate::{
    io::{MAX_IOV, iov_fields},
    system::caps::SYS_NICE,
};

const WILLNEED: usize = 3;
const COLD: usize = 20;
const PAGEOUT: usize = 21;
const COLLAPSE: usize = 25;

impl Kernel<'_> {
    pub(super) fn page_hint(
        &mut self,
        target: usize,
        range: Range<usize>,
        advice: usize,
    ) -> Result<()> {
        let limit = self.tasks[self.current].limits[8][0];
        let space = &mut self.tasks[target].space;
        if advice == WILLNEED {
            for page in range {
                space.populate(&mut self.mem, &self.fs, page, limit)?;
                let p = space.pte(page);
                if p & VALID != 0 {
                    space.set_pte(page, p | ACCESSED);
                }
            }
            return Ok(());
        }

        if advice == PAGEOUT && !self.mem.swap.active {
            return Err(EOPNOTSUPP);
        }
        // Reclaim only private anonymous mappings with an exclusive frame.
        // Verify an entire vector element before changing any of its PTEs.
        for page in range.clone() {
            let p = space.pte(page);
            if p & LOCKED != 0 {
                return Err(EINVAL);
            }
            if p & SHARED != 0
                || (p & MAPPED == 0 && !space.zero(page * PAGE))
                || (p & VALID != 0 && self.mem.origins.file(p & ADDR).is_some())
            {
                return Err(EOPNOTSUPP);
            }
            if p & VALID != 0 && self.mem.references(p & ADDR) != 1 {
                return Err(EBUSY);
            }
        }
        for page in range {
            let p = space.pte(page);
            if p & VALID == 0 {
                continue;
            }
            if advice == PAGEOUT {
                space.page_out(&mut self.mem, page, p)?;
            } else {
                // The kernel is executing on its own CR3. Reactivation of
                // the user address space reloads the cleared accessed bit.
                space.set_pte(page, p & !ACCESSED);
            }
        }
        Ok(())
    }

    fn remote_hint(&mut self, target: usize, addr: usize, len: usize, advice: usize) -> Result<()> {
        if !addr.is_multiple_of(PAGE) || addr.checked_add(len).is_none() {
            return Err(EINVAL);
        }
        if len > MAX_SPAN {
            return Err(ENOMEM);
        }
        let space = &self.tasks[target].space;
        let range = space.bounds(addr, len).map_err(|_| ENOMEM)?;
        if !range.clone().all(|j| space.present_or_reserved(j)) {
            return Err(ENOMEM);
        }
        if advice == WILLNEED {
            space.convert_heap(&mut self.mem, range.clone())?;
        }
        self.page_hint(target, range, advice)
    }

    pub fn process_madvise(
        &mut self,
        fd: usize,
        ptr: usize,
        count: usize,
        advice: usize,
        flags: usize,
    ) -> Result<usize> {
        if flags != 0 || count > MAX_IOV {
            return Err(EINVAL);
        }
        let mut storage = [[0; 16]; MAX_IOV];
        let vectors = &mut storage[..count];
        let total = self.import_iov(ptr, vectors)?;
        let (pid, _) = self.pidfd_task_target(fd)?;
        let target = self
            .tasks
            .iter()
            .position(|t| t.pid == pid && t.alive())
            .ok_or(ESRCH)?;
        let caller = &self.tasks[self.current];
        let other = &self.tasks[target];
        let remote = caller.space.root() != other.space.root();
        if remote {
            if !self.inspect_task(other) {
                return Err(EACCES);
            }
            if !matches!(advice, WILLNEED | COLD | PAGEOUT | COLLAPSE) {
                return Err(EINVAL);
            }
            if !caller.id.has(SYS_NICE) {
                return Err(EPERM);
            }
        }
        if advice == COLLAPSE {
            return Err(EOPNOTSUPP);
        }
        let mut done = 0;
        for raw in vectors {
            if done == total {
                break;
            }
            let (addr, len) = iov_fields(raw);
            let len = len.min(total - done);
            if len == 0 {
                continue;
            }
            let result = if remote {
                self.remote_hint(target, addr, len, advice)
            } else {
                self.memory_control(MADVISE, [addr, len, advice, 0, 0, 0])
                    .map(|_| ())
            };
            if let Err(error) = result {
                return if done == 0 { Err(error) } else { Ok(done) };
            }
            // The ABI counts original bytes, even for a partial final page.
            done += len;
        }
        Ok(done)
    }
}
