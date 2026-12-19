//! Guest process_vm_readv/writev. Snapshot both vector lists before
//! touching data, including when the buffers overlap the lists themselves.
use super::*;

struct Cursor<'a> {
    task: usize,
    vectors: &'a [[u8; 16]],
    used: usize,
}

impl Cursor<'_> {
    // A page boundary in either address space can change permissions,
    // trigger demand paging or require a private COW copy.
    fn span(&mut self) -> Result<(usize, usize)> {
        while let Some((first, rest)) = self.vectors.split_first() {
            let (base, len) = iov_fields(first);
            if self.used < len {
                let addr = base.checked_add(self.used).ok_or(EFAULT)?;
                return Ok((addr, (len - self.used).min(PAGE - addr % PAGE)));
            }
            self.vectors = rest;
            self.used = 0;
        }
        Err(EFAULT)
    }
}

impl Kernel<'_> {
    pub fn process_vm(
        &mut self,
        op: usize,
        [pid, local, count, remote, rcount, flags]: [usize; 6],
    ) -> Result<usize> {
        if flags != 0 {
            return Err(EINVAL);
        }
        let mut local_buf = [[0; 16]; MAX_IOV];
        let mut remote_buf = [[0; 16]; MAX_IOV];
        let here = local_buf.get_mut(..count).ok_or(EINVAL)?;
        let limit = self.import_iov(local, here)?;
        if limit == 0 {
            return Ok(0);
        }
        let there = remote_buf.get_mut(..rcount).ok_or(EINVAL)?;
        let limit = limit.min(self.import_iov(remote, there)?);
        if limit == 0 {
            return Ok(0);
        }

        let actor = &self.tasks[self.current];
        let pid = pid as u32 as usize;
        let (index, target) = self
            .tasks
            .iter()
            .enumerate()
            .find(|(_, t)| t.pid == pid && t.alive() && t.space.root() != 0)
            .ok_or(ESRCH)?;
        // RustLinux limits this interface to the caller's thread group
        // and direct children, even for a caller with tracing capability.
        if (target.tgid != actor.tgid && target.ppid != actor.tgid) || !actor.may_attach(target) {
            return Err(EPERM);
        }
        let here = Cursor {
            task: self.current,
            vectors: here,
            used: 0,
        };
        let there = Cursor {
            task: index,
            vectors: there,
            used: 0,
        };
        let (mut source, mut dest) = if op == PROCESS_VM_READV {
            (there, here)
        } else {
            (here, there)
        };
        let mut done = 0;
        while done < limit {
            match self.vm_piece(&mut source, &mut dest, limit - done) {
                Ok(n) => done += n,
                Err(_) if done > 0 => break,
                Err(e) => return Err(e),
            }
        }
        Ok(done)
    }

    fn vm_piece(
        &mut self,
        source: &mut Cursor<'_>,
        dest: &mut Cursor<'_>,
        limit: usize,
    ) -> Result<usize> {
        let (from, nr) = source.span()?;
        let (to, nw) = dest.span()?;
        let n = nr.min(nw).min(limit);
        let mut buf = [0; PAGE];
        self.vm_access(source.task, from, &mut buf[..n], false)?;
        self.vm_access(dest.task, to, &mut buf[..n], true)?;
        source.used += n;
        dest.used += n;
        Ok(n)
    }

    fn vm_access(&mut self, index: usize, addr: usize, buf: &mut [u8], write: bool) -> Result<()> {
        loop {
            let space = &mut self.tasks[index].space;
            space.missing.set(None);
            // The ordinary user-copy path enforces protections, including
            // read-only mappings. Resolve a fault in the correct mm only.
            let result = if write {
                space.write(&mut self.mem, addr, buf)
            } else {
                space.read(addr, buf)
            };
            if result == Err(EFAULT)
                && let Some(va) = space.missing.take()
                && self.page_in_for(index, va).is_ok()
            {
                continue;
            }
            return result;
        }
    }
}
