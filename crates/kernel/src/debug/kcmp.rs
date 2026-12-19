//! Compare identities of kernel objects without exposing their addresses.
use super::*;

const FILE: usize = 0;
const VM: usize = 1;
const FILES: usize = 2;
const FS: usize = 3;
const SIGHAND: usize = 4;
const IO: usize = 5;
const SYSVSEM: usize = 6;
const EPOLL_TFD: usize = 7;

impl Kernel<'_> {
    fn compare_task(&self, pid: usize) -> Result<&Task> {
        let pid = pid as i32;
        let task = self
            .tasks
            .iter()
            .find(|t| t.pid == pid as usize && t.alive())
            .ok_or(ESRCH)?;
        let caller = &self.tasks[self.current];
        // Reuse the debugger's real-credential and dumpability checks,
        // restricting inspection to this process and its own children.
        if (caller.tgid != task.tgid && caller.tgid != task.ppid) || !caller.may_attach(task) {
            return Err(EPERM);
        }
        Ok(task)
    }
    fn compare_file(&self, task: &Task, fd: usize) -> Result<usize> {
        self.files.views[task.files_id]
            .fds
            .get(fd as u32 as usize)
            .copied()
            .flatten()
            .ok_or(EBADF)
    }
    pub fn kcmp(
        &mut self,
        a: usize,
        b: usize,
        kind: usize,
        left: usize,
        right: usize,
    ) -> Result<usize> {
        let one = self.compare_task(a)?;
        let two = self.compare_task(b)?;
        let kind = kind as u32 as usize;
        let (x, y) = match kind {
            FILE => (
                self.compare_file(one, left)?,
                self.compare_file(two, right)?,
            ),
            VM => (one.space.root(), two.space.root()),
            FILES => (one.files_id, two.files_id),
            FS => (one.fs_id, two.fs_id),
            SIGHAND => (one.sighand_id, two.sighand_id),
            IO => (one.io_priority.context, two.io_priority.context),
            SYSVSEM => (one.undo_id, two.undo_id),
            EPOLL_TFD => {
                let mut slot = [0u8; 12];
                self.tasks[self.current].space.read(right, &mut slot)?;
                let w = slot.as_chunks::<4>().0;
                let fd = self.compare_file(one, left)?;
                let ep = self.compare_file(two, u32::from_le_bytes(w[0]) as usize)?;
                let target = self.epoll_target(
                    ep,
                    u32::from_le_bytes(w[1]) as usize,
                    u32::from_le_bytes(w[2]) as usize,
                )?;
                (fd, target)
            }
            _ => return Err(EINVAL),
        };
        if x == y {
            return Ok(0);
        }
        // A stable per-boot ordering is useful to callers comparing sets of
        // descriptors. EPOLL_TFD compares the same objects as KCMP_FILE.
        let tag = if kind == EPOLL_TFD { FILE } else { kind };
        let key = &mut self.machine.compare_keys[tag];
        if key[1] == 0 {
            let bytes = self.entropy.seed()?;
            let w = bytes.as_chunks::<8>().0;
            *key = [usize::from_le_bytes(w[0]), usize::from_le_bytes(w[1]) | 1];
        }
        let order = |value: usize| (value ^ key[0]).wrapping_mul(key[1]) as isize;
        Ok(if order(x) < order(y) { 1 } else { 2 })
    }
}
