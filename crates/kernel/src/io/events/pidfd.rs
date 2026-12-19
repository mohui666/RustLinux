//! PID handles track identity, never the reusable task slot. The process
//! allocator issues monotonic IDs and refuses wraparound. After reaping, an
//! old descriptor stays readable with POLLHUP and cannot name another task.
mod info;
use super::*;
use crate::{memory::Memory, process::Task};
use ready::{HUP, RDNORM};

const PIDFD_THREAD: usize = EXCL;
const SELF_THREAD: i32 = -10000;
const SELF_GROUP: i32 = -10001;

/// Single-CPU syscall dispatch serializes descriptor allocation. A reserved
/// pair is unpublished and has no references, so every early return before
/// install implicitly cancels it. Fork snapshots the parent table first.
pub(crate) struct PidfdReservation {
    fd: usize,
    index: usize,
    addr: usize,
}

impl PidfdReservation {
    pub(crate) fn write(&self, parent: &mut Task, mem: &mut Memory) -> Result<()> {
        parent
            .space
            .write(mem, self.addr, &(self.fd as u32).to_le_bytes())
    }

    pub(crate) fn install(self, kernel: &mut Kernel<'_>, pid: usize, thread: bool) {
        kernel.install_event_at(self.fd, self.index, Event::Pid(pid, None), CLOEXEC);
        if thread {
            kernel.files.table[self.index].flags |= PIDFD_THREAD;
        }
    }
}

impl Kernel<'_> {
    pub(crate) fn reserve_pidfd(&mut self, addr: usize) -> Result<PidfdReservation> {
        let fd = self.free_fd()?;
        let index = self.files.available()?;
        self.tasks[self.current]
            .space
            .check_write(&mut self.mem, addr, 4)?;
        Ok(PidfdReservation { fd, index, addr })
    }

    pub(super) fn pidfd_task(&self, pid: usize) -> Option<&Task> {
        self.tasks
            .iter()
            .find(|t| t.pid == pid && t.state != State::Free)
    }

    pub(super) fn pidfd_ready(&self, pid: usize) -> u32 {
        let Some(task) = self.pidfd_task(pid) else {
            return IN | RDNORM | HUP;
        };
        if task.alive() || self.tasks.iter().any(|t| t.tgid == pid && t.alive()) {
            return 0;
        }
        IN | RDNORM
    }

    /// Return the ordinary numeric pid even if reaped. waitid(P_PIDFD)
    /// then reports ECHILD, while operations requiring a task report ESRCH.
    pub fn pidfd_target(&self, fd: usize) -> Result<(usize, bool, bool)> {
        let index = self.file(fd as u32 as usize)?;
        let Some(Event::Pid(pid, _)) = self.files.events.objects[index] else {
            return Err(EBADF);
        };
        let flags = self.files.table[index].flags;
        Ok((pid, flags & NONBLOCK != 0, flags & PIDFD_THREAD != 0))
    }

    pub(crate) fn pidfd_task_target(&self, fd: usize) -> Result<(usize, bool)> {
        match fd as i32 {
            SELF_THREAD => Ok((self.tasks[self.current].pid, true)),
            SELF_GROUP => Ok((self.tasks[self.current].tgid, false)),
            _ => self.pidfd_target(fd).map(|(pid, _, thread)| (pid, thread)),
        }
    }

    pub(super) fn pidfd_call(&mut self, op: usize, [a, b, c, d, ..]: [usize; 6]) -> Result<usize> {
        match op {
            PIDFD_OPEN => {
                let flags = b as u32 as usize;
                if a as i32 <= 0 || flags & !(NONBLOCK | PIDFD_THREAD) != 0 {
                    return Err(EINVAL);
                }
                let pid = a as u32 as usize;
                let t = self.pidfd_task(pid).ok_or(ESRCH)?;
                if flags & PIDFD_THREAD == 0 && t.pid != t.tgid {
                    return Err(ENOENT);
                }
                let fd = self.install_event(Event::Pid(pid, None), flags | CLOEXEC)?;
                let index = self.file(fd)?;
                self.files.table[index].flags |= flags & PIDFD_THREAD;
                Ok(fd)
            }
            PIDFD_GETFD => {
                if c as u32 != 0 {
                    return Err(EINVAL);
                }
                let (pid, _, _) = self.pidfd_target(a)?;
                let target = self.pidfd_task(pid).ok_or(ESRCH)?;
                if !self.tasks[self.current].may_attach(target) {
                    return Err(EPERM);
                }
                if !target.alive() {
                    return Err(ESRCH);
                }
                let index = self.files.views[target.files_id]
                    .fds
                    .get(b as u32 as usize)
                    .copied()
                    .flatten()
                    .ok_or(EBADF)?;
                let fd = self.free_fd()?;
                self.files.retain(index);
                let view = &mut self.files.views[self.tasks[self.current].files_id];
                view.fds[fd] = Some(index);
                view.cloexec |= 1 << fd;
                Ok(fd)
            }
            PIDFD_SEND_SIGNAL => {
                let flags = d as u32;
                if flags & !7 != 0 || flags.count_ones() > 1 {
                    return Err(EINVAL);
                }
                let (pid, thread) = self.pidfd_task_target(a)?;
                self.pidfd_signal(pid, thread, b as u32 as usize, c, flags as usize)
            }
            _ => Err(ENOSYS),
        }
    }
}
