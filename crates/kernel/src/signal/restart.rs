//! A job-control stop may last longer than a blocked syscall's timeout.
//! Preserve absolute expiration, not the original relative user timespec.
//! The saved operation is consumed by a real x86-64 restart_syscall entry.
use super::*;

#[derive(Clone, Copy)]
enum Wait {
    Sleep(crate::time::Delay),
    Poll(usize),
    Futex((usize, u64)),
}

#[derive(Clone, Copy)]
pub(super) struct Restart {
    op: usize,
    args: [usize; 6],
    wait: Wait,
}

impl Task {
    pub(super) fn interrupt_blocked(&mut self) {
        self.tty_wait = None;
        self.socket_wait = None;
        self.select_until = None;
        self.signals.wait = None;
        self.frame.rip = self.frame.rip.wrapping_add(2);
        self.frame.rax = self
            .batch
            .take()
            .map(|batch| batch.completed)
            .or_else(|| self.uring_wait.take().map(|(_, submitted)| submitted))
            .filter(|&completed| completed != 0)
            .unwrap_or(EINTR as usize);
        self.interrupt_wait();
    }

    pub(super) fn stop_wait(&mut self) {
        if self.socket_wait.is_some() {
            self.interrupt_blocked();
            return;
        }
        let op = self.frame.rax;
        let wait = match op {
            NANOSLEEP | CLOCK_NANOSLEEP => {
                let Some(delay) = self.delay.take() else {
                    return;
                };
                if op == CLOCK_NANOSLEEP && self.frame.rsi & 1 != 0 {
                    // TIMER_ABSTIME reissues the original clock_nanosleep.
                    return;
                }
                Wait::Sleep(delay)
            }
            POLL => {
                let Some(end) = self.select_until.take() else {
                    return;
                };
                Wait::Poll(end)
            }
            FUTEX | FUTEX_WAIT | FUTEX_WAITV => {
                // A stopped waiter is no longer queued. On resumption
                // compare the user word again, even if no wake was sent.
                let Some(wait) = self.futex.take() else {
                    return;
                };
                let Some(deadline) = wait.deadline.filter(|_| op == FUTEX) else {
                    return;
                };
                Wait::Futex(deadline)
            }
            SELECT | PSELECT6 | PPOLL => {
                // These reissue the original syscall with its remaining
                // duration. Stopped time is excluded in this case.
                self.signals.paused = self
                    .select_until
                    .take()
                    .map(|end| end.saturating_sub(crate::timer::monotonic_ns() as usize));
                return;
            }
            EPOLL_WAIT | EPOLL_PWAIT | EPOLL_PWAIT2 if self.select_until.is_some() => {
                self.interrupt_blocked();
                self.signals.restore_wait_mask();
                return;
            }
            SEMOP | SEMTIMEDOP if self.sem_wait.is_some() => {
                self.interrupt_blocked();
                return;
            }
            SIGTIMEDWAIT if self.signals.wait.is_some() => {
                self.interrupt_blocked();
                return;
            }
            _ => return,
        };
        let f = &mut self.frame;
        self.signals.restart = Some(Restart {
            op,
            args: [f.rdi, f.rsi, f.rdx, f.r10, f.r8, f.r9],
            wait,
        });
        // The blocked syscall's RIP already points at SYSCALL. Re-enter
        // through normal dispatch, including seccomp and tracing.
        f.rax = RESTART_SYSCALL;
    }

    pub(super) fn resume_wait(&mut self) {
        if let Some(remaining) = self.signals.paused.take() {
            self.select_until =
                Some((crate::timer::monotonic_ns() as usize).saturating_add(remaining));
        }
    }

    // A user handler supersedes a pending restart block, even under
    // SA_RESTART. Nanosleep must still copy out its remaining interval.
    pub(super) fn cancel_for_handler(&mut self) -> bool {
        let Some(block) = self.signals.restart.take() else {
            return false;
        };
        if let Wait::Sleep(delay) = block.wait {
            self.delay = Some(delay);
        }
        self.interrupt_blocked();
        true
    }

    pub fn discard_restart(&mut self) {
        self.signals.restart = None;
        self.signals.paused = None;
    }
}

impl Kernel<'_> {
    pub fn restart_syscall(&mut self) -> Result<usize> {
        let i = self.current;
        let block = self.tasks[i].signals.restart.take().ok_or(EINTR)?;
        let result = match block.wait {
            Wait::Sleep(delay) => {
                self.tasks[i].delay = Some(delay);
                self.time_call(block.op, block.args)
            }
            Wait::Poll(end) => {
                self.tasks[i].select_until = Some(end);
                self.event_call(POLL, block.args)
            }
            Wait::Futex(end) => self.futex_at(FUTEX, block.args, Some(end)),
        };
        let t = &mut self.tasks[i];
        if t.state == State::Io {
            // Subsequent scheduler retries use the original operation.
            // Its normal delay/deadline or futex queue now owns the wait.
            t.frame.rax = block.op;
        } else if result == Err(EFAULT) && t.space.missing.get().is_some() {
            // dispatch resolves a swapped user buffer and retries in-place.
            t.signals.restart = Some(block);
        }
        result
    }
}
