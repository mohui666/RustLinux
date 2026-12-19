//! Reparent children of an exiting thread. A surviving thread has priority
//! over the nearest ancestor subreaper. PID 1 is the final fallback.
use super::{Kernel, SLOTS, State, Task};

impl Kernel<'_> {
    fn live_thread(&self, group: usize) -> Option<usize> {
        self.tasks.iter().position(|t| t.tgid == group && t.alive())
    }
    fn find_reaper(&self, exiting: usize) -> Option<usize> {
        let task = &self.tasks[exiting];
        if let Some(peer) = self.live_thread(task.tgid) {
            return Some(peer);
        }
        let mut ancestor = task.ppid;
        for _ in 0..SLOTS {
            if ancestor <= 1 {
                break;
            }
            let Some(parent) = self
                .tasks
                .iter()
                .find(|p| p.pid == ancestor && p.state != State::Free)
            else {
                break;
            };
            if parent.subreaper
                && let Some(adopter) = self.live_thread(ancestor)
            {
                return Some(adopter);
            }
            ancestor = parent.ppid;
        }
        self.live_thread(1)
    }
    pub(super) fn reparent(&mut self, exiting: usize) {
        let Some(reaper) = self.find_reaper(exiting) else {
            return;
        };
        let tid = self.tasks[exiting].pid;
        let old = self.tasks[exiting].tgid;
        let creator = self.tasks[reaper].pid;
        let parent = self.tasks[reaper].tgid;
        let auto = self.tasks[reaper].signals.auto_reap();
        let mut adopted = false;
        for i in 0..SLOTS {
            let child = &mut self.tasks[i];
            if child.state == State::Free
                || child.ppid != old
                || (parent == old && child.creator != tid)
            {
                continue;
            }
            child.creator = creator;
            let death = child.parent_death;
            let pid = child.pid;
            let uid = child.id.uid;
            let state = child.state;
            let leader = child.tgid == pid;
            if parent != old {
                adopted = true;
                child.ppid = parent;
                if child.trace.attached {
                    child.trace = crate::debug::Trace::default();
                    if matches!(state, State::Stopped(_)) {
                        child.post(18);
                    }
                }
                if leader {
                    child.exit_signal = 17;
                }
            }
            if death != 0 && child.alive() {
                self.notify_parent_death(exiting, i, death);
            }
            // A zombie can become waitable immediately on adoption. Its
            // new parent gets the same notification as for a later exit.
            if parent != old
                && leader
                && let State::Zombie(status) = state
                && self.live_thread(pid).is_none()
            {
                self.notify_exit(parent, 17, pid, uid, status);
                if auto {
                    self.record_pidfd_exit(pid, status);
                    self.tasks[i] = Task::default();
                }
            }
        }
        if adopted {
            for t in &mut self.tasks {
                if t.tgid == parent && matches!(t.state, State::Wait(_)) {
                    t.state = State::Ready;
                }
            }
        }
    }
}
