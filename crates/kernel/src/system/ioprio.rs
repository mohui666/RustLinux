//! Per-thread Linux I/O priorities, independent of CPU scheduling.
//! A raw NONE value follows the current scheduling class and nice value.
//! Only a CLONE_IO child shares an already allocated I/O context.
use super::caps::{SYS_ADMIN, SYS_NICE};
use crate::process::{Kernel, SLOTS, Task};
use shared::{abi::*, sched};

const CLASS: u16 = 7 << 13;
const REALTIME: u16 = 1 << 13;
const BEST_EFFORT: u16 = 2 << 13;
const IDLE: u16 = 3 << 13;
const LEVEL: u16 = 7;

#[derive(Clone, Copy, Default)]
pub struct IoPriority {
    pub(crate) context: usize,
    raw: u16,
}

impl IoPriority {
    pub fn fork(self, pid: usize, shared: bool) -> Self {
        if shared {
            self
        } else if self.raw & CLASS != 0 {
            Self {
                context: pid,
                raw: self.raw,
            }
        } else {
            Self::default()
        }
    }
}

impl Task {
    fn effective_io_priority(&self) -> u16 {
        let raw = self.io_priority.raw;
        if raw & CLASS != 0 {
            return raw;
        }
        let class = match self.schedule.policy {
            sched::FIFO | sched::RR => REALTIME,
            sched::IDLE => IDLE,
            _ => BEST_EFFORT,
        };
        // The scheduler stores 20 - nice as a positive weight.
        class | ((40 - self.priority.clamp(1, 40)) / 5)
    }

    fn validate_io_priority(&self, raw: u16) -> Result<()> {
        match raw & CLASS {
            REALTIME if !self.id.has(SYS_ADMIN) && !self.id.has(SYS_NICE) => Err(EPERM),
            REALTIME | BEST_EFFORT | IDLE => Ok(()),
            0 if raw & LEVEL == 0 => Ok(()),
            _ => Err(EINVAL),
        }
    }

    /// Snapshot class and level at submission time. The ten device hint
    /// bits round-trip through ioprio_get but do not change dispatch order.
    pub(crate) fn request_priority(&self, raw: u16) -> Result<u16> {
        self.validate_io_priority(raw)?;
        let priority = if raw & CLASS == 0 {
            self.effective_io_priority()
        } else {
            raw
        };
        Ok(priority & (CLASS | LEVEL))
    }
}

impl Kernel<'_> {
    fn assign_io_priority(&mut self, index: usize, raw: u16) -> Result<()> {
        let id = self.tasks[index].io_priority.context;
        if id == 0 {
            // Lazy allocations occupy a space disjoint from fork's PIDs.
            // A shared context can survive the task which allocated it.
            let context = (1..=SLOTS)
                .map(|n| usize::MAX - n)
                .find(|&key| {
                    !self
                        .tasks
                        .iter()
                        .any(|t| t.alive() && t.io_priority.context == key)
                })
                .ok_or(ENOMEM)?;
            self.tasks[index].io_priority = IoPriority { context, raw };
        } else {
            for task in self
                .tasks
                .iter_mut()
                .filter(|t| t.alive() && t.io_priority.context == id)
            {
                task.io_priority.raw = raw;
            }
        }
        Ok(())
    }

    pub fn ioprio(&mut self, op: usize, which: usize, who: usize, value: usize) -> Result<usize> {
        let caller = &self.tasks[self.current];
        let set = op == IOPRIO_SET;
        let raw = value as u16;
        if set {
            caller.validate_io_priority(raw)?;
        }
        let which = which as u32;
        let mut who = who as u32 as usize;
        let default = match which {
            1 => caller.pid,
            2 => caller.group,
            3 => caller.id.uid as usize,
            _ => return Err(EINVAL),
        };
        if who == 0 {
            who = default;
        }
        let users = [caller.id.uid, caller.id.euid];
        let privileged = caller.id.has(SYS_NICE);
        let mut best = None;
        for index in 0..SLOTS {
            let task = &self.tasks[index];
            let key = match which {
                1 => task.pid,
                2 => task.group,
                _ => task.id.uid as usize,
            };
            if !task.alive() || key != who {
                continue;
            }
            if set {
                if !privileged && !users.contains(&task.id.uid) {
                    return Err(EPERM);
                }
                self.assign_io_priority(index, raw)?;
                best = Some(0);
            } else {
                // Process queries report the exact value set by the user.
                // A group or user query compares effective priorities.
                let priority = if which == 1 {
                    task.io_priority.raw
                } else {
                    task.effective_io_priority()
                };
                best = Some(best.map_or(priority, |old: u16| old.min(priority)));
            }
        }
        best.map(usize::from).ok_or(ESRCH)
    }
}
