// As in early Linux, a task which slept retains half of its remaining budget
// on a refill. A tie goes to the last slot in the task table.
#[derive(Clone, Copy, Default)]
pub struct Budget {
    pub runnable: bool,
    pub counter: u16,
    pub priority: u16,
}

pub fn choose(tasks: &mut [Budget]) -> Option<usize> {
    loop {
        let (i, best) = tasks
            .iter()
            .enumerate()
            .filter(|(_, t)| t.runnable && t.priority > 0)
            .max_by_key(|(_, t)| t.counter)?;
        if best.counter > 0 {
            return Some(i);
        }
        for t in &mut *tasks {
            t.counter = (t.counter / 2).saturating_add(t.priority);
        }
    }
}

pub const NORMAL: u32 = 0;
pub const FIFO: u32 = 1;
pub const RR: u32 = 2;
pub const BATCH: u32 = 3;
pub const IDLE: u32 = 5;
pub const RR_TICKS: u16 = crate::abi::HZ.div_ceil(10) as u16;

#[derive(Clone, Copy, Default)]
pub struct Schedule {
    pub policy: u32,
    pub realtime: u32,
    pub reset_on_fork: bool,
    pub turn: u64,
}

impl Schedule {
    pub fn rank(self) -> u32 {
        match self.policy {
            IDLE => 0,
            FIFO | RR => self.realtime + 1,
            _ => 1,
        }
    }
    pub fn proc_priority(self, weight: u16) -> i32 {
        if self.realtime != 0 {
            -(self.realtime as i32) - 1
        } else {
            40 - i32::from(weight)
        }
    }
    pub fn quantum(self, weight: u16) -> u16 {
        match self.policy {
            FIFO => u16::MAX,
            RR => RR_TICKS,
            IDLE => 1,
            _ => weight,
        }
    }
    pub fn fork(mut self, mut weight: u16) -> (Self, u16, u16) {
        self.turn = 0;
        if self.reset_on_fork {
            self.reset_on_fork = false;
            if self.realtime != 0 {
                self.policy = NORMAL;
                self.realtime = 0;
                weight = 20;
            } else {
                weight = weight.min(20);
            }
        }
        (self, weight, self.quantum(weight))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policies_rank_and_reset() {
        let regular = Schedule::default();
        let idle = Schedule {
            policy: IDLE,
            ..regular
        };
        let rr = Schedule {
            policy: RR,
            realtime: 4,
            reset_on_fork: true,
            turn: 12,
        };
        let fifo = Schedule {
            policy: FIFO,
            realtime: 5,
            ..rr
        };
        assert!(
            idle.rank() < regular.rank() && regular.rank() < rr.rank() && rr.rank() < fifo.rank()
        );
        assert_eq!(rr.quantum(40), RR_TICKS);
        assert_eq!(fifo.proc_priority(20), -6);
        let (child, weight, counter) = rr.fork(39);
        assert_eq!(
            (child.policy, child.realtime, child.turn, weight, counter),
            (NORMAL, 0, 0, 20, 20)
        );
        assert!(!child.reset_on_fork);
    }
}
