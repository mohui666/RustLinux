//! x86-64 clock IDs and absolute-deadline sleeps. Retries on scheduler
//! wakeups use the original deadline, so they cannot extend the request.
use crate::{
    process::{Kernel, State, Task},
    timer,
};
use shared::abi::*;

const SECOND: u64 = 1_000_000_000;
const TICK: u64 = SECOND / HZ as u64;
#[derive(Clone, Copy)]
pub struct Delay {
    id: usize,
    end: u64,
    remaining: usize,
    interrupted: bool,
}

pub fn decode(data: [u8; 16]) -> Result<u64> {
    let words = data.as_chunks::<8>().0;
    let sec = u64::from_le_bytes(words[0]);
    let ns = u64::from_le_bytes(words[1]);
    if sec > i64::MAX as u64 || ns >= SECOND {
        return Err(EINVAL);
    }
    Ok(sec.saturating_mul(SECOND).saturating_add(ns))
}
fn encode(ns: u64) -> [u8; 16] {
    let mut data = [0; 16];
    data[..8].copy_from_slice(&(ns / SECOND).to_le_bytes());
    data[8..].copy_from_slice(&(ns % SECOND).to_le_bytes());
    data
}

impl Task {
    pub fn interrupt_wait(&mut self) {
        self.futex = None;
        if let Some(delay) = &mut self.delay {
            delay.interrupted = true;
        }
    }
}
impl Kernel<'_> {
    pub fn clock_ns(&self, id: usize) -> Result<u64> {
        let task = &self.tasks[self.current];
        let ns = match id {
            0 | 5 => {
                (self.now() as u64) * SECOND
                    + ((self.machine.elapsed + self.micros) % 1_000_000) as u64 * 1000
            }
            1 | 4 | 7 => timer::monotonic_ns(),
            2 => self
                .tasks
                .iter()
                .filter(|other| other.tgid == task.tgid)
                .map(|t| ((t.ticks + t.system_ticks) as u64) * TICK)
                .sum(),
            3 => ((task.ticks + task.system_ticks) as u64) * TICK,
            6 => self.ticks as u64 * TICK,
            _ => return Err(EINVAL),
        };
        Ok(ns)
    }
    pub fn finish_delay(&mut self, i: usize) {
        if let Some(delay) = self.tasks[i].delay.filter(|d| d.interrupted) {
            self.tasks[i].delay = None;
            if delay.remaining != 0 {
                let left = delay
                    .end
                    .saturating_sub(self.clock_ns(delay.id).unwrap_or(delay.end));
                if self.tasks[i]
                    .space
                    .write(&mut self.mem, delay.remaining, &encode(left))
                    .is_err()
                {
                    self.tasks[i].frame.rax = EFAULT as usize;
                }
            }
        }
    }
    pub fn time_call(&mut self, op: usize, [a, b, c, d, ..]: [usize; 6]) -> Result<usize> {
        let i = self.current;
        if op == CLOCK_GETTIME || op == CLOCK_GETRES {
            let now = self.clock_ns(a)?;
            let value = if op == CLOCK_GETTIME {
                now
            } else if matches!(a, 1 | 4 | 7) {
                timer::resolution_ns()
            } else {
                TICK
            };
            if op == CLOCK_GETTIME || b != 0 {
                self.tasks[i]
                    .space
                    .write(&mut self.mem, b, &encode(value))?;
            }
            return Ok(0);
        }
        let (id, flags, req, rem) = if op == NANOSLEEP {
            (1, 0, a, b)
        } else {
            (a, b, c, d)
        };
        if !matches!(id, 0 | 1 | 7) || flags & !1 != 0 {
            return Err(EINVAL);
        }
        let delay = if let Some(delay) = self.tasks[i].delay {
            delay
        } else {
            let mut buf = [0; 16];
            self.tasks[i].space.read(req, &mut buf)?;
            let requested = decode(buf)?;
            if flags == 1 {
                Delay {
                    id,
                    end: requested,
                    remaining: 0,
                    interrupted: false,
                }
            } else {
                Delay {
                    id: 1,
                    end: self.clock_ns(1)?.saturating_add(requested),
                    remaining: rem,
                    interrupted: false,
                }
            }
        };
        if self.clock_ns(delay.id)? < delay.end {
            self.tasks[i].delay = Some(delay);
            self.tasks[i].state = State::Io;
        } else {
            self.tasks[i].delay = None;
        }
        Ok(0)
    }
}
