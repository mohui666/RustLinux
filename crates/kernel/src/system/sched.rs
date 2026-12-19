//! Single-CPU scheduling. A running FIFO thread keeps its position until
//! it yields, blocks or a higher priority thread preempts it. RR threads
//! also rotate when their time slice expires.
use super::*;
use crate::process::SLOTS;
use shared::sched::{BATCH, Budget, FIFO, IDLE, NORMAL, RR, Schedule, choose};

const RESET: u32 = 0x4000_0000;
const ATTR_RESET: u64 = 1;
const KEEP_POLICY: u64 = 8;
const KEEP_PARAMS: u64 = 16;
const ATTR_V0: usize = 48;
const ATTR_SIZE: usize = 56;

fn range(policy: u32) -> Result<(u32, u32)> {
    match policy {
        NORMAL | BATCH | IDLE => Ok((0, 0)),
        FIFO | RR => Ok((1, 99)),
        _ => Err(EINVAL),
    }
}

impl Kernel<'_> {
    pub(crate) fn should_pick(&mut self) -> bool {
        let current = &mut self.tasks[self.current];
        // RTTIME counts continuous realtime execution. Exhausting an RR
        // slice, yielding or being preempted does not constitute a block.
        if matches!(
            current.state,
            State::Io | State::Sleep(_) | State::Wait(_) | State::Vfork(_)
        ) {
            current.signals.rt_ticks = 0;
        }
        let switch = current.state != State::Ready || current.counter == 0;
        if switch {
            current.schedule.turn = 0;
        } else if current.schedule.policy == FIFO {
            current.counter = u16::MAX;
        }
        let rank = current.schedule.rank();
        let mut highest = 0;
        // Assign newly runnable peers in circular order. A thread that
        // yielded or exhausted its quantum goes behind existing peers.
        for offset in 1..=SLOTS {
            let t = &mut self.tasks[(self.current + offset) % SLOTS];
            if t.state != State::Ready {
                t.schedule.turn = 0;
                continue;
            }
            highest = highest.max(t.schedule.rank());
            if t.schedule.realtime != 0 && t.schedule.turn == 0 {
                self.machine.run_order = self.machine.run_order.wrapping_add(1);
                t.schedule.turn = self.machine.run_order;
            }
        }
        switch || highest > rank
    }

    pub(crate) fn pick(&mut self) -> Option<usize> {
        let selected = self.pick_ready();
        if selected != Some(self.current) {
            self.tasks[self.current].cpu.rseq.switched_out();
        }
        selected
    }

    fn pick_ready(&mut self) -> Option<usize> {
        let active = self
            .tasks
            .iter()
            .filter(|t| t.state == State::Ready)
            .map(|t| t.schedule.rank())
            .max()?;
        if active > 1 {
            let (chosen, t) = self
                .tasks
                .iter_mut()
                .enumerate()
                .filter(|(_, t)| t.state == State::Ready && t.schedule.rank() == active)
                .min_by_key(|(_, t)| t.schedule.turn)?;
            if t.counter == 0 {
                t.counter = t.schedule.quantum(t.priority);
            }
            return Some(chosen);
        }
        // Idle-class work consumes only otherwise unused CPU time. Batch
        // tasks receive full CPU budgets but no extra wake-up credit.
        let mut budgets: [Budget; SLOTS] = core::array::from_fn(|i| {
            let t = &self.tasks[i];
            let weight = t.schedule.quantum(t.priority);
            Budget {
                runnable: t.state == State::Ready && t.schedule.rank() == active,
                priority: weight,
                counter: if matches!(t.schedule.policy, BATCH | IDLE) {
                    t.counter.min(weight)
                } else {
                    t.counter
                },
            }
        });
        let chosen = choose(&mut budgets)?;
        for (t, b) in self.tasks.iter_mut().zip(budgets) {
            if t.schedule.rank() == active {
                t.counter = if matches!(t.schedule.policy, BATCH | IDLE) {
                    b.counter.min(b.priority)
                } else {
                    b.counter
                };
            }
        }
        Some(chosen)
    }

    fn change_schedule(&mut self, index: usize, mut next: Schedule, weight: u16) -> Result<usize> {
        let (min, max) = range(next.policy)?;
        if !(min..=max).contains(&next.realtime) {
            return Err(EINVAL);
        }
        let caller = self.tasks[self.current].id;
        let uid = caller.euid;
        let t = &mut self.tasks[index];
        let old = t.schedule;
        if !caller.has(caps::SYS_NICE) {
            let rt_limit = t.limits[14][0];
            let nice_limit = t.limits[13][0];
            if uid != t.id.uid && uid != t.id.euid
                || old.reset_on_fork && !next.reset_on_fork
                || next.realtime > old.realtime && u64::from(next.realtime) > rt_limit
                || next.realtime != 0 && old.policy != next.policy && rt_limit == 0
                || (weight > t.priority || old.policy == IDLE && next.policy != IDLE)
                    && u64::from(weight) > nice_limit
            {
                return Err(EPERM);
            }
        }
        if next.policy != old.policy || next.realtime != old.realtime || weight != t.priority {
            next.turn = 0;
            t.counter = next.quantum(weight);
        }
        t.schedule = next;
        t.priority = weight;
        Ok(0)
    }
    fn sched_attributes(
        &mut self,
        index: usize,
        addr: usize,
        size: usize,
        flags: usize,
    ) -> Result<usize> {
        if !(ATTR_V0..=PAGE).contains(&size) || flags != 0 || addr == 0 {
            return Err(EINVAL);
        }
        let t = &self.tasks[index];
        let sched = t.schedule;
        let count = size.min(ATTR_SIZE);
        let mut raw = [0u8; ATTR_SIZE];
        raw[..4].copy_from_slice(&(count as u32).to_le_bytes());
        raw[4..8].copy_from_slice(&sched.policy.to_le_bytes());
        raw[8..16].copy_from_slice(&u64::from(sched.reset_on_fork).to_le_bytes());
        raw[16..20].copy_from_slice(&(20 - i32::from(t.priority)).to_le_bytes());
        raw[20..24].copy_from_slice(&sched.realtime.to_le_bytes());
        raw[52..56].copy_from_slice(&1024u32.to_le_bytes());
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, &raw[..count])?;
        Ok(0)
    }

    fn set_sched_attributes(&mut self, index: usize, addr: usize, flags: usize) -> Result<usize> {
        if flags != 0 || addr == 0 {
            return Err(EINVAL);
        }
        let mut next = self.tasks[index].schedule;
        let mut weight = self.tasks[index].priority;
        let space = &mut self.tasks[self.current].space;
        let mut raw = [0u8; PAGE];
        space.read(addr, &mut raw[..4])?;
        let mut size = u32::from_le_bytes(raw.as_chunks::<4>().0[0]) as usize;
        if size == 0 {
            size = ATTR_V0;
        }
        if (ATTR_V0..=PAGE).contains(&size) {
            space.read(addr, &mut raw[..size])?;
        }
        if !(ATTR_V0..=PAGE).contains(&size)
            || raw[ATTR_SIZE..size.max(ATTR_SIZE)].iter().any(|b| *b != 0)
        {
            space.write(&mut self.mem, addr, &(ATTR_SIZE as u32).to_le_bytes())?;
            return Err(E2BIG);
        }
        let fields = raw.as_chunks::<4>().0;
        let options = u64::from_le_bytes(raw.as_chunks::<8>().0[1]);
        if options & !(ATTR_RESET | KEEP_POLICY | KEEP_PARAMS) != 0 {
            return Err(EINVAL);
        }
        next.reset_on_fork = options & ATTR_RESET != 0;
        if options & KEEP_POLICY == 0 {
            next.policy = u32::from_le_bytes(fields[1]);
        }
        if options & KEEP_PARAMS == 0 {
            next.realtime = u32::from_le_bytes(fields[5]);
            if matches!(next.policy, NORMAL | BATCH) {
                weight = (20 - i32::from_le_bytes(fields[4]).clamp(-20, 19)) as u16;
            }
        }
        self.change_schedule(index, next, weight)
    }

    pub fn sched_call(
        &mut self,
        op: usize,
        a: usize,
        b: usize,
        c: usize,
        d: usize,
    ) -> Result<usize> {
        if matches!(op, SCHED_GET_PRIORITY_MIN | SCHED_GET_PRIORITY_MAX) {
            let (min, max) = range(a as u32)?;
            return Ok(if op == SCHED_GET_PRIORITY_MIN {
                min
            } else {
                max
            } as usize);
        }
        if (a as i32) < 0 {
            return Err(EINVAL);
        }
        let i = self.current;
        let index = if a == 0 {
            i
        } else {
            self.tasks
                .iter()
                .position(|t| t.pid == a && t.state != State::Free)
                .ok_or(ESRCH)?
        };
        let mut sched = self.tasks[index].schedule;
        let weight = self.tasks[index].priority;
        match op {
            SCHED_GETSCHEDULER => {
                return Ok((sched.policy | if sched.reset_on_fork { RESET } else { 0 }) as usize);
            }
            SCHED_GETPARAM => {
                if b == 0 {
                    return Err(EINVAL);
                }
                self.tasks[i]
                    .space
                    .write(&mut self.mem, b, &sched.realtime.to_le_bytes())?;
            }
            SCHED_SETPARAM | SCHED_SETSCHEDULER => {
                let param = if op == SCHED_SETPARAM {
                    b
                } else {
                    sched.policy = b as u32 & !RESET;
                    sched.reset_on_fork = b as u32 & RESET != 0;
                    c
                };
                if param == 0 {
                    return Err(EINVAL);
                }
                let mut priority = [0; 4];
                self.tasks[i].space.read(param, &mut priority)?;
                sched.realtime = u32::from_le_bytes(priority);
                return self.change_schedule(index, sched, weight);
            }
            SCHED_RR_GET_INTERVAL => {
                let ticks = if sched.policy == FIFO {
                    0
                } else {
                    usize::from(sched.quantum(weight))
                };
                let mut data = [0u8; 16];
                data[..8].copy_from_slice(&(ticks / HZ).to_le_bytes());
                data[8..].copy_from_slice(&(ticks % HZ * (1_000_000_000 / HZ)).to_le_bytes());
                self.tasks[i].space.write(&mut self.mem, b, &data)?;
            }
            SCHED_GETATTR => return self.sched_attributes(index, b, c, d),
            SCHED_SETATTR => return self.set_sched_attributes(index, b, c),
            _ => return Err(EINVAL),
        }
        Ok(0)
    }
}
