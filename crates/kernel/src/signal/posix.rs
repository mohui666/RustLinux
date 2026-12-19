//! Process-owned POSIX timers. Native itimerspec values use nanoseconds.
//! Timers survive thread exit but are not inherited at fork or across exec.
use super::*;
use crate::time;

const SECOND: u64 = 1_000_000_000;
const ABSOLUTE: usize = 1;
const SI_TIMER: i32 = -2;
const MAX_OVERRUN: u64 = i32::MAX as u64;

#[derive(Clone, Copy)]
struct Timer {
    id: u32,
    clock: usize,
    owner: usize,
    target: usize,
    signal: usize,
    value: usize,
    expires: u64,
    period: u64,
    absolute: bool,
    overrun: u32,
}

impl Timer {
    fn remaining(self, now: u64) -> [u8; 32] {
        let mut bytes = [0; 32];
        let left = self.expires.saturating_sub(now);
        let values = [
            self.period / SECOND,
            self.period % SECOND,
            left / SECOND,
            left % SECOND,
        ];
        for (dst, value) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(values) {
            *dst = value.to_le_bytes();
        }
        bytes
    }
    fn advance(&mut self, now: u64) -> u64 {
        if self.expires == 0 || self.expires > now {
            return 0;
        }
        if self.period == 0 {
            self.expires = 0;
            return 1;
        }
        let late = now - self.expires;
        self.expires = now.saturating_add(self.period - late % self.period);
        (late / self.period).saturating_add(1)
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct PosixTimers {
    entries: [Option<Timer>; QUEUE_LEN],
    next: u32,
}
impl PosixTimers {
    pub(super) fn count(&self) -> usize {
        self.entries.iter().flatten().count()
    }
    fn slot(&self, id: u32) -> Result<usize> {
        self.entries
            .iter()
            .position(|e| e.is_some_and(|timer| timer.id == id))
            .ok_or(EINVAL)
    }
    pub(super) fn delivered(&mut self, info: Info) {
        if info.timer
            && let Ok(slot) = self.slot(info.pid)
            && let Some(t) = &mut self.entries[slot]
        {
            t.overrun = info.uid;
        }
    }
}

impl Kernel<'_> {
    fn timer_clock(&self, leader: usize, timer: Timer) -> Result<u64> {
        let ticks = match timer.clock {
            0 if !timer.absolute => return self.clock_ns(1),
            0 | 1 | 7 => return self.clock_ns(timer.clock),
            2 => {
                let [user, kernel, ..] = self.group_times(leader);
                user.saturating_add(kernel)
            }
            3 => {
                let t = self
                    .tasks
                    .iter()
                    .find(|t| t.pid == timer.owner && t.alive())
                    .ok_or(EINVAL)?;
                t.ticks.saturating_add(t.system_ticks)
            }
            _ => return Err(EINVAL),
        };
        Ok((ticks as u64).saturating_mul(SECOND / HZ as u64))
    }

    fn create_timer(
        &mut self,
        leader: usize,
        clock: usize,
        event: usize,
        out: usize,
    ) -> Result<usize> {
        match clock {
            0..=3 | 7 => {}
            4..=6 => return Err(EOPNOTSUPP),
            _ => return Err(EINVAL),
        }
        let i = self.current;
        let task = &self.tasks[i];
        let timers = &self.tasks[leader].signals.posix;
        let slot = timers
            .entries
            .iter()
            .position(Option::is_none)
            .ok_or(EAGAIN)?;
        if self.queued_resources(task.id.uid) >= task.limits[11][0] {
            return Err(EAGAIN);
        }
        let mut id = timers.next;
        while timers.slot(id).is_ok() {
            id = (id + 1) & i32::MAX as u32;
        }
        let (signal, value, target) = if event == 0 {
            (14, id as usize, 0)
        } else {
            let mut bytes = [0u8; 64];
            task.space.read(event, &mut bytes)?;
            let words = bytes.as_chunks::<4>().0;
            let value = usize::from_le_bytes(bytes.as_chunks::<8>().0[0]);
            let sig = u32::from_le_bytes(words[2]) as usize;
            let notify = u32::from_le_bytes(words[3]);
            let tid = u32::from_le_bytes(words[4]) as usize;
            match notify {
                1 => (0, 0, 0), // SIGEV_NONE
                // The raw kernel ABI signals the process. libc implements
                // SIGEV_THREAD callbacks via a userspace notification thread.
                0 | 2 if (1..=64).contains(&sig) => (sig, value, 0),
                4 if (1..=64).contains(&sig)
                    && self
                        .tasks
                        .iter()
                        .any(|t| t.alive() && t.pid == tid && t.tgid == task.tgid) =>
                {
                    (sig, value, tid)
                }
                _ => return Err(EINVAL),
            }
        };
        let timer = Timer {
            id,
            clock,
            owner: task.pid,
            target,
            signal,
            value,
            expires: 0,
            period: 0,
            absolute: false,
            overrun: 0,
        };
        self.tasks[i]
            .space
            .write(&mut self.mem, out, &id.to_le_bytes())?;
        let timers = &mut self.tasks[leader].signals.posix;
        timers.next = (id + 1) & i32::MAX as u32;
        timers.entries[slot] = Some(timer);
        Ok(0)
    }

    pub(super) fn expire_timers(&mut self, leader: usize) {
        for slot in 0..QUEUE_LEN {
            let Some(mut timer) = self.tasks[leader].signals.posix.entries[slot] else {
                continue;
            };
            if timer.expires == 0 {
                continue;
            }
            let Ok(now) = self.timer_clock(leader, timer) else {
                timer.expires = 0;
                self.tasks[leader].signals.posix.entries[slot] = Some(timer);
                continue;
            };
            let count = timer.advance(now);
            if count == 0 {
                continue;
            }
            if timer.signal != 0 && self.timer_notify(leader, timer, count) == Err(EAGAIN) {
                // Leave the previous deadline untouched for a bounded-queue retry.
                continue;
            }
            self.tasks[leader].signals.posix.entries[slot] = Some(timer);
        }
    }

    fn timer_notify(&mut self, leader: usize, timer: Timer, count: u64) -> Result<()> {
        let thread = if timer.target == 0 {
            None
        } else {
            Some(
                self.tasks
                    .iter()
                    .position(|t| {
                        t.alive() && t.pid == timer.target && t.tgid == self.tasks[leader].tgid
                    })
                    .ok_or(ESRCH)?,
            )
        };
        let queue = if let Some(t) = thread {
            &mut self.tasks[t].signals.pending
        } else {
            &mut self.tasks[leader].signals.process
        };
        let sig = timer.signal;
        if queue.add_overrun(sig, timer.id, count) {
            return Ok(());
        }
        // The timer union occupies si_pid/si_uid in ordinary siginfo_t.
        // A kernel-only marker distinguishes a timer from queued user data.
        let info = Info {
            code: SI_TIMER,
            pid: timer.id,
            uid: (count - 1).min(MAX_OVERRUN) as u32,
            value: timer.value,
            timer: true,
            ..Info::default()
        };
        self.group_job_control(leader, sig);
        if let Some(t) = thread {
            self.tasks[t].enqueue(sig, info)
        } else {
            self.post_process(leader, sig, info)
        }
    }

    fn cancel_notification(&mut self, leader: usize, id: u32) {
        let group = self.tasks[leader].tgid;
        self.tasks[leader].signals.process.remove_timers(Some(id));
        for t in self.tasks.iter_mut().filter(|t| t.tgid == group) {
            t.signals.pending.remove_timers(Some(id));
        }
        self.publish_pending(leader);
    }

    pub fn posix_timer(
        &mut self,
        op: usize,
        a: usize,
        b: usize,
        c: usize,
        d: usize,
    ) -> Result<usize> {
        let i = self.current;
        let leader = self.group_leader(i);
        if op == TIMER_CREATE {
            return self.create_timer(leader, a, b, c);
        }
        let id = a as u32;
        let slot = self.tasks[leader].signals.posix.slot(id)?;
        if op == TIMER_DELETE {
            self.cancel_notification(leader, id);
            self.tasks[leader].signals.posix.entries[slot] = None;
            return Ok(0);
        }
        self.expire_timers(leader);
        let mut timer = self.tasks[leader].signals.posix.entries[slot].ok_or(EINVAL)?;
        match op {
            TIMER_GETOVERRUN => return Ok(timer.overrun as usize),
            TIMER_GETTIME => {
                let raw = timer.remaining(self.timer_clock(leader, timer)?);
                self.tasks[i].space.write(&mut self.mem, b, &raw)?;
            }
            TIMER_SETTIME => {
                if b & !ABSOLUTE != 0 {
                    return Err(EINVAL);
                }
                let mut raw = [0u8; 32];
                self.tasks[i].space.read(c, &mut raw)?;
                let words = raw.as_chunks::<16>().0;
                let period = time::decode(words[0])?;
                let value = time::decode(words[1])?;
                let old = timer.remaining(self.timer_clock(leader, timer)?);
                timer.absolute = b & ABSOLUTE != 0;
                timer.period = if value == 0 { 0 } else { period };
                timer.expires = if value == 0 || timer.absolute {
                    value
                } else {
                    self.timer_clock(leader, timer)?.saturating_add(value)
                };
                timer.overrun = 0;
                if d != 0 {
                    self.tasks[i].space.write(&mut self.mem, d, &old)?;
                }
                self.cancel_notification(leader, id);
                self.tasks[leader].signals.posix.entries[slot] = Some(timer);
                self.expire_timers(leader);
            }
            _ => return Err(EINVAL),
        }
        Ok(0)
    }
}
