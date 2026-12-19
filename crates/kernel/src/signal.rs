//! Linux signal masks and native handler frames. SIGRETURN restores the saved context.
use crate::{
    arch::Frame,
    process::{Kernel, State, Task},
};
use shared::abi::*;
#[derive(Clone, Copy, Default)]
struct Interval {
    next: usize,
    repeat: usize,
}
fn interval_ticks(data: [u8; 8]) -> Result<usize> {
    let raw = u64::from_le_bytes(data);
    let us = (raw >> 32) as usize;
    if (raw as i32) < 0 || us >= 1_000_000 {
        return Err(EINVAL);
    }
    Ok(raw as u32 as usize * HZ + us.div_ceil(1_000_000 / HZ))
}
impl Task {
    fn clocks(&self, now: usize) -> [usize; 3] {
        [now, self.ticks, self.ticks + self.system_ticks]
    }
    pub fn timers(&mut self, now: usize) {
        for (i, clock) in self.clocks(now).into_iter().enumerate() {
            let timer = &mut self.signals.timers[i];
            if timer.next != 0 && timer.next <= clock {
                timer.next = if timer.repeat == 0 {
                    0
                } else {
                    clock + timer.repeat
                };
                self.post([14, 26, 27][i]);
            }
        }
    }
}
impl Kernel<'_> {
    pub fn interval(&mut self, op: usize, index: usize, arg: usize, prev: usize) -> Result<usize> {
        let t = &mut self.tasks[self.current];
        let now = *t.clocks(self.ticks).get(index).ok_or(EINVAL)?;
        let timer = &mut t.signals.timers[index];
        let output = if op == GETITIMER {
            if arg == 0 {
                return Err(EFAULT);
            }
            arg
        } else {
            prev
        };
        let mut entry = Interval::default();
        if op == SETITIMER && arg != 0 {
            let mut input = [0; 16];
            t.space.read(arg, &mut input)?;
            let words = input.as_chunks::<8>().0;
            entry.repeat = interval_ticks(words[0])?;
            let delay = interval_ticks(words[1])?;
            if delay != 0 {
                entry.next = now + delay;
            }
        }
        if output != 0 {
            let old = crate::info::usage(timer.repeat, timer.next.saturating_sub(now));
            t.space.write(&mut self.mem, output, &old[..16])?;
        }
        if op == SETITIMER {
            *timer = entry;
        }
        Ok(0)
    }
}
const NOMASK: u32 = 1 << 30;
const ONESHOT: u32 = 1 << 31;
const UNBLOCKABLE: u32 = (1 << 8) | (1 << 18);
const STOP_MASK: u32 = 15 << 18;
const CHILD: usize = 17;
#[derive(Default, Clone, Copy)]
struct Action {
    handler: usize,
    mask: u32,
    flags: u32,
    restorer: usize,
}
#[derive(Default, Clone, Copy)]
pub struct Signals {
    actions: [Action; 32],
    pub mask: u32,
    pending: u32,
    suspended: Option<u32>,
    timers: [Interval; 3],
    saved: [(Frame, u32); 4],
    depth: usize,
}
impl Signals {
    pub fn reset_exec(&mut self) {
        self.actions = [Action::default(); 32];
        self.depth = 0;
    }
    pub fn fork(&self) -> Self {
        Self {
            pending: 0,
            timers: [Interval::default(); 3],
            ..*self
        }
    }
    fn next(&self) -> Option<usize> {
        let pending = self.pending & !self.mask;
        (pending != 0).then_some(pending.trailing_zeros() as usize + 1)
    }
}
impl Task {
    pub fn background(&mut self, sig: usize, op: usize) -> Result<usize> {
        let action = self.signals.actions[sig - 1];
        if action.handler == 1 || self.signals.mask & (1 << (sig - 1)) != 0 {
            return Err(EIO);
        }
        self.post(sig);
        if action.handler != 0 {
            return Err(EINTR);
        }
        self.frame.rip -= 2;
        Ok(op)
    }
    pub fn post(&mut self, sig: usize) {
        if !(1..=32).contains(&sig) || matches!(self.state, State::Free | State::Zombie(_)) {
            return;
        }
        if sig == 18 || sig == 9 {
            self.signals.pending &= !STOP_MASK;
            if matches!(self.state, State::Stopped(_)) {
                self.state = State::Ready;
            }
            if sig == 18 && self.signals.actions[17].handler == 0 {
                return;
            }
        } else if (19..=22).contains(&sig) {
            self.signals.pending &= !(1 << 17);
        }
        let a = self.signals.actions[sig - 1];
        if a.handler == 1 || (sig == CHILD && a.handler == 0) {
            return;
        }
        self.signals.pending |= 1 << (sig - 1);
        if self.signals.next().is_some() && !matches!(self.state, State::Stopped(_)) {
            if matches!(self.state, State::Wait(_) | State::Io)
                && sig != CHILD
                && !(19..=22).contains(&sig)
            {
                self.tty_wait = None;
                self.select_until = None;
                self.frame.rip += 2;
                self.frame.rax = EINTR as usize;
            }
            self.state = State::Ready;
        }
    }
    pub fn restore(&mut self) -> Result<()> {
        let s = &mut self.signals;
        if s.depth == 0 {
            return Err(EINVAL);
        }
        s.depth -= 1;
        (self.frame, s.mask) = s.saved[s.depth];
        Ok(())
    }
}
impl Kernel<'_> {
    pub fn signals(&mut self, op: usize, a: usize, b: usize, c: usize) -> Result<usize> {
        let i = self.current;
        let t = &mut self.tasks[i];
        let s = &mut t.signals;
        match op {
            ALARM => {
                let left = s.timers[0].next.saturating_sub(self.ticks).div_ceil(HZ);
                s.timers[0].repeat = 0;
                s.timers[0].next = if a as i32 > 0 {
                    self.ticks + (a as u32 as usize) * HZ
                } else {
                    0
                };
                Ok(left)
            }
            SIGPROCMASK => {
                let mut value = s.mask;
                if b != 0 {
                    let mut input = [0; 4];
                    t.space.read(b, &mut input)?;
                    let new = u32::from_le_bytes(input) & !UNBLOCKABLE;
                    value = match a {
                        0 => value | new,
                        1 => value & !new,
                        2 => new,
                        _ => return Err(EINVAL),
                    };
                }
                if c != 0 {
                    t.space.write(&mut self.mem, c, &s.mask.to_le_bytes())?;
                }
                s.mask = value;
                Ok(0)
            }
            SIGPENDING => {
                t.space
                    .write(&mut self.mem, a, &(s.mask & s.pending).to_le_bytes())?;
                Ok(0)
            }
            SIGSUSPEND => {
                if a != 0 {
                    s.mask = b as u32 & !UNBLOCKABLE;
                    return Err(EINTR);
                }
                s.suspended = Some(s.mask);
                s.mask = c as u32 & !UNBLOCKABLE;
                if s.next().is_none() {
                    t.state = State::Sleep(usize::MAX);
                }
                Err(EINTR)
            }
            PAUSE => {
                if s.next().is_none() {
                    t.state = State::Sleep(usize::MAX);
                }
                Err(EINTR)
            }
            SGETMASK => Ok(s.mask as usize),
            SSETMASK => {
                let old = s.mask;
                s.mask = a as u32 & !UNBLOCKABLE;
                Ok(old as usize)
            }
            SIGNAL | SIGACTION => {
                if !(1..=32).contains(&a) || a == 9 || a == 19 {
                    return Err(EINVAL);
                }
                let old = s.actions[a - 1];
                if op == SIGNAL {
                    s.actions[a - 1] = Action {
                        handler: b,
                        mask: 0,
                        flags: ONESHOT | NOMASK,
                        restorer: c,
                    };
                    return Ok(old.handler);
                }
                let w = 8;
                let mut bytes = [0u8; 24];
                let len = w * 2 + 8;
                let mut action = old;
                if b != 0 {
                    t.space.read(b, &mut bytes[..len])?;
                    let mut ptr = [0; 8];
                    ptr[..w].copy_from_slice(&bytes[..w]);
                    action.handler = usize::from_le_bytes(ptr);
                    ptr[..w].copy_from_slice(&bytes[w + 8..len]);
                    action.restorer = usize::from_le_bytes(ptr);
                    action.mask =
                        u32::from_le_bytes(bytes[w..w + 4].try_into().map_err(|_| EINVAL)?);
                    action.flags =
                        u32::from_le_bytes(bytes[w + 4..w + 8].try_into().map_err(|_| EINVAL)?);
                    action.mask = if action.flags & NOMASK != 0 {
                        0
                    } else {
                        (action.mask | 1 << (a - 1)) & !UNBLOCKABLE
                    };
                }
                if c != 0 {
                    bytes[..w].copy_from_slice(&old.handler.to_le_bytes()[..w]);
                    bytes[w..w + 4].copy_from_slice(&old.mask.to_le_bytes());
                    bytes[w + 4..w + 8].copy_from_slice(&old.flags.to_le_bytes());
                    bytes[w + 8..len].copy_from_slice(&old.restorer.to_le_bytes()[..w]);
                    t.space.write(&mut self.mem, c, &bytes[..len])?;
                }
                s.actions[a - 1] = action;
                Ok(0)
            }
            KILL => {
                if b > 32 {
                    return Err(EINVAL);
                }
                let (gid, uid) = (t.group, t.id.euid);
                let target = a as i32;
                let mut result = Err(ESRCH);
                for task in &mut self.tasks {
                    if matches!(task.state, State::Free | State::Zombie(_)) {
                        continue;
                    }
                    if !match target {
                        0 => task.group == gid,
                        -1 => task.pid != 1,
                        x if x < 0 => task.group == x.unsigned_abs() as usize,
                        _ => task.pid == a,
                    } {
                        continue;
                    }
                    if (uid != 0 && uid != task.id.euid) || (task.pid == 1 && b == 9) {
                        if result.is_err() {
                            result = Err(EPERM);
                        }
                        continue;
                    }
                    task.post(b);
                    result = Ok(0);
                }
                result
            }
            _ => Err(ENOSYS),
        }
    }
    pub fn deliver(&mut self, i: usize) -> Result<()> {
        let t = &mut self.tasks[i];
        let s = &mut t.signals;
        let Some(sig) = s.next() else {
            return Ok(());
        };
        s.pending &= !(1 << (sig - 1));
        let a = s.actions[sig - 1];
        if a.handler == 1 || (sig == CHILD && a.handler == 0) {
            return Ok(());
        }
        let trace_stop = t.trace.attached && sig != 9 && !core::mem::take(&mut t.trace.resume);
        if a.handler == 0 || trace_stop {
            if trace_stop || (19..=22).contains(&sig) {
                t.state = State::Stopped(sig);
                let parent = t.ppid;
                self.release_screen(i);
                if let Some(p) = self.tasks.iter_mut().find(|p| p.pid == parent) {
                    if p.signals.actions[CHILD - 1].flags & 1 == 0 {
                        p.post(CHILD);
                    }
                    if matches!(p.state, State::Wait(_)) {
                        p.state = State::Ready;
                    }
                }
                return Ok(());
            }
            return self.terminate(i, sig as i32);
        }
        if a.flags & ONESHOT != 0 {
            s.actions[sig - 1] = Action::default();
        }
        let saved_mask = s.suspended.take().unwrap_or(s.mask);
        let f = &mut t.frame;
        if !crate::memory::user_range(a.handler, a.handler.saturating_add(1))
            || s.depth >= s.saved.len()
        {
            return Err(EFAULT);
        }
        s.saved[s.depth] = (*f, saved_mask);
        s.depth += 1;
        f.rsp = (f.rsp.checked_sub(144).ok_or(EFAULT)? & !15) + 8;
        f.rdi = sig;
        t.space
            .write(&mut self.mem, f.rsp, &a.restorer.to_le_bytes())?;
        f.rip = a.handler;
        s.mask |= a.mask;
        Ok(())
    }
}
