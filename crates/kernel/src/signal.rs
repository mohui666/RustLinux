//! Linux signal masks and native handler frames. SIGRETURN restores the saved context.
use crate::{
    memory::Space,
    process::{Kernel, State, Task},
};
use shared::abi::*;
mod frame;
mod queue;
use frame::AltStack;
use queue::{Info, Pending};
pub const QUEUE_LEN: usize = 16;

fn read_word(space: &Space, ptr: usize) -> Result<usize> {
    let mut data = [0; 8];
    space.read(ptr, &mut data)?;
    Ok(usize::from_le_bytes(data))
}
fn timeout(data: [u8; 16], units: usize) -> Result<usize> {
    let words = data.as_chunks::<8>().0;
    let sec = usize::from_le_bytes(words[0]);
    let fraction = usize::from_le_bytes(words[1]);
    if sec > isize::MAX as usize || fraction >= units {
        return Err(EINVAL);
    }
    Ok(sec
        .saturating_mul(HZ)
        .saturating_add(fraction.div_ceil(units / HZ)))
}
#[derive(Clone, Copy, Default)]
struct Interval {
    next: usize,
    repeat: usize,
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
                    clock.saturating_add(timer.repeat)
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
            let mut input = [0; 32];
            t.space.read(arg, &mut input)?;
            let words = input.as_chunks::<16>().0;
            entry.repeat = timeout(words[0], 1_000_000)?;
            let delay = timeout(words[1], 1_000_000)?;
            if delay != 0 {
                entry.next = now.saturating_add(delay);
            }
        }
        if output != 0 {
            let old = crate::info::timevals(timer.repeat, timer.next.saturating_sub(now));
            t.space.write(&mut self.mem, output, &old)?;
        }
        if op == SETITIMER {
            *timer = entry;
        }
        Ok(0)
    }
}
const RESTORER: usize = 0x0400_0000;
const ONSTACK: usize = 0x0800_0000;
const RESTART: usize = 0x1000_0000;
const NODEFER: usize = 0x4000_0000;
const RESETHAND: usize = 0x8000_0000;
const UNBLOCKABLE: u64 = (1 << 8) | (1 << 18);
const STOP_MASK: u64 = 15 << 18;
const CHILD: usize = 17;

fn bit(sig: usize) -> u64 {
    1 << (sig - 1)
}
fn first(set: u64) -> Option<usize> {
    (set != 0).then_some(set.trailing_zeros() as usize + 1)
}
#[derive(Default, Clone, Copy)]
struct Action {
    handler: usize,
    flags: usize,
    restorer: usize,
    mask: u64,
}
impl Action {
    fn ignored(self, sig: usize) -> bool {
        self.handler == 1 || self.handler == 0 && matches!(sig, CHILD | 18 | 23 | 28)
    }
    fn read(space: &Space, ptr: usize) -> Result<Self> {
        let mut data = [0; 32];
        space.read(ptr, &mut data)?;
        let w = data.as_chunks::<8>().0;
        Ok(Self {
            handler: usize::from_le_bytes(w[0]),
            flags: usize::from_le_bytes(w[1])
                & (7 | RESTORER | ONSTACK | RESTART | NODEFER | RESETHAND),
            restorer: usize::from_le_bytes(w[2]),
            mask: u64::from_le_bytes(w[3]) & !UNBLOCKABLE,
        })
    }
    fn bytes(self) -> [u8; 32] {
        let mut data = [0; 32];
        for (dst, value) in data.as_chunks_mut::<8>().0.iter_mut().zip([
            self.handler,
            self.flags,
            self.restorer,
            self.mask as usize,
        ]) {
            *dst = value.to_le_bytes();
        }
        data
    }
}

#[derive(Clone, Copy)]
pub struct Signals {
    actions: [Action; 64],
    pub mask: u64,
    pending: Pending,
    // Process-directed payloads live on the group leader. A cached bitset
    // allows each thread to test its own mask inside blocking syscalls.
    process: Pending,
    shared_bits: u64,
    suspended: Option<u64>,
    wait: Option<(u64, usize)>,
    alt: AltStack,
    timers: [Interval; 3],
}
impl Default for Signals {
    fn default() -> Self {
        Self {
            actions: [Action::default(); 64],
            mask: 0,
            pending: Pending::default(),
            process: Pending::default(),
            shared_bits: 0,
            suspended: None,
            wait: None,
            alt: AltStack::default(),
            timers: [Interval::default(); 3],
        }
    }
}
impl Signals {
    pub fn proc_masks(&self) -> [u64; 4] {
        let mut ignored = 0;
        let mut caught = 0;
        for (i, a) in self.actions.iter().enumerate() {
            match a.handler {
                0 => {}
                1 => ignored |= 1u64 << i,
                _ => caught |= 1u64 << i,
            }
        }
        [self.pending.bits, self.mask, ignored, caught]
    }
    pub fn shared_pending(&self) -> u64 {
        self.shared_bits
    }
    pub fn reset_exec(&mut self) {
        for a in &mut self.actions {
            if a.handler != 1 {
                *a = Action::default();
            }
        }
        self.wait = None;
        self.suspended = None;
        self.alt = AltStack::default();
    }
    pub fn fork(&self, shared: bool) -> Self {
        Self {
            actions: self.actions,
            mask: self.mask,
            alt: if shared {
                AltStack::default()
            } else {
                self.alt
            },
            ..Self::default()
        }
    }
    fn wait_mask(&self) -> u64 {
        self.wait.map_or(0, |w| w.0)
    }
    fn takeable(&self, allowed: u64) -> Option<usize> {
        first(self.pending.bits & allowed).or_else(|| first(self.shared_bits & allowed))
    }
    fn next(&self) -> Option<usize> {
        self.takeable(!self.mask & !self.wait_mask())
    }
    fn restore_wait_mask(&mut self) {
        if let Some(mask) = self.suspended.take() {
            self.mask = mask;
        }
    }
}
impl Task {
    pub fn background(&mut self, sig: usize, op: usize) -> Result<usize> {
        let action = self.signals.actions[sig - 1];
        if action.handler == 1 || self.signals.mask & bit(sig) != 0 {
            return Err(EIO);
        }
        self.post(sig);
        if action.handler != 0 {
            return Err(EINTR);
        }
        self.frame.rip = self.frame.rip.wrapping_sub(2);
        Ok(op)
    }
    pub fn pending_signal(&self) -> bool {
        self.signals.next().is_some()
    }
    /// ppoll, pselect and epoll_pwait may retry their syscall while asleep.
    /// Preserve the original mask until a final result or signal delivery.
    pub fn begin_signal_wait(&mut self, ptr: usize, size: usize) -> Result<()> {
        if ptr != 0 {
            if size != 8 {
                return Err(EINVAL);
            }
            if self.signals.suspended.is_none() {
                let mask = read_word(&self.space, ptr)? as u64;
                self.signals.suspended = Some(self.signals.mask);
                self.signals.mask = mask & !UNBLOCKABLE;
            }
        }
        Ok(())
    }
    pub fn end_signal_wait(&mut self) {
        if !self.pending_signal() {
            self.signals.restore_wait_mask();
        }
    }
}
impl Kernel<'_> {
    pub fn signals(&mut self, op: usize, a: usize, b: usize, c: usize, d: usize) -> Result<usize> {
        let i = self.current;
        let t = &mut self.tasks[i];
        let s = &mut t.signals;
        match op {
            ALARM => {
                let left = s.timers[0].next.saturating_sub(self.ticks).div_ceil(HZ);
                let seconds = a as u32 as usize;
                s.timers[0] = Interval {
                    next: if seconds == 0 {
                        0
                    } else {
                        self.ticks.saturating_add(seconds * HZ)
                    },
                    repeat: 0,
                };
                Ok(left)
            }
            SIGPROCMASK => {
                if d != 8 {
                    return Err(EINVAL);
                }
                let mut value = s.mask;
                if b != 0 {
                    let new = read_word(&t.space, b)? as u64 & !UNBLOCKABLE;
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
                if b > 8 {
                    return Err(EINVAL);
                }
                t.space.write(
                    &mut self.mem,
                    a,
                    &(s.mask & (s.pending.bits | s.shared_bits)).to_le_bytes()[..b],
                )?;
                Ok(0)
            }
            SIGSUSPEND | PAUSE => {
                if op == SIGSUSPEND {
                    if b != 8 {
                        return Err(EINVAL);
                    }
                    if a == 0 {
                        return Err(EFAULT);
                    }
                    t.begin_signal_wait(a, b)?;
                }
                if !t.pending_signal() {
                    t.state = State::Sleep(usize::MAX);
                }
                Err(EINTR)
            }
            SIGACTION => {
                if d != 8 || !(1..=64).contains(&a) || b != 0 && matches!(a, 9 | 19) {
                    return Err(EINVAL);
                }
                let old = s.actions[a - 1];
                let action = if b != 0 {
                    Some(Action::read(&t.space, b)?)
                } else {
                    None
                };
                if c != 0 {
                    t.space.write(&mut self.mem, c, &old.bytes())?;
                }
                if let Some(action) = action {
                    let group = t.tgid;
                    for other in &mut self.tasks {
                        if other.tgid == group && other.state != State::Free {
                            other.signals.actions[a - 1] = action;
                            if action.ignored(a) {
                                other.signals.pending.clear(a);
                                other.signals.process.clear(a);
                                other.signals.shared_bits &= !bit(a);
                            }
                        }
                    }
                }
                Ok(0)
            }
            SIGALTSTACK => t.altstack(&mut self.mem, a, b),
            SIGTIMEDWAIT => {
                let (wanted, deadline) = if let Some(wait) = s.wait.take() {
                    wait
                } else {
                    if d != 8 {
                        return Err(EINVAL);
                    }
                    let wanted = read_word(&t.space, a)? as u64 & !UNBLOCKABLE;
                    let deadline = if c == 0 {
                        usize::MAX
                    } else {
                        let mut bytes = [0; 16];
                        t.space.read(c, &mut bytes)?;
                        self.ticks.saturating_add(timeout(bytes, 1_000_000_000)?)
                    };
                    (wanted, deadline)
                };
                if let Some(sig) = s.takeable(wanted) {
                    if b != 0 {
                        t.space.check_write(&mut self.mem, b, 128)?;
                    }
                    let info = self.take_info(i, sig);
                    if b != 0 {
                        self.tasks[i]
                            .space
                            .write(&mut self.mem, b, &info.bytes(sig))?;
                    }
                    return Ok(sig);
                }
                if deadline <= self.ticks {
                    return Err(EAGAIN);
                }
                if s.next().is_some() {
                    return Err(EINTR);
                }
                s.wait = Some((wanted, deadline));
                t.state = State::Io;
                Ok(0)
            }
            KILL | TKILL | TGKILL | SIGQUEUEINFO | TGSIGQUEUEINFO => {
                self.send_signal(op, [a, b, c, d])
            }
            _ => Err(ENOSYS),
        }
    }
    pub fn deliver(&mut self, i: usize) -> Result<()> {
        // A newly cloned thread may join a group that already has signals.
        if self.tasks[i].pid != self.tasks[i].tgid {
            let leader = self.group_leader(i);
            self.tasks[i].signals.shared_bits = self.tasks[leader].signals.process.bits;
        }
        let Some(sig) = self.tasks[i].signals.next() else {
            return Ok(());
        };
        let info = self.take_info(i, sig);
        let t = &mut self.tasks[i];
        let action = t.signals.actions[sig - 1];
        let trace_stop = t.trace.attached && sig != 9 && !core::mem::take(&mut t.trace.resume);
        if !trace_stop && action.ignored(sig) {
            t.signals.restore_wait_mask();
            return Ok(());
        }
        if action.handler == 0 || trace_stop {
            if trace_stop || (19..=22).contains(&sig) {
                t.state = State::Stopped(sig);
                let (parent, pid, uid) = (t.ppid, t.pid, t.id.uid);
                self.release_screen(i);
                if let Some(p) = self.tasks.iter_mut().find(|p| p.pid == parent) {
                    if p.signals.actions[CHILD - 1].flags & 1 == 0 {
                        p.post_child(pid, uid, if trace_stop { 4 } else { 5 }, sig);
                    }
                    if matches!(p.state, State::Wait(_)) {
                        p.state = State::Ready;
                    }
                }
                return Ok(());
            }
            return self.terminate_group(i, sig as i32);
        }
        let group = t.tgid;
        t.handler(&mut self.mem, sig, action, info)?;
        if action.flags & RESETHAND != 0 {
            for other in &mut self.tasks {
                if other.tgid == group && other.state != State::Free {
                    other.signals.actions[sig - 1] = Action::default();
                }
            }
        }
        Ok(())
    }
}
