//! Atomic wait queues for a single-CPU kernel. User memory comparisons,
//! publication of a waiter and transitions to sleep all run between user
//! dispatches. The scheduler never polls a blocked word for changes.
mod robust;
use crate::{
    process::{Kernel, SLOTS, State},
    time,
};
use shared::abi::*;

type Key = (usize, usize);
type Deadline = Option<(usize, u64)>;
const WAITV_MAX: usize = 128;
const PRIVATE: usize = 128;
const CLOCK_REALTIME: usize = 256;
const MATCH_ALL: u32 = u32::MAX;

pub struct Wait {
    keys: [Key; WAITV_MAX],
    count: usize,
    ticket: u64,
    mask: u32,
    pub(crate) deadline: Deadline,
}
impl Wait {
    fn new(count: usize, mask: u32, deadline: Deadline) -> Self {
        Self {
            keys: [(0, 0); WAITV_MAX],
            count,
            ticket: 0,
            mask,
            deadline,
        }
    }
    fn index(&self, key: Key, mask: u32) -> Option<usize> {
        if mask & self.mask == 0 {
            return None;
        }
        self.keys[..self.count].iter().position(|k| *k == key)
    }
}
struct Word {
    addr: usize,
    key: Key,
    value: u32,
}

fn count(n: usize) -> Result<usize> {
    usize::try_from(n as i32).map_err(|_| EINVAL)
}
fn flags2(flags: usize) -> Result<bool> {
    if flags & !PRIVATE != 2 {
        return Err(EINVAL);
    }
    Ok(flags & PRIVATE != 0)
}
fn mask2(mask: usize) -> Result<u32> {
    u32::try_from(mask).ok().filter(|&m| m != 0).ok_or(EINVAL)
}

impl Kernel<'_> {
    fn read_word(&self, i: usize, addr: usize) -> Result<u32> {
        let mut data = [0; 4];
        self.tasks[i].space.read(addr, &mut data)?;
        Ok(u32::from_le_bytes(data))
    }
    fn key(&self, addr: usize, private: bool) -> Result<Key> {
        self.tasks[self.current]
            .space
            .futex_key(&self.mem, addr, private)
    }
    fn vector_word(&self, base: usize, index: usize) -> Result<Word> {
        let mut data = [0; 24];
        self.tasks[self.current]
            .space
            .read(base.checked_add(index * 24).ok_or(EFAULT)?, &mut data)?;
        let [value, addr, flags] = data
            .as_chunks::<8>()
            .0
            .first_chunk::<3>()
            .ok_or(EINVAL)?
            .map(usize::from_le_bytes);
        let private = flags2(flags)?;
        let value = u32::try_from(value).map_err(|_| EINVAL)?;
        Ok(Word {
            addr,
            key: self.key(addr, private)?,
            value,
        })
    }
    fn futex_deadline(&self, ptr: usize, clock: usize, relative: bool) -> Result<Deadline> {
        if ptr == 0 {
            return Ok(None);
        }
        if clock > 1 {
            return Err(EINVAL);
        }
        let mut data = [0; 16];
        self.tasks[self.current].space.read(ptr, &mut data)?;
        let ns = time::decode(data)?;
        let end = if relative {
            self.clock_ns(clock)?.saturating_add(ns)
        } else {
            ns
        };
        Ok(Some((clock, end)))
    }
    fn start_wait(&mut self, mut wait: Wait) -> Result<usize> {
        if let Some((clock, end)) = wait.deadline
            && self.clock_ns(clock)? >= end
        {
            return Err(ETIMEDOUT);
        }
        wait.ticket = self.next_waiter;
        self.next_waiter = self.next_waiter.wrapping_add(1);
        let t = &mut self.tasks[self.current];
        t.futex = Some(wait);
        t.state = State::Io;
        Ok(0)
    }
    fn finish_waiter(&mut self, i: usize, result: isize) {
        let t = &mut self.tasks[i];
        t.futex = None;
        if matches!(t.state, State::Io | State::Ready) {
            let op = t.frame.rax;
            if cfg!(feature = "coverage") && result >= 0 && op < COVERAGE_WORDS * 64 {
                self.calls[op / 64] |= 1 << (op % 64);
            }
            // dispatch rewound SYSCALL while the task was blocked. A wake
            // consumes the queue entry, so the comparison must not retry.
            t.frame.rip = t.frame.rip.wrapping_add(2);
            t.frame.rax = result as usize;
            t.state = State::Ready;
        }
    }
    pub fn futex_timeouts(&mut self) {
        for i in 0..SLOTS {
            if let Some((clock, end)) = self.tasks[i].futex.as_ref().and_then(|wait| wait.deadline)
                && self.clock_ns(clock).is_ok_and(|now| now >= end)
            {
                self.finish_waiter(i, ETIMEDOUT);
            }
        }
    }
    fn move_waiters(
        &mut self,
        key: Key,
        mask: u32,
        wake: usize,
        dest: Key,
        requeue: usize,
    ) -> usize {
        let mut ready = [(0u64, 0usize, 0usize); SLOTS];
        let mut n = 0;
        for (i, t) in self.tasks.iter().enumerate() {
            if t.state == State::Io
                && let Some(w) = &t.futex
                && let Some(index) = w.index(key, mask)
            {
                ready[n] = (w.ticket, i, index);
                n += 1;
            }
        }
        ready[..n].sort_unstable_by_key(|v| v.0);
        let found = n.min(wake.saturating_add(requeue));
        for (pos, &(_, i, index)) in ready[..found].iter().enumerate() {
            if pos < wake {
                self.finish_waiter(i, index as isize);
            } else if let Some(wait) = &mut self.tasks[i].futex {
                wait.keys[index] = dest;
            }
        }
        found
    }
    fn wake(&mut self, key: Key, n: usize, mask: u32) -> usize {
        self.move_waiters(key, mask, n, key, 0)
    }
    fn wait_value(&mut self, word: Word, mask: u32, deadline: Deadline) -> Result<usize> {
        if mask == 0 {
            return Err(EINVAL);
        }
        if self.read_word(self.current, word.addr)? != word.value {
            return Err(EAGAIN);
        }
        let mut wait = Wait::new(1, mask, deadline);
        wait.keys[0] = word.key;
        self.start_wait(wait)
    }
    fn wake_op(&mut self, addr: usize, op: u32) -> Result<bool> {
        let old = self.read_word(self.current, addr)?;
        let cmp_arg = ((op << 20) as i32) >> 20;
        let arg = ((op << 8) as i32) >> 20;
        let val = if op >> 31 != 0 {
            1u32.wrapping_shl(arg as u32)
        } else {
            arg as u32
        };
        let next = match (op >> 28) & 7 {
            0 => val,
            1 => old.wrapping_add(val),
            2 => old | val,
            3 => old & !val,
            4 => old ^ val,
            _ => return Err(ENOSYS),
        };
        let x = old as i32;
        let trigger = match (op >> 24) & 15 {
            0 => x == cmp_arg,
            1 => x != cmp_arg,
            2 => x < cmp_arg,
            3 => x <= cmp_arg,
            4 => x > cmp_arg,
            5 => x >= cmp_arg,
            _ => return Err(ENOSYS),
        };
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, &next.to_le_bytes())?;
        Ok(trigger)
    }
    pub fn futex(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        self.futex_at(op, args, None)
    }
    pub(crate) fn futex_at(
        &mut self,
        op: usize,
        [a, b, c, d, e, f]: [usize; 6],
        restart: Deadline,
    ) -> Result<usize> {
        let i = self.current;
        if self.tasks[i].futex.is_some() {
            self.tasks[i].state = State::Io;
            return Ok(0);
        }
        match op {
            FUTEX_WAITV => {
                if b == 0 || b > WAITV_MAX || c != 0 {
                    return Err(EINVAL);
                }
                let mut wait = Wait::new(b, MATCH_ALL, self.futex_deadline(d, e, false)?);
                for index in 0..b {
                    let word = self.vector_word(a, index)?;
                    if self.read_word(i, word.addr)? != word.value {
                        return Err(EAGAIN);
                    }
                    wait.keys[index] = word.key;
                }
                return self.start_wait(wait);
            }
            FUTEX_WAIT => {
                let key = self.key(a, flags2(d)?)?;
                let value = u32::try_from(b).map_err(|_| EINVAL)?;
                return self.wait_value(
                    Word {
                        addr: a,
                        key,
                        value,
                    },
                    mask2(c)?,
                    self.futex_deadline(e, f, false)?,
                );
            }
            FUTEX_WAKE => {
                let key = self.key(a, flags2(d)?)?;
                return Ok(self.wake(key, count(c)?, mask2(b)?));
            }
            FUTEX_REQUEUE => {
                if b != 0 {
                    return Err(EINVAL);
                }
                let first = self.vector_word(a, 0)?;
                let second = self.vector_word(a, 1)?;
                if self.read_word(i, first.addr)? != first.value {
                    return Err(EAGAIN);
                }
                return Ok(self.move_waiters(
                    first.key,
                    MATCH_ALL,
                    count(c)?,
                    second.key,
                    count(d)?,
                ));
            }
            FUTEX => {}
            _ => return Err(ENOSYS),
        }
        let command = b & !(PRIVATE | CLOCK_REALTIME);
        let private = b & PRIVATE != 0;
        let real = b & CLOCK_REALTIME != 0;
        if real && command != 9 {
            return Err(ENOSYS);
        }
        let key = self.key(a, private)?;
        let mask = if matches!(command, 9 | 10) {
            f as u32
        } else {
            MATCH_ALL
        };
        if mask == 0 {
            return Err(EINVAL);
        }
        match command {
            0 | 9 => {
                let deadline = match restart {
                    Some(end) => Some(end),
                    None => self.futex_deadline(d, usize::from(!real), command == 0)?,
                };
                self.wait_value(
                    Word {
                        addr: a,
                        key,
                        value: c as u32,
                    },
                    mask,
                    deadline,
                )
            }
            // The original wake operations always wake at least one waiter.
            1 | 10 => Ok(self.wake(key, (c as i32).max(1) as usize, mask)),
            3 | 4 => {
                let target = self.key(e, private)?;
                if command == 4 && self.read_word(i, a)? != f as u32 {
                    return Err(EAGAIN);
                }
                Ok(self.move_waiters(key, mask, count(c)?, target, count(d)?))
            }
            5 => {
                let target = self.key(e, private)?;
                let n1 = count(c)?;
                let n2 = count(d)?;
                let condition = self.wake_op(e, f as u32)?;
                let woken = self.wake(key, n1, mask);
                Ok(woken
                    + if condition {
                        self.wake(target, n2, mask)
                    } else {
                        0
                    })
            }
            _ => Err(ENOSYS),
        }
    }
}
