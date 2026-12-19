//! poll, select, and epoll use the same readiness conditions. A blocked
//! call retries the SYSCALL on wakeup. Keep an absolute deadline across
//! retries so unrelated wakeups cannot restart a timeout.
use super::*;

pub(super) const IN: u32 = 1;
pub(super) const PRI: u32 = 2;
pub(super) const OUT: u32 = 4;
pub(super) const ERR: u32 = 8;
pub(super) const HUP: u32 = 16;
pub(super) const RDHUP: u32 = 0x2000;
const NVAL: u32 = 32;
pub(super) const RDNORM: u32 = 64;
pub(super) const WRNORM: u32 = 256;
const READABLE: u32 = IN | RDNORM;
const WRITABLE: u32 = OUT | WRNORM;
const WORDS: usize = FD_COUNT.div_ceil(64);
const LIMIT_NOFILE: usize = 7;

struct Timeout {
    deadline: usize,
    // Raw ppoll, pselect6 and select update their time argument.
    remaining: Option<(usize, u64)>,
}

impl Kernel<'_> {
    pub(super) fn readiness(&self, index: usize) -> Result<u32> {
        let file = self.files.table[index];
        if file.flags & O_PATH != 0 {
            return Ok(NVAL);
        }
        let flags = match file.kind {
            Kind::Reader(p) => {
                let pipe = &self.files.pipes[p];
                let input = if pipe.len > 0 { READABLE } else { 0 };
                if pipe.writer { input } else { input | HUP }
            }
            Kind::Writer(p) => {
                let pipe = &self.files.pipes[p];
                let output = if pipe.len < CHUNK { WRITABLE } else { 0 };
                if pipe.reader { output } else { output | ERR }
            }
            Kind::FsContext(_) => 0,
            Kind::Disk(_) | Kind::Device(_, _) | Kind::Ruleset(_) | Kind::Secret(_) => {
                READABLE | WRITABLE
            }
            Kind::Console | Kind::Terminal(_, _) => {
                let ch = file.kind.channel();
                let tty = &self.terminals[ch];
                let output = match ch {
                    10..=13 => self.terminals[ch + 4].room() > 0,
                    14..=17 => self.terminals[ch - 4].room() > 0,
                    _ => !tty.stopped(),
                };
                let input = if tty.has_input() { READABLE } else { 0 };
                if output { input | WRITABLE } else { input }
            }
            Kind::Socket(s) => {
                let status = self.net.ready(s)?;
                let mut result = 0;
                if status.io.read {
                    result |= READABLE;
                }
                if status.io.write {
                    result |= WRITABLE;
                }
                if status.io.error {
                    result |= ERR;
                }
                if status.read_closed {
                    result |= READABLE | RDHUP;
                }
                if status.hung_up {
                    result |= HUP;
                }
                result
            }
            Kind::Event => self.event_ready(index)?,
        };
        Ok(flags)
    }

    pub fn select(&mut self, [n, r, w, x, tv]: [usize; 5]) -> Result<usize> {
        self.event_wait(SELECT, [n, r, w, x, tv, 0])
    }

    pub(super) fn event_wait(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        let [_, _, _, d, e, f] = args;
        let task = &mut self.tasks[self.current];
        let (mask, size) = match op {
            PSELECT6 if f != 0 => {
                let mut raw = [0; 16];
                task.space.read(f, &mut raw)?;
                let words = raw.as_chunks::<8>().0;
                (
                    usize::from_le_bytes(words[0]),
                    usize::from_le_bytes(words[1]),
                )
            }
            PPOLL => (d, e),
            EPOLL_PWAIT | EPOLL_PWAIT2 => (e, f),
            _ => (0, 0),
        };
        task.begin_signal_wait(mask, size)?;
        self.net.poll(self.ticks);
        let result = self.wait_once(op, args);
        let task = &mut self.tasks[self.current];
        if task.state != State::Io {
            task.select_until = None;
            task.end_signal_wait();
        }
        result
    }

    fn timeout(&mut self, op: usize, args: [usize; 6]) -> Result<Timeout> {
        let [_, _, c, d, e, _] = args;
        let mut remaining = None;
        let task = &mut self.tasks[self.current];
        let duration = match op {
            POLL | EPOLL_WAIT | EPOLL_PWAIT => {
                let ms = if op == POLL { c } else { d } as i32;
                if ms < 0 {
                    usize::MAX
                } else {
                    ms as usize * 1_000_000
                }
            }
            _ => {
                let p = match op {
                    SELECT | PSELECT6 => e,
                    PPOLL => c,
                    _ => d,
                };
                if p == 0 {
                    usize::MAX
                } else {
                    let mut raw = [0; 16];
                    task.space.read(p, &mut raw)?;
                    let unit = if op == SELECT { 1000 } else { 1 };
                    if op != EPOLL_PWAIT2 {
                        task.space.check_write(&mut self.mem, p, 16)?;
                        remaining = Some((p, unit));
                    }
                    let words = raw.as_chunks::<8>().0;
                    let sec = usize::from_le_bytes(words[0]);
                    let frac = usize::from_le_bytes(words[1]);
                    if sec > isize::MAX as usize
                        || frac >= NANOS_PER_SECOND as usize / unit as usize
                    {
                        return Err(EINVAL);
                    }
                    sec.saturating_mul(NANOS_PER_SECOND as usize)
                        .saturating_add(frac * unit as usize)
                }
            }
        };
        let deadline = match task.select_until {
            Some(deadline) => deadline,
            None => (self.clock_ns(1)? as usize).saturating_add(duration),
        };
        Ok(Timeout {
            deadline,
            remaining,
        })
    }

    fn wait_once(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        let timeout = self.timeout(op, args)?;
        let [a, b, c, d, ..] = args;
        let n = match op {
            SELECT | PSELECT6 => self.select_sets(a, [b, c, d], timeout.deadline)?,
            POLL | PPOLL => self.poll_set(a, b, timeout.deadline)?,
            _ => self.epoll_wait(a, b, c, timeout.deadline)?,
        };
        if self.tasks[self.current].state != State::Io
            && let Some((addr, unit)) = timeout.remaining
        {
            let mut data = [0; 16];
            put_time(
                &mut data,
                (timeout.deadline as u64).saturating_sub(self.clock_ns(1)?),
                unit,
            );
            self.tasks[self.current]
                .space
                .write(&mut self.mem, addr, &data)?;
        }
        Ok(n)
    }

    pub(super) fn wait_if_empty(&mut self, count: usize, deadline: usize) -> Result<bool> {
        if count != 0 || self.clock_ns(1)? as usize >= deadline {
            return Ok(false);
        }
        let task = &mut self.tasks[self.current];
        if task.pending_signal() {
            return Err(EINTR);
        }
        task.select_until = Some(deadline);
        task.state = State::Io;
        Ok(true)
    }

    fn select_sets(&mut self, n: usize, addresses: [usize; 3], deadline: usize) -> Result<usize> {
        if (n as i32) < 0 {
            return Err(EINVAL);
        }
        let nfds = (n as u32 as usize).min(FD_COUNT);
        let words = nfds.div_ceil(64);
        let mut sets = [[0u64; WORDS]; 3];
        let mut output = [[0u64; WORDS]; 3];
        let space = &mut self.tasks[self.current].space;
        for (set, addr) in sets.iter_mut().zip(addresses) {
            if addr == 0 {
                continue;
            }
            space.check_write(&mut self.mem, addr, words * 8)?;
            for (j, bits) in set[..words].iter_mut().enumerate() {
                let mut raw = [0; 8];
                space.read(addr + j * 8, &mut raw)?;
                *bits = u64::from_le_bytes(raw);
            }
        }
        let mut count = 0;
        for fd in 0..nfds {
            let j = fd / 64;
            let bit = 1 << (fd % 64);
            if (sets[0][j] | sets[1][j] | sets[2][j]) & bit == 0 {
                continue;
            }
            let ready = self.readiness(self.file(fd)?)?;
            if ready & NVAL != 0 {
                return Err(EBADF);
            }
            for (index, mask) in [READABLE | HUP | ERR, WRITABLE | ERR, PRI]
                .into_iter()
                .enumerate()
            {
                if ready & mask != 0 && sets[index][j] & bit != 0 {
                    output[index][j] |= bit;
                    count += 1;
                }
            }
        }
        if self.wait_if_empty(count, deadline)? {
            return Ok(0);
        }
        let space = &mut self.tasks[self.current].space;
        for (set, addr) in output.iter().zip(addresses) {
            if addr == 0 {
                continue;
            }
            for (j, bits) in set[..words].iter().enumerate() {
                space.write(&mut self.mem, addr + j * 8, &bits.to_le_bytes())?;
            }
        }
        Ok(count)
    }

    fn poll_set(&mut self, ptr: usize, nfds: usize, deadline: usize) -> Result<usize> {
        let n = nfds as u32 as usize;
        if n > FD_COUNT || n as u64 > self.tasks[self.current].limits[LIMIT_NOFILE][0] {
            return Err(EINVAL);
        }
        let mut revents = [0u16; FD_COUNT];
        let mut count = 0;
        for (i, result) in revents[..n].iter_mut().enumerate() {
            let addr = ptr.checked_add(8 * i).ok_or(EFAULT)?;
            let mut raw = [0; 8];
            let space = &mut self.tasks[self.current].space;
            space.read(addr, &mut raw)?;
            space.check_write(&mut self.mem, addr + 6, 2)?;
            let fd = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            if fd < 0 {
                continue;
            }
            let mask = u32::from(u16::from_le_bytes([raw[4], raw[5]])) | ERR | HUP | NVAL;
            let ready = match self.file(fd as usize) {
                Ok(index) => self.readiness(index)?,
                Err(_) => NVAL,
            };
            *result = (ready & mask) as u16;
            count += usize::from(*result != 0);
        }
        if self.wait_if_empty(count, deadline)? {
            return Ok(0);
        }
        for (i, flags) in revents[..n].iter().enumerate() {
            self.tasks[self.current].space.write(
                &mut self.mem,
                ptr + 8 * i + 6,
                &flags.to_le_bytes(),
            )?;
        }
        Ok(count)
    }
}
