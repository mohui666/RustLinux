//! Machine-wide timekeeping and accounting. Public records use fixed-width fields.
use crate::system::caps;
use crate::{
    arch,
    process::{Kernel, State},
};
use core::fmt::Write;
use shared::abi::*;

const LOG: usize = 4096;
pub struct Machine {
    pub load: [usize; 3],
    pub elapsed: usize,
    tick: usize,
    adjust: i64,
    pub(crate) run_order: u64,
    pub(crate) compare_keys: [[usize; 2]; 7],
    pub(crate) submicro: u16,
    nano: bool,
    pub cad: bool,
    messages: [u8; LOG],
    end: usize,
    read: usize,
    clear: usize,
    level: u8,
}
impl Machine {
    pub const fn new() -> Self {
        Self {
            load: [0; 3],
            elapsed: 0,
            tick: 1_000_000 / HZ,
            adjust: 0,
            run_order: 0,
            compare_keys: [[0; 2]; 7],
            submicro: 0,
            nano: false,
            cad: true,
            messages: [0; LOG],
            end: 0,
            read: 0,
            clear: 0,
            level: 7,
        }
    }
    pub fn tick(&mut self, ticks: usize, running: usize) {
        let step = self.adjust.clamp(-500, 500);
        self.adjust -= step;
        self.elapsed = self
            .elapsed
            .wrapping_add((self.tick as i64 + step) as usize);
        if ticks.is_multiple_of(5 * HZ) {
            for (v, exp) in self.load.iter_mut().zip([1884, 2014, 2037]) {
                *v = (*v * exp + running * 65536 * (2048 - exp)) >> 11;
            }
        }
    }
}
impl Write for Machine {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for b in s.bytes() {
            self.messages[self.end % LOG] = b;
            self.end += 1;
        }
        self.read = self.read.max(self.end.saturating_sub(LOG));
        self.clear = self.clear.max(self.end.saturating_sub(LOG));
        Ok(())
    }
}
/// Two x86-64 timevals, shared by itimerval and the prefix of rusage.
pub fn timevals(first: usize, second: usize) -> [u8; 32] {
    let mut data = [0u8; 32];
    for (slot, ticks) in data.as_chunks_mut::<16>().0.iter_mut().zip([first, second]) {
        slot[..8].copy_from_slice(&(ticks / HZ).to_le_bytes());
        slot[8..].copy_from_slice(&(ticks % HZ * (1_000_000 / HZ)).to_le_bytes());
    }
    data
}

pub fn usage(user: usize, system: usize) -> [u8; 144] {
    let mut out = [0u8; 144];
    out[..32].copy_from_slice(&timevals(user, system));
    out
}
impl Kernel<'_> {
    /// Single-CPU topology. The raw sched_getaffinity ABI returns the
    /// number of bytes copied, unlike the libc wrapper.
    pub fn affinity(&mut self, op: usize, pid: usize, size: usize, ptr: usize) -> Result<usize> {
        let i = self.current;
        if op == GETCPU {
            let task = &mut self.tasks[i];
            for p in [pid, size] {
                if p != 0 {
                    task.space.check_write(&mut self.mem, p, 4)?;
                }
            }
            for p in [pid, size] {
                if p != 0 {
                    task.space.write(&mut self.mem, p, &0u32.to_le_bytes())?;
                }
            }
            return Ok(0);
        }
        let size = size as u32 as usize;
        if op == SCHED_GETAFFINITY && (size < 8 || !size.is_multiple_of(8)) {
            return Err(EINVAL);
        }
        let target = if pid == 0 {
            i
        } else {
            self.tasks
                .iter()
                .position(|t| t.pid == pid && t.state != State::Free)
                .ok_or(ESRCH)?
        };
        let owner = self.tasks[target].id;
        let task = &mut self.tasks[i];
        if op == SCHED_GETAFFINITY {
            task.space.write(&mut self.mem, ptr, &1u64.to_le_bytes())?;
            return Ok(8);
        }
        if !task.id.has(caps::SYS_NICE) && task.id.euid != owner.uid && task.id.euid != owner.euid {
            return Err(EPERM);
        }
        let mut data = [0u8; 8];
        if size != 0 {
            task.space.read(ptr, &mut data[..size.min(8)])?;
        }
        if data[0] & 1 == 0 {
            return Err(EINVAL);
        }
        Ok(0)
    }
    pub fn priority(&mut self, op: usize, which: usize, who: usize, value: usize) -> Result<usize> {
        if which > 2 {
            return Err(EINVAL);
        }
        let current = &self.tasks[self.current];
        let id = current.id;
        let key = if who != 0 {
            who
        } else {
            [current.pid, current.group, id.uid as usize][which]
        };
        let mut best = 0;
        // Linux raw getpriority encodes nice -20..19 as a positive 40..1.
        let new = (20 - (value as i32).clamp(-20, 19)) as u16;
        for t in &mut self.tasks {
            if t.state == State::Free || [t.pid, t.group, t.id.uid as usize][which] != key {
                continue;
            }
            best = best.max(t.priority);
            if op == SETPRIORITY {
                if !id.has(caps::SYS_NICE) && t.id.uid != id.euid && t.id.euid != id.euid {
                    return Err(EPERM);
                }
                if new > t.priority && !id.has(caps::SYS_NICE) && u64::from(new) > t.limits[13][0] {
                    return Err(EACCES);
                }
                t.priority = new;
            }
        }
        if best == 0 {
            Err(ESRCH)
        } else if op == GETPRIORITY {
            Ok(best as usize)
        } else {
            Ok(0)
        }
    }
    pub fn sysinfo(&mut self, addr: usize) -> Result<usize> {
        let mut data = [0u8; 112];
        let [total, free, shared] = self.mem.usage();
        let [swap, available] = self.mem.swap.usage();
        let [a, b, c] = self.machine.load;
        let count = self.tasks.iter().filter(|t| t.state != State::Free).count();
        let fields = [
            self.ticks / HZ,
            a,
            b,
            c,
            total,
            free,
            shared,
            0,
            swap,
            available,
            count,
        ];
        for (dst, val) in data.as_chunks_mut::<8>().0.iter_mut().zip(fields) {
            dst.copy_from_slice(&val.to_le_bytes());
        }
        data[104..108].copy_from_slice(&1u32.to_le_bytes());
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, &data)?;
        Ok(0)
    }
    pub fn adjtimex(&mut self, addr: usize) -> Result<usize> {
        let i = self.current;
        let t = &mut self.tasks[i];
        let mut data = [0u8; 208];
        t.space.read(addr, &mut data)?;
        t.space.check_write(&mut self.mem, addr, data.len())?;
        let input = data.as_chunks::<8>().0;
        let mode = u64::from_le_bytes(input[0]) as u32;
        let offset = i64::from_le_bytes(input[1]);
        let tick = usize::from_le_bytes(input[11]);
        let old = self.machine.adjust;
        if !matches!(mode, 0 | 0xa001) {
            t.id.require(caps::SYS_TIME)?;
        }
        match mode {
            0 | 0xa001 => {}
            0x8001 => self.machine.adjust = offset,
            0x4000 if (900_000 / HZ..=1_100_000 / HZ).contains(&tick) => self.machine.tick = tick,
            0x1000 | 0x2000 => self.machine.nano = mode == 0x2000,
            0x100 | 0x1100 | 0x2100 => {
                let nano = mode & 0x2000 != 0;
                let sec = i64::from_le_bytes(input[9]);
                let sub = i64::from_le_bytes(input[10]);
                let scale = if nano { 1 } else { 1000 };
                if !(0..1_000_000_000 / scale).contains(&sub) {
                    return Err(EINVAL);
                }
                let next = i128::from(self.realtime_ns())
                    + i128::from(sec) * 1_000_000_000
                    + i128::from(sub * scale);
                let next = usize::try_from(next).map_err(|_| EINVAL)?;
                self.set_realtime(next / 1_000_000_000, next % 1_000_000_000)?;
                if mode & 0x3000 != 0 {
                    self.machine.nano = nano;
                }
            }
            _ => return Err(EINVAL),
        }
        data[4..].fill(0);
        data[8..16].copy_from_slice(&old.to_le_bytes());
        if self.machine.nano {
            data[40..44].copy_from_slice(&0x2000u32.to_le_bytes());
        }
        data[56..64].copy_from_slice(&self.machine.tick.to_le_bytes());
        data[72..80].copy_from_slice(&self.now().to_le_bytes());
        let ns = self.realtime_ns() % 1_000_000_000;
        let sub = if self.machine.nano { ns } else { ns / 1000 };
        data[80..88].copy_from_slice(&sub.to_le_bytes());
        data[88..96].copy_from_slice(&self.machine.tick.to_le_bytes());
        self.tasks[i].space.write(&mut self.mem, addr, &data)?;
        Ok(0)
    }
    pub fn syslog(&mut self, kind: usize, p: usize, n: usize) -> Result<usize> {
        let t = &mut self.tasks[self.current];
        if kind != 3 && !t.id.has(caps::SYSLOG) {
            t.id.require(caps::SYS_ADMIN)?;
        }
        let m = &mut self.machine;
        match kind {
            0 | 1 => {}
            2..=4 => {
                if (n as i32) < 0 {
                    return Err(EINVAL);
                }
                if n == 0 {
                    return Ok(0);
                }
                let start = if kind == 2 {
                    m.read
                } else {
                    m.clear.max(m.end.saturating_sub(n))
                };
                let count = (m.end - start).min(n);
                if count == 0 && kind == 2 {
                    t.state = State::Io;
                    return Ok(0);
                }
                let mut data = [0u8; LOG];
                for (i, b) in data[..count].iter_mut().enumerate() {
                    *b = m.messages[(start + i) % LOG];
                }
                t.space.write(&mut self.mem, p, &data[..count])?;
                if kind == 2 {
                    m.read += count;
                }
                if kind == 4 {
                    m.clear = m.end;
                }
                return Ok(count);
            }
            5 => m.clear = m.end,
            6 => m.level = 1,
            7 => m.level = 7,
            8 if (1..=8).contains(&n) => m.level = n as u8,
            _ => return Err(EINVAL),
        }
        Ok(0)
    }
    pub fn reset(&mut self) -> Result<usize> {
        self.flush_maps()?;
        self.fs.sync()?;
        arch::serial_write(b"sync complete | reboot\n");
        arch::out8(0xcf9, 0x06);
        loop {
            arch::idle();
        }
    }
    pub fn reboot(&mut self, a: usize, b: usize, c: usize) -> Result<usize> {
        self.tasks[self.current].id.require(caps::SYS_BOOT)?;
        if (a as u32, b as u32) != (0xfee1dead, 672274793) {
            return Err(EINVAL);
        }
        match c as u32 {
            0x1234567 => self.reset(),
            flag @ (0x89abcdef | 0) => {
                self.machine.cad = flag != 0;
                Ok(0)
            }
            _ => Err(EINVAL),
        }
    }
    pub fn swap_control(&mut self, op: usize, addr: usize) -> Result<usize> {
        let t = &self.tasks[self.current];
        t.id.require(caps::SYS_ADMIN)?;
        let mut path = [0; MAX_PATH];
        let info = self
            .fs
            .meta(self.resolve(t.space.cstr(addr, &mut path)?)?)?;
        if info.mode & 0xf000 != shared::fs::BLK || info.device != 0xfe10 {
            return Err(ENODEV);
        }
        if op == SWAPON {
            self.mem.swap.start()?;
            let _ = writeln!(self.machine, "<6>swap enabled on vdb");
        } else {
            if !self.mem.swap.active {
                return Err(EINVAL);
            }
            for task in &mut self.tasks {
                task.space.unswap(&mut self.mem, &self.fs)?;
            }
            self.mem.swap.active = false;
            let _ = writeln!(self.machine, "<6>swap disabled on vdb");
        }
        Ok(0)
    }
}
