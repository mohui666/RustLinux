//! Process credentials, sessions and clock. Time records use explicit field widths.
use crate::process::{Kernel, State};
use shared::{abi::*, fs::Meta};

#[derive(Default, Clone, Copy)]
pub struct Credentials {
    pub uid: u16,
    pub euid: u16,
    pub gid: u8,
    pub egid: u8,
    pub saved_gid: u8,
    pub groups: [u16; 32],
    pub count: usize,
    pub mask: u16,
}
impl Credentials {
    pub fn permit(&self, m: Meta, need: u16) -> Result<()> {
        let shift = if self.euid == m.uid {
            6
        } else if self.egid == m.gid || self.groups[..self.count].contains(&u16::from(m.gid)) {
            3
        } else {
            0
        };
        if (m.mode >> shift) & need == need
            || self.euid == 0
                && (need & 1 == 0 || m.mode & 0o111 != 0 || m.mode & 0xf000 == shared::fs::DIR)
        {
            Ok(())
        } else {
            Err(EACCES)
        }
    }
    pub fn root(&self) -> Result<()> {
        if self.euid == 0 { Ok(()) } else { Err(EPERM) }
    }
    pub fn owner(&self, m: Meta) -> Result<()> {
        if self.euid == m.uid {
            Ok(())
        } else {
            self.root()
        }
    }
    fn ids(&mut self, op: usize, a: usize, b: usize) -> Result<usize> {
        let real = a as i32;
        let effective = if matches!(op, SETUID | SETGID) {
            real
        } else {
            b as i32
        };
        let root = self.euid == 0;
        if matches!(op, SETUID | SETREUID) {
            for id in [real, effective] {
                if id > 65535
                    || (id >= 0 && !root && id as u16 != self.euid && id as u16 != self.uid)
                {
                    return Err(EPERM);
                }
            }
            if real >= 0 {
                self.uid = real as u16;
            }
            if effective >= 0 {
                self.euid = effective as u16;
            }
        } else {
            if real > 255
                || effective > 255
                || (real >= 0 && !root && real as u8 != self.gid)
                || (effective >= 0
                    && !root
                    && ![self.gid, self.egid, self.saved_gid].contains(&(effective as u8)))
            {
                return Err(EPERM);
            }
            if real >= 0 {
                self.gid = real as u8;
            }
            if effective >= 0 {
                self.egid = effective as u8;
            }
        }
        Ok(0)
    }
}
pub fn rtc() -> usize {
    // SAFETY: the firmware entry populated this immutable handoff page.
    let clock = unsafe { &*(crate::handoff::HANDOFF as *const crate::handoff::Boot) };
    let year = usize::from(clock.year);
    let [sec, min, hour, day, month] = [
        clock.second,
        clock.minute,
        clock.hour,
        clock.day,
        clock.month,
    ]
    .map(usize::from);
    let leap = |y: usize| {
        usize::from(y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400)))
    };
    let mut days = day.saturating_sub(1);
    for y in 1970..year {
        days += 365 + leap(y);
    }
    days += [31, 28 + leap(year), 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        .iter()
        .take(month.saturating_sub(1))
        .sum::<usize>();
    ((days * 24 + hour) * 60 + min) * 60 + sec
}

impl Kernel<'_> {
    pub fn now(&self) -> usize {
        self.epoch
            .wrapping_add((self.machine.elapsed + self.micros) / 1_000_000)
    }
    pub fn system(&mut self, op: usize, a: usize, b: usize) -> Result<usize> {
        let i = self.current;
        let now = self.now();
        let t = &mut self.tasks[i];
        let id = &mut t.id;
        let mut result = 0;
        match op {
            GETUID => result = id.uid.into(),
            GETEUID => result = id.euid.into(),
            GETGID => result = id.gid.into(),
            GETEGID => result = id.egid.into(),
            SETUID | SETREUID | SETGID | SETREGID => return id.ids(op, a, b),
            UMASK => {
                result = id.mask as usize;
                id.mask = a as u16 & 0o777;
            }
            GETPGRP => result = t.group,
            GETPGID => {
                let target = if a == 0 { t.pid } else { a };
                result = self
                    .tasks
                    .iter()
                    .find(|p| p.state != State::Free && p.pid == target)
                    .ok_or(ESRCH)?
                    .group;
            }
            SETSID => {
                if t.leader && id.euid != 0 {
                    return Err(EPERM);
                }
                t.session = t.pid;
                t.group = t.pid;
                t.leader = true;
                t.has_tty = false;
                result = t.pid;
            }
            SETPGID => {
                let session = t.session;
                let pid = if a == 0 { t.pid } else { a };
                let target = self
                    .tasks
                    .iter_mut()
                    .find(|x| x.pid == pid && x.state != State::Free)
                    .ok_or(ESRCH)?;
                if target.leader || target.session != session {
                    return Err(EPERM);
                }
                target.group = if b == 0 { pid } else { b };
            }
            NICE => {
                if (a as i32) < 0 {
                    id.root()?;
                }
                let new = i64::from(t.priority) - i64::from(a as i32);
                if new > 0 {
                    t.priority = new.min(32767) as u16;
                }
            }
            TIME => {
                if a != 0 {
                    t.space
                        .write(&mut self.mem, a, &(now as u32).to_le_bytes())?;
                }
                result = now as u32 as usize;
            }
            STIME => {
                id.root()?;
                let mut buf = [0; 4];
                t.space.read(a, &mut buf)?;
                self.micros = 0;
                self.epoch = (u32::from_le_bytes(buf) as usize)
                    .wrapping_sub(self.machine.elapsed / 1_000_000);
            }
            TIMES => {
                if a != 0 {
                    let mut data = [0u8; 16];
                    for (pos, v) in [t.ticks, t.system_ticks, t.child_ticks, t.child_system]
                        .into_iter()
                        .enumerate()
                    {
                        data[4 * pos..4 * pos + 4].copy_from_slice(&(v as u32).to_le_bytes());
                    }
                    t.space.write(&mut self.mem, a, &data)?;
                }
                result = self.ticks;
            }
            OLDUNAME | UNAME => {
                let mut data = [0u8; 390];
                let (name, arch) = ("RustLinux", "x86_64");
                let fields = [
                    name.as_bytes(),
                    &self.hostname[..],
                    ABI_RELEASE.as_bytes(),
                    b"#1",
                    arch.as_bytes(),
                    &self.domain[..],
                ];
                for (chunk, value) in data.as_chunks_mut::<65>().0.iter_mut().zip(fields) {
                    chunk[..value.len()].copy_from_slice(value);
                }
                t.space.write(
                    &mut self.mem,
                    a,
                    &data[..if op == UNAME { 390 } else { 325 }],
                )?;
            }
            OLDOLDUNAME => {
                let mut data = [0u8; 45];
                let strings = ["RustLinux", "", ABI_RELEASE, "#1", "x86_64"];
                for (slot, s) in data.as_chunks_mut::<9>().0.iter_mut().zip(strings) {
                    slot[..s.len()].copy_from_slice(s.as_bytes());
                }
                data[9..17].copy_from_slice(&self.hostname[..8]);
                t.space.write(&mut self.mem, a, &data)?;
            }
            _ => return Err(ENOSYS),
        }
        Ok(result)
    }
}

impl Kernel<'_> {
    pub fn accounting(&mut self, op: usize, a: usize, b: usize) -> Result<usize> {
        let now = self.now();
        let elapsed = self.machine.elapsed;
        let t = &mut self.tasks[self.current];
        let id = &mut t.id;
        match op {
            SETHOSTNAME | SETDOMAINNAME => {
                id.root()?;
                if b > 64 {
                    return Err(EINVAL);
                }
                let mut name = [0u8; 65];
                t.space.read(a, &mut name[..b])?;
                if op == SETHOSTNAME {
                    self.hostname = name;
                } else {
                    self.domain = name;
                }
            }
            SETGROUPS => {
                id.root()?;
                if a > 32 {
                    return Err(EINVAL);
                }
                let mut data = [0; 64];
                t.space.read(b, &mut data[..2 * a])?;
                for (dst, src) in id.groups.iter_mut().zip(data.as_chunks::<2>().0) {
                    *dst = u16::from_le_bytes(*src);
                }
                id.count = a;
            }
            GETGROUPS => {
                if a > 0 {
                    if a < id.count {
                        return Err(EINVAL);
                    }
                    let mut data = [0; 64];
                    for (dst, src) in data.as_chunks_mut::<2>().0.iter_mut().zip(id.groups) {
                        *dst = src.to_le_bytes();
                    }
                    t.space.write(&mut self.mem, b, &data[..id.count * 2])?;
                }
                return Ok(id.count);
            }
            GETRLIMIT | SETRLIMIT => {
                let pair = t.limits.get_mut(a).ok_or(EINVAL)?;
                if op == GETRLIMIT {
                    t.space.write(
                        &mut self.mem,
                        b,
                        &((pair[0] as u64) | ((pair[1] as u64) << 32)).to_le_bytes(),
                    )?;
                } else {
                    let mut data = [0; 8];
                    t.space.read(b, &mut data)?;
                    let value = u64::from_le_bytes(data);
                    let limits = [value as u32, (value >> 32) as u32];
                    if limits[0] > pair[1] || limits[1] > pair[1] {
                        id.root()?;
                    }
                    *pair = limits;
                }
            }
            GETRUSAGE => {
                let times = match a as i32 {
                    0 => [t.ticks, t.system_ticks],
                    -1 => [t.child_ticks, t.child_system],
                    _ => return Err(EINVAL),
                };
                let data = crate::info::usage(times[0], times[1]);
                t.space.write(&mut self.mem, b, &data)?;
            }
            GETTIMEOFDAY => {
                if a != 0 {
                    let usecs = (elapsed + self.micros) % 1_000_000;
                    let value = (now as u32 as u64) | ((usecs as u64) << 32);
                    t.space.write(&mut self.mem, a, &value.to_le_bytes())?;
                }
                if b != 0 {
                    t.space.write(&mut self.mem, b, &self.timezone)?;
                }
            }
            SETTIMEOFDAY => {
                id.root()?;
                let mut zone = self.timezone;
                if b != 0 {
                    t.space.read(b, &mut zone)?;
                }
                if a != 0 {
                    let mut data = [0; 8];
                    t.space.read(a, &mut data)?;
                    let value = u64::from_le_bytes(data);
                    let us = (value >> 32) as usize;
                    if us >= 1_000_000 {
                        return Err(EINVAL);
                    }
                    self.micros = (us + 1_000_000 - elapsed % 1_000_000) % 1_000_000;
                    self.epoch =
                        (value as u32 as usize).wrapping_sub((elapsed + self.micros) / 1_000_000);
                }
                self.timezone = zone;
            }
            _ => return Err(ENOSYS),
        }
        Ok(0)
    }
}
