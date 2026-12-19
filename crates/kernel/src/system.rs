//! Process credentials, sessions and clock. Time records use explicit field widths.
pub mod caps;
mod clock;
mod ioprio;
pub use ioprio::IoPriority;
pub mod rseq;
mod sched;
use crate::process::{Kernel, State};
use shared::{abi::*, fs::Meta};

#[derive(Default, Clone, Copy)]
pub struct Credentials {
    pub uid: u32,
    pub euid: u32,
    pub saved_uid: u32,
    pub fsuid: u32,
    pub gid: u32,
    pub egid: u32,
    pub saved_gid: u32,
    pub fsgid: u32,
    pub caps: caps::Caps,
    pub groups: [u32; 32],
    pub count: usize,
    pub mask: u16,
}
impl Credentials {
    pub fn permit(&self, m: Meta, need: u16) -> Result<()> {
        let shift = if self.fsuid == m.uid {
            6
        } else if self.in_group(m.gid) {
            3
        } else {
            0
        };
        if (m.mode >> shift) & need == need {
            return Ok(());
        }
        self.override_access(m, need)
    }
    pub fn override_access(&self, m: Meta, need: u16) -> Result<()> {
        let dir = m.mode & 0xf000 == shared::fs::DIR;
        if (need & 1 == 0 || dir || m.mode & 0o111 != 0) && self.authorize(caps::DAC_OVERRIDE)
            || (need == 4 || dir && need & 2 == 0) && self.authorize(caps::DAC_READ_SEARCH)
        {
            Ok(())
        } else {
            Err(EACCES)
        }
    }
    pub fn owner(&self, m: Meta) -> Result<()> {
        if self.fsuid == m.uid {
            Ok(())
        } else {
            self.require(caps::FOWNER)
        }
    }
    fn triple(&self, user: bool) -> [u32; 3] {
        if user {
            [self.uid, self.euid, self.saved_uid]
        } else {
            [self.gid, self.egid, self.saved_gid]
        }
    }
    fn ids(&mut self, op: usize, args: [usize; 3]) -> Result<usize> {
        let user = matches!(op, SETUID | SETREUID | SETRESUID);
        let current = self.triple(user);
        let [real, effective, saved] = current;
        let mut next = current;
        let privileged = self.authorize(if user { caps::SETUID } else { caps::SETGID });
        let requested = args.map(|id| id as u32);
        let [a, b, _] = requested;
        match op {
            SETUID | SETGID => {
                if a == u32::MAX {
                    return Err(EINVAL);
                }
                if privileged {
                    next = [a; 3];
                } else if a == real || a == saved {
                    next[1] = a;
                } else {
                    return Err(EPERM);
                }
            }
            SETREUID | SETREGID => {
                if a != u32::MAX {
                    if !privileged && a != real && a != effective {
                        return Err(EPERM);
                    }
                    next[0] = a;
                }
                if b != u32::MAX {
                    if !privileged && !current.contains(&b) {
                        return Err(EPERM);
                    }
                    next[1] = b;
                }
                if a != u32::MAX || b != u32::MAX && b != real {
                    next[2] = next[1];
                }
            }
            SETRESUID | SETRESGID => {
                for (slot, id) in next.iter_mut().zip(requested) {
                    if id == u32::MAX {
                        continue;
                    }
                    if !privileged && !current.contains(&id) {
                        return Err(EPERM);
                    }
                    *slot = id;
                }
            }
            _ => return Err(EINVAL),
        }
        if user {
            self.caps.uid_change(current, next);
            [self.uid, self.euid, self.saved_uid] = next;
            self.fsuid = self.euid;
        } else {
            [self.gid, self.egid, self.saved_gid] = next;
            self.fsgid = self.egid;
        }
        Ok(0)
    }
}
impl Kernel<'_> {
    fn change_ids(&mut self, op: usize, args: [usize; 3]) -> Result<usize> {
        let task = &mut self.tasks[self.current];
        let id = &mut task.id;
        let old = (id.euid, id.egid, id.fsuid, id.fsgid);
        let result = if matches!(op, SETFSUID | SETFSGID) {
            id.fsid(op == SETFSUID, args[0])
        } else {
            id.ids(op, args)?
        };
        if old != (id.euid, id.egid, id.fsuid, id.fsgid) {
            // PDEATHSIG belongs to the calling thread, dumpability to
            // the mm, including CLONE_VM tasks in a different group.
            task.parent_death = 0;
            let root = task.space.root();
            for peer in &mut self.tasks {
                if peer.space.root() == root {
                    peer.nondumpable = true;
                }
            }
        }
        Ok(result)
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
    pub fn res_ids(&mut self, op: usize, a: usize, b: usize, c: usize) -> Result<usize> {
        let t = &mut self.tasks[self.current];
        if matches!(op, SETRESUID | SETRESGID) {
            return self.change_ids(op, [a, b, c]);
        }
        let ids = t.id.triple(op == GETRESUID);
        for p in [a, b, c] {
            t.space.check_write(&mut self.mem, p, 4)?;
        }
        for (p, id) in [a, b, c].into_iter().zip(ids) {
            t.space.write(&mut self.mem, p, &id.to_le_bytes())?;
        }
        Ok(0)
    }
    pub(crate) fn group_times(&self, i: usize) -> [usize; 4] {
        let tgid = self.tasks[i].tgid;
        let mut times = [0usize; 4];
        for t in self
            .tasks
            .iter()
            .filter(|t| t.state != State::Free && t.tgid == tgid)
        {
            for (sum, value) in
                times
                    .iter_mut()
                    .zip([t.ticks, t.system_ticks, t.child_ticks, t.child_system])
            {
                *sum = sum.saturating_add(value);
            }
        }
        times
    }
    pub fn system(&mut self, op: usize, a: usize, b: usize) -> Result<usize> {
        let i = self.current;
        if matches!(op, CAPGET | CAPSET) {
            return self.capability(op, a, b);
        }
        if op == TIMES {
            if a != 0 {
                let mut data = [0u8; 32];
                for (dst, v) in data
                    .as_chunks_mut::<8>()
                    .0
                    .iter_mut()
                    .zip(self.group_times(self.current))
                {
                    *dst = v.to_le_bytes();
                }
                self.tasks[i].space.write(&mut self.mem, a, &data)?;
            }
            return Ok(self.ticks);
        }
        let now = self.now();
        let t = &mut self.tasks[i];
        let id = &mut t.id;
        let mut result = 0;
        match op {
            SETFSUID | SETFSGID | SETUID | SETGID | SETREUID | SETREGID => {
                return self.change_ids(op, [a, b, 0]);
            }
            GETUID => result = id.uid as usize,
            GETEUID => result = id.euid as usize,
            GETGID => result = id.gid as usize,
            GETEGID => result = id.egid as usize,
            UMASK => {
                result = id.mask as usize;
                id.mask = a as u16 & 0o777;
            }
            GETPGRP => result = t.group,
            GETPGID | GETSID => {
                let pid = if a == 0 { t.pid } else { a };
                let target = self
                    .tasks
                    .iter()
                    .find(|p| p.state != State::Free && p.pid == pid)
                    .ok_or(ESRCH)?;
                result = if op == GETSID {
                    target.session
                } else {
                    target.group
                };
            }
            SETSID => {
                let group = t.tgid;
                if self
                    .tasks
                    .iter()
                    .any(|p| p.state != State::Free && p.group == group)
                {
                    return Err(EPERM);
                }
                for member in self
                    .tasks
                    .iter_mut()
                    .filter(|p| p.state != State::Free && p.tgid == group)
                {
                    member.session = group;
                    member.group = group;
                    member.leader = member.pid == group;
                    member.has_tty = false;
                }
                result = group;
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
            TIME => {
                if a != 0 {
                    t.space.write(&mut self.mem, a, &now.to_le_bytes())?;
                }
                result = now;
            }
            UNAME => {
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
        if op == GETRUSAGE {
            let t = &self.tasks[self.current];
            let [user, system] = match a as i32 {
                0 => {
                    let [user, system, ..] = self.group_times(self.current);
                    [user, system]
                }
                -1 => {
                    let [.., user, system] = self.group_times(self.current);
                    [user, system]
                }
                1 => [t.ticks, t.system_ticks],
                _ => return Err(EINVAL),
            };
            self.tasks[self.current].space.write(
                &mut self.mem,
                b,
                &crate::info::usage(user, system),
            )?;
            return Ok(0);
        }
        let t = &mut self.tasks[self.current];
        let id = &mut t.id;
        match op {
            SETHOSTNAME | SETDOMAINNAME => {
                id.require(caps::SYS_ADMIN)?;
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
                id.require(caps::SETGID)?;
                if a > id.groups.len() {
                    return Err(EINVAL);
                }
                let mut data = [0u8; 32 * 4];
                t.space.read(b, &mut data[..4 * a])?;
                let mut ids = [0u32; 32];
                for (dst, src) in ids.iter_mut().zip(data.as_chunks::<4>().0) {
                    *dst = u32::from_le_bytes(*src);
                    if *dst == u32::MAX {
                        return Err(EINVAL);
                    }
                }
                ids[..a].sort_unstable();
                id.groups = ids;
                id.count = a;
            }
            GETGROUPS => {
                if a > i32::MAX as usize || (a != 0 && a < id.count) {
                    return Err(EINVAL);
                }
                if a != 0 {
                    let mut data = [0u8; 32 * 4];
                    for (dst, src) in data.as_chunks_mut::<4>().0.iter_mut().zip(id.groups) {
                        *dst = src.to_le_bytes();
                    }
                    t.space.write(&mut self.mem, b, &data[..id.count * 4])?;
                }
                return Ok(id.count);
            }
            GETRLIMIT | SETRLIMIT => {
                if a >= t.limits.len() {
                    return Err(EINVAL);
                }
                if b == 0 {
                    return Err(EFAULT);
                }
                return if op == GETRLIMIT {
                    self.prlimit(0, a, 0, b)
                } else {
                    self.prlimit(0, a, b, 0)
                };
            }
            GETTIMEOFDAY => {
                if a != 0 {
                    let usecs = (elapsed + self.micros) % 1_000_000;
                    let mut data = [0u8; 16];
                    data[..8].copy_from_slice(&now.to_le_bytes());
                    data[8..].copy_from_slice(&usecs.to_le_bytes());
                    t.space.write(&mut self.mem, a, &data)?;
                }
                if b != 0 {
                    t.space.write(&mut self.mem, b, &self.timezone)?;
                }
            }
            SETTIMEOFDAY => {
                id.require(caps::SYS_TIME)?;
                let mut zone = self.timezone;
                if b != 0 {
                    t.space.read(b, &mut zone)?;
                }
                if a != 0 {
                    let mut data = [0; 16];
                    t.space.read(a, &mut data)?;
                    let words = data.as_chunks::<8>().0;
                    let seconds = usize::from_le_bytes(words[0]);
                    let us = usize::from_le_bytes(words[1]);
                    if seconds > isize::MAX as usize || us >= 1_000_000 {
                        return Err(EINVAL);
                    }
                    self.set_realtime(seconds, us * 1000)?;
                }
                self.timezone = zone;
            }
            _ => return Err(ENOSYS),
        }
        Ok(0)
    }
}

// Defaults expose the resources actually provisioned at process startup.
pub const fn initial_limits() -> [[u64; 2]; 16] {
    let mut limits = [[u64::MAX; 2]; 16];
    limits[3] = [crate::memory::STACK_BYTES as u64; 2];
    limits[4][0] = 0;
    limits[6] = [crate::process::SLOTS as u64; 2];
    limits[7] = [FD_COUNT as u64; 2];
    limits[8] = [8 << 20; 2];
    limits[11] = [crate::signal::QUEUE_LEN as u64; 2];
    limits[12] = [819_200; 2];
    limits[13] = [0; 2];
    limits[14] = [0; 2];
    limits
}

impl Kernel<'_> {
    pub fn prlimit(
        &mut self,
        pid: usize,
        resource: usize,
        new: usize,
        old: usize,
    ) -> Result<usize> {
        let i = self.current;
        let target = if pid == 0 {
            i
        } else {
            self.tasks
                .iter()
                .position(|t| t.pid == pid && t.state != State::Free)
                .ok_or(ESRCH)?
        };
        let caller = self.tasks[i].id;
        let owner = self.tasks[target].id;
        if self.tasks[target].tgid != self.tasks[i].tgid
            && !caller.has(caps::SYS_RESOURCE)
            && (caller.uid != owner.uid
                || caller.uid != owner.euid
                || caller.uid != owner.saved_uid
                || caller.gid != owner.gid
                || caller.gid != owner.egid
                || caller.gid != owner.saved_gid)
        {
            return Err(EPERM);
        }
        let current = *self.tasks[target].limits.get(resource).ok_or(EINVAL)?;
        let mut next = current;
        if new != 0 {
            let mut bytes = [0; 16];
            self.tasks[i].space.read(new, &mut bytes)?;
            let words = bytes.as_chunks::<8>().0;
            next = [u64::from_le_bytes(words[0]), u64::from_le_bytes(words[1])];
            if next[0] > next[1] {
                return Err(EINVAL);
            }
            // Both ceilings correspond to fixed per-process reservations.
            if matches!(resource, 3 | 7) && next[1] > initial_limits()[resource][1] {
                return Err(EPERM);
            }
            if next[1] > current[1] {
                caller.require(caps::SYS_RESOURCE)?;
            }
        }
        if old != 0 {
            let mut bytes = [0; 16];
            bytes[..8].copy_from_slice(&current[0].to_le_bytes());
            bytes[8..].copy_from_slice(&current[1].to_le_bytes());
            self.tasks[i].space.write(&mut self.mem, old, &bytes)?;
        }
        if new != 0 {
            let tgid = self.tasks[target].tgid;
            for t in &mut self.tasks {
                if t.tgid == tgid && t.state != State::Free {
                    t.limits[resource] = next;
                    if resource == 3 {
                        t.space.set_stack_limit(next[0]);
                    }
                }
            }
        }
        Ok(0)
    }
}
