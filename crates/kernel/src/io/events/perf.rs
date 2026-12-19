//! Per-thread counting mode of perf_event_open. Each software event references
//! an observed task until exit, even if another task holds the descriptor.
mod report;
mod stats;
use super::*;
use stats::Sample;
pub(crate) use stats::Stats;

const LIMIT: usize = 32;
const ATTR_SIZE: usize = 176;
const FD_NO_GROUP: usize = 1;
const FD_CLOEXEC: usize = 8;
const CAP_PERFMON: u64 = 1 << 38;
const DISABLED: u64 = 1;
const EXCLUDE_USER: u64 = 16;
const EXCLUDE_KERNEL: u64 = 32;
const EXCLUDE_HV: u64 = 64;
const EXCLUDE_IDLE: u64 = 128;

#[derive(Clone, Copy)]
struct Attribute {
    config: u64,
    format: u64,
    flags: u64,
}

#[derive(Clone, Copy)]
struct Counter {
    attr: Attribute,
    owner: Option<usize>,
    cpu: i32,
    id: u64,
    leader: u64,
    enabled: bool,
    running: bool,
    start_value: u64,
    start_time: u64,
    value: u64,
    time: u64,
}

impl Counter {
    fn update(&mut self, now: Sample) {
        let value = now.value(self.attr.config, self.attr.flags);
        if self.running {
            self.value += value.saturating_sub(self.start_value);
            self.time += now.cpu().saturating_sub(self.start_time);
        }
        self.start_value = value;
        self.start_time = now.cpu();
    }
}

pub(super) struct Counters {
    slots: [Option<Counter>; LIMIT],
    serial: u64,
}

impl Counters {
    pub(super) fn new() -> Self {
        Self {
            slots: [None; LIMIT],
            serial: 0,
        }
    }

    pub(super) fn ready(&self, slot: usize) -> u32 {
        if self.slots[slot].is_some_and(|c| c.owner.is_some()) {
            0
        } else {
            ready::HUP
        }
    }
}

impl Kernel<'_> {
    fn perf_attribute(&mut self, ptr: usize) -> Result<Attribute> {
        let task = &mut self.tasks[self.current];
        let mut raw = [0u8; PAGE];
        task.space.read(ptr, &mut raw[..8])?;
        let header = raw.as_chunks::<4>().0;
        let kind = u32::from_le_bytes(header[0]);
        let len = match u32::from_le_bytes(header[1]) {
            0 => 64,
            n => n as usize,
        };
        if (64..=PAGE).contains(&len) {
            task.space.read(ptr + 8, &mut raw[8..len])?;
        }
        if !(64..=PAGE).contains(&len)
            || (len > ATTR_SIZE && raw[ATTR_SIZE..len].iter().any(|&x| x != 0))
        {
            task.space
                .write(&mut self.mem, ptr + 4, &(ATTR_SIZE as u32).to_le_bytes())?;
            return Err(E2BIG);
        }
        let word = |n: usize| u64::from_le_bytes(raw.as_chunks::<8>().0[n]);
        let attr = Attribute {
            config: word(1),
            format: word(4),
            flags: word(5),
        };
        if attr.format & !31 != 0 || attr.flags >> 38 != 0 {
            return Err(EINVAL);
        }
        // No PMU, sampling, ring buffer, branch stack or inherited event
        // tree. Reject their parameters before consuming a descriptor.
        if kind != 1
            || !matches!(attr.config, 0..=6 | 9)
            || word(2) != 0
            || word(3) != 0
            || attr.flags & !(DISABLED | EXCLUDE_USER | EXCLUDE_KERNEL | EXCLUDE_HV | EXCLUDE_IDLE)
                != 0
            || raw[48..len].iter().any(|&x| x != 0)
        {
            return Err(EOPNOTSUPP);
        }
        if attr.flags & EXCLUDE_KERNEL == 0
            && !task.id.has(CAP_PERFMON)
            && !task.id.has(caps::SYS_ADMIN)
        {
            return Err(EACCES);
        }
        Ok(attr)
    }

    pub(super) fn perf_open(
        &mut self,
        [ptr, pid, cpu, group, flags, _]: [usize; 6],
    ) -> Result<usize> {
        if flags & !15 != 0 {
            return Err(EINVAL);
        }
        if flags & !(FD_NO_GROUP | FD_CLOEXEC) != 0 {
            return Err(EOPNOTSUPP);
        }
        let attr = self.perf_attribute(ptr)?;
        let (pid, cpu, group) = (pid as i32, cpu as i32, group as i32);
        let owner = self.current;
        if cpu < -1 || (pid == -1 && cpu == -1) {
            return Err(EINVAL);
        }
        if cpu > 0 {
            return Err(ENODEV);
        }
        if pid != 0 && pid as usize != self.tasks[owner].pid {
            if pid != -1
                && !self
                    .tasks
                    .iter()
                    .any(|t| t.pid == pid as usize && t.alive())
            {
                return Err(ESRCH);
            }
            return Err(EACCES);
        }
        let perf = &self.files.events.perf;
        let id = perf.serial.checked_add(1).ok_or(EOVERFLOW)?;
        let mut leader = id;
        let mut active = true;
        if group != -1 && flags & FD_NO_GROUP == 0 {
            let index = self.file(group as usize)?;
            let Some(Event::Perf(slot)) = self.files.events.objects[index] else {
                return Err(EBADF);
            };
            let head = perf.slots[slot].ok_or(EBADF)?;
            if head.id != head.leader || head.owner != Some(owner) || head.cpu != cpu {
                return Err(EINVAL);
            }
            leader = head.id;
            active = head.enabled;
        }
        let slot = perf.slots.iter().position(Option::is_none).ok_or(ENOSPC)?;
        let close = if flags & FD_CLOEXEC != 0 { CLOEXEC } else { 0 };
        let fd = self.install_event(Event::Perf(slot), close)?;
        let stats = &mut self.tasks[owner].perf;
        stats.watch();
        let now = stats.sample();
        let enabled = attr.flags & DISABLED == 0;
        let perf = &mut self.files.events.perf;
        perf.serial = id;
        perf.slots[slot] = Some(Counter {
            attr,
            owner: Some(owner),
            cpu,
            id,
            leader,
            enabled,
            running: active && enabled,
            start_time: now.cpu(),
            start_value: now.value(attr.config, attr.flags),
            value: 0,
            time: 0,
        });
        Ok(fd)
    }

    pub(crate) fn retire_perf(&mut self, owner: usize) {
        let stats = &mut self.tasks[owner].perf;
        if !stats.watched() {
            return;
        }
        let now = stats.sample();
        for c in self.files.events.perf.slots.iter_mut().flatten() {
            if c.owner == Some(owner) {
                c.update(now);
                c.running = false;
                c.owner = None;
            }
        }
        *stats = Stats::default();
    }

    pub(in crate::io) fn release_perf(&mut self, index: usize) {
        let Some(Event::Perf(slot)) = self.files.events.objects[index] else {
            return;
        };
        let slots = &mut self.files.events.perf.slots;
        let Some(old) = slots[slot].take() else {
            return;
        };
        let now = old.owner.map(|owner| {
            let stats = &mut self.tasks[owner].perf;
            let now = stats.sample();
            stats.unwatch();
            now
        });
        // Last close of a group leader promotes every surviving member
        // to a standalone event, preserving counts and enabled state.
        if old.id == old.leader {
            for c in slots.iter_mut().flatten().filter(|c| c.leader == old.id) {
                if let Some(now) = now {
                    c.update(now);
                    c.running = c.enabled;
                }
                c.leader = c.id;
            }
        }
    }
}
