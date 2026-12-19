//! x86-64 PERF_FORMAT_* records and control requests. A group gets one
//! timestamp and retains creation order even when free slots are reused.
use super::*;

const TOTAL_ENABLED: u64 = 1;
const TOTAL_RUNNING: u64 = 2;
const ID: u64 = 4;
const GROUP: u64 = 8;
const LOST: u64 = 16;

const ENABLE: u32 = 0x2400;
const DISABLE: u32 = 0x2401;
const RESET: u32 = 0x2403;
const GET_ID: u32 = 0x8008_2407;

impl Kernel<'_> {
    pub(in crate::io::events) fn perf_ioctl(
        &mut self,
        slot: usize,
        request: usize,
        arg: usize,
    ) -> Result<usize> {
        let slots = &mut self.files.events.perf.slots;
        let target = slots[slot].ok_or(EBADF)?;
        let cmd = request as u32;
        if cmd == GET_ID {
            self.tasks[self.current]
                .space
                .write(&mut self.mem, arg, &target.id.to_le_bytes())?;
            return Ok(0);
        }
        if !matches!(cmd, ENABLE | DISABLE | RESET) {
            return Err(ENOTTY);
        }
        if arg > 1 {
            return Err(EINVAL);
        }
        let now = target
            .owner
            .map(|i| self.tasks[i].perf.sample())
            .unwrap_or_default();
        let mut active = false;
        for c in slots
            .iter_mut()
            .flatten()
            .filter(|c| c.leader == target.leader)
        {
            c.update(now);
            if arg == 1 || c.id == target.id {
                match cmd {
                    ENABLE => c.enabled = true,
                    DISABLE => c.enabled = false,
                    // PERF_EVENT_IOC_RESET does not reset enabled/running time.
                    _ => c.value = 0,
                }
            }
            if c.id == c.leader {
                active = c.enabled && c.owner.is_some();
            }
        }
        for c in slots
            .iter_mut()
            .flatten()
            .filter(|c| c.leader == target.leader)
        {
            c.running = active && c.enabled;
        }
        Ok(0)
    }

    pub(in crate::io::events) fn perf_read(
        &mut self,
        slot: usize,
        ptr: usize,
        len: usize,
        op: usize,
    ) -> Result<usize> {
        if op != READ {
            return Err(EINVAL);
        }
        let slots = &self.files.events.perf.slots;
        let target = slots[slot].ok_or(EBADF)?;
        let format = target.attr.format;
        let grouped = format & GROUP != 0;
        let now = target
            .owner
            .map(|i| self.tasks[i].perf.sample())
            .unwrap_or_default();
        let mut items = [(0, 0, 0); LIMIT];
        let mut count = 0;
        for mut c in slots.iter().flatten().copied() {
            if c.id != target.id && !(grouped && c.leader == target.leader) {
                continue;
            }
            c.update(now);
            items[count] = (c.id, c.value, c.time);
            count += 1;
        }
        items[..count].sort_unstable_by_key(|c| c.0);
        let mut out = [[0; 8]; 3 + 3 * LIMIT];
        let mut used = 0;
        let mut push = |word: u64| {
            out[used] = word.to_le_bytes();
            used += 1;
        };
        if grouped {
            push(count as u64);
        } else {
            push(items[0].1);
        }
        // These software counters run continuously when enabled. There is
        // no counter multiplexing, so running and enabled times coincide.
        for flag in [TOTAL_ENABLED, TOTAL_RUNNING] {
            if format & flag != 0 {
                push(items[0].2);
            }
        }
        for &(id, value, _) in &items[..count] {
            if grouped {
                push(value);
            }
            if format & ID != 0 {
                push(id);
            }
            if format & LOST != 0 {
                push(0);
            }
        }
        let bytes = out[..used].as_flattened();
        if len < bytes.len() {
            return Err(ENOSPC);
        }
        self.tasks[self.current]
            .space
            .write(&mut self.mem, ptr, bytes)?;
        Ok(bytes.len())
    }
}
