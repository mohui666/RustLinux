//! Single-CPU restartable sequences. Registration belongs to a thread,
//! while membarrier registrations are shared by every user of its mm.
use crate::{
    memory::{Memory, user_range},
    process::{Kernel, State, Task},
};
use core::sync::atomic::{Ordering, fence};
use shared::abi::*;

const ALIGN: usize = 32;
const FEATURE_SIZE: usize = 28;
const UNREGISTER: u32 = 1;

#[derive(Clone, Copy, Default)]
pub struct Rseq {
    area: usize,
    len: u32,
    signature: u32,
    barriers: u32,
    pub(crate) preempted: bool,
}

impl Rseq {
    pub fn fork(self, shared: bool) -> Self {
        if shared {
            // A clone sharing the mm must supply a different per-thread area.
            Self {
                barriers: self.barriers,
                ..Self::default()
            }
        } else {
            Self {
                preempted: self.area != 0,
                ..self
            }
        }
    }
    pub(crate) fn configuration(&self) -> [u8; 24] {
        let mut bytes = [0; 24];
        bytes[..8].copy_from_slice(&self.area.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.len.to_le_bytes());
        bytes[12..16].copy_from_slice(&self.signature.to_le_bytes());
        bytes
    }
    pub(super) fn switched_out(&mut self) {
        self.preempted = self.area != 0;
    }
}

impl Task {
    fn update_cpu_ids(&mut self, mem: &mut Memory, area: usize, unregister: bool) -> Result<()> {
        // Both CPU IDs, the NUMA node and the mm concurrency ID are 0
        // on the only CPU. Preserve flags and padding supplied by libc.
        let ids = if unregister {
            (u32::MAX as u64) << 32
        } else {
            0
        };
        self.space.write(mem, area, &ids.to_le_bytes())?;
        self.space.write(mem, area + 20, &[0; 8])
    }

    fn fixup_sequence(&mut self, mem: &mut Memory) -> Result<()> {
        let seq = self.cpu.rseq;
        let mut registration = [0u8; 12];
        self.space.read(seq.area + 8, &mut registration)?;
        let ptr = usize::from_le_bytes(registration.first_chunk().copied().ok_or(EFAULT)?);
        let mut resume = self.frame.rip;
        if ptr != 0 {
            let mut descriptor = [0u8; 32];
            self.space.read(ptr, &mut descriptor)?;
            let [header, start, length, abort] = descriptor
                .as_chunks::<8>()
                .0
                .first_chunk::<4>()
                .ok_or(EFAULT)?
                .map(usize::from_le_bytes);
            let end = start.checked_add(length).ok_or(EINVAL)?;
            let signature_at = abort.checked_sub(4).ok_or(EINVAL)?;
            if header as u32 != 0
                || start >= USER_END
                || end >= USER_END
                || (start..end).contains(&abort)
                || !user_range(signature_at, abort.saturating_add(1))
            {
                return Err(EINVAL);
            }
            let mut signature = [0; 4];
            self.space.read(signature_at, &mut signature)?;
            if u32::from_le_bytes(signature) != seq.signature {
                return Err(EINVAL);
            }
            if (start..end).contains(&resume) {
                if header >> 32 != 0 || registration[8..] != [0; 4] {
                    return Err(EINVAL);
                }
                resume = abort;
            }
        }
        // Validate before touching the saved instruction pointer. A stale
        // descriptor outside its critical region must also be cleared.
        self.space.check_write(mem, seq.area, FEATURE_SIZE)?;
        if ptr != 0 {
            self.space.write(mem, seq.area + 8, &[0; 8])?;
        }
        self.update_cpu_ids(mem, seq.area, false)?;
        self.frame.rip = resume;
        self.cpu.rseq.preempted = false;
        Ok(())
    }
}

impl Kernel<'_> {
    pub(crate) fn resume_sequence(&mut self, i: usize) -> Result<()> {
        if self.tasks[i].cpu.rseq.area == 0 {
            return Ok(());
        }
        // Delivery is outside the regular syscall demand-fault loop.
        loop {
            let task = &mut self.tasks[i];
            task.space.missing.set(None);
            let result = task.fixup_sequence(&mut self.mem);
            if result == Err(EFAULT)
                && let Some(va) = task.space.missing.take()
            {
                self.page_in(va)?;
                continue;
            }
            return result;
        }
    }
    pub fn rseq(
        &mut self,
        area: usize,
        len: usize,
        flags: usize,
        signature: usize,
    ) -> Result<usize> {
        let task = &mut self.tasks[self.current];
        let [len, flags, signature] = [len, flags, signature].map(|n| n as u32);
        let seq = task.cpu.rseq;
        if flags & !UNREGISTER != 0 {
            return Err(EINVAL);
        }
        if flags == UNREGISTER || seq.area != 0 {
            if seq.area == 0 || area != seq.area || len != seq.len {
                return Err(EINVAL);
            }
            if signature != seq.signature {
                return Err(EPERM);
            }
            if flags != UNREGISTER {
                return Err(EBUSY);
            }
            task.update_cpu_ids(&mut self.mem, area, true)?;
            task.cpu.rseq = Rseq {
                barriers: seq.barriers,
                ..Rseq::default()
            };
        } else {
            if !area.is_multiple_of(ALIGN) || (len as usize) < ALIGN {
                return Err(EINVAL);
            }
            if !user_range(area, area.saturating_add(len as usize)) {
                return Err(EFAULT);
            }
            task.space.check_write(&mut self.mem, area, FEATURE_SIZE)?;
            // A reused TLS allocation can contain a previous thread's CS.
            task.space.write(&mut self.mem, area + 8, &[0; 8])?;
            task.update_cpu_ids(&mut self.mem, area, false)?;
            task.cpu.rseq = Rseq {
                area,
                len,
                signature,
                ..seq
            };
        }
        Ok(0)
    }
}

const GLOBAL: u32 = 1;
const GLOBAL_FAST: u32 = 2;
const REG_GLOBAL: u32 = 4;
const PRIVATE: u32 = 8;
const REG_PRIVATE: u32 = 16;
const SYNC_CORE: u32 = 32;
const REG_SYNC_CORE: u32 = 64;
const PRIVATE_RSEQ: u32 = 128;
const REG_RSEQ: u32 = 256;
const REGISTRATIONS: u32 = 512;

impl Kernel<'_> {
    pub fn membarrier(&mut self, cmd: usize, flags: usize, cpu: usize) -> Result<usize> {
        let cmd = cmd as u32;
        let flags = flags as u32;
        if flags != 0 && !(flags == 1 && cmd == PRIVATE_RSEQ) {
            return Err(EINVAL);
        }
        let t = &self.tasks[self.current];
        let registered = t.cpu.rseq.barriers;
        match cmd {
            0 => return Ok((2 * REGISTRATIONS - 1) as usize),
            REGISTRATIONS => return Ok(registered as usize),
            REG_GLOBAL | REG_PRIVATE | REG_SYNC_CORE | REG_RSEQ => {
                let root = t.space.root();
                for task in &mut self.tasks {
                    if task.state != State::Free && task.space.root() == root {
                        task.cpu.rseq.barriers |= cmd;
                    }
                }
            }
            GLOBAL | GLOBAL_FAST => {}
            PRIVATE | SYNC_CORE | PRIVATE_RSEQ => {
                if registered & (cmd << 1) == 0 {
                    return Err(EPERM);
                }
                if flags == 1 && cpu as i32 > 0 {
                    // No matching online CPU.
                    return Ok(0);
                }
            }
            _ => return Err(EINVAL),
        }
        // A full local fence covers the only running thread. Descheduled
        // peers must run the rseq fixup before returning to user mode.
        fence(Ordering::SeqCst);
        if cmd == SYNC_CORE {
            // CPUID serializes instruction fetch as well as memory access.
            let _ = core::arch::x86_64::__cpuid(0);
        }
        Ok(0)
    }
}
