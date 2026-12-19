//! Share two pinned frames across all address spaces. The loader chooses
//! a fresh location on exec, while fork inherits the exact PTEs.
#[path = "../vdso/clock.rs"]
mod clock;
use super::*;
use crate::process::Kernel;
use clock::Clock;
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

const ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/vdso.so"));
const _: () = assert!(ELF.len() <= PAGE && size_of::<Clock>() <= PAGE);

impl Memory {
    pub fn init_vdso(&mut self) -> Result<()> {
        let data = self.alloc()?;
        let code = self.alloc()?;
        // Keep the initial references pinned for the lifetime of the kernel.
        // SAFETY: both fresh, aligned frames fit their contents and have no other owners.
        unsafe {
            (data as *mut Clock).write(Clock {
                realtime: AtomicU64::new(0),
                coarse: AtomicU64::new(0),
                resolution: AtomicU64::new(crate::timer::resolution_ns()),
            });
            ptr::copy_nonoverlapping(ELF.as_ptr(), code as *mut u8, ELF.len());
        }
        self.vdso = [data, code];
        Ok(())
    }
}
impl Kernel<'_> {
    pub fn publish_clock(&self) {
        let data = self.mem.vdso[0];
        // SAFETY: boot initializes the pinned frame before constructing
        // Kernel. All updates are atomic and user mappings are read-only.
        let clock = unsafe { &*(data as *const Clock) };
        clock.realtime.store(self.realtime_ns(), Relaxed);
        clock
            .coarse
            .store(self.ticks as u64 * (1_000_000_000 / HZ as u64), Relaxed);
    }
}
impl Space {
    pub fn map_vdso(&self, mem: &mut Memory, seed: u32) -> Result<usize> {
        let hint = STACK - (4 + (seed as usize & 0xffff)) * PAGE;
        let start = self.gap(hint, 2 * PAGE, false)?;
        let page = start / PAGE;
        for n in 0..2 {
            self.prepare(mem, page + n)?;
        }
        for (n, frame) in mem.vdso.into_iter().enumerate() {
            *mem.count(frame) += 1;
            let flags = VALID | USER | SEALED | if n == 0 { NX } else { 0 };
            self.set_pte(page + n, frame | flags);
        }
        Ok(start + PAGE)
    }
}
