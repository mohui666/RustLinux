//! Payloads occupy dedicated kernel frames. A failed update destroys its
//! staging pages and leaves the live key untouched.
use super::*;
use crate::memory::{Memory, Space};

pub(super) struct Blob {
    frames: [usize; 8],
    pub(super) len: usize,
}
impl Blob {
    pub(super) const EMPTY: Self = Self {
        frames: [0; 8],
        len: 0,
    };

    fn allocate(mem: &mut Memory, len: usize) -> Result<Self> {
        if !(1..=32767).contains(&len) {
            return Err(EINVAL);
        }
        let mut blob = Self { len, ..Self::EMPTY };
        mem.create_segment(&mut blob.frames[..len.div_ceil(PAGE)])?;
        Ok(blob)
    }

    pub(super) fn release(self, mem: &mut Memory) {
        let pages = &self.frames[..self.len.div_ceil(PAGE)];
        for &frame in pages {
            // SAFETY: this consumes the sole owner of these complete kernel
            // pages. No mapping or user pointer refers to their contents.
            unsafe {
                for j in 0..PAGE / 8 {
                    (frame as *mut u64).add(j).write_volatile(0);
                }
            }
        }
        mem.release_segment(pages);
    }

    pub(super) fn label(mem: &mut Memory, label: &[u8]) -> Result<Self> {
        if label.len() >= PAGE {
            return Err(ENAMETOOLONG);
        }
        let blob = Self::allocate(mem, label.len())?;
        // SAFETY: a fresh page holds the entire name and terminating zero.
        unsafe {
            core::ptr::copy_nonoverlapping(label.as_ptr(), blob.frames[0] as *mut u8, label.len())
        };
        Ok(blob)
    }
    pub(super) fn name(&self) -> &[u8] {
        assert!((1..PAGE).contains(&self.len));
        // SAFETY: only a live, single-page label can reach this method.
        unsafe { core::slice::from_raw_parts(self.frames[0] as *const u8, self.len) }
    }
    pub(super) fn import(mem: &mut Memory, space: &Space, addr: usize, len: usize) -> Result<Self> {
        addr.checked_add(len).ok_or(EFAULT)?;
        let blob = Self::allocate(mem, len)?;
        for offset in (0..len).step_by(PAGE) {
            let frame = blob.frames[offset / PAGE];
            // SAFETY: this fresh frame is exclusively owned by the staged
            // payload. A user copy can address at most one page at a time.
            let dest = unsafe {
                core::slice::from_raw_parts_mut(frame as *mut u8, (len - offset).min(PAGE))
            };
            if let Err(e) = space.read(addr + offset, dest) {
                blob.release(mem);
                return Err(e);
            }
        }
        Ok(blob)
    }
    pub(super) fn export(&self, mem: &mut Memory, space: &mut Space, addr: usize) -> Result<()> {
        space.check_write(mem, addr, self.len)?;
        for offset in (0..self.len).step_by(PAGE) {
            let frame = self.frames[offset / PAGE];
            // SAFETY: data stays pinned for the shared borrow. Space::write
            // only targets distinct user-owned physical frames.
            let src = unsafe {
                core::slice::from_raw_parts(frame as *const u8, (self.len - offset).min(PAGE))
            };
            space.write(mem, addr + offset, src)?;
        }
        Ok(())
    }
}
