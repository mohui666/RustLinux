//! One message owns its frames until receive or final queue teardown.
//! Only the metadata lives in the kernel stack. Empty messages need no page.
use super::{MAX_SIZE, Memory, PAGE, Result};
use crate::memory::Space;

pub(super) struct Message {
    frames: [usize; MAX_SIZE.div_ceil(PAGE)],
    pub len: usize,
    pub priority: u32,
}

impl Message {
    pub(super) const EMPTY: Self = Self {
        frames: [0; MAX_SIZE.div_ceil(PAGE)],
        len: 0,
        priority: 0,
    };

    pub(super) fn load(
        space: &Space,
        mem: &mut Memory,
        addr: usize,
        len: usize,
        priority: u32,
    ) -> Result<Self> {
        addr.checked_add(len).ok_or(super::EFAULT)?;
        let mut message = Self {
            len,
            priority,
            ..Self::EMPTY
        };
        let frames = &mut message.frames[..len.div_ceil(PAGE)];
        mem.create_segment(frames)?;
        for (i, &frame) in frames.iter().enumerate() {
            let offset = i * PAGE;
            let size = PAGE.min(len - offset);
            // SAFETY: create_segment returned exclusively owned, unaliased
            // frames. Neither the user mappings nor other messages own them.
            let dst = unsafe { core::slice::from_raw_parts_mut(frame as *mut u8, size) };
            if let Err(err) = space.read(addr + offset, dst) {
                mem.release_segment(frames);
                return Err(err);
            }
        }
        Ok(message)
    }

    pub(super) fn copy_out(
        &self,
        space: &mut Space,
        mem: &mut Memory,
        addr: usize,
        priority: usize,
    ) -> Result<()> {
        // The kernel may resolve missing mappings and retry the syscall.
        // Validate all destinations before changing queue ownership.
        space.check_write(mem, addr, self.len)?;
        if priority != 0 {
            space.check_write(mem, priority, 4)?;
        }
        for (i, &frame) in self.frames[..self.len.div_ceil(PAGE)].iter().enumerate() {
            let offset = i * PAGE;
            let size = PAGE.min(self.len - offset);
            // SAFETY: load initialized this exact byte range and the queue
            // retains each private frame until the message is released.
            let src = unsafe { core::slice::from_raw_parts(frame as *const u8, size) };
            space.write(mem, addr + offset, src)?;
        }
        if priority != 0 {
            space.write(mem, priority, &self.priority.to_le_bytes())?;
        }
        Ok(())
    }

    pub(super) fn release(self, mem: &mut Memory) {
        mem.release_segment(&self.frames[..self.len.div_ceil(PAGE)]);
    }
}
