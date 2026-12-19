//! Dedicated VirtIO swap device. Slot zero holds the swap bitmap.
use crate::{disk::Disk, virtio};
use shared::abi::*;
pub struct Swap {
    disk: Option<Disk>,
    pub active: bool,
    refs: [u8; SWAP_SLOTS],
    pub ins: usize,
    pub outs: usize,
}
impl Swap {
    pub const fn new() -> Self {
        Self {
            disk: None,
            active: false,
            refs: [255; SWAP_SLOTS],
            ins: 0,
            outs: 0,
        }
    }
    pub fn usage(&self) -> [usize; 2] {
        if !self.active {
            return [0; 2];
        }
        [
            self.refs.iter().filter(|&&v| v != 255).count() * PAGE,
            self.refs.iter().filter(|&&v| v == 0).count() * PAGE,
        ]
    }
    pub fn start(&mut self) -> Result<()> {
        if self.active {
            return Err(EBUSY);
        }
        if self.disk.is_none() {
            self.disk = Some(Disk::open(virtio::SWAP)?);
        }
        let mut map = [0u8; PAGE];
        self.disk.as_mut().ok_or(ENODEV)?.read(0, &mut map)?;
        if &map[PAGE - 10..] != b"SWAP-SPACE" || map[0] & 1 != 0 {
            return Err(EINVAL);
        }
        self.refs.fill(255);
        self.active = true;
        for (i, s) in self.refs.iter_mut().enumerate() {
            if map[i / 8] & (1 << (i % 8)) != 0 {
                *s = 0;
            }
        }
        Ok(())
    }
    pub fn retain(&mut self, slot: usize) {
        self.refs[slot] += 1;
    }
    pub fn release(&mut self, slot: usize) {
        self.refs[slot] -= 1;
    }
    pub fn save(&mut self, p: usize) -> Result<usize> {
        if !self.active {
            return Err(ENOSPC);
        }
        let slot = self.refs.iter().position(|&r| r == 0).ok_or(ENOSPC)?;
        // SAFETY: the kernel owns this exclusively mapped live physical frame
        // and no task runs while its page table is being changed.
        let page = unsafe { &mut *(p as *mut [u8; PAGE]) };
        self.disk
            .as_mut()
            .ok_or(ENODEV)?
            .write(slot * (PAGE / 512), page)?;
        self.refs[slot] = 1;
        self.outs += 1;
        Ok(slot)
    }
    pub fn load(&mut self, slot: usize, p: usize) -> Result<()> {
        // SAFETY: the caller reserved this entire new frame for the swap read.
        let page = unsafe { &mut *(p as *mut [u8; PAGE]) };
        self.disk
            .as_mut()
            .ok_or(ENODEV)?
            .read(slot * (PAGE / 512), page)?;
        self.release(slot);
        self.ins += 1;
        Ok(())
    }
}
