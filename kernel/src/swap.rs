//! Secondary ATA master. Slot zero holds the Linux 0.12 swap bitmap.
//! The launcher provides a private snapshot, never a host device.
use crate::arch::{in8, in16, out8, out16};
use shared::abi::*;

const DATA: u16 = 0x170;
fn wait(mask: u8) -> Result<()> {
    for _ in 0..1_000_000 {
        let status = in8(DATA + 7);
        if status == 0 || status == 255 {
            return Err(EIO);
        }
        if status & 128 != 0 {
            continue;
        }
        if status & 0x21 != 0 {
            return Err(EIO);
        }
        if status & mask == mask {
            return Ok(());
        }
    }
    Err(EIO)
}
enum Direction {
    In,
    Out,
}
fn transfer(slot: usize, page: &mut [u8; PAGE], direction: Direction) -> Result<()> {
    if slot >= SWAP_SLOTS {
        return Err(EINVAL);
    }
    let lba = slot * (PAGE / 512);
    out8(DATA + 6, 0xe0);
    for _ in 0..4 {
        in8(0x376);
    }
    wait(0x40)?;
    out8(DATA + 2, 8);
    out8(DATA + 3, lba as u8);
    out8(DATA + 4, (lba >> 8) as u8);
    out8(DATA + 5, 0);
    out8(
        DATA + 7,
        match direction {
            Direction::In => 0x20,
            Direction::Out => 0x30,
        },
    );
    for sector in page.as_chunks_mut::<512>().0 {
        wait(8)?;
        for word in sector.as_chunks_mut::<2>().0 {
            match direction {
                Direction::In => *word = in16(DATA).to_le_bytes(),
                Direction::Out => out16(DATA, u16::from_le_bytes(*word)),
            }
        }
    }
    wait(0x40)
}

pub struct Swap {
    refs: [u8; SWAP_SLOTS],
    pub ins: usize,
    pub outs: usize,
}
impl Swap {
    pub const fn new() -> Self {
        Self {
            refs: [255; SWAP_SLOTS],
            ins: 0,
            outs: 0,
        }
    }
    pub fn start(&mut self) -> Result<()> {
        out8(0x376, 2);
        let mut map = [0u8; PAGE];
        transfer(0, &mut map, Direction::In)?;
        if &map[PAGE - 10..] != b"SWAP-SPACE" || map[0] & 1 != 0 {
            return Err(EINVAL);
        }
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
        let slot = self.refs.iter().position(|&r| r == 0).ok_or(ENOSPC)?;
        // SAFETY: the kernel owns this exclusively mapped live physical frame
        // and no task runs while its page table is being changed.
        let page = unsafe { &mut *(p as *mut [u8; PAGE]) };
        transfer(slot, page, Direction::Out)?;
        self.refs[slot] = 1;
        self.outs += 1;
        Ok(slot)
    }
    pub fn load(&mut self, slot: usize, p: usize) -> Result<()> {
        // SAFETY: the caller reserved this entire new frame for the swap read.
        let page = unsafe { &mut *(p as *mut [u8; PAGE]) };
        transfer(slot, page, Direction::In)?;
        self.release(slot);
        self.ins += 1;
        Ok(())
    }
}
