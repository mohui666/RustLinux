//! Primary IDE slave, 28-bit LBA, one sector per PIO transaction.
use crate::arch::{in8, in16, out8, out16};
use shared::{
    abi::*,
    fs::{Fs, SIZE},
};

const DATA: u16 = 0x1f0;
const STATUS: u16 = 0x1f7;
static mut IMAGE: [u8; SIZE] = [0; SIZE];

enum Phase {
    Ready,
    Transfer,
}
fn wait(phase: Phase) -> Result<()> {
    for _ in 0..1_000_000 {
        let state = in8(STATUS);
        if state == 0xff || state == 0 {
            return Err(EIO);
        }
        if state & 0x80 != 0 {
            continue;
        }
        if state & 0x21 != 0 {
            return Err(EIO);
        }
        if matches!(phase, Phase::Ready) || state & 8 != 0 {
            return Ok(());
        }
    }
    Err(EIO)
}
fn command(lba: usize, op: u8) -> Result<()> {
    out8(0x1f6, 0xf0);
    for _ in 0..4 {
        in8(0x3f6);
    }
    wait(Phase::Ready)?;
    out8(0x1f2, 1);
    out8(0x1f3, lba as u8);
    out8(0x1f4, (lba >> 8) as u8);
    out8(0x1f5, (lba >> 16) as u8);
    out8(STATUS, op);
    wait(Phase::Transfer)
}
pub fn load() -> Result<Fs<'static>> {
    // SAFETY: called once at boot. Fs obtains exclusive ownership of this BSS
    // buffer for the lifetime of the kernel. No DMA or IRQ handlers touch it.
    let img = unsafe { &mut *core::ptr::addr_of_mut!(IMAGE) };
    out8(0x3f6, 2);
    for (lba, sector) in img.as_chunks_mut::<512>().0.iter_mut().enumerate() {
        command(lba, 0x20)?;
        for word in sector.as_chunks_mut::<2>().0 {
            word.copy_from_slice(&in16(DATA).to_le_bytes());
        }
    }
    Fs::mount(img)
}
pub fn sync(fs: &mut Fs<'_>) -> Result<()> {
    fs.flush(|block, bytes| {
        for (i, sector) in bytes.as_chunks::<512>().0.iter().enumerate() {
            command(block * 2 + i, 0x30)?;
            for word in sector.as_chunks::<2>().0 {
                out16(DATA, u16::from_le_bytes([word[0], word[1]]));
            }
            wait(Phase::Ready)?;
        }
        Ok(())
    })?;
    out8(STATUS, 0xe7);
    wait(Phase::Ready)
}
