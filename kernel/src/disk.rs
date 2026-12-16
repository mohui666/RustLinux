//! Primary IDE slave, 28-bit LBA, one sector per PIO transaction.
use crate::arch::{in8, in16, out8, out16};
use shared::{
    abi::*,
    fs::{Fs, SIZE},
};

const DATA: u16 = 0x1f0;
const STATUS: u16 = 0x1f7;
static mut IMAGE: [u8; SIZE] = [0; SIZE];

fn wait(need_data: bool) -> Result<()> {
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
        if !need_data || state & 8 != 0 {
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
    wait(false)?;
    out8(0x1f2, 1);
    out8(0x1f3, lba as u8);
    out8(0x1f4, (lba >> 8) as u8);
    out8(0x1f5, (lba >> 16) as u8);
    out8(STATUS, op);
    wait(true)
}
pub fn load() -> Result<Fs<'static>> {
    // SAFETY: called once at boot. Fs obtains exclusive ownership of this BSS
    // buffer for the lifetime of the kernel. No DMA or IRQ handlers touch it.
    let img = unsafe { &mut *core::ptr::addr_of_mut!(IMAGE) };
    out8(0x3f6, 2);
    for (lba, sector) in img.chunks_exact_mut(512).enumerate() {
        command(lba, 0x20)?;
        for word in sector.chunks_exact_mut(2) {
            word.copy_from_slice(&in16(DATA).to_le_bytes());
        }
    }
    Fs::mount(img)
}
pub fn sync(fs: &mut Fs<'_>) -> Result<()> {
    fs.flush(|block, bytes| {
        for (i, sector) in bytes.chunks_exact(512).enumerate() {
            command(block * 2 + i, 0x30)?;
            for word in sector.chunks_exact(2) {
                out16(DATA, u16::from_le_bytes([word[0], word[1]]));
            }
            wait(false)?;
        }
        Ok(())
    })?;
    out8(STATUS, 0xe7);
    wait(false)
}
