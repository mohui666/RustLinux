//! Primary IDE slave, 28-bit LBA, one sector per PIO transaction.
use crate::arch::{in8, in16, out8, out16};
use shared::{
    abi::*,
    fs::{Fs, SIZE},
};

const DATA: u16 = 0x1f0;
use core::sync::atomic::{AtomicUsize, Ordering};
static START: AtomicUsize = AtomicUsize::new(0);
static CAPACITY: AtomicUsize = AtomicUsize::new(0);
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
    out8(0x1f6, 0xf0 | ((lba >> 24) & 15) as u8);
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
fn sector(lba: usize, data: &mut [u8; 512]) -> Result<()> {
    command(lba, 0x20)?;
    for word in data.as_chunks_mut::<2>().0 {
        *word = in16(DATA).to_le_bytes();
    }
    Ok(())
}
// Discover the emulated drive with IDENTIFY and select either a raw Minix
// volume or the first Minix primary partition in its DOS partition table.
fn geometry() -> Result<(usize, usize)> {
    command(0, 0xec)?;
    let mut id = [0u16; 256];
    for x in &mut id {
        *x = in16(DATA);
    }
    let size = id[60] as usize | ((id[61] as usize) << 16);
    if size < 16 {
        return Err(EIO);
    }
    let mut record = [0; 512];
    sector(0, &mut record)?;
    if record[510..] == [0x55, 0xaa] {
        for part in record[446..510].as_chunks::<16>().0 {
            if matches!(part[4], 0x80 | 0x81) {
                let base = u32::from_le_bytes(part[8..12].try_into().map_err(|_| EIO)?) as usize;
                let count = u32::from_le_bytes(part[12..].try_into().map_err(|_| EIO)?) as usize;
                if base == 0 || count < 16 || base + count > size {
                    return Err(EIO);
                }
                return Ok((base, count));
            }
        }
    }
    Ok((0, size))
}
pub fn setup() -> Result<()> {
    let (base, count) = geometry()?;
    if base != START.load(Ordering::Relaxed) {
        return Err(EIO);
    }
    CAPACITY.store(count, Ordering::Relaxed);
    Ok(())
}
pub fn boot_device() -> u16 {
    // SAFETY: the BIOS stub saves DL outside the IVT/BDA at physical 0x500.
    if unsafe { (0x500 as *const u8).read_volatile() } < 0x80 {
        crate::vfs::ROOT_FD
    } else {
        crate::vfs::HD
    }
}
pub fn load() -> Result<Fs<'static>> {
    // SAFETY: called once at boot. Fs obtains exclusive ownership of this BSS
    // buffer for the lifetime of the kernel. No DMA or IRQ handlers touch it.
    let img = unsafe { &mut *core::ptr::addr_of_mut!(IMAGE) };
    if boot_device() == crate::vfs::ROOT_FD {
        let root = &mut img[..1440 * 1024];
        for (i, buf) in root.as_chunks_mut::<9216>().0.iter_mut().enumerate() {
            crate::floppy::read_track(1, i, buf)?;
        }
        return Fs::mount(root);
    }
    out8(0x3f6, 2);
    let (base, count) = geometry()?;
    START.store(base, Ordering::Relaxed);
    let n = count.min(SIZE / 512);
    for (lba, bytes) in img.as_chunks_mut::<512>().0.iter_mut().take(n).enumerate() {
        sector(base + lba, bytes)?;
    }
    Fs::mount(&mut img[..n * 512])
}
pub fn sync(fs: &mut Fs<'_>) -> Result<()> {
    fs.flush(|block, bytes| {
        for (i, sector) in bytes.as_chunks::<512>().0.iter().enumerate() {
            let lba = block * 2 + i;
            if lba >= CAPACITY.load(Ordering::Relaxed) {
                return Err(EIO);
            }
            command(START.load(Ordering::Relaxed) + lba, 0x30)?;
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
