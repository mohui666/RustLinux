//! PC 82077-compatible controller, 1.44 MiB geometry, ISA DMA channel 2.
//! The BIOS loader ends at 0x80000; the trap stack starts at 0x90000.
use crate::arch::{in8, out8};
use shared::abi::*;
const DMA: usize = 0x80000;
fn wait(mask: u8, val: u8) -> Result<()> {
    for _ in 0..500_000 {
        if in8(0x3f4) & mask == val {
            return Ok(());
        }
    }
    Err(EIO)
}
fn send(data: &[u8]) -> Result<()> {
    for &b in data {
        wait(0xc0, 0x80)?;
        out8(0x3f5, b);
    }
    Ok(())
}
fn receive() -> Result<u8> {
    wait(0xc0, 0xc0)?;
    Ok(in8(0x3f5))
}
fn sense() -> Result<(u8, u8)> {
    send(&[8])?;
    let st = receive()?;
    if st == 0x80 {
        return Ok((st, 0));
    }
    Ok((st, receive()?))
}
fn start(unit: u8) -> Result<()> {
    out8(0x3f2, 0);
    for _ in 0..8 {
        in8(0x80);
    }
    out8(0x3f2, 0x0c | unit | (0x10 << unit));
    out8(0x3f7, 0);
    for _ in 0..4 {
        sense()?;
    }
    send(&[3, 0xdf, 2])?;
    send(&[7, unit])?;
    for _ in 0..1024 {
        let (st, track) = sense()?;
        if st & 0xe0 == 0x20 && track == 0 {
            return Ok(());
        }
    }
    Err(EIO)
}
fn transfer(unit: u8, track: usize, sector: usize, len: usize, mode: u8) -> Result<()> {
    if track >= 160 || len == 0 || len > 9216 || sector + len / 512 > 18 {
        return Err(EINVAL);
    }
    let head = (track % 2) as u8;
    let cyl = (track / 2) as u8;
    send(&[15, (head << 2) | unit, cyl])?;
    let mut ready = false;
    for _ in 0..1024 {
        let (st, pos) = sense()?;
        if st & 0xe0 == 0x20 && pos == cyl {
            ready = true;
            break;
        }
    }
    if !ready {
        return Err(EIO);
    }
    out8(0x0a, 6);
    out8(0x0c, 0);
    out8(0x0b, mode);
    out8(4, 0);
    out8(4, 0);
    out8(0x81, (DMA >> 16) as u8);
    out8(5, (len - 1) as u8);
    out8(5, ((len - 1) >> 8) as u8);
    out8(0x0a, 2);
    send(&[
        if mode == 0x46 { 0x46 } else { 0x45 },
        (head << 2) | unit,
        cyl,
        head,
        sector as u8 + 1,
        2,
        (sector + len / 512) as u8,
        0x1b,
        0xff,
    ])?;
    let mut reply = [0u8; 7];
    for b in &mut reply {
        *b = receive()?;
    }
    if reply[0] & 0xc0 != 0 || reply[1] & 0x7f != 0 || reply[2] != 0 {
        return Err(EIO);
    }
    Ok(())
}
pub fn read_track(unit: u8, i: usize, buf: &mut [u8]) -> Result<()> {
    if i == 0 {
        start(unit)?;
    }
    transfer(unit, i, 0, buf.len(), 0x46)?;
    // SAFETY: the controller has completed the transfer into reserved low RAM.
    unsafe {
        core::ptr::copy_nonoverlapping(DMA as *const u8, buf.as_mut_ptr(), buf.len());
    }
    if i == 159 {
        out8(0x3f2, 0x0c);
    }
    Ok(())
}
pub fn write_block(unit: u8, i: usize, buf: &[u8]) -> Result<()> {
    if buf.len() != 1024 || i >= 1440 {
        return Err(EIO);
    }
    out8(0x3f2, 0x0c | unit | (0x10 << unit));
    // SAFETY: the dedicated bounce buffer fits an entire track and no DMA
    // transfer runs concurrently on this uniprocessor.
    unsafe {
        core::ptr::copy_nonoverlapping(buf.as_ptr(), DMA as *mut u8, buf.len());
    }
    let result = transfer(unit, i / 9, (i % 9) * 2, 1024, 0x4a);
    out8(0x3f2, 0x0c);
    result
}
