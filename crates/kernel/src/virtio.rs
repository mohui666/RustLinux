//! Modern PCI VirtIO transport. Each queue has one driver and one device.
//! Ring memory is pinned below the supervisor identity-map limit.
use crate::arch::{in32, out32};
use core::{
    ptr,
    sync::atomic::{Ordering, fence},
};
use shared::abi::*;

pub const ROOT: u8 = 5;
pub const SWAP: u8 = 6;
pub const NET: u8 = 7;
pub const MEDIA: u8 = 13;
pub const RNG: u8 = 14;
pub const QUEUE: usize = 32;
const AVAIL: usize = QUEUE * 16;
const USED: usize = 1024;

fn pci(slot: u8, reg: u32) -> u32 {
    out32(0xcf8, 0x80000000 | (u32::from(slot) << 11) | (reg & 0xfc));
    in32(0xcfc)
}
fn capability(slot: u8, pos: u32, kind: usize) -> Result<(usize, usize)> {
    let bar = pci(slot, pos + 4) & 255;
    if bar > 5 {
        return Err(EIO);
    }
    let lo = pci(slot, 0x10 + bar * 4);
    if lo & 1 != 0 || lo & !0xf == 0 {
        return Err(EIO);
    }
    let upper = if lo & 6 == 4 {
        pci(slot, 0x14 + bar * 4) as usize
    } else {
        0
    };
    let base = (upper << 32) | (lo as usize & !15);
    let offset = pci(slot, pos + 8) as usize;
    let size = pci(slot, pos + 12) as usize;
    let phys = base.checked_add(offset).ok_or(EIO)?;
    let mask = (1 << 21) - 1;
    if (phys & mask) + size > mask + 1 || phys & 3 != 0 || size == 0 {
        return Err(EIO);
    }
    // PDP slot 2 is reserved for the kernel's uncacheable PCI aperture.
    let index = slot as usize * 8 + kind;
    let va = crate::arch::device_window(index, phys);
    Ok((va, size))
}
fn read<T: Copy>(addr: usize) -> T {
    // SAFETY: internal callers use aligned, width-specific registers or
    // ring fields in the checked and pinned mappings above.
    unsafe { (addr as *const T).read_volatile() }
}
fn write<T>(addr: usize, value: T) {
    // SAFETY: all accesses are to driver-owned slots or configuration
    // registers of an enabled PCI device. No userspace pointer enters here.
    unsafe {
        (addr as *mut T).write_volatile(value);
    }
}
pub struct Transport {
    common: usize,
    config: usize,
    notify: usize,
    len: usize,
    step: usize,
    pub features: u32,
}
impl Transport {
    pub fn open(slot: u8, kind: u16, wanted: u32) -> Result<Self> {
        if pci(slot, 0) != (u32::from(0x1040 + kind) << 16) | 0x1af4 {
            return Err(ENODEV);
        }
        let cmd = pci(slot, 4) & 0xffff;
        out32(0xcfc, cmd | 0x406);
        let mut caps = [(0usize, 0usize); 5];
        let mut step = 0;
        let mut pos = pci(slot, 0x34) & 0xfc;
        for _ in 0..48 {
            if !(0x40..=0xfc).contains(&pos) {
                break;
            }
            let header = pci(slot, pos);
            if header & 255 == 9 && (header >> 16) & 255 >= 16 {
                let cap = (header >> 24) as usize;
                if matches!(cap, 1 | 2) || (cap == 4 && kind != 4) {
                    caps[cap] = capability(slot, pos, cap)?;
                    if cap == 2 {
                        step = pci(slot, pos + 16) as usize;
                    }
                }
            }
            pos = (header >> 8) & 0xfc;
        }
        let (common, size) = caps[1];
        let (notify, len) = caps[2];
        let (config, config_len) = caps[4];
        let required = match kind {
            1 => 6,
            4 => 0,
            _ => 8,
        };
        if size < 56 || len < 2 || config_len < required {
            return Err(EIO);
        }
        write(common + 20, 0u8);
        for _ in 0..10000 {
            if read::<u8>(common + 20) == 0 {
                break;
            }
            core::hint::spin_loop();
        }
        if read::<u8>(common + 20) != 0 {
            return Err(ETIMEDOUT);
        }
        write(common + 20, 1u8);
        write(common + 20, 3u8);
        write(common, 1u32);
        if read::<u32>(common + 4) & 1 == 0 {
            return Err(EOPNOTSUPP);
        }
        write(common + 8, 1u32);
        write(common + 12, 1u32);
        write(common, 0u32);
        let features = read::<u32>(common + 4) & wanted;
        write(common + 8, 0u32);
        write(common + 12, features);
        write(common + 20, 11u8);
        if read::<u8>(common + 20) & 8 == 0 {
            return Err(EIO);
        }
        Ok(Self {
            common,
            config,
            notify,
            len,
            step,
            features,
        })
    }
    pub fn mac(&self) -> [u8; 6] {
        core::array::from_fn(|i| read(self.config + i))
    }
    pub fn sectors(&self) -> usize {
        read::<u32>(self.config) as usize | ((read::<u32>(self.config + 4) as usize) << 32)
    }
    pub fn queue(&mut self, number: u16, memory: *mut Ring) -> Result<Queue> {
        self.sized_queue(number, memory, QUEUE)
    }
    pub fn sized_queue(&mut self, number: u16, memory: *mut Ring, size: usize) -> Result<Queue> {
        if !size.is_power_of_two() || size > QUEUE {
            return Err(EINVAL);
        }
        let p = self.common;
        write(p + 22, number);
        if (read::<u16>(p + 24) as usize) < size || read::<u16>(p + 28) != 0 {
            return Err(EIO);
        }
        write(p + 24, size as u16);
        let offset = read::<u16>(p + 30) as usize * self.step;
        if offset + 2 > self.len || offset & 1 != 0 {
            return Err(EIO);
        }
        let base = memory as usize;
        // SAFETY: queue activation takes place after device reset on a
        // static per-queue page with no live requests or other writers.
        unsafe {
            ptr::write_bytes(memory, 0, 1);
        }
        write(base + AVAIL, 1u16);
        for (register, address) in [(32, base), (40, base + AVAIL), (48, base + USED)] {
            write(p + register, address as u32);
            write(p + register + 4, (address >> 32) as u32);
        }
        write(p + 28, 1u16);
        Ok(Queue {
            size,
            base,
            number,
            notify: self.notify + offset,
            consumed: 0,
            produced: 0,
        })
    }
    pub fn ready(&self) {
        write(self.common + 20, 15u8);
    }
}

#[repr(C, align(4096))]
pub struct Ring([u8; 4096]);
impl Ring {
    pub const EMPTY: Self = Self([0; 4096]);
}
pub struct Queue {
    size: usize,
    base: usize,
    number: u16,
    notify: usize,
    produced: u16,
    consumed: u16,
}
impl Queue {
    pub fn descriptor(
        &mut self,
        id: usize,
        address: usize,
        size: usize,
        device_writes: bool,
        next: Option<u16>,
    ) {
        debug_assert!(id < self.size);
        let slot = self.base + 16 * id;
        write(slot, address as u64);
        write(slot + 8, size as u32);
        write(
            slot + 12,
            (u16::from(device_writes) << 1) | u16::from(next.is_some()),
        );
        write(slot + 14, next.unwrap_or(0));
    }
    pub fn submit(&mut self, id: usize) {
        let pos = self.produced as usize % self.size;
        write(self.base + AVAIL + 4 + 2 * pos, id as u16);
        self.produced = self.produced.wrapping_add(1);
        fence(Ordering::Release);
        write(self.base + AVAIL + 2, self.produced);
    }
    pub fn kick(&self) {
        fence(Ordering::SeqCst);
        write(self.notify, self.number);
    }
    pub fn pop(&mut self) -> Option<(usize, usize)> {
        if read::<u16>(self.base + USED + 2) == self.consumed {
            return None;
        }
        fence(Ordering::Acquire);
        let p = self.base + USED + 4 + (self.consumed as usize % self.size) * 8;
        self.consumed = self.consumed.wrapping_add(1);
        let id = read::<u32>(p) as usize;
        (id < self.size).then(|| (id, read::<u32>(p + 4) as usize))
    }
}
