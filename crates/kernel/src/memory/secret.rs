//! Shared, fault-backed secret memory. One open file description and each
//! mapped PTE own references to the object. Only the object owns its frames,
//! including pages with no current user mapping.
use super::*;
use crate::{
    handoff::{LOW, PML4},
    process::Kernel,
    system::Credentials,
};
use core::arch::asm;

const SLOTS: usize = 256;
const BUCKETS: usize = 16;
const LARGE: usize = 1 << 7;
const HUGE: usize = PAGE * 512;
const KEY_MASK: usize = ADDR / PAGE;
pub(super) const CAPACITY: usize = (KEY_MASK + 1) / SLOTS * PAGE;
pub(super) const DEV: u16 = 0xfc;
const _: () = assert!(COUNT <= u16::MAX as usize);

// A shared mapping can never have a privately written COW copy. Use this
// combination on both the reserved PTE and its eventual resident version.
const MARKER: usize = mapping::MAPPED | mapping::SHARED | PRIVATE;
pub(super) fn marked(pte: usize) -> bool {
    pte & MARKER == MARKER
}
pub(super) fn placeholder(slot: usize, offset: usize) -> usize {
    MARKER | ((offset / PAGE * SLOTS + slot) * PAGE)
}

#[derive(Clone, Copy)]
struct Object {
    refs: usize,
    size: usize,
    ino: u32,
    owner: u32,
    uid: u32,
    gid: u32,
    charged: usize,
    heads: [u16; BUCKETS],
}
impl Object {
    const EMPTY: Self = Self {
        refs: 0,
        size: 0,
        ino: 0,
        owner: 0,
        uid: 0,
        gid: 0,
        charged: 0,
        heads: [0; BUCKETS],
    };
}
pub(super) struct Secrets {
    files: [Object; SLOTS],
    serial: u32,
}
impl Secrets {
    pub(super) const fn new() -> Self {
        Self {
            files: [Object::EMPTY; SLOTS],
            serial: 0,
        }
    }
}

fn reload_kernel_mapping() {
    // SAFETY: the sole CPU is running with IRQs off on the boot CR3. Its
    // non-global direct map requires invalidation after changing page size.
    unsafe { asm!("mov cr3, {}", in(reg) PML4, options(nostack)) };
}
fn frame_number(link: u16) -> usize {
    FIRST + (usize::from(link) - 1) * PAGE
}

// Nonpresent direct-map leaves hold the 40-bit object/page key, followed
// by set bits outside the physical arena, then a 1-based frame list link.
// The link and key live in a page table, never in the isolated data frame.
fn hidden(frame: usize) -> (usize, u16) {
    let directory = entry(LOW, frame / HUGE);
    debug_assert_eq!(directory & LARGE, 0);
    let leaf = entry(directory & ADDR, frame / PAGE % 512);
    debug_assert_eq!(leaf & VALID, 0);
    ((leaf >> 1) & KEY_MASK, (leaf >> 48) as u16)
}

impl Memory {
    fn hide_direct(&mut self, frame: usize, key: usize, next: u16) -> Result<()> {
        let i = frame / HUGE;
        let directory = entry(LOW, i);
        let table = if directory & LARGE != 0 {
            let table = self.alloc()?;
            for j in 0..512 {
                set(table, j, (i * HUGE + j * PAGE) | VALID | WRITE);
            }
            table
        } else {
            directory & ADDR
        };
        let value = (key << 1) | (0x7f << 41) | (usize::from(next) << 48);
        set(table, frame / PAGE % 512, value);
        if directory & LARGE != 0 {
            set(LOW, i, table | VALID | WRITE);
        }
        reload_kernel_mapping();
        Ok(())
    }
    fn free_secret_frame(&mut self, frame: usize) {
        let i = frame / HUGE;
        let table = entry(LOW, i) & ADDR;
        set(table, frame / PAGE % 512, frame | VALID | WRITE);
        let merge = (0..512).all(|j| entry(table, j) & VALID != 0);
        if merge {
            set(LOW, i, (i * HUGE) | VALID | WRITE | LARGE);
        }
        reload_kernel_mapping();
        // SAFETY: there are no more user mappings, the kernel identity map
        // was restored above, and the allocator still owns the whole frame.
        unsafe {
            for j in 0..PAGE / 8 {
                (frame as *mut u64).add(j).write_volatile(0);
            }
        }
        if merge {
            self.release(table);
        }
        self.release(frame);
    }
    pub(crate) fn create_secret(&mut self, id: &Credentials) -> Result<usize> {
        let slot = self
            .secrets
            .files
            .iter()
            .position(|f| f.refs == 0)
            .ok_or(EMFILE)?;
        self.secrets.serial = self.secrets.serial.wrapping_add(1).max(1);
        self.secrets.files[slot] = Object {
            refs: 1,
            owner: id.uid,
            uid: id.fsuid,
            gid: id.fsgid,
            ino: self.secrets.serial,
            ..Object::EMPTY
        };
        Ok(slot)
    }
    pub(crate) fn resize_secret(&mut self, slot: usize, len: usize) -> Result<usize> {
        let object = &mut self.secrets.files[slot];
        if object.size != 0 || len > isize::MAX as usize {
            return Err(EINVAL);
        }
        if len > CAPACITY {
            return Err(EFBIG);
        }
        object.size = len;
        Ok(0)
    }
    pub(crate) fn secret_stat(&self, slot: usize) -> Stat {
        let object = &self.secrets.files[slot];
        Stat {
            dev: DEV.into(),
            ino: object.ino.into(),
            nlink: 1,
            mode: u32::from(shared::fs::FILE | 0o600),
            uid: object.uid,
            gid: object.gid,
            size: object.size as i64,
            blksize: PAGE as i64,
            ..Stat::default()
        }
    }
    pub(super) fn secret_backing(&self, pte: usize) -> (usize, usize) {
        let key = if pte & VALID == 0 {
            (pte & ADDR) / PAGE
        } else {
            hidden(pte & ADDR).0
        };
        let slot = key % SLOTS;
        debug_assert_ne!(self.secrets.files[slot].refs, 0);
        (slot, key / SLOTS * PAGE)
    }
    pub(super) fn hold_secret(&mut self, slot: usize, count: usize) {
        self.secrets.files[slot].refs += count;
    }
    pub(crate) fn put_secret(&mut self, slot: usize) {
        let file = &mut self.secrets.files[slot];
        file.refs -= 1;
        if file.refs != 0 {
            return;
        }
        for mut link in core::mem::replace(file, Object::EMPTY).heads {
            while link != 0 {
                let frame = frame_number(link);
                link = hidden(frame).1;
                self.free_secret_frame(frame);
            }
        }
    }
    pub(super) fn populate_secret(&mut self, pte: usize, limit: u64) -> Result<usize> {
        let (slot, offset) = self.secret_backing(pte);
        let file = &self.secrets.files[slot];
        if offset >= file.size {
            return Err(ENXIO);
        }
        let key = (pte & ADDR) / PAGE;
        let bucket = offset / PAGE % BUCKETS;
        let head = file.heads[bucket];
        let mut link = head;
        while link != 0 {
            let frame = frame_number(link);
            let (found, next) = hidden(frame);
            if found == key {
                return Ok((pte & !ADDR) | VALID | frame);
            }
            link = next;
        }
        // Charge a distinct folio once to the creating uid, using the
        // faulting task's soft RLIMIT_MEMLOCK, even across fork and dup.
        let used: usize = self
            .secrets
            .files
            .iter()
            .filter(|f| f.owner == file.owner)
            .map(|f| f.charged)
            .sum();
        if used >= limit as usize / PAGE {
            return Err(ENOMEM);
        }
        let frame = self.alloc()?;
        if let Err(error) = self.hide_direct(frame, key, head) {
            self.release(frame);
            return Err(error);
        }
        let file = &mut self.secrets.files[slot];
        file.heads[bucket] = ((frame - FIRST) / PAGE + 1) as u16;
        file.charged += 1;
        Ok((pte & !ADDR) | VALID | frame)
    }
}

impl Kernel<'_> {
    pub fn handle_secret_fault(&mut self, i: usize, addr: usize) -> bool {
        let task = &mut self.tasks[i];
        let Ok(page) = task.space.index(addr) else {
            return false;
        };
        let p = task.space.pte(page);
        if !marked(p) {
            return false;
        }
        let err = task.frame.error;
        if p & VALID != 0 || p & USER == 0 || err & 2 != 0 && p & WRITE == 0 || err & 16 != 0 {
            task.fault_signal(11, addr);
        } else if let Ok(pte) = self.mem.populate_secret(p, task.limits[8][0]) {
            task.space.set_pte(page, pte);
            task.perf.fault(false);
        } else {
            task.fault_signal(7, addr);
        }
        true
    }
}
