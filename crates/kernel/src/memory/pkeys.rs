//! Protection keys are allocated per address space. Access rights in PKRU
//! belong to an individual thread and can change between any two traps.
use super::*;
use crate::{
    arch,
    process::{Kernel, Task},
};
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed};

const SHIFT: usize = 59;
pub(super) const MASK: usize = 15 << SHIFT;

// The high half of this user PML4 is unused. A nonpresent slot with both
// VALID and USER clear carries the allocation bitmap and the hidden
// execute-only key. The lifetime and sharing are exactly those of the mm.
const SLOT: usize = 511;
const _: () = assert!(LIBRARY_END <= 1 << 47);
const FIRST_KEY: usize = 12;
const EXEC: usize = FIRST_KEY + 16;
const INITIAL: usize = 1 << FIRST_KEY;

// The single CPU services only one user context at a time. Identity-map
// copies performed on behalf of that thread observe its current PKRU.
// Remote mm inspection uses its own permission checks. Compare instances,
// since two tasks sharing a page table can set independent PKRU values.
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
static ACCESS: AtomicU32 = AtomicU32::new(0);

// io_uring may service a request while another task is running, including
// another thread sharing the same page table. Restore the original copy
// permissions on every return, including delayed faults and cancellation.
pub(crate) struct AccessGuard {
    active: usize,
    rights: u32,
}
impl Drop for AccessGuard {
    fn drop(&mut self) {
        ACCESS.store(self.rights, Relaxed);
        ACTIVE.store(self.active, Relaxed);
    }
}

impl Space {
    pub(crate) fn scoped_pkru(&self, value: u32) -> AccessGuard {
        let saved = AccessGuard {
            active: ACTIVE.load(Relaxed),
            rights: ACCESS.load(Relaxed),
        };
        self.activate_pkru(value);
        saved
    }
    pub fn activate_pkru(&self, pkru: u32) {
        ACCESS.store(pkru, Relaxed);
        ACTIVE.store(core::ptr::from_ref(self).addr(), Relaxed);
    }
    pub fn update_pkru(&self, pkru: u32) {
        if self.local() {
            ACCESS.store(pkru, Relaxed);
        }
    }
    fn local(&self) -> bool {
        ACTIVE.load(Relaxed) == core::ptr::from_ref(self).addr()
    }
    pub(super) fn copy_access(&self, pte: usize, write: bool) -> Result<()> {
        if self.local() {
            let shift = 2 * ((pte & MASK) >> SHIFT);
            let deny = if write { 3 } else { 1 };
            if (ACCESS.load(Relaxed) >> shift) & deny != 0 {
                return Err(EFAULT);
            }
        }
        Ok(())
    }
    pub fn pkey(&self, addr: usize) -> u32 {
        self.index(addr)
            .map_or(0, |page| ((self.pte(page) & MASK) >> SHIFT) as u32)
    }

    pub(super) fn init_keys(&self, parent: Option<&Space>) {
        let data = parent.map_or(INITIAL, |space| entry(space.root, SLOT));
        set(self.root, SLOT, data);
    }
    fn allowed_keys(&self) -> u16 {
        (entry(self.root, SLOT) >> FIRST_KEY) as u16
    }
    fn exec_key(&self) -> usize {
        entry(self.root, SLOT) >> EXEC
    }
    pub(super) fn has_key(&self, key: i32) -> bool {
        (0..16).contains(&key)
            && self.allowed_keys() & (1 << key) != 0
            && (key == 0 || key as usize != self.exec_key())
    }
    fn allocate_key(&self, exec: bool) -> Result<usize> {
        if !arch::pku_enabled() {
            return Err(ENOSPC);
        }
        let used = self.allowed_keys() | u16::from(exec);
        let index = (!used).trailing_zeros() as usize;
        if index >= 16 {
            return Err(ENOSPC);
        }
        let mut value = entry(self.root, SLOT) | (1 << (FIRST_KEY + index));
        if exec {
            value |= index << EXEC;
        }
        set(self.root, SLOT, value);
        Ok(index)
    }
    fn free_key(&self, key: i32) -> Result<usize> {
        if !arch::pku_enabled() || !self.has_key(key) {
            return Err(EINVAL);
        }
        // Linux leaves the rights and all existing PTE assignments intact.
        set(
            self.root,
            SLOT,
            entry(self.root, SLOT) & !(1 << (FIRST_KEY + key as usize)),
        );
        Ok(0)
    }
    pub(super) fn rekey(&self, pte: usize, requested: Option<usize>) -> usize {
        if let Some(bits) = requested {
            (pte & !MASK) | bits
        } else if (pte & MASK) >> SHIFT == self.exec_key() {
            pte & !MASK
        } else {
            pte
        }
    }
}

impl Task {
    fn set_key_rights(&mut self, index: usize, rights: u32) {
        let shift = index * 2;
        self.set_pkru((self.pkru() & !(3 << shift)) | (rights << shift));
    }
    // Legacy PROT_EXEC obtains a private execute-only pkey if possible.
    // Explicit pkey_mprotect bypasses this implicit selection.
    pub(super) fn protection_key(&mut self, prot: usize, requested: i32) -> Option<usize> {
        if requested >= 0 {
            return Some((requested as usize) << SHIFT);
        }
        if prot != 4 {
            return None;
        }
        let index = match self.space.exec_key() {
            0 => self.space.allocate_key(true).ok()?,
            key => key,
        };
        if self.pkru() & (1 << (index * 2)) == 0 {
            self.set_key_rights(index, 1);
        }
        Some(index << SHIFT)
    }
}

impl Kernel<'_> {
    pub fn pkey_call(&mut self, op: usize, [a, b, c, d, ..]: [usize; 6]) -> Result<usize> {
        match op {
            PKEY_MPROTECT => self.protect_user(a, b, c, d as i32),
            PKEY_ALLOC if a == 0 && b <= 3 => {
                let task = &mut self.tasks[self.current];
                let index = task.space.allocate_key(false)?;
                task.set_key_rights(index, b as u32);
                Ok(index)
            }
            PKEY_FREE => self.tasks[self.current].space.free_key(a as i32),
            _ => Err(EINVAL),
        }
    }
}
