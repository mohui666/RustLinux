//! Four-level, demand-allocated x86-64 page tables. Only the trap path,
//! kernel stack and kernel image need identity mappings while a task CR3
//! is active. Kernel data transfers run on the separate boot CR3.
use super::*;

const LARGE: usize = 1 << 7;
const SLOTS: usize = 512;
const LEVELS: [usize; 3] = [27, 18, 9];
const HUGE_BYTES: usize = PAGE * SLOTS;
const LOW: usize = crate::handoff::BASE;
const HIGH: usize = crate::handoff::STACK_TOP;
const _: () = {
    assert!(LOW.is_multiple_of(HUGE_BYTES));
    assert!(HIGH.is_multiple_of(HUGE_BYTES));
    assert!(HIGH < 1 << 30);
    assert!(LIBRARY_END <= 1 << 47);
};

pub fn user_range(start: usize, end: usize) -> bool {
    start >= USER_BASE && start < end && end <= USER_END && (end <= LOW || start >= HIGH)
}

// Sweep only present page tables. Skipping an absent directory skips
// its entire 512 GiB, 1 GiB or 2 MiB span, even for a stack near 2^47.
pub(super) struct Leaves {
    root: usize,
    cursor: usize,
}
impl Iterator for Leaves {
    type Item = (usize, usize);
    fn next(&mut self) -> Option<Self::Item> {
        'next: while self.root != 0 && self.cursor < LIBRARY_END / PAGE {
            let base = self.cursor;
            let mut table = self.root;
            for level in LEVELS {
                let branch = entry(table, (base >> level) & 511);
                if branch & USER == 0 {
                    self.cursor = ((base >> level) + 1) << level;
                    continue 'next;
                }
                table = branch & ADDR;
            }
            self.cursor = base + SLOTS;
            return Some((base, table));
        }
        None
    }
}

// At non-leaf levels all user entries point to owned child tables.
// At the last level PROT_NONE clears USER but still owns its frame.
fn release_tree(mem: &mut Memory, table: usize, depth: usize) {
    for i in 0..SLOTS {
        let value = entry(table, i);
        if depth == 0 {
            mem.unmap(value);
        } else if value & USER != 0 {
            if depth == 1 {
                attributes::release(mem, value);
            }
            release_tree(mem, value & ADDR, depth - 1);
        }
    }
    mem.release(table);
}

impl Space {
    pub(super) fn index(&self, va: usize) -> Result<usize> {
        if !self.is_library(va) && !user_range(va, va.saturating_add(1)) {
            return Err(EFAULT);
        }
        Ok(va / PAGE)
    }
    fn leaf(&self, page: usize) -> Option<usize> {
        self.directory_entry(page).map(|(_, _, pde)| pde & ADDR)
    }
    pub(super) fn pte(&self, page: usize) -> usize {
        self.leaf(page).map_or(0, |table| entry(table, page & 511))
    }
    pub(super) fn set_pte(&self, page: usize, value: usize) {
        let table = self.leaf(page).unwrap_or(0);
        assert_ne!(
            table, 0,
            "leaf table must be reserved before updating a PTE"
        );
        set(table, page & 511, value);
    }
    pub(super) fn prepare(&self, mem: &mut Memory, page: usize) -> Result<usize> {
        let mut table = self.root;
        for level in LEVELS {
            let idx = (page >> level) & 511;
            let branch = entry(table, idx);
            if branch == 0 {
                let child = mem.alloc()?;
                set(table, idx, child | VALID | WRITE | USER);
                table = child;
            } else if branch & USER != 0 {
                table = branch & ADDR;
            } else {
                return Err(EFAULT);
            }
        }
        Ok(table)
    }
    // Reclaim empty tables after unmap without disturbing adjacent
    // mappings. The low supervisor directory can never become empty.
    pub(super) fn prune(&self, mem: &mut Memory, page: usize) {
        let mut path = [(0, 0); 3];
        let mut table = self.root;
        for (slot, level) in path.iter_mut().zip(LEVELS) {
            let i = (page >> level) & 511;
            let branch = entry(table, i);
            if branch & USER == 0 {
                return;
            }
            *slot = (table, i);
            table = branch & ADDR;
        }
        for (level, (parent, i)) in path.into_iter().rev().enumerate() {
            if (0..SLOTS).any(|j| entry(table, j) != 0) {
                break;
            }
            if level == 0 {
                attributes::release(mem, entry(parent, i));
            }
            set(parent, i, 0);
            mem.release(table);
            table = parent;
        }
    }
    pub(super) fn leaves(&self) -> Leaves {
        Leaves {
            root: self.root,
            cursor: 0,
        }
    }
    pub fn new(mem: &mut Memory) -> Result<Self> {
        let space = Self {
            root: mem.alloc()?,
            heap: USER_BASE,
            brk: USER_BASE,
            ..Self::default()
        };
        // Keep the trampoline's supervisor mappings out of user walks.
        let mut table = space.root;
        for _ in 0..2 {
            let next = match mem.alloc() {
                Ok(p) => p,
                Err(e) => {
                    space.destroy(mem);
                    return Err(e);
                }
            };
            set(table, 0, next | VALID | USER | WRITE);
            table = next;
        }
        for addr in (LOW..HIGH).step_by(HUGE_BYTES) {
            set(table, addr / HUGE_BYTES, addr | VALID | WRITE | LARGE);
        }
        space.init_keys(None);
        Ok(space)
    }
    pub fn root(&self) -> usize {
        self.root
    }
    // Resident, swapped, shared and virtual pages. Account for the
    // entire brk reservation, even pages with no materialized PTE.
    pub fn pages(&self, mem: &Memory) -> [usize; 4] {
        let heap = self.heap / PAGE..self.brk.div_ceil(PAGE);
        let mut counters = [0, 0, 0, heap.len()];
        for (base, pt) in self.leaves() {
            for j in 0..SLOTS {
                let p = entry(pt, j);
                if p != 0 && !heap.contains(&(base + j)) {
                    counters[3] += 1;
                }
                if p & VALID != 0 {
                    counters[0] += 1;
                    if secret::marked(p)
                        || mem.cache.contains(p & ADDR)
                        || mem.references(p & ADDR) > 1
                    {
                        counters[2] += 1;
                    }
                } else if p & SWAPPED != 0 {
                    counters[1] += 1;
                }
            }
        }
        counters
    }
    pub fn share(&self, mem: &mut Memory) -> Self {
        *mem.count(self.root) += 1;
        Self {
            root: self.root,
            cmdline: self.cmdline,
            environ: self.environ,
            auxv: self.auxv,
            image: self.image,
            interp: self.interp,
            interp_name: self.interp_name,
            loader: self.loader,
            layout: self.layout,
            stack_floor: self.stack_floor,
            stack_top: self.stack_top,
            mmap_base: self.mmap_base,
            heap: self.heap,
            lock_future: self.lock_future,
            lock_onfault: self.lock_onfault,
            brk: self.brk,
            library: self.library,
            ..Self::default()
        }
    }
    pub fn fork(&mut self, mem: &mut Memory) -> Result<Self> {
        let mut child = Self::new(mem)?;
        child.cmdline = self.cmdline;
        child.environ = self.environ;
        child.auxv = self.auxv;
        child.image = self.image;
        child.interp = self.interp;
        child.interp_name = self.interp_name;
        child.loader = self.loader;
        child.layout = self.layout;
        child.init_keys(Some(self));
        child.stack_floor = self.stack_floor;
        child.stack_top = self.stack_top;
        child.mmap_base = self.mmap_base;
        child.heap = self.heap;
        child.brk = self.brk;
        child.library = self.library;
        for (base, pt) in self.leaves() {
            let dest = match child.prepare(mem, base) {
                Ok(p) => p,
                Err(e) => {
                    child.destroy(mem);
                    return Err(e);
                }
            };
            let attrs = match self.copy_attributes(&child, mem, base) {
                Ok(table) => table,
                Err(e) => {
                    child.destroy(mem);
                    return Err(e);
                }
            };
            for j in 0..SLOTS {
                let mut pte = entry(pt, j);
                let flags = if attrs == 0 { 0 } else { entry(attrs, j) };
                if pte == 0 || flags & OMIT != 0 {
                    continue;
                }
                if mapping::pending(pte) {
                    set(dest, j, pte & !LOCKED);
                    continue;
                }
                if secret::marked(pte) {
                    let (slot, _) = mem.secret_backing(pte);
                    mem.hold_secret(slot, 1);
                    set(dest, j, pte & !LOCKED);
                    continue;
                }
                if pte & ZERO != 0 || flags & WIPE != 0 {
                    let mut p = (pte & !(ADDR | LOCKED | SWAPPED | VALID | COW | PRIVATE)) | ZERO;
                    if pte & COW != 0 {
                        p |= WRITE;
                    }
                    set(dest, j, p);
                    continue;
                }
                if pte & WRITE != 0 && pte & mapping::SHARED == 0 {
                    pte = (pte & !WRITE) | COW;
                    set(pt, j, pte);
                }
                if pte & SWAPPED != 0 {
                    mem.swap.retain((pte & ADDR) / PAGE);
                } else {
                    *mem.count(pte & ADDR) += 1;
                }
                set(dest, j, pte & !LOCKED);
            }
        }
        Ok(child)
    }
    pub fn destroy(self, mem: &mut Memory) {
        if self.root == 0 {
            return;
        }
        if mem.references(self.root) > 1 {
            mem.release(self.root);
        } else {
            release_tree(mem, self.root, 3);
        }
    }
}
