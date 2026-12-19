//! Per-process sparse page tables for native ELF64.
//! User virtual addresses are always translated while running on the
//! kernel's private identity mapping. Never dereference a user pointer.
mod attributes;
mod mapping;
mod maps;
mod origin;
mod pkeys;
mod secret;
mod tables;
mod vdso;
use attributes::{OMIT, WIPE};
use core::ptr;
use shared::abi::*;
pub use tables::user_range;

const FIRST: usize = crate::handoff::STACK_TOP;
const COUNT: usize = (crate::handoff::LIMIT - FIRST) / PAGE;
const SWAPPED: usize = 1 << 11;
const VALID: usize = 1;
const WRITE: usize = 2;
const USER: usize = 4;
const ACCESSED: usize = 1 << 5;
const COW: usize = 1 << 9;
// Non-present private anonymous entries keep permissions until first use.
// Bits 52..58 remain software-defined with hardware protection keys.
const ZERO: usize = 1 << 56;
const LOCKED: usize = 1 << 57;
const SEALED: usize = 1 << 58;
// Never share a library page after it was privately modified.
const PRIVATE: usize = 1 << 10;
const NX: usize = 1 << 63;
const ADDR: usize = 0x000f_ffff_ffff_f000;
pub const STACK_BYTES: usize = 8 << 20;
// Lowest possible stack reservation, plus one guard page below it.
pub const STACK: usize = USER_END - STACK_BYTES - (16 << 20);
const LIBRARY_END: usize = LIBRARY_BASE + (4 << 20);

#[derive(Clone, Copy)]
pub enum Access {
    Read,
    Data,
    Code,
}

pub struct Memory {
    cache: mapping::Cache,
    origins: origin::Origins,
    secrets: secret::Secrets,
    vdso: [usize; 2],
    // A single cached page can have more aliases than there are physical
    // frames. All leaf tables together hold at most COUNT * 512 entries.
    refs: [u32; COUNT],
    generation: [u32; COUNT],
    pub copies: usize,
    pub swap: crate::swap::Swap,
    free: usize,
    next: usize,
}
impl Memory {
    pub const fn new() -> Self {
        Self {
            cache: mapping::Cache::new(),
            origins: origin::Origins::new(),
            secrets: secret::Secrets::new(),
            vdso: [0; 2],
            refs: [0; COUNT],
            generation: [0; COUNT],
            copies: 0,
            swap: crate::swap::Swap::new(),
            free: COUNT,
            next: 0,
        }
    }
    pub fn usage(&self) -> [usize; 3] {
        [
            COUNT * PAGE,
            self.free * PAGE,
            self.refs.iter().filter(|&&n| n > 1).count() * PAGE,
        ]
    }
    pub fn free_pages(&self) -> usize {
        self.free
    }
    fn alloc(&mut self) -> Result<usize> {
        let i = (self.next..COUNT)
            .chain(0..self.next)
            .find(|&i| self.refs[i] == 0)
            .ok_or(ENOMEM)?;
        self.next = (i + 1) % COUNT;
        self.refs[i] = 1;
        self.generation[i] = self.generation[i].wrapping_add(1);
        self.free -= 1;
        let p = FIRST + i * PAGE;
        // SAFETY: physical frames start above the kernel BSS and extend to
        // the end of the reserved arena. This frame has no other owners.
        unsafe {
            ptr::write_bytes(p as *mut u8, 0, PAGE);
        }
        Ok(p)
    }
    fn count(&mut self, p: usize) -> &mut u32 {
        &mut self.refs[(p - FIRST) / PAGE]
    }
    fn release(&mut self, p: usize) {
        *self.count(p) -= 1;
        if *self.count(p) == 0 {
            self.cache.forget(p);
            self.free += 1;
        }
    }
    fn unmap(&mut self, pte: usize) {
        if secret::marked(pte) {
            let (slot, _) = self.secret_backing(pte);
            self.put_secret(slot);
        } else if pte & SWAPPED != 0 {
            self.swap.release((pte & ADDR) / PAGE);
        } else if pte & VALID != 0 {
            self.release(pte & ADDR);
        }
    }
}

/// Exclusive ownership of the tables moves on exec and is released on exit.
#[derive(Default)]
pub struct Space {
    root: usize,
    pub cmdline: (usize, usize),
    pub environ: (usize, usize),
    pub auxv: (usize, usize),
    pub image: maps::Image,
    pub interp: u16,
    pub interp_name: crate::vfs::Name,
    pub loader: maps::Image,
    pub layout: [usize; 4],
    pub lock_future: bool,
    pub lock_onfault: bool,
    stack_floor: usize,
    stack_top: usize,
    mmap_base: usize,
    pub heap: usize,
    pub brk: usize,
    pub library: u16,
    scan: usize,
    pub missing: core::cell::Cell<Option<usize>>,
}
fn entry(table: usize, i: usize) -> usize {
    debug_assert!(i < 512);
    // SAFETY: callers pass a live aligned page table and an in-page index.
    unsafe { (table as *const usize).add(i).read_volatile() }
}
fn set(table: usize, i: usize, value: usize) {
    debug_assert!(i < 512);
    // SAFETY: callers own the live table, use an in-page index, and
    // invalidate translations after changing any active direct-map leaf.
    unsafe {
        (table as *mut usize).add(i).write_volatile(value);
    }
}
impl Space {
    // The low twelve bits choose the stack within a 16 MiB window.
    // Independent upper bits select a top-down arena for anonymous mmap.
    pub fn choose_layout(&mut self, seed: u32) -> usize {
        self.stack_top = USER_END - (seed as usize & 0xfff) * PAGE;
        self.mmap_base = STACK - PAGE - (seed as usize >> 12) * PAGE;
        self.stack_top
    }
    pub fn set_stack_limit(&mut self, bytes: u64) {
        self.stack_floor = self
            .stack_top
            .saturating_sub((bytes as usize).min(STACK_BYTES))
            .next_multiple_of(PAGE);
    }
    // Only the initial arguments need physical frames. Reserve nonresident,
    // nonexecutable pages and leave a guard between the stack and mmap.
    pub fn stack(&mut self, mem: &mut Memory, first: usize, limit: u64) -> Result<()> {
        self.set_stack_limit(limit);
        let top = self.stack_top;
        if first < self.stack_floor || first >= top {
            return Err(E2BIG);
        }
        let mut page = (top - STACK_BYTES) / PAGE;
        while page < top / PAGE {
            let pt = self.prepare(mem, page)?;
            let end = (page | 511).min(top / PAGE - 1);
            while page <= end {
                set(pt, page & 511, USER | WRITE | NX | ZERO);
                page += 1;
            }
        }
        self.check_write(mem, first, top - first)
    }
    pub fn map(&mut self, mem: &mut Memory, va: usize, access: Access) -> Result<()> {
        let i = self.index(va)?;
        self.prepare(mem, i)?;
        if self.pte(i) != 0 {
            return Err(ENOEXEC);
        }
        let flags = VALID
            | USER
            | match access {
                Access::Read => NX,
                Access::Data => NX | WRITE,
                Access::Code => 0,
            };
        self.set_pte(
            i,
            mem.alloc()? | flags | if self.lock_future { LOCKED } else { 0 },
        );
        Ok(())
    }
    pub fn resize(&mut self, mem: &mut Memory, end: usize) -> Result<usize> {
        if end == 0 {
            return Ok(self.brk);
        }
        if end < self.heap || end > STACK - PAGE || (end > self.heap && !user_range(self.heap, end))
        {
            return Ok(self.brk);
        }
        let from = self.brk.min(end).div_ceil(PAGE);
        let to = self.brk.max(end).div_ceil(PAGE);
        // Validate the whole operation before removing any pages. A sealed
        // page near the end must also protect the preceding part on failure.
        for (base, pt) in self.leaves() {
            if base >= to {
                break;
            }
            for page in from.max(base)..to.min(base + 512) {
                let p = entry(pt, page - base);
                if p & SEALED != 0 || (p != 0 && end > self.brk) {
                    return Ok(self.brk);
                }
            }
        }
        for (base, pt) in self.leaves() {
            if base >= to {
                break;
            }
            for page in from.max(base)..to.min(base + 512) {
                let p = entry(pt, page - base);
                if p == 0 {
                    continue;
                }
                mem.unmap(p);
                self.set_attributes(page, 0);
                set(pt, page - base, 0);
            }
            if from < base + 512 {
                self.trim_attributes(mem, base..base + 512);
                self.prune(mem, base);
            }
        }
        self.brk = end;
        Ok(end)
    }
    pub fn is_library(&self, va: usize) -> bool {
        self.library != 0 && (LIBRARY_BASE..LIBRARY_END).contains(&va)
    }
    pub fn replace_library(&mut self, mem: &mut Memory, n: u16) -> u16 {
        for (base, pt) in self
            .leaves()
            .filter(|&(base, _)| base >= LIBRARY_BASE / PAGE)
        {
            for k in 0..512 {
                mem.unmap(entry(pt, k));
                set(pt, k, 0);
            }
            self.prune(mem, base);
        }
        core::mem::replace(&mut self.library, n)
    }
    pub fn unswap(&mut self, mem: &mut Memory, fs: &crate::vfs::Vfs<'_>) -> Result<()> {
        for (base, pt) in self.leaves() {
            for j in 0..512 {
                if entry(pt, j) & SWAPPED != 0 {
                    self.page_in(mem, (base + j) * PAGE, fs, 0, None)?;
                }
            }
        }
        Ok(())
    }
    // Both explicit PAGEOUT and memory pressure use the same swap format.
    // Save the data before releasing the only live reference to this frame.
    fn page_out(&self, mem: &mut Memory, page: usize, p: usize) -> Result<()> {
        let slot = mem.swap.save(p & ADDR)?;
        self.set_pte(page, (p & !(VALID | ADDR)) | SWAPPED | (slot * PAGE));
        mem.release(p & ADDR);
        Ok(())
    }
    pub fn evict(&mut self, mem: &mut Memory) -> Result<bool> {
        if !mem.swap.active {
            return Ok(false);
        }
        // A second-chance scan prefers unreferenced pages, including those
        // cooled by MADV_COLD. No advice survives replacement of the PTE.
        // Never swap a stack, shared mapping or privately mapped file.
        let end = STACK / PAGE;
        let cursor = self.scan.min(end);
        let mut fallback = None;
        for range in [cursor..end, 0..cursor] {
            for (base, pt) in self.leaves() {
                if base >= range.end {
                    break;
                }
                for page in range.start.max(base)..range.end.min(base + 512) {
                    let p = entry(pt, page - base);
                    if p & (VALID | LOCKED | mapping::SHARED) != VALID
                        || p & (WRITE | COW) == 0
                        || (p & mapping::MAPPED == 0 && page * PAGE >= self.brk)
                        || mem.references(p & ADDR) != 1
                        || origin::key(self.attributes(page)) != 0
                    {
                        continue;
                    }
                    if p & ACCESSED != 0 {
                        set(pt, page - base, p & !ACCESSED);
                        fallback.get_or_insert((page, p & !ACCESSED));
                        continue;
                    }
                    self.page_out(mem, page, p)?;
                    self.scan = page + 1;
                    return Ok(true);
                }
            }
        }
        if let Some((page, p)) = fallback {
            self.page_out(mem, page, p)?;
            self.scan = page + 1;
            return Ok(true);
        }
        Ok(false)
    }
    pub fn shared_code(&self, va: usize) -> Option<usize> {
        if !self.is_library(va) {
            return None;
        }
        let p = self.pte(self.index(va).ok()?);
        (p & VALID != 0 && p & (WRITE | PRIVATE) == 0).then_some(p)
    }
    /// Report whether the missing page required storage I/O.
    pub fn page_in(
        &mut self,
        mem: &mut Memory,
        va: usize,
        fs: &crate::vfs::Vfs<'_>,
        n: u16,
        shared: Option<usize>,
    ) -> Result<bool> {
        let va = va / PAGE * PAGE;
        let i = self.index(va)?;
        let p = self.pte(i);
        if mapping::pending(p) {
            return self.populate_file(mem, fs, i);
        }
        if p & SWAPPED != 0 {
            let frame = mem.alloc()?;
            if let Err(e) = mem.swap.load((p & ADDR) / PAGE, frame) {
                mem.release(frame);
                return Err(e);
            }
            self.set_pte(i, (p & !(ADDR | SWAPPED)) | VALID | frame);
            return Ok(true);
        }
        if !self.is_library(va) || self.pte(i) != 0 {
            return Err(EFAULT);
        }
        if let Some(p) = shared {
            self.prepare(mem, i)?;
            *mem.count(p & ADDR) += 1;
            self.set_pte(i, p);
        } else {
            let mut buf = [0; PAGE];
            fs.read(n, 1024 + va - LIBRARY_BASE, &mut buf)?;
            self.prepare(mem, i)?;
            self.set_pte(i, mem.alloc()? | VALID | USER | COW);
            self.initialize(va, &buf)?;
        }
        Ok(shared.is_none())
    }
    fn demand(&self, va: usize, pte: usize) -> Result<()> {
        // All software user copies, including ptrace and process_vm_*,
        // require a kernel mapping. Secret frames have none.
        if secret::marked(pte) {
            return Err(EFAULT);
        }
        if pte & ZERO != 0 && (STACK..self.stack_floor).contains(&va) {
            return Err(EFAULT);
        }
        if mapping::pending(pte) || pte & SWAPPED != 0 || self.is_library(va) && pte == 0 {
            self.missing.set(Some(va));
            return Err(EFAULT);
        }
        Ok(())
    }
    fn zero(&self, va: usize) -> bool {
        (self.heap..self.brk).contains(&va)
    }
    pub fn fault(&mut self, mem: &mut Memory, linear: usize, err: usize) -> Result<()> {
        let va = linear;
        let i = self.index(va)?;
        let p = self.pte(i);
        self.demand(va, p)?;
        if p & ZERO != 0 {
            if p & USER == 0 || err & 2 != 0 && p & WRITE == 0 || err & 16 != 0 && p & NX != 0 {
                return Err(EFAULT);
            }
            return self.populate_zero(mem, i);
        }
        if err & 1 == 0 && self.zero(va) {
            return self.map(mem, va, Access::Data);
        }
        if err & 7 == 7 {
            return self.cow(mem, va);
        }
        Err(EFAULT)
    }
    fn populate_zero(&self, mem: &mut Memory, i: usize) -> Result<()> {
        let p = self.pte(i);
        if p & ZERO != 0 {
            self.demand(i * PAGE, p)?;
            self.set_pte(i, (p & !ZERO) | VALID | mem.alloc()?);
        }
        Ok(())
    }
    pub fn cow(&mut self, mem: &mut Memory, va: usize) -> Result<()> {
        let i = self.index(va)?;
        let pte = self.pte(i);
        if pte & COW == 0 {
            return Err(EFAULT);
        }
        let mut phys = pte & ADDR;
        if *mem.count(phys) > 1 {
            let new = mem.alloc()?;
            // SAFETY: two distinct, live, page-aligned physical frames.
            unsafe {
                ptr::copy_nonoverlapping(phys as *const u8, new as *mut u8, PAGE);
            }
            mem.release(phys);
            mem.copies += 1;
            phys = new;
        } else {
            // With no other alias a private writer can reuse this frame.
            // Remove it from the inode cache before allowing modifications.
            mem.cache.forget(phys);
        }
        self.set_pte(i, phys | (pte & !(COW | ADDR)) | WRITE | PRIVATE);
        Ok(())
    }
    // Shared futex identity is the backing page and word offset. A
    // generation distinguishes a newly allocated frame at a recycled
    // physical address. Private keys use this address space, even on COW.
    pub fn futex_key(&self, mem: &Memory, addr: usize, private: bool) -> Result<(usize, usize)> {
        if !addr.is_multiple_of(4) {
            return Err(EINVAL);
        }
        let p = self.pte(self.index(addr)?);
        if p == 0 && self.zero(addr) {
            return Ok((self.root, addr));
        }
        if mapping::pending(p) {
            self.demand(addr, p)?;
        }
        if secret::marked(p) || p & USER == 0 || p & (VALID | SWAPPED | ZERO) == 0 {
            return Err(EFAULT);
        }
        if !private && p & mapping::SHARED != 0 {
            let frame = p & ADDR;
            let generation = mem.generation[(frame - FIRST) / PAGE] as usize;
            Ok(((generation << 1) | 1, frame + addr % PAGE))
        } else {
            Ok((self.root, addr))
        }
    }
    fn translate(&self, va: usize) -> Result<usize> {
        let page = self.index(va)?;
        let pte = self.pte(page);
        self.demand(va, pte)?;
        if pte & USER == 0 || pte & VALID == 0 {
            return Err(EFAULT);
        }
        // Kernel copyin/copyout uses the identity map, so the hardware
        // does not update the corresponding user PTE for those accesses.
        if pte & ACCESSED == 0 {
            self.set_pte(page, pte | ACCESSED);
        }
        Ok((pte & ADDR) + va % PAGE)
    }
    pub fn check_write(&mut self, mem: &mut Memory, va: usize, len: usize) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let end = va.checked_add(len).ok_or(EFAULT)?;
        if !user_range(va, end) && !(self.is_library(va) && self.is_library(end - 1)) {
            return Err(EFAULT);
        }
        let last = self.index(end - 1)?;
        for i in self.index(va)?..=last {
            let addr = i * PAGE;
            self.copy_access(self.pte(i), true)?;
            self.demand(addr, self.pte(i))?;
            if self.pte(i) == 0 && self.zero(addr) {
                self.map(mem, addr, Access::Data)?;
            }
            if self.pte(i) & ZERO != 0 {
                if self.pte(i) & (USER | WRITE) != USER | WRITE {
                    return Err(EFAULT);
                }
                self.populate_zero(mem, i)?;
            }
            if self.pte(i) & WRITE == 0 {
                self.cow(mem, addr)?;
            }
        }
        Ok(())
    }
    pub fn read(&self, mut va: usize, mut out: &mut [u8]) -> Result<()> {
        while !out.is_empty() {
            let n = out.len().min(PAGE - va % PAGE);
            let pte = self.pte(self.index(va)?);
            self.copy_access(pte, false)?;
            if self.zero(va) && pte == 0 || pte & (USER | ZERO) == USER | ZERO {
                self.demand(va, pte)?;
                out[..n].fill(0);
                out = &mut out[n..];
                va += n;
                continue;
            }
            let p = self.translate(va)?;
            // SAFETY: translate proves that this chunk lies in a live user
            // page. The destination is a separate kernel buffer.
            unsafe {
                ptr::copy_nonoverlapping(p as *const u8, out.as_mut_ptr(), n);
            }
            va += n;
            out = &mut out[n..];
        }
        Ok(())
    }
    pub fn cstr<'a>(&self, va: usize, buf: &'a mut [u8]) -> Result<&'a str> {
        for i in 0..buf.len() {
            self.read(va + i, &mut buf[i..i + 1])?;
            if buf[i] == 0 {
                return core::str::from_utf8(&buf[..i]).map_err(|_| EINVAL);
            }
        }
        Err(ENAMETOOLONG)
    }
    pub fn write(&mut self, mem: &mut Memory, va: usize, src: &[u8]) -> Result<()> {
        self.check_write(mem, va, src.len())?;
        self.initialize(va, src)
    }
    // Also permits loading the read-only segments of a fresh ELF image.
    pub(super) fn initialize(&mut self, mut va: usize, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let n = data.len().min(PAGE - va % PAGE);
            let p = self.translate(va)?;
            // SAFETY: destination belongs to an inactive task and has been
            // mapped exclusively by the loader or resolved through check_write.
            unsafe {
                ptr::copy_nonoverlapping(data.as_ptr(), p as *mut u8, n);
            }
            va += n;
            data = &data[n..];
        }
        Ok(())
    }
}
