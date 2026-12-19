//! Per-process sparse page tables for native ELF64.
//! The first GiB is an identity-mapped, supervisor-only window. Kernel
//! copies go through this window, never through untrusted virtual pointers.
mod mapping;
use core::ptr;
use shared::abi::*;

const FIRST: usize = crate::handoff::STACK_TOP;
const COUNT: usize = (crate::handoff::LIMIT - FIRST) / PAGE;
const SWAPPED: usize = 1 << 11;
const VALID: usize = 1;
const WRITE: usize = 2;
const USER: usize = 4;
const COW: usize = 1 << 9;
// Never share a library page after it was privately modified.
const PRIVATE: usize = 1 << 10;
const NX: usize = 1 << 63;
const ADDR: usize = 0x000f_ffff_ffff_f000;
pub const STACK: usize = USER_END - 48 * PAGE;
pub const LIBRARY_END: usize = 64 << 20;

#[derive(Clone, Copy)]
pub enum Access {
    Read,
    Data,
    Code,
}

pub struct Memory {
    cache: mapping::Cache,
    refs: [u16; COUNT],
    pub copies: usize,
    pub swap: crate::swap::Swap,
    free: usize,
    next: usize,
}
impl Memory {
    pub const fn new() -> Self {
        Self {
            cache: mapping::Cache::new(),
            refs: [0; COUNT],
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
        self.free -= 1;
        let p = FIRST + i * PAGE;
        // SAFETY: physical frames start above the kernel BSS and extend to
        // the end of the reserved arena. This frame has no other owners.
        unsafe {
            ptr::write_bytes(p as *mut u8, 0, PAGE);
        }
        Ok(p)
    }
    fn count(&mut self, p: usize) -> &mut u16 {
        &mut self.refs[(p - FIRST) / PAGE]
    }
    fn release(&mut self, p: usize) {
        *self.count(p) -= 1;
        if *self.count(p) == 0 {
            self.free += 1;
        }
    }
    fn unmap(&mut self, pte: usize) {
        if pte & SWAPPED != 0 {
            self.swap.release((pte & ADDR) / PAGE);
        } else if pte & VALID != 0 {
            self.release(pte & ADDR);
        }
    }
}

/// Exclusive ownership of the tables moves on exec and is released on exit.
#[derive(Default)]
pub struct Space {
    tables: [usize; 4],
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
    // SAFETY: the kernel runs on its own CR3, this table is not active.
    unsafe {
        (table as *mut usize).add(i).write_volatile(value);
    }
}
impl Space {
    fn index(&self, va: usize) -> Result<usize> {
        let offset = va.checked_sub(USER_BASE).ok_or(EFAULT)?;
        if self.is_library(va) {
            return Ok(offset / PAGE);
        }
        if offset >= USER_END - USER_BASE {
            return Err(EFAULT);
        }
        Ok(offset / PAGE)
    }
    fn pte(&self, i: usize) -> usize {
        let pt = entry(self.tables[2], i / 512) & ADDR;
        if pt == 0 { 0 } else { entry(pt, i % 512) }
    }
    fn set_pte(&self, i: usize, x: usize) {
        set(entry(self.tables[2], i / 512) & ADDR, i % 512, x);
    }
    fn prepare(&self, mem: &mut Memory, i: usize) -> Result<()> {
        if entry(self.tables[2], i / 512) == 0 {
            set(self.tables[2], i / 512, mem.alloc()? | VALID | WRITE | USER);
        }
        Ok(())
    }

    pub fn new(mem: &mut Memory) -> Result<Self> {
        let mut tables = [0usize; 4];
        for i in 0..4 {
            match mem.alloc() {
                Ok(p) => tables[i] = p,
                Err(e) => {
                    for &p in &tables[..i] {
                        mem.release(p);
                    }
                    return Err(e);
                }
            }
        }
        let [root, pdpt, pd, pt] = tables;
        let access = VALID | WRITE | USER;
        set(root, 0, pdpt | access);
        set(pdpt, 0, crate::handoff::LOW | VALID | WRITE);
        set(pdpt, 1, pd | access);
        set(pd, 0, pt | access);
        Ok(Self {
            tables,
            heap: USER_BASE,
            brk: USER_BASE,
            ..Self::default()
        })
    }
    pub fn pages(&self, mem: &Memory) -> [usize; 3] {
        let mut counters = [0; 3];
        if self.root() == 0 {
            return counters;
        }
        for j in 0..32 {
            if entry(self.tables[2], j) == 0 {
                continue;
            }
            for i in j * 512..(j + 1) * 512 {
                let p = self.pte(i);
                if p & VALID != 0 {
                    counters[0] += 1;
                    if mem.references(p & ADDR) > 1 {
                        counters[2] += 1;
                    }
                } else if p & SWAPPED != 0 {
                    counters[1] += 1;
                }
            }
        }
        counters
    }
    pub fn root(&self) -> usize {
        self.tables[0]
    }
    pub fn share(&self, mem: &mut Memory) -> Self {
        *mem.count(self.root()) += 1;
        Self {
            tables: self.tables,
            heap: self.heap,
            brk: self.brk,
            library: self.library,
            ..Self::default()
        }
    }
    pub fn fork(&mut self, mem: &mut Memory) -> Result<Self> {
        let mut child = Self::new(mem)?;
        child.heap = self.heap;
        child.brk = self.brk;
        child.library = self.library;
        for j in 0..32 {
            if entry(self.tables[2], j) == 0 {
                continue;
            }
            if let Err(e) = child.prepare(mem, j * 512) {
                child.destroy(mem);
                return Err(e);
            }
            for i in j * 512..(j + 1) * 512 {
                let mut pte = self.pte(i);
                if pte & ADDR == 0 {
                    continue;
                }
                if pte & WRITE != 0 && pte & mapping::SHARED == 0 {
                    pte = (pte & !WRITE) | COW;
                    self.set_pte(i, pte);
                }
                if pte & SWAPPED != 0 {
                    mem.swap.retain((pte & ADDR) / PAGE);
                } else {
                    *mem.count(pte & ADDR) += 1;
                }
                child.set_pte(i, pte);
            }
        }
        Ok(child)
    }
    pub fn destroy(self, mem: &mut Memory) {
        if self.root() == 0 {
            return;
        }
        if *mem.count(self.root()) > 1 {
            mem.release(self.root());
            return;
        }
        for j in 0..32 {
            let pt = entry(self.tables[2], j) & ADDR;
            if pt == 0 {
                continue;
            }
            for i in 0..512 {
                mem.unmap(entry(pt, i));
            }
            mem.release(pt);
        }
        for &p in &self.tables[..3] {
            mem.release(p);
        }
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
        self.set_pte(i, mem.alloc()? | flags);
        Ok(())
    }
    pub fn resize(&mut self, mem: &mut Memory, end: usize) -> Result<usize> {
        if end == 0 {
            return Ok(self.brk);
        }
        let guard = STACK - PAGE;
        if !(self.heap..=guard).contains(&end) {
            return Err(ENOMEM);
        }
        for va in (self.brk.next_multiple_of(PAGE)..end.next_multiple_of(PAGE)).step_by(PAGE) {
            if self.pte(self.index(va)?) & mapping::MAPPED != 0 {
                return Err(ENOMEM);
            }
        }
        for va in (end.next_multiple_of(PAGE)..self.brk.next_multiple_of(PAGE)).step_by(PAGE) {
            let i = self.index(va)?;
            let p = self.pte(i);
            if p != 0 {
                mem.unmap(p);
                self.set_pte(i, 0);
            }
        }
        self.brk = end;
        Ok(end)
    }
    pub fn is_library(&self, va: usize) -> bool {
        self.library != 0 && (USER_BASE + LIBRARY_OFFSET..USER_BASE + LIBRARY_END).contains(&va)
    }
    pub fn replace_library(&mut self, mem: &mut Memory, n: u16) -> u16 {
        for j in LIBRARY_OFFSET / (PAGE * 512)..32 {
            let pt = entry(self.tables[2], j) & ADDR;
            if pt == 0 {
                continue;
            }
            for k in 0..512 {
                mem.unmap(entry(pt, k));
            }
            mem.release(pt);
            set(self.tables[2], j, 0);
        }
        core::mem::replace(&mut self.library, n)
    }
    pub fn unswap(&mut self, mem: &mut Memory, fs: &crate::vfs::Vfs<'_>) -> Result<()> {
        if self.root() == 0 {
            return Ok(());
        }
        for j in 0..32 {
            if entry(self.tables[2], j) == 0 {
                continue;
            }
            for i in j * 512..(j + 1) * 512 {
                if self.pte(i) & SWAPPED != 0 {
                    self.page_in(mem, USER_BASE + i * PAGE, fs, 0, None)?;
                }
            }
        }
        Ok(())
    }
    pub fn evict(&mut self, mem: &mut Memory) -> Result<bool> {
        if !mem.swap.active {
            return Ok(false);
        }
        if self.root() == 0 {
            return Ok(false);
        }
        let pages = (USER_END - USER_BASE) / PAGE;
        // Keep stack pages resident for signal delivery. Scan data and heap
        // pages with a rotating cursor so a recent fault can make progress.
        for _ in 0..pages {
            let i = self.scan;
            self.scan = (i + 1) % pages;
            if i * PAGE + USER_BASE >= self.brk {
                continue;
            }
            let p = self.pte(i);
            if p & mapping::MAPPED != 0
                || p & VALID == 0
                || p & (WRITE | COW) == 0
                || *mem.count(p & ADDR) != 1
            {
                continue;
            }
            let slot = mem.swap.save(p & ADDR)?;
            self.set_pte(i, (p & !(VALID | ADDR)) | SWAPPED | (slot * PAGE));
            mem.release(p & ADDR);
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
    pub fn page_in(
        &mut self,
        mem: &mut Memory,
        va: usize,
        fs: &crate::vfs::Vfs<'_>,
        n: u16,
        shared: Option<usize>,
    ) -> Result<()> {
        let va = va / PAGE * PAGE;
        let i = self.index(va)?;
        let p = self.pte(i);
        if p & SWAPPED != 0 {
            let frame = mem.alloc()?;
            if let Err(e) = mem.swap.load((p & ADDR) / PAGE, frame) {
                mem.release(frame);
                return Err(e);
            }
            self.set_pte(i, (p & !(ADDR | SWAPPED)) | VALID | frame);
            return Ok(());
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
            fs.read(n, 1024 + va - USER_BASE - LIBRARY_OFFSET, &mut buf)?;
            self.prepare(mem, i)?;
            self.set_pte(i, mem.alloc()? | VALID | USER | COW);
            self.initialize(va, &buf)?;
        }
        Ok(())
    }
    fn demand(&self, va: usize, pte: usize) -> Result<()> {
        if pte & SWAPPED != 0 || self.is_library(va) && pte == 0 {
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
        if err & 1 == 0 && self.zero(va) {
            return self.map(mem, va, Access::Data);
        }
        if err & 7 == 7 {
            return self.cow(mem, va);
        }
        Err(EFAULT)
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
        }
        self.set_pte(i, phys | (pte & !(COW | ADDR)) | WRITE | PRIVATE);
        Ok(())
    }
    fn translate(&self, va: usize) -> Result<usize> {
        let pte = self.pte(self.index(va)?);
        self.demand(va, pte)?;
        if pte & USER == 0 || pte & VALID == 0 {
            return Err(EFAULT);
        }
        Ok((pte & ADDR) + va % PAGE)
    }
    pub fn check_write(&mut self, mem: &mut Memory, va: usize, len: usize) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let last = self.index(va.checked_add(len - 1).ok_or(EFAULT)?)?;
        for i in self.index(va)?..=last {
            let addr = USER_BASE + i * PAGE;
            self.demand(addr, self.pte(i))?;
            if self.pte(i) == 0 && self.zero(addr) {
                self.map(mem, addr, Access::Data)?;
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
            if self.zero(va) && self.pte(self.index(va)?) == 0 {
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
