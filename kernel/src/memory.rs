//! Each process owns four page-table pages and up to 512 user pages.
//! The first GiB is an identity-mapped, supervisor-only window. Kernel
//! copies go through this window, never through untrusted virtual pointers.
use core::ptr;
use shared::abi::*;

const FIRST: usize = 6 << 20;
const COUNT: usize = ((64 << 20) - FIRST) / PAGE;
const VALID: usize = 1;
const WRITE: usize = 2;
const USER: usize = 4;
const COW: usize = 1 << 9;
const NX: usize = 1 << 63;
const ADDR: usize = 0x000f_ffff_ffff_f000;
pub const STACK: usize = USER_END - 16 * PAGE;
const GUARD: usize = STACK - PAGE;
#[derive(Clone, Copy)]
pub enum Access {
    Read,
    Data,
    Code,
}

pub struct Memory {
    refs: [u16; COUNT],
    pub copies: usize,
}
impl Memory {
    pub const fn new() -> Self {
        Self {
            refs: [0; COUNT],
            copies: 0,
        }
    }
    pub fn free_pages(&self) -> usize {
        self.refs.iter().filter(|&&r| r == 0).count()
    }
    fn alloc(&mut self) -> Result<usize> {
        let i = self.refs.iter().position(|&r| r == 0).ok_or(ENOMEM)?;
        self.refs[i] = 1;
        let p = FIRST + i * PAGE;
        // SAFETY: physical frames start above the kernel BSS and extend to
        // the end of guest RAM. This frame has no other owners.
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
    }
}

/// Exclusive ownership of the tables moves on exec and is released on exit.
#[derive(Default)]
pub struct Space {
    tables: [usize; 4],
    pub heap: usize,
    pub brk: usize,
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
fn index(va: usize) -> Result<usize> {
    if !(USER_BASE..USER_END).contains(&va) {
        return Err(EFAULT);
    }
    Ok((va - USER_BASE) / PAGE)
}
impl Space {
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
        set(pdpt, 0, 0x3000 | VALID | WRITE);
        set(pdpt, 1, pd | access);
        set(pd, 0, pt | access);
        Ok(Self {
            tables,
            heap: USER_BASE,
            brk: USER_BASE,
        })
    }
    pub fn root(&self) -> usize {
        self.tables[0]
    }
    fn pt(&self) -> usize {
        self.tables[3]
    }

    pub fn fork(&mut self, mem: &mut Memory) -> Result<Self> {
        let mut child = Self::new(mem)?;
        child.heap = self.heap;
        child.brk = self.brk;
        for i in 0..512 {
            let mut pte = entry(self.pt(), i);
            if pte & VALID == 0 {
                continue;
            }
            if pte & WRITE != 0 {
                pte = (pte & !WRITE) | COW;
                set(self.pt(), i, pte);
            }
            *mem.count(pte & ADDR) += 1;
            set(child.pt(), i, pte);
        }
        Ok(child)
    }
    pub fn destroy(self, mem: &mut Memory) {
        if self.root() == 0 {
            return;
        }
        for i in 0..512 {
            let pte = entry(self.pt(), i);
            if pte & VALID != 0 {
                mem.release(pte & ADDR);
            }
        }
        for p in self.tables {
            mem.release(p);
        }
    }
    pub fn map(&mut self, mem: &mut Memory, va: usize, access: Access) -> Result<()> {
        let i = index(va)?;
        if entry(self.pt(), i) != 0 {
            return Err(ENOEXEC);
        }
        let flags = VALID
            | USER
            | match access {
                Access::Read => NX,
                Access::Data => NX | WRITE,
                Access::Code => 0,
            };
        set(self.pt(), i, mem.alloc()? | flags);
        Ok(())
    }
    pub fn resize(&mut self, mem: &mut Memory, end: usize) -> Result<usize> {
        if end == 0 {
            return Ok(self.brk);
        }
        if !(self.heap..=GUARD).contains(&end) {
            return Err(ENOMEM);
        }
        let start = self.brk.next_multiple_of(PAGE);
        let last = end.next_multiple_of(PAGE);
        if last.saturating_sub(start) / PAGE > mem.free_pages() {
            return Err(ENOMEM);
        }
        for va in (start..last).step_by(PAGE) {
            self.map(mem, va, Access::Data)?;
        }
        for va in (last..start).step_by(PAGE) {
            let i = index(va)?;
            mem.release(entry(self.pt(), i) & ADDR);
            set(self.pt(), i, 0);
        }
        self.brk = end;
        Ok(end)
    }
    pub fn cow(&mut self, mem: &mut Memory, va: usize) -> Result<()> {
        let i = index(va)?;
        let pte = entry(self.pt(), i);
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
        set(self.pt(), i, phys | (pte & !(COW | ADDR)) | WRITE);
        Ok(())
    }
    fn translate(&self, va: usize) -> Result<usize> {
        let pte = entry(self.pt(), index(va)?);
        if pte & (USER | VALID) != USER | VALID {
            return Err(EFAULT);
        }
        Ok((pte & ADDR) + va % PAGE)
    }
    pub fn check_write(&mut self, mem: &mut Memory, va: usize, len: usize) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let last = index(va.checked_add(len - 1).ok_or(EFAULT)?)?;
        for i in index(va)?..=last {
            if entry(self.pt(), i) & WRITE == 0 {
                self.cow(mem, USER_BASE + i * PAGE)?;
            }
        }
        Ok(())
    }
    pub fn read(&self, mut va: usize, mut out: &mut [u8]) -> Result<()> {
        while !out.is_empty() {
            let n = out.len().min(PAGE - va % PAGE);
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
