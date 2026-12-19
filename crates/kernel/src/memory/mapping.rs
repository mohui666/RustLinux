//! Explicit mappings occupy holes between brk and the reserved stack.
//! Bits 52..55 are ignored by the x86-64 MMU. COW remains separate from
//! write permission, so mprotect cannot make a private fork page shared.
use super::*;
use crate::{
    process::Kernel,
    vfs::{Name, Vfs},
};
use shared::fs::FILE;

pub(super) const MAPPED: usize = 1 << 52;
pub(super) const SHARED: usize = 1 << 53;
const READ_ONLY: usize = 1 << 54;
const SEGMENT: usize = 1 << 55;
const FIXED: usize = 16;
const ANON: usize = 32;
const STACK_HINT: usize = 0x20000;
const NORESERVE: usize = 0x4000;
const POPULATE: usize = 0x8000;
const CACHE: usize = 64;

#[derive(Clone, Copy)]
struct Backing {
    node: u16,
    name: Name,
    offset: usize,
    frame: usize,
    writable: bool,
}
impl Backing {
    const EMPTY: Self = Self {
        node: 0,
        name: Name::EMPTY,
        offset: 0,
        frame: 0,
        writable: false,
    };
    fn read(self, fs: &Vfs<'_>) -> Result<()> {
        // SAFETY: the retained frame lies in physical memory owned by the
        // cache. Only kernel code runs while it is updated from the disk.
        let page = unsafe { &mut *(self.frame as *mut [u8; PAGE]) };
        let n = fs.read(self.node, self.offset, page)?;
        page[n..].fill(0);
        Ok(())
    }
    fn write(self, fs: &mut Vfs<'_>, now: u32) -> Result<()> {
        if !self.writable {
            return Ok(());
        }
        let mut data = [0u8; PAGE];
        let n = fs.read(self.node, self.offset, &mut data)?;
        // SAFETY: all cached frames own a reference and the guest is stopped.
        let page = unsafe { &*(self.frame as *const [u8; PAGE]) };
        if page[..n] != data[..n] {
            if fs.write(self.node, self.offset, &page[..n])? != n {
                return Err(ENOSPC);
            }
            let mut m = fs.meta(self.node)?;
            m.time = now;
            m.changed = now;
            fs.update(self.node, m)?;
        }
        Ok(())
    }
}
pub(super) struct Cache([Backing; CACHE]);
impl Cache {
    pub(super) const fn new() -> Self {
        Self([Backing::EMPTY; CACHE])
    }
}
impl Memory {
    pub fn mapping_names(&mut self) -> impl Iterator<Item = &mut Name> {
        self.cache
            .0
            .iter_mut()
            .filter(|b| b.node != 0)
            .map(|b| &mut b.name)
    }
    pub(super) fn mapped_file(&self, frame: usize) -> Option<(u16, usize, &Name)> {
        self.cache
            .0
            .iter()
            .find(|b| b.node != 0 && b.frame == frame)
            .map(|b| (b.node, b.offset, &b.name))
    }
    pub fn mapped(&self, node: u16) -> bool {
        node != 0 && self.cache.0.iter().any(|b| b.node == node)
    }
    pub fn mapped_volume(&self, v: usize) -> bool {
        self.cache
            .0
            .iter()
            .any(|b| b.node != 0 && (b.node >> 13) as usize == v)
    }
    pub fn refresh(&self, fs: &Vfs<'_>, node: u16) -> Result<()> {
        for b in self.cache.0.iter().filter(|b| b.node == node) {
            b.read(fs)?;
        }
        Ok(())
    }
    pub fn flush_pages(&self, fs: &mut Vfs<'_>, node: Option<u16>, now: u32) -> Result<()> {
        for b in self
            .cache
            .0
            .iter()
            .filter(|b| b.node != 0 && node.is_none_or(|n| b.node == n))
        {
            b.write(fs, now)?;
        }
        Ok(())
    }
    fn file_page(
        &mut self,
        fs: &Vfs<'_>,
        node: u16,
        name: &Name,
        offset: usize,
        shared: bool,
        writable: bool,
    ) -> Result<usize> {
        if shared
            && let Some(back) = self
                .cache
                .0
                .iter_mut()
                .find(|b| b.node == node && b.offset == offset)
        {
            // A shared frame can be reached through several hard links.
            // Suppress ambiguous paths while retaining inode and offset.
            if back.name != *name {
                back.name = Name::EMPTY;
            }
            back.writable |= writable;
            let frame = back.frame;
            *self.count(frame) += 1;
            return Ok(frame);
        }
        let frame = self.alloc()?;
        let back = Backing {
            node,
            name: *name,
            offset,
            frame,
            writable,
        };
        if let Err(e) = back.read(fs) {
            self.release(frame);
            return Err(e);
        }
        if shared {
            let Some(slot) = self.cache.0.iter_mut().find(|b| b.node == 0) else {
                self.release(frame);
                return Err(ENOMEM);
            };
            *slot = back;
            *self.count(frame) += 1;
        }
        Ok(frame)
    }
    pub fn references(&self, p: usize) -> usize {
        self.refs[(p - FIRST) / PAGE] as usize
    }
    pub fn create_segment(&mut self, frames: &mut [usize]) -> Result<()> {
        for i in 0..frames.len() {
            match self.alloc() {
                Ok(p) => frames[i] = p,
                Err(e) => {
                    self.release_segment(&frames[..i]);
                    return Err(e);
                }
            }
        }
        Ok(())
    }
    pub fn release_segment(&mut self, frames: &[usize]) {
        for &p in frames {
            self.release(p);
        }
    }
}
impl Space {
    fn bounds(&self, addr: usize, len: usize) -> Result<core::ops::Range<usize>> {
        if !addr.is_multiple_of(PAGE) || len == 0 {
            return Err(EINVAL);
        }
        let end = addr.checked_add(len).ok_or(EINVAL)?;
        if !user_range(addr, end) {
            return Err(EINVAL);
        }
        let last = end - 1;
        let start = self.index(addr).map_err(|_| EINVAL)?;
        let end = self.index(last).map_err(|_| EINVAL)? + 1;
        Ok(start..end)
    }
    fn gap(&self, hint: usize, len: usize, fixed: bool) -> Result<usize> {
        let low = self.brk.next_multiple_of(PAGE);
        let high = STACK - PAGE;
        if len == 0 || len > COUNT * PAGE || len > high.saturating_sub(low) {
            return Err(ENOMEM);
        }
        let count = len.div_ceil(PAGE);
        if hint <= high - count * PAGE
            && user_range(hint, hint + count * PAGE)
            && (hint >= low || hint + count * PAGE <= self.heap)
            && hint.is_multiple_of(PAGE)
            && self.bounds(hint, len)?.all(|i| self.pte(i) == 0)
        {
            return Ok(hint);
        }
        if fixed {
            return Err(EINVAL);
        }
        let mut n = 0;
        for va in (low..high).step_by(PAGE).rev() {
            if self.index(va).is_ok_and(|i| self.pte(i) == 0) {
                n += 1;
                if n == count {
                    return Ok(va);
                }
            } else {
                n = 0;
            }
        }
        Err(ENOMEM)
    }
    fn reserve(&self, mem: &mut Memory, addr: usize, len: usize) -> Result<()> {
        let range = self.bounds(addr, len)?;
        for first in (range.start & !511..range.end).step_by(512) {
            if let Err(e) = self.prepare(mem, first) {
                for prev in (range.start & !511..=first).step_by(512) {
                    self.prune(mem, prev);
                }
                return Err(e);
            }
        }
        Ok(())
    }
    pub fn attach(
        &mut self,
        mem: &mut Memory,
        hint: usize,
        frames: &[usize],
        readonly: bool,
    ) -> Result<usize> {
        let len = frames.len() * PAGE;
        let addr = self.gap(hint, len, hint != 0)?;
        self.reserve(mem, addr, len)?;
        for (i, &frame) in self.bounds(addr, len)?.zip(frames) {
            *mem.count(frame) += 1;
            let rights = if readonly { READ_ONLY } else { WRITE };
            self.set_pte(
                i,
                frame | VALID | USER | NX | MAPPED | SHARED | SEGMENT | rights,
            );
        }
        Ok(addr)
    }
    pub fn segment_at(&self, addr: usize) -> Result<usize> {
        let p = self.pte(self.index(addr)?);
        if p & SEGMENT == 0 || !addr.is_multiple_of(PAGE) {
            return Err(EINVAL);
        }
        Ok(p & ADDR)
    }
    pub fn detach(&mut self, mem: &mut Memory, addr: usize, frames: &[usize]) -> Result<()> {
        let range = self.bounds(addr, frames.len() * PAGE)?;
        if !range
            .clone()
            .zip(frames)
            .all(|(i, &p)| self.pte(i) & (ADDR | SEGMENT) == p | SEGMENT)
        {
            return Err(EINVAL);
        }
        self.remove_pages(mem, range);
        Ok(())
    }
    fn remove_pages(&self, mem: &mut Memory, range: core::ops::Range<usize>) {
        let start = range.start;
        let end = range.end;
        for i in range {
            let p = self.pte(i);
            if p != 0 {
                mem.unmap(p);
                self.set_pte(i, 0);
            }
        }
        for first in (start & !511..end).step_by(512) {
            self.prune(mem, first);
        }
    }
    fn permissions(&self, mem: &Memory, p: usize, prot: usize) -> usize {
        let mut result = p & !(USER | WRITE | COW | NX);
        if prot != 0 {
            result |= USER;
        }
        if prot & 4 == 0 {
            result |= NX;
        }
        if prot & 2 != 0 {
            if p & SHARED == 0 && mem.references(p & ADDR) > 1 {
                result |= COW;
            } else {
                result |= WRITE;
            }
        }
        result
    }
    fn protect(&self, mem: &Memory, start: usize, size: usize, prot: usize) -> Result<()> {
        if prot & !7 != 0 {
            return Err(EINVAL);
        }
        let range = self.bounds(start, size)?;
        for i in range.clone() {
            let p = self.pte(i);
            if p & VALID == 0 {
                return Err(ENOMEM);
            }
            if p & READ_ONLY != 0 && prot & 2 != 0 {
                return Err(EACCES);
            }
        }
        for i in range {
            self.set_pte(i, self.permissions(mem, self.pte(i), prot));
        }
        Ok(())
    }
}
impl Kernel<'_> {
    pub fn flush_maps(&mut self) -> Result<()> {
        let now = self.now() as u32;
        self.mem.flush_pages(&mut self.fs, None, now)
    }
    pub fn reap_mappings(&mut self) -> Result<()> {
        for i in 0..CACHE {
            let b = self.mem.cache.0[i];
            if b.frame != 0 && self.mem.references(b.frame) == 1 {
                self.mem.cache.0[i] = Backing::EMPTY;
                self.mem.release(b.frame);
                if self.unused(b.node) {
                    self.fs.reclaim(b.node)?;
                }
            }
        }
        Ok(())
    }
    pub fn mapping(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        let [a, b, c, ..] = args;
        let i = self.current;
        if op == MPROTECT {
            self.tasks[i].space.protect(&self.mem, a, b, c)?;
            return Ok(0);
        }
        if op == MUNMAP {
            let space = &self.tasks[i].space;
            let range = space.bounds(a, b)?;
            if range.len() > COUNT {
                return Err(ENOMEM);
            }
            if range.clone().any(|j| {
                let p = space.pte(j);
                p != 0 && p & (MAPPED | SEGMENT) != MAPPED
            }) {
                return Err(EINVAL);
            }
            self.flush_maps()?;
            self.tasks[i].space.remove_pages(&mut self.mem, range);
            self.reap_mappings()?;
            return Ok(0);
        }
        let space = &self.tasks[i].space;
        let [hint, len, prot, flags, fd, offset] = args;
        if !matches!(flags & 15, 1 | 2)
            || flags & !(63 | STACK_HINT | NORESERVE | POPULATE) != 0
            || prot & !7 != 0
            || !offset.is_multiple_of(PAGE)
            || len == 0
            || offset.checked_add(len).is_none()
        {
            return Err(EINVAL);
        }
        let shared = flags & 15 == 1;
        let addr = space.gap(hint, len, flags & FIXED != 0)?;
        let (node, writable) = if flags & ANON != 0 {
            (0, true)
        } else {
            let (n, mode) = self.disk_fd(fd)?;
            if mode & O_PATH != 0 {
                return Err(EBADF);
            }
            if crate::procfs::virtual_node(n) || self.fs.meta(n)?.mode & 0xf000 != FILE {
                return Err(ENODEV);
            }
            if mode & 3 == WRONLY || shared && prot & 2 != 0 && mode & 3 != RDWR {
                return Err(EACCES);
            }
            self.flush_maps()?;
            (n, mode & 3 == RDWR)
        };
        let space = &self.tasks[i].space;
        let name = if node == 0 {
            Name::EMPTY
        } else {
            self.files.names[self.files.views[self.tasks[i].files_id].fds[fd].ok_or(EBADF)?]
        };
        space.reserve(&mut self.mem, addr, len)?;
        let range = space.bounds(addr, len)?;
        for (j, idx) in range.clone().enumerate() {
            let result = if node == 0 {
                self.mem.alloc()
            } else {
                self.mem
                    .file_page(&self.fs, node, &name, offset + j * PAGE, shared, writable)
            };
            let frame = match result {
                Ok(frame) => frame,
                Err(e) => {
                    space.remove_pages(&mut self.mem, range.start..idx);
                    self.reap_mappings()?;
                    return Err(e);
                }
            };
            let mut p = frame | VALID | MAPPED;
            if shared {
                p |= SHARED;
                if !writable {
                    p |= READ_ONLY;
                }
            }
            space.set_pte(idx, space.permissions(&self.mem, p, prot));
        }
        Ok(addr)
    }
}
