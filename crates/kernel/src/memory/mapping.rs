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
const NOREPLACE: usize = 0x100000;
const MAP_LOCKED: usize = 0x2000;
const IGNORED: usize = 0x800 | 0x1000 | 0x10000;
const MAX_SPAN: usize = 1 << 32;
mod control;
mod numa;
mod remap;
mod uffd;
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
            .chain(self.origins.names())
    }
    pub(super) fn mapped_file(&self, frame: usize) -> Option<(u16, usize, &Name)> {
        self.cache
            .0
            .iter()
            .find(|b| b.node != 0 && b.frame == frame)
            .map(|b| (b.node, b.offset, &b.name))
            .or_else(|| self.origins.file(frame))
    }
    pub fn mapped(&self, node: u16) -> bool {
        node != 0 && (self.cache.0.iter().any(|b| b.node == node) || self.origins.retained(node))
    }
    pub fn mapped_volume(&self, v: usize) -> bool {
        self.cache
            .0
            .iter()
            .any(|b| b.node != 0 && (b.node >> 13) as usize == v)
            || self.origins.busy(v)
    }
    pub fn refresh(&self, fs: &Vfs<'_>, node: u16) -> Result<()> {
        for b in self.cache.0.iter().filter(|b| b.node == node) {
            b.read(fs)?;
        }
        Ok(())
    }
    pub fn flush_volume(&self, fs: &mut Vfs<'_>, node: u16, now: u32) -> Result<()> {
        for page in self
            .cache
            .0
            .iter()
            .filter(|p| p.node != 0 && p.node >> 13 == node >> 13)
        {
            page.write(fs, now)?;
        }
        Ok(())
    }
    pub fn flush_range(
        &self,
        fs: &mut Vfs<'_>,
        node: u16,
        pages: core::ops::Range<usize>,
        now: u32,
    ) -> Result<()> {
        for page in self
            .cache
            .0
            .iter()
            .filter(|p| p.node == node && pages.contains(&(p.offset / PAGE)))
        {
            page.write(fs, now)?;
        }
        Ok(())
    }
    pub fn cache_stats(
        &self,
        fs: &Vfs<'_>,
        node: u16,
        pages: core::ops::Range<usize>,
    ) -> Result<[u64; 5]> {
        let (volume, ino) = fs.split(node);
        let len = volume.len(ino)?;
        let mut counts = [0; 5];
        for index in pages.clone() {
            if let Some((_, dirty)) = volume.cached_block(ino, index)? {
                counts[0] += 1;
                counts[1] += u64::from(dirty);
            }
        }
        // A MAP_SHARED write can be newer than the volume buffer. Never
        // count both copies or force a writeback just to query statistics.
        for page in self
            .cache
            .0
            .iter()
            .filter(|p| p.node == node && pages.contains(&(p.offset / PAGE)))
        {
            let data = volume.cached_block(ino, page.offset / PAGE)?;
            if data.is_none() {
                counts[0] += 1;
            }
            if page.writable && !data.is_some_and(|(_, dirty)| dirty) {
                let n = len.saturating_sub(page.offset).min(PAGE);
                // SAFETY: the mapped frame is pinned by the shared cache,
                // the size is bounded by PAGE, and the guest is stopped.
                let bytes = unsafe { core::slice::from_raw_parts(page.frame as *const u8, n) };
                if let Some((source, _)) = data {
                    counts[1] += u64::from(bytes != &source[..n]);
                } else {
                    counts[1] += u64::from(bytes.iter().any(|b| *b != 0));
                }
            }
        }
        // There is no eviction or outstanding asynchronous writeback in
        // the single-CPU, pinned-volume backend.
        Ok(counts)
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
        } else if let Err(e) = self.origins.remember(frame, node, *name, offset) {
            self.release(frame);
            return Err(e);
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
    pub(super) fn gap(&self, hint: usize, len: usize, fixed: bool) -> Result<usize> {
        let low = self.brk.next_multiple_of(PAGE);
        let high = STACK - PAGE;
        if len == 0 || len > MAX_SPAN || len > high.saturating_sub(low) {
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
        // Keep explicit hints independent of the automatic arena. If a
        // large heap leaves no room below the random base, use all gaps.
        let ceiling = if self.mmap_base.saturating_sub(low) >= len {
            self.mmap_base
        } else {
            high
        };
        let mut n = 0;
        for va in (low..ceiling).step_by(PAGE).rev() {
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
        self.clear_attributes(mem, range.clone());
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
            if p & SWAPPED != 0 || p & VALID != 0 && p & SHARED == 0 && mem.references(p & ADDR) > 1
            {
                result |= COW;
            } else {
                result |= WRITE;
            }
        }
        result
    }
    fn check_protection(
        &self,
        mem: &Memory,
        fs: &Vfs<'_>,
        range: core::ops::Range<usize>,
        prot: usize,
    ) -> Result<()> {
        if prot & !7 != 0 {
            return Err(EINVAL);
        }
        for i in range {
            let p = self.pte(i);
            if p & SEALED != 0 {
                return Err(EPERM);
            }
            if secret::marked(p) && prot & 4 != 0 {
                return Err(EACCES);
            }
            if p & (VALID | SWAPPED | ZERO) == 0 && !secret::marked(p) {
                return Err(ENOMEM);
            }
            // COW copies retain file provenance. Consult the current mount
            // on both private and shared mappings, including PROT_NONE.
            if prot & 4 != 0
                && p & (MAPPED | VALID) == MAPPED | VALID
                && let Some((node, ..)) = mem.mapped_file(p & ADDR)
                && fs.options(node).noexec()
            {
                return Err(EACCES);
            }
            if p & READ_ONLY != 0 && prot & 2 != 0 {
                return Err(EACCES);
            }
        }
        Ok(())
    }
}
impl Kernel<'_> {
    /// A shared VMA with write permission temporarily removed by mprotect
    /// can regain it. Check the live mappings, since a read-only alias can
    /// keep a once-writable cached frame alive after the writer has exited.
    pub fn writable_shared(&self, node: u16) -> bool {
        self.shared_writer(|n| n == node)
    }
    pub fn writable_volume(&self, volume: usize) -> bool {
        self.shared_writer(|n| (n >> 13) as usize == volume)
    }
    fn shared_writer(&self, selected: impl Fn(u16) -> bool) -> bool {
        let cache = &self.mem.cache.0;
        if !cache.iter().any(|b| b.writable && selected(b.node)) {
            return false;
        }
        self.tasks.iter().any(|task| {
            task.space.leaves().any(|(_, pt)| {
                (0..512).any(|j| {
                    let p = entry(pt, j);
                    p & (VALID | SHARED | READ_ONLY) == VALID | SHARED
                        && cache
                            .iter()
                            .any(|b| b.writable && selected(b.node) && b.frame == p & ADDR)
                })
            })
        })
    }
    pub fn flush_maps(&mut self) -> Result<()> {
        let now = self.now() as u32;
        self.mem.flush_pages(&mut self.fs, None, now)
    }
    pub fn reap_mappings(&mut self) -> Result<()> {
        while let Some(node) = self.mem.origins.retired() {
            if self.unused(node) {
                self.notify_unlinked(node);
                self.fs.reclaim(node)?;
            }
        }
        for i in 0..CACHE {
            let b = self.mem.cache.0[i];
            if b.frame != 0 && self.mem.references(b.frame) == 1 {
                self.mem.cache.0[i] = Backing::EMPTY;
                self.mem.release(b.frame);
                if self.unused(b.node) {
                    self.notify_unlinked(b.node);
                    self.fs.reclaim(b.node)?;
                }
            }
        }
        self.reap_detached();
        Ok(())
    }
    fn map_secret(
        &mut self,
        slot: usize,
        addr: usize,
        [_, len, prot, flags, _, offset]: [usize; 6],
    ) -> Result<usize> {
        if flags & 15 == 2 {
            return Err(EINVAL);
        }
        if prot & 4 != 0 {
            return Err(EPERM);
        }
        if offset + len > secret::CAPACITY {
            return Err(EOVERFLOW);
        }
        let task = &self.tasks[self.current];
        let range = task.space.bounds(addr, len)?;
        let locked = flags & MAP_LOCKED != 0 || task.space.lock_future;
        if locked {
            self.can_lock(range.len(), range.clone())?;
        }
        let populate = flags & POPULATE != 0
            || locked && (!task.space.lock_onfault || flags & MAP_LOCKED != 0);
        let fixed = flags & (FIXED | NOREPLACE) != 0;
        if fixed {
            self.flush_maps()?;
        }
        let task = &self.tasks[self.current];
        let space = &task.space;
        space.reserve(&mut self.mem, addr, len)?;
        if fixed {
            space.clear_attributes(&mut self.mem, range.clone());
        }
        self.mem.hold_secret(slot, range.len());
        for (j, idx) in range.enumerate() {
            let p = secret::placeholder(slot, offset + j * PAGE) | if locked { LOCKED } else { 0 };
            let mut p = space.permissions(&self.mem, p, prot);
            // MAP_POPULATE is best effort. A missing or over-limit page
            // still faults normally when first accessed by user mode.
            if populate && prot != 0 {
                p = self.mem.populate_secret(p, task.limits[8][0]).unwrap_or(p);
            }
            let old = space.pte(idx);
            space.set_pte(idx, p);
            self.mem.unmap(old);
        }
        if fixed {
            self.uffd_unmap(addr, len);
            self.reap_mappings()?;
        }
        Ok(addr)
    }
    pub(super) fn protect_user(
        &mut self,
        addr: usize,
        len: usize,
        prot: usize,
        key: i32,
    ) -> Result<usize> {
        if !addr.is_multiple_of(PAGE) {
            return Err(EINVAL);
        }
        if len == 0 {
            return Ok(0);
        }
        if len > MAX_SPAN {
            return Err(ENOMEM);
        }
        let task = &mut self.tasks[self.current];
        let space = &task.space;
        if key != -1 && !space.has_key(key) {
            return Err(EINVAL);
        }
        let range = space.bounds(addr, len)?;
        space.convert_heap(&mut self.mem, range.clone())?;
        space.check_protection(&self.mem, &self.fs, range.clone(), prot)?;
        let bits = task.protection_key(prot, key);
        let space = &task.space;
        for page in range {
            let p = space.permissions(&self.mem, space.pte(page), prot);
            space.set_pte(page, space.rekey(p, bits));
        }
        Ok(0)
    }
    pub fn mapping(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        let [a, b, c, ..] = args;
        let i = self.current;
        if op == MPROTECT {
            return self.protect_user(a, b, c, -1);
        }
        if op == MUNMAP {
            let space = &self.tasks[i].space;
            let range = space.bounds(a, b)?;
            if b > MAX_SPAN {
                return Err(ENOMEM);
            }
            if range.clone().any(|j| space.pte(j) & SEALED != 0) {
                return Err(EPERM);
            }
            if range.clone().any(|j| {
                let p = space.pte(j);
                p != 0 && p & (MAPPED | SEGMENT) != MAPPED
            }) {
                return Err(EINVAL);
            }
            self.flush_maps()?;
            self.tasks[i].space.remove_pages(&mut self.mem, range);
            self.uffd_unmap(a, b);
            self.reap_mappings()?;
            return Ok(0);
        }
        if op == MREMAP {
            return self.remap(args);
        }
        if op != MMAP {
            return self.memory_control(op, args);
        }
        let space = &self.tasks[i].space;
        let [hint, len, prot, flags, fd, offset] = args;
        if !matches!(flags & 15, 1..=3)
            || flags & !(63 | STACK_HINT | NORESERVE | POPULATE | NOREPLACE | MAP_LOCKED | IGNORED)
                != 0
            || prot & !7 != 0
            || !offset.is_multiple_of(PAGE)
            || len == 0
            || offset.checked_add(len).is_none()
        {
            return Err(EINVAL);
        }
        if len > MAX_SPAN {
            return Err(ENOMEM);
        }
        let shared = flags & 15 != 2;
        let fixed = flags & (FIXED | NOREPLACE) != 0;
        let addr = if fixed {
            space.replaceable(hint, len, flags & NOREPLACE != 0)?;
            hint
        } else {
            space.gap(hint / PAGE * PAGE, len, false)?
        };
        if flags & ANON == 0
            && let Some(slot) = self.secret_file(fd)?
        {
            return self.map_secret(slot, addr, args);
        }
        let uring = if flags & ANON == 0 {
            self.uring_pages(fd, offset, len, shared)?
        } else {
            None
        };
        let (node, writable) = if flags & ANON != 0 || uring.is_some() {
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
            if prot & 4 != 0 && self.fs.options(n).noexec() {
                return Err(EPERM);
            }
            let write = self
                .check_text_write(n)
                .and_then(|()| self.fs.allow_shared_write(n));
            if shared && prot & 2 != 0 {
                write?;
            }
            (n, mode & 3 == RDWR && write.is_ok())
        };
        let locked = flags & MAP_LOCKED != 0 || space.lock_future;
        let lazy = node == 0
            && !shared
            && flags & POPULATE == 0
            && (!locked || (space.lock_onfault && flags & MAP_LOCKED == 0));
        if locked {
            self.can_lock(len.div_ceil(PAGE), space.bounds(addr, len)?)?;
        }
        if !lazy && len > COUNT * PAGE {
            return Err(ENOMEM);
        }
        if fixed || node != 0 {
            self.flush_maps()?;
        }
        let space = &self.tasks[i].space;
        let name = if node == 0 {
            Name::EMPTY
        } else {
            self.files.names[self.files.views[self.tasks[i].files_id].fds[fd].ok_or(EBADF)?]
        };
        space.reserve(&mut self.mem, addr, len)?;
        let range = space.bounds(addr, len)?;
        // Prepare materialized pages off to the side. A bad fd, short file
        // read or memory shortage cannot partially replace an old mapping.
        let mut staged = [0usize; COUNT];
        if !lazy {
            for j in 0..range.len() {
                let result = if let Some(frames) = &uring {
                    let frame = frames[j];
                    *self.mem.count(frame) += 1;
                    Ok(frame)
                } else if node == 0 {
                    self.mem.alloc()
                } else {
                    self.mem
                        .file_page(&self.fs, node, &name, offset + j * PAGE, shared, writable)
                };
                match result {
                    Ok(frame) => staged[j] = frame,
                    Err(e) => {
                        for frame in &staged[..j] {
                            self.mem.release(*frame);
                        }
                        space.prune_range(&mut self.mem, range);
                        self.reap_mappings()?;
                        return Err(e);
                    }
                }
            }
        }
        let mut flags = MAPPED | self.tasks[i].protection_key(prot, -1).unwrap_or(0);
        let space = &self.tasks[i].space;
        if fixed {
            space.clear_attributes(&mut self.mem, range.clone());
        }
        if locked {
            flags |= LOCKED;
        }
        if shared {
            flags |= SHARED;
            if !writable {
                flags |= READ_ONLY;
            }
        }
        for (j, idx) in range.enumerate() {
            let p = flags | if lazy { ZERO } else { VALID | staged[j] };
            let previous = space.pte(idx);
            space.set_pte(idx, space.permissions(&self.mem, p, prot));
            self.mem.unmap(previous);
        }
        if fixed {
            self.uffd_unmap(addr, len);
            self.reap_mappings()?;
        }
        if node != 0 {
            self.fs.access_time(node, self.now() as u32)?;
        }
        Ok(addr)
    }
}

impl Space {
    fn replaceable(&self, addr: usize, len: usize, no_replace: bool) -> Result<()> {
        let range = self.bounds(addr, len)?;
        if len > MAX_SPAN {
            return Err(ENOMEM);
        }
        if addr < self.brk.next_multiple_of(PAGE) && addr + len > self.heap {
            return Err(if no_replace { EEXIST } else { EINVAL });
        }
        for page in range {
            let p = self.pte(page);
            if p == 0 {
                continue;
            }
            if no_replace {
                return Err(EEXIST);
            }
            if p & SEALED != 0 {
                return Err(EPERM);
            }
            if p & SEGMENT != 0 {
                return Err(EINVAL);
            }
        }
        Ok(())
    }
    fn prune_range(&self, mem: &mut Memory, range: core::ops::Range<usize>) {
        for first in (range.start & !511..range.end).step_by(512) {
            self.prune(mem, first);
        }
    }
}
