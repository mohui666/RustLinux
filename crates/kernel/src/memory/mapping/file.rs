//! Deferred file PTEs preserve permissions and the file offset even across
//! truncate. A user access past the last page raises SIGBUS. Kernel copies
//! use the same resolver and return EFAULT instead.
use super::*;

const NONBLOCK_MAP: usize = 0x10000;
const RIGHTS: usize = USER | WRITE | NX | READ_ONLY | LOCKED | pkeys::MASK;
pub(in crate::memory) fn pending(p: usize) -> bool {
    p & (MAPPED | VALID | ZERO | SWAPPED) == MAPPED && !secret::marked(p)
}

impl Space {
    pub(in crate::memory) fn populate_file(
        &self,
        mem: &mut Memory,
        fs: &Vfs<'_>,
        page: usize,
    ) -> Result<bool> {
        let p = self.pte(page);
        let (node, offset, _) = mem.origins.file(self.attributes(page)).ok_or(EFAULT)?;
        let writable = p & (SHARED | READ_ONLY) == SHARED;
        let (frame, major) = mem.file_page(fs, node, offset, writable)?;
        let p = if p & (SHARED | WRITE) == WRITE {
            (p & !WRITE) | COW
        } else {
            p
        };
        self.set_pte(page, p | VALID | frame);
        Ok(major)
    }

    // Neither a fault nor truncation changes the VMA's underlying rights.
    pub(super) fn discard_file(&self, mem: &mut Memory, page: usize, p: usize) {
        let flags = p & (MAPPED | SHARED | RIGHTS | SEALED);
        self.set_pte(page, flags | if p & COW != 0 { WRITE } else { 0 });
        mem.unmap(p);
    }
}
impl Kernel<'_> {
    pub(crate) fn handle_file_fault(&mut self, i: usize, addr: usize) -> bool {
        let task = &mut self.tasks[i];
        let Ok(page) = task.space.index(addr) else {
            return false;
        };
        let p = task.space.pte(page);
        if !pending(p) {
            return false;
        }
        let err = task.frame.error;
        if p & USER == 0 || err & 2 != 0 && p & WRITE == 0 || err & 16 != 0 && p & NX != 0 {
            task.fault_signal(11, addr);
        } else if let Ok(major) = task.space.populate_file(&mut self.mem, &self.fs, page) {
            task.perf.fault(major);
        } else {
            task.fault_signal(7, addr);
        }
        true
    }

    pub(crate) fn invalidate_mappings(&mut self, node: u16, len: usize) {
        if !self.mem.origins.retained(node) {
            return;
        }
        for task in &self.tasks {
            for (base, pt) in task.space.leaves() {
                let attrs = task.space.attribute_table(base);
                if attrs == 0 {
                    continue;
                }
                for j in 0..512 {
                    let p = entry(pt, j);
                    if p & (MAPPED | VALID) == MAPPED | VALID
                        && let Some((n, offset, _)) = self.mem.origins.file(entry(attrs, j))
                        && n == node
                        && offset >= len
                    {
                        task.space.discard_file(&mut self.mem, base + j, p);
                    }
                }
            }
        }
    }

    pub(super) fn map_regular(
        &mut self,
        addr: usize,
        [_, len, prot, flags, fd, offset]: [usize; 6],
        node: u16,
        writable: bool,
        locked: bool,
    ) -> Result<usize> {
        let i = self.current;
        let task = &self.tasks[i];
        let space = &task.space;
        let start = offset / PAGE;
        let range = space.bounds(addr, len)?;
        origin::check_pages(start, range.len())?;
        let description = self.files.views[task.files_id].fds[fd].ok_or(EBADF)?;
        let name = self.files.names[description];
        let populate = flags & (POPULATE | NONBLOCK_MAP) == POPULATE
            || locked && (!space.lock_onfault || flags & MAP_LOCKED != 0);
        space.reserve(&mut self.mem, addr, len)?;
        let origin = match space
            .reserve_attributes(&mut self.mem, range.clone(), |_| true)
            .and_then(|()| self.mem.origins.open(description, node, name))
        {
            Ok(origin) => origin,
            Err(error) => {
                space.trim_attributes(&mut self.mem, range.clone());
                space.prune_range(&mut self.mem, range);
                return Err(error);
            }
        };
        let mut p = MAPPED | self.tasks[i].protection_key(prot, -1).unwrap_or(0);
        if locked {
            p |= LOCKED;
        }
        if flags & 15 != 2 {
            p |= SHARED;
            if !writable {
                p |= READ_ONLY;
            }
        }
        let space = &self.tasks[i].space;
        let p = space.permissions(&self.mem, p, prot);
        for (j, page) in range.enumerate() {
            self.mem.unmap(space.pte(page));
            space.replace_attributes(&mut self.mem, page, origin::at(origin, start + j));
            space.set_pte(page, p);
            if populate && prot != 0 {
                // MAP_POPULATE is best effort, including over an EOF.
                let _ = space.populate_file(&mut self.mem, &self.fs, page);
            }
        }
        if flags & (FIXED | NOREPLACE) != 0 {
            self.uffd_unmap(addr, len);
            self.reap_mappings()?;
        }
        self.fs.access_time(node, self.now() as u32)?;
        Ok(addr)
    }

    pub fn remap_file_pages(
        &mut self,
        [addr, len, prot, start, flags, ..]: [usize; 6],
    ) -> Result<usize> {
        let addr = addr / PAGE * PAGE;
        let len = len / PAGE * PAGE;
        if prot != 0 || len == 0 || start.checked_add(len / PAGE).is_none() || len > MAX_SPAN {
            return Err(EINVAL);
        }
        let i = self.current;
        let space = &self.tasks[i].space;
        let range = space.bounds(addr, len)?;
        let key = origin::key(space.attributes(range.start));
        let (node, ..) = self.mem.origins.file(key).ok_or(EINVAL)?;
        let mut rights = space.pte(range.start) & RIGHTS;
        for j in range.clone() {
            let p = space.pte(j);
            if p & SEALED != 0 {
                return Err(EPERM);
            }
            if p & (MAPPED | SHARED | RIGHTS) != MAPPED | SHARED | rights
                || origin::key(space.attributes(j)) != key
            {
                return Err(EINVAL);
            }
        }
        origin::check_pages(start, range.len())?;
        if rights & NX == 0 && self.fs.options(node).noexec() {
            return Err(EPERM);
        }
        if let Err(error) = self
            .check_text_write(node)
            .and_then(|()| self.fs.allow_shared_write(node))
        {
            if rights & WRITE != 0 {
                return Err(error);
            }
            rights |= READ_ONLY;
        }
        // Flush before detaching any old frame. A failed writeback leaves
        // all offsets, aliases and permissions intact.
        let now = self.now() as u32;
        self.mem.flush_pages(&mut self.fs, Some(node), now)?;
        for (j, page) in range.enumerate() {
            self.mem.unmap(space.pte(page));
            space.set_attributes(page, origin::at(key, start + j));
            space.set_pte(page, MAPPED | SHARED | rights);
            if flags & NONBLOCK_MAP == 0 && rights & USER != 0 {
                let _ = space.populate_file(&mut self.mem, &self.fs, page);
            }
        }
        self.fs.access_time(node, self.now() as u32)?;
        Ok(0)
    }
}
