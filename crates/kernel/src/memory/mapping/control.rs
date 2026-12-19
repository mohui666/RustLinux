//! Mapping operations work on the actual page tables, including swapped
//! pages and unmaterialized anonymous memory. Pins are local to an mm and
//! are dropped by fork without changing the parent's table.
mod advice;
use super::*;
use core::ops::Range;

impl Space {
    fn present_or_reserved(&self, idx: usize) -> bool {
        self.pte(idx) != 0 || self.zero(idx * PAGE)
    }
    fn count_locked(&self, skip: Range<usize>) -> usize {
        let mut total = 0;
        for (base, pt) in self.leaves() {
            for j in 0..512 {
                if !skip.contains(&(base + j)) && entry(pt, j) & LOCKED != 0 {
                    total += 1;
                }
            }
        }
        total
    }
    pub(super) fn convert_heap(&self, mem: &mut Memory, range: Range<usize>) -> Result<()> {
        let start = range.start.max(self.heap / PAGE);
        let end = range.end.min(self.brk.div_ceil(PAGE));
        if start < end {
            self.reserve(mem, start * PAGE, (end - start) * PAGE)?;
            for idx in start..end {
                if self.pte(idx) == 0 {
                    self.set_pte(idx, ZERO | USER | WRITE | NX);
                }
            }
        }
        Ok(())
    }
    fn populate(&mut self, mem: &mut Memory, fs: &Vfs<'_>, idx: usize, limit: u64) -> Result<()> {
        let p = self.pte(idx);
        if pending(p) {
            self.populate_file(mem, fs, idx)?;
        } else if secret::marked(p) && p & VALID == 0 {
            self.set_pte(idx, mem.populate_secret(p, limit)?);
        } else if p & ZERO != 0 {
            self.populate_zero(mem, idx)?;
        } else if p & SWAPPED != 0 {
            self.page_in(mem, idx * PAGE, fs, 0, None)?;
        }
        Ok(())
    }
}
impl Kernel<'_> {
    pub(super) fn can_lock(&self, pages: usize, skip: Range<usize>) -> Result<()> {
        let t = &self.tasks[self.current];
        if !t.id.has(crate::system::caps::IPC_LOCK) {
            let limit = t.limits[8][0] as usize / PAGE;
            if limit == 0 {
                return Err(EPERM);
            }
            if t.space.count_locked(skip).saturating_add(pages) > limit {
                return Err(ENOMEM);
            }
        }
        Ok(())
    }
    fn lock_all(&mut self, flags: usize, unlock: bool) -> Result<usize> {
        if !unlock && (flags & !7 != 0 || flags & 3 == 0) {
            return Err(EINVAL);
        }
        let i = self.current;
        let now = flags & 1 != 0;
        let lazy = flags & 4 != 0;
        let space = &self.tasks[i].space;
        let root = space.root();
        if !unlock {
            let mut pages = 0;
            if now {
                for (_, pt) in space.leaves() {
                    pages += (0..512).filter(|&j| entry(pt, j) != 0).count();
                }
                let heap = space.heap / PAGE..space.brk.div_ceil(PAGE);
                if heap.len() > MAX_SPAN / PAGE {
                    return Err(ENOMEM);
                }
                pages += heap.clone().filter(|&j| space.pte(j) == 0).count();
                self.can_lock(pages, 0..usize::MAX)?;
                space.convert_heap(&mut self.mem, heap)?;
            } else {
                self.can_lock(0, 0..0)?;
            }
        }
        let limit = self.tasks[i].limits[8][0];
        let space = &mut self.tasks[i].space;
        if unlock || now {
            if !unlock && !lazy {
                for (base, pt) in space.leaves() {
                    for j in 0..512 {
                        if entry(pt, j) != 0 {
                            space.populate(&mut self.mem, &self.fs, base + j, limit)?;
                        }
                    }
                }
            }
            for (_, pt) in space.leaves() {
                for j in 0..512 {
                    let p = entry(pt, j);
                    if p != 0 {
                        set(pt, j, if unlock { p & !LOCKED } else { p | LOCKED });
                    }
                }
            }
        }
        for t in &mut self.tasks {
            if t.space.root() == root {
                t.space.lock_future = !unlock && flags & 2 != 0;
                t.space.lock_onfault = t.space.lock_future && lazy;
            }
        }
        Ok(0)
    }
    fn discard(&mut self, range: Range<usize>, allow_locked: bool) -> Result<()> {
        let i = self.current;
        let space = &self.tasks[i].space;
        for j in range.clone() {
            let p = space.pte(j);
            if p & LOCKED != 0 && !allow_locked {
                return Err(EINVAL);
            }
            if p & SEALED != 0 && p & (WRITE | COW | SHARED) == 0 {
                return Err(EPERM);
            }
            if p & MAPPED == 0 && !space.zero(j * PAGE) {
                return Err(EINVAL);
            }
        }
        self.flush_maps()?;
        let space = &self.tasks[i].space;
        for j in range {
            let p = space.pte(j);
            if origin::key(space.attributes(j)) != 0 {
                if p & VALID != 0 {
                    space.discard_file(&mut self.mem, j, p);
                }
                continue;
            }
            if secret::marked(p) && p & VALID != 0 {
                // Drop this PTE's translation. The shared object still
                // holds its backing and the same page can fault back in.
                let (slot, offset) = self.mem.secret_backing(p);
                let flags = p & !(ADDR | VALID | ACCESSED | (1 << 6));
                space.set_pte(j, flags | secret::placeholder(slot, offset));
            }
            if p & (SHARED | ZERO) != 0 {
                continue;
            }
            let flags = (p & !(ADDR | VALID | SWAPPED | COW | PRIVATE))
                | if p & COW != 0 { WRITE } else { 0 };
            let new = flags | ZERO;
            space.set_pte(j, new);
            self.mem.unmap(p);
        }
        Ok(())
    }
    fn advise(&mut self, range: Range<usize>, advice: usize) -> Result<()> {
        let limit = self.tasks[self.current].limits[8][0];
        let space = &mut self.tasks[self.current].space;
        match advice {
            0..=2 => Ok(()),
            3 | 20 | 21 => self.page_hint(self.current, range, advice),
            25 => Err(EOPNOTSUPP),
            22 | 23 => {
                for j in range {
                    let p = space.pte(j);
                    if advice == 22 && p & USER == 0 || advice == 23 && p & (WRITE | COW) == 0 {
                        return Err(EINVAL);
                    }
                    space.populate(&mut self.mem, &self.fs, j, limit)?;
                    if advice == 23 && p & COW != 0 {
                        space.cow(&mut self.mem, j * PAGE)?;
                    }
                }
                Ok(())
            }
            4 | 24 => self.discard(range, advice == 24),
            10 | 11 | 18 | 19 => {
                if advice == 18
                    && range.clone().any(|j| {
                        let p = space.pte(j);
                        p & SHARED != 0
                            || origin::key(space.attributes(j)) != 0
                            || p & MAPPED == 0 && !space.zero(j * PAGE)
                    })
                {
                    return Err(EINVAL);
                }
                let flag = if advice < 18 { OMIT } else { WIPE };
                let enable = matches!(advice, 10 | 18);
                if enable {
                    space.reserve_attributes(&mut self.mem, range.clone(), |_| true)?;
                }
                for j in range.clone() {
                    let old = space.attributes(j);
                    space.set_attributes(j, if enable { old | flag } else { old & !flag });
                }
                if !enable {
                    space.trim_attributes(&mut self.mem, range);
                }
                Ok(())
            }
            _ => Err(EINVAL),
        }
    }
    pub(super) fn memory_control(
        &mut self,
        op: usize,
        [addr, len, flags, ..]: [usize; 6],
    ) -> Result<usize> {
        let i = self.current;
        if matches!(op, MLOCKALL | MUNLOCKALL) {
            return self.lock_all(addr, op == MUNLOCKALL);
        }
        let limit = self.tasks[i].limits[8][0];
        let lock = matches!(op, MLOCK | MLOCK2 | MUNLOCK);
        if !lock && !addr.is_multiple_of(PAGE)
            || op == MSYNC && (flags & !7 != 0 || flags & 5 == 5)
            || op == MLOCK2 && flags & !1 != 0
            || op == MSEAL && flags != 0
        {
            return Err(EINVAL);
        }
        if len == 0 {
            return Ok(0);
        }
        let start = addr / PAGE * PAGE;
        let len = len.checked_add(addr - start).ok_or(ENOMEM)?;
        if len > MAX_SPAN {
            return Err(ENOMEM);
        }
        let space = &self.tasks[i].space;
        let range = space.bounds(start, len).map_err(|_| ENOMEM)?;
        if !range.clone().all(|j| space.present_or_reserved(j)) {
            return Err(ENOMEM);
        }
        if op == MINCORE {
            let mut buf = [0; 256];
            self.tasks[i]
                .space
                .check_write(&mut self.mem, flags, range.len())?;
            let space = &mut self.tasks[i].space;
            for pos in (0..range.len()).step_by(buf.len()) {
                let size = buf.len().min(range.len() - pos);
                for (j, v) in buf[..size].iter_mut().enumerate() {
                    let page = range.start + pos + j;
                    let p = space.pte(page);
                    *v =
                        u8::from(
                            p & VALID != 0
                                || pending(p)
                                    && self.mem.origins.file(space.attributes(page)).is_some_and(
                                        |(n, o, _)| self.mem.cache.find(n, o).is_some(),
                                    ),
                        );
                }
                space.write(&mut self.mem, flags + pos, &buf[..size])?;
            }
            return Ok(0);
        }
        if op == MSYNC {
            if flags & 2 != 0 && range.clone().any(|j| space.pte(j) & LOCKED != 0) {
                return Err(EBUSY);
            }
            self.flush_maps()?;
            if flags & 4 != 0 {
                self.fs.sync()?;
            }
            return Ok(0);
        }
        space.convert_heap(&mut self.mem, range.clone())?;
        match op {
            MADVISE => self.advise(range, flags)?,
            MSEAL => {
                for j in range {
                    space.set_pte(j, space.pte(j) | SEALED);
                }
            }
            MLOCK | MLOCK2 | MUNLOCK => {
                if op != MUNLOCK {
                    self.can_lock(range.len(), range.clone())?;
                    if op != MLOCK2 || flags & 1 == 0 {
                        for j in range.clone() {
                            self.tasks[i]
                                .space
                                .populate(&mut self.mem, &self.fs, j, limit)?;
                        }
                    }
                }
                let space = &self.tasks[i].space;
                for j in range {
                    let p = space.pte(j);
                    space.set_pte(
                        j,
                        if op == MUNLOCK {
                            p & !LOCKED
                        } else {
                            p | LOCKED
                        },
                    );
                }
            }
            _ => return Err(ENOSYS),
        }
        Ok(0)
    }
}
