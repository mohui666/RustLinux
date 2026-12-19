//! Prepare the destination and any new frames before changing a source PTE.
//! Plain moves transfer ownership without copying a byte of user data.
use super::*;
const MAYMOVE: usize = 1;
const FIXED_ADDRESS: usize = 2;
const LEAVE_SOURCE: usize = 4;

impl Kernel<'_> {
    pub(super) fn remap(
        &mut self,
        [addr, old_len, new_len, flags, target, ..]: [usize; 6],
    ) -> Result<usize> {
        let i = self.current;
        let fixed = flags & FIXED_ADDRESS != 0;
        let leave = flags & LEAVE_SOURCE != 0;
        let alias = old_len == 0;
        let may_move = flags & MAYMOVE != 0;
        if flags & !7 != 0
            || (fixed || leave || alias) && !may_move
            || !addr.is_multiple_of(PAGE)
            || new_len == 0
            || leave && old_len != new_len
        {
            return Err(EINVAL);
        }
        if new_len.max(old_len) > MAX_SPAN {
            return Err(ENOMEM);
        }
        let old = if alias { new_len } else { old_len }.next_multiple_of(PAGE);
        let new = new_len.next_multiple_of(PAGE);
        let space = &self.tasks[i].space;
        let src = space.bounds(addr, old).map_err(|_| EFAULT)?;
        for j in src.clone() {
            let p = space.pte(j);
            if p & SEALED != 0 {
                return Err(EPERM);
            }
            if p & (MAPPED | SEGMENT) != MAPPED {
                return Err(EFAULT);
            }
            if alias && p & SHARED == 0
                || leave && (p & SHARED != 0 || origin::key(space.attributes(j)) != 0)
            {
                return Err(EINVAL);
            }
        }
        let dest = if fixed {
            let end = target.checked_add(new).ok_or(EINVAL)?;
            if addr < end && target < addr + old {
                return Err(EINVAL);
            }
            space.replaceable(target, new, false)?;
            target
        } else if !alias
            && !leave
            && (new <= old || space.replaceable(addr + old, new - old, true).is_ok())
        {
            addr
        } else {
            if !may_move {
                return Err(ENOMEM);
            }
            space.gap(0, new, false)?
        };
        if dest == addr && old >= new {
            if old > new {
                self.mapping(MUNMAP, [addr + new, old - new, 0, 0, 0, 0])?;
            }
            return Ok(addr);
        }
        let tail = space.pte(src.end - 1);
        let growth = new.saturating_sub(old) / PAGE;
        if growth > 0 && tail & LOCKED != 0 {
            self.can_lock(growth, 0..0)?;
        }
        let secret = if growth != 0 && secret::marked(tail) {
            let (slot, offset) = self.mem.secret_backing(tail);
            if offset + (growth + 1) * PAGE > secret::CAPACITY {
                return Err(EOVERFLOW);
            }
            Some((slot, offset))
        } else {
            None
        };
        let tail_attrs = space.attributes(src.end - 1);
        let file = origin::key(tail_attrs) != 0;
        if growth != 0
            && let Some((node, ..)) = self.mem.origins.file(tail_attrs)
        {
            origin::check_pages(origin::page(tail_attrs) + 1, growth)?;
            if tail & NX == 0 && self.fs.options(node).noexec() {
                return Err(EPERM);
            }
        }
        let lazy = file || secret.is_some() || tail & (SHARED | LOCKED) == 0;
        if !lazy && growth > COUNT {
            return Err(ENOMEM);
        }
        self.flush_maps()?;
        let space = &self.tasks[i].space;
        let dst = space.bounds(dest, new)?;
        space.reserve(&mut self.mem, dest, new)?;
        if let Err(error) = space.reserve_attributes(&mut self.mem, dst.clone(), |page| {
            let source = (src.start + page - dst.start).min(src.end - 1);
            space.attributes(source) != 0
        }) {
            space.prune_range(&mut self.mem, dst);
            return Err(error);
        }
        let mut staged = [0usize; COUNT];
        if !lazy {
            for j in 0..growth {
                let frame = self.mem.alloc();
                match frame {
                    Ok(page) => staged[j] = page,
                    Err(e) => {
                        for frame in &staged[..j] {
                            self.mem.release(*frame);
                        }
                        space.trim_attributes(&mut self.mem, dst.clone());
                        space.prune_range(&mut self.mem, dst);
                        self.reap_mappings()?;
                        return Err(e);
                    }
                }
            }
        }
        if dest != addr {
            for (old_idx, new_idx) in src.clone().zip(dst.clone()) {
                let p = space.pte(old_idx);
                space.replace_attributes(&mut self.mem, new_idx, space.attributes(old_idx));
                if alias && secret::marked(p) {
                    let (slot, _) = self.mem.secret_backing(p);
                    self.mem.hold_secret(slot, 1);
                } else if alias {
                    if p & VALID != 0 {
                        *self.mem.count(p & ADDR) += 1;
                    }
                } else if leave {
                    let flags = p & (USER | WRITE | NX | MAPPED | pkeys::MASK);
                    space.set_pte(old_idx, flags | ZERO | if p & COW != 0 { WRITE } else { 0 });
                } else {
                    space.replace_attributes(&mut self.mem, old_idx, 0);
                    space.set_pte(old_idx, 0);
                }
                self.mem.unmap(space.pte(new_idx));
                space.set_pte(new_idx, p);
            }
            if new < old {
                space.remove_pages(&mut self.mem, src.start + dst.len()..src.end);
            }
        }
        let flags = tail & (USER | WRITE | NX | MAPPED | SHARED | READ_ONLY | LOCKED | pkeys::MASK)
            | if tail & COW != 0 { WRITE } else { 0 };
        for (j, idx) in (dst.start + src.len()..dst.end).enumerate() {
            self.mem.unmap(space.pte(idx));
            let p = flags
                | if let Some((slot, offset)) = secret {
                    self.mem.hold_secret(slot, 1);
                    secret::placeholder(slot, offset + (j + 1) * PAGE)
                } else if file {
                    0
                } else if lazy {
                    ZERO
                } else {
                    staged[j] | VALID
                };
            let attr = if file {
                origin::at(tail_attrs, origin::page(tail_attrs) + j + 1)
            } else {
                tail_attrs
            };
            space.replace_attributes(&mut self.mem, idx, attr);
            space.set_pte(idx, p);
            if file && p & LOCKED != 0 {
                let _ = space.populate_file(&mut self.mem, &self.fs, idx);
            }
        }
        space.trim_attributes(&mut self.mem, dst);
        if !alias && !leave && addr != dest {
            space.trim_attributes(&mut self.mem, src.clone());
            space.prune_range(&mut self.mem, src);
        }
        if dest != addr {
            self.uffd_unmap(dest, new);
            if !alias && !leave {
                self.uffd_unmap(addr, old);
            }
        }
        self.reap_mappings()?;
        Ok(dest)
    }
}
