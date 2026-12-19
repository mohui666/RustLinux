//! Only the user-mode page fault handler consults userfaultfd. Software
//! translations keep the normal permission, zero-fill and COW rules.
use super::*;
use core::ops::Range;

impl Space {
    pub(crate) fn uffd_region(&self, mem: &Memory, range: Range<usize>) -> Result<()> {
        for va in range.step_by(PAGE) {
            let p = self.pte(self.index(va)?);
            if p & MAPPED == 0 {
                return Err(EINVAL);
            }
            if p & (SHARED | SEGMENT) != 0
                || secret::marked(p)
                || (p & VALID != 0 && mem.origins.file(p & ADDR).is_some())
            {
                return Err(EOPNOTSUPP);
            }
        }
        Ok(())
    }

    pub(crate) fn uffd_missing(&self, va: usize, err: usize) -> bool {
        let Ok(page) = self.index(va) else {
            return false;
        };
        let p = self.pte(page);
        err & 5 == 4
            && p & (USER | MAPPED | SHARED | ZERO | VALID) == USER | MAPPED | ZERO
            && !secret::marked(p)
            && (err & 2 == 0 || p & WRITE != 0)
            && (err & 16 == 0 || p & NX == 0)
    }

    pub(crate) fn uffd_resolved(&self, va: usize) -> bool {
        self.index(va).is_ok_and(|page| {
            self.pte(page) & (USER | MAPPED | SHARED | VALID) == USER | MAPPED | VALID
        })
    }

    pub(crate) fn uffd_fill(
        &mut self,
        mem: &mut Memory,
        va: usize,
        source: Option<&[u8; PAGE]>,
    ) -> Result<()> {
        let page = self.index(va)?;
        let p = self.pte(page);
        if p & (MAPPED | SHARED) != MAPPED || secret::marked(p) {
            return Err(EINVAL);
        }
        if p & ZERO == 0 {
            return Err(EEXIST);
        }
        if p & USER == 0 {
            return Err(EACCES);
        }
        self.populate_zero(mem, page)?;
        // A fresh private frame may be filled even for a read-only
        // anonymous mapping. Its original user PTE permissions survive.
        if let Some(data) = source {
            self.initialize(va, data)?;
        }
        Ok(())
    }
}
