//! File origins, fork advice and NUMA policy belong to mappings, including nonresident
//! pages. A leaf table needs a companion page only while it has attributes.
//! The directory entry is shared whenever the page tables are shared.
use super::*;
use core::ops::Range;

pub(super) const OMIT: usize = 1 << 16;
pub(super) const WIPE: usize = 1 << 17;
pub(super) const POLICY: usize = u16::MAX as usize;

// In a non-leaf IA-32e PDE (PS=0), bits 6, 8..11 and 52..62 are ignored
// by the MMU. They hold a one-based arena index. Leaf PTE bits 59..62
// remain exclusively available to hardware protection keys.
const AUX: usize = (1 << 6) | (15 << 8) | (0x7ff << 52);
const _: () = assert!(COUNT <= u16::MAX as usize);
fn encode(frame: usize) -> usize {
    let id = (frame - FIRST) / PAGE + 1;
    ((id & 1) << 6) | ((id & 30) << 7) | ((id >> 5) << 52)
}
pub(super) fn companion(pde: usize) -> usize {
    let id = ((pde >> 6) & 1) | ((pde >> 7) & 30) | (((pde >> 52) & 0x7ff) << 5);
    if id == 0 { 0 } else { FIRST + (id - 1) * PAGE }
}
pub(super) fn release(mem: &mut Memory, pde: usize) {
    let table = companion(pde);
    if table != 0 {
        for j in 0..512 {
            mem.origins.release(entry(table, j));
        }
        mem.release(table);
    }
}
fn bases(range: &Range<usize>) -> impl Iterator<Item = usize> {
    ((range.start & !511)..range.end).step_by(512)
}
impl Space {
    pub(super) fn directory_entry(&self, page: usize) -> Option<(usize, usize, usize)> {
        let mut table = self.root;
        for shift in [27, 18] {
            let branch = entry(table, (page >> shift) & 511);
            if branch & USER == 0 {
                return None;
            }
            table = branch & ADDR;
        }
        let slot = (page >> 9) & 511;
        let pde = entry(table, slot);
        (pde & USER != 0).then_some((table, slot, pde))
    }
    pub(super) fn attribute_table(&self, page: usize) -> usize {
        self.directory_entry(page)
            .map_or(0, |(_, _, pde)| companion(pde))
    }
    pub(super) fn attributes(&self, page: usize) -> usize {
        let table = self.attribute_table(page);
        if table == 0 {
            0
        } else {
            entry(table, page & 511)
        }
    }
    pub(super) fn set_attributes(&self, page: usize, value: usize) {
        let table = self.attribute_table(page);
        if table != 0 {
            set(table, page & 511, value);
        } else {
            assert_eq!(value, 0, "attribute storage must be reserved before use");
        }
    }

    // Reserve the complete destination before changing a mapping. Roll
    // back newly allocated empty tables together on allocation failure.
    pub(super) fn reserve_attributes(
        &self,
        mem: &mut Memory,
        range: Range<usize>,
        need: impl Fn(usize) -> bool,
    ) -> Result<()> {
        for base in bases(&range) {
            let Some((dir, slot, pde)) = self.directory_entry(base) else {
                continue;
            };
            if pde & AUX != 0 || !(base.max(range.start)..(base + 512).min(range.end)).any(&need) {
                continue;
            }
            let table = match mem.alloc() {
                Ok(frame) => frame,
                Err(error) => {
                    self.trim_attributes(mem, range.start..base);
                    return Err(error);
                }
            };
            set(dir, slot, pde | encode(table));
        }
        Ok(())
    }
    pub(super) fn trim_attributes(&self, mem: &mut Memory, range: Range<usize>) {
        for base in bases(&range) {
            let Some((dir, slot, pde)) = self.directory_entry(base) else {
                continue;
            };
            let table = companion(pde);
            if table != 0 && (0..512).all(|j| entry(table, j) == 0) {
                set(dir, slot, pde & !AUX);
                mem.release(table);
            }
        }
    }
    pub(super) fn clear_attributes(&self, mem: &mut Memory, range: Range<usize>) {
        for base in bases(&range) {
            let table = self.attribute_table(base);
            if table != 0 {
                for page in base.max(range.start)..(base + 512).min(range.end) {
                    mem.origins.release(entry(table, page & 511));
                    set(table, page & 511, 0);
                }
            }
        }
        self.trim_attributes(mem, range);
    }
    pub(super) fn copy_attributes(
        &self,
        child: &Space,
        mem: &mut Memory,
        base: usize,
    ) -> Result<usize> {
        let table = self.attribute_table(base);
        if table == 0 {
            return Ok(0);
        }
        child.reserve_attributes(mem, base..base + 512, |page| {
            let attr = entry(table, page & 511);
            attr != 0 && attr & OMIT == 0
        })?;
        let dest = child.attribute_table(base);
        if dest != 0 {
            for j in 0..512 {
                let attr = entry(table, j);
                if attr & OMIT == 0 {
                    mem.origins.retain(attr);
                    set(dest, j, attr);
                }
            }
        }
        Ok(table)
    }
}
