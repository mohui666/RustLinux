//! File identity is part of a mapping, independent of residency, writeback
//! or private COW. The upper bits of a page's software attributes hold the
//! open description slot and the file page number. A slot remains pinned
//! after close, even if a new open reuses the descriptor table entry.
use super::*;
use crate::vfs::Name;

const FILES: usize = 256;
const SHIFT: usize = 18;
const MASK: usize = (u32::MAX as usize) & !((1 << SHIFT) - 1);
const _: () = assert!(FILES <= MASK >> SHIFT);

pub(super) fn key(attr: usize) -> usize {
    attr & MASK
}
pub(super) fn page(attr: usize) -> usize {
    attr >> 32
}
pub(super) fn at(attr: usize, page: usize) -> usize {
    (attr & u32::MAX as usize) | (page << 32)
}
pub(super) fn check_pages(start: usize, count: usize) -> Result<()> {
    if start.checked_add(count).is_none_or(|n| n > 1usize << 32) {
        return Err(EOVERFLOW);
    }
    Ok(())
}
fn index(attr: usize) -> Option<usize> {
    (key(attr) >> SHIFT).checked_sub(1)
}

#[derive(Clone, Copy)]
struct File {
    node: u16,
    name: Name,
    description: Option<usize>,
    pages: usize,
}
impl File {
    const EMPTY: Self = Self {
        node: 0,
        name: Name::EMPTY,
        description: None,
        pages: 0,
    };
}
pub(super) struct Origins([File; FILES]);
impl Origins {
    pub(super) const fn new() -> Self {
        Self([File::EMPTY; FILES])
    }
    pub(super) fn open(&mut self, description: usize, node: u16, name: Name) -> Result<usize> {
        let slot = self
            .0
            .iter()
            .position(|f| f.description == Some(description) && f.node == node)
            .or_else(|| self.0.iter().position(|f| f.node == 0))
            .ok_or(ENOMEM)?;
        let file = &mut self.0[slot];
        file.name = name;
        file.node = node;
        file.description = Some(description);
        Ok((slot + 1) << SHIFT)
    }
    pub(super) fn retain(&mut self, attr: usize) {
        if let Some(i) = index(attr) {
            self.0[i].pages += 1;
        }
    }
    pub(super) fn release(&mut self, attr: usize) {
        if let Some(i) = index(attr) {
            self.0[i].pages -= 1;
        }
    }
    pub(super) fn names(&mut self) -> impl Iterator<Item = &mut Name> {
        self.0
            .iter_mut()
            .filter(|f| f.node != 0)
            .map(|f| &mut f.name)
    }
    pub(super) fn file(&self, attr: usize) -> Option<(u16, usize, &Name)> {
        let file = &self.0[index(attr)?];
        Some((file.node, page(attr) * PAGE, &file.name))
    }
    pub(super) fn any(&self, selected: &impl Fn(u16) -> bool) -> bool {
        self.0.iter().any(|f| f.node != 0 && selected(f.node))
    }
    pub(super) fn retained(&self, node: u16) -> bool {
        self.0.iter().any(|f| f.node == node)
    }
    pub(super) fn busy(&self, v: usize) -> bool {
        self.0
            .iter()
            .any(|f| f.node != 0 && (f.node >> 13) as usize == v)
    }
    pub(super) fn retired(&mut self) -> Option<u16> {
        let file = self.0.iter_mut().find(|f| f.node != 0 && f.pages == 0)?;
        Some(core::mem::replace(file, File::EMPTY).node)
    }
}
impl Memory {
    pub(crate) fn detach_origin(&mut self, description: usize) {
        for file in &mut self.origins.0 {
            if file.description == Some(description) {
                file.description = None;
            }
        }
    }
}
impl Space {
    pub(super) fn replace_attributes(&self, mem: &mut Memory, page: usize, attrs: usize) {
        let old = self.attributes(page);
        if key(old) != key(attrs) {
            mem.origins.release(old);
            mem.origins.retain(attrs);
        }
        self.set_attributes(page, attrs);
    }
}
