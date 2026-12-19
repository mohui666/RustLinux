//! Keep private file origin separately from the shared page cache. A
//! MAP_PRIVATE page must survive close/unlink and must never be written back
//! by msync. After fork, copy the origin when a COW page splits.
use super::*;
use crate::vfs::Name;

const FILES: usize = 128;
#[derive(Clone, Copy)]
struct File {
    node: u16,
    name: Name,
    pages: usize,
}
impl File {
    const EMPTY: Self = Self {
        node: 0,
        name: Name::EMPTY,
        pages: 0,
    };
}
pub(super) struct Origins {
    files: [File; FILES],
    slot: [u8; COUNT],
    offsets: [u32; COUNT],
}
impl Origins {
    pub(super) const fn new() -> Self {
        Self {
            files: [File::EMPTY; FILES],
            slot: [0; COUNT],
            offsets: [0; COUNT],
        }
    }
    fn index(frame: usize) -> usize {
        (frame - FIRST) / PAGE
    }
    pub(super) fn remember(
        &mut self,
        frame: usize,
        node: u16,
        name: Name,
        offset: usize,
    ) -> Result<()> {
        let offset = u32::try_from(offset / PAGE).map_err(|_| EFBIG)?;
        let slot = self
            .files
            .iter()
            .position(|f| f.node == node && f.name == name)
            .or_else(|| self.files.iter().position(|f| f.node == 0))
            .ok_or(ENOMEM)?;
        let file = &mut self.files[slot];
        file.name = name;
        file.node = node;
        file.pages += 1;
        let idx = Self::index(frame);
        self.slot[idx] = (slot + 1) as u8;
        self.offsets[idx] = offset;
        Ok(())
    }
    pub(super) fn duplicate(&mut self, from: usize, to: usize) {
        let old = Self::index(from);
        let new = Self::index(to);
        let slot = self.slot[old] as usize;
        if slot != 0 {
            self.slot[new] = slot as u8;
            self.offsets[new] = self.offsets[old];
            self.files[slot - 1].pages += 1;
        }
    }
    pub(super) fn release(&mut self, frame: usize) {
        let slot = core::mem::take(&mut self.slot[Self::index(frame)]) as usize;
        if slot != 0 {
            self.files[slot - 1].pages -= 1;
        }
    }
    pub(super) fn names(&mut self) -> impl Iterator<Item = &mut Name> {
        self.files
            .iter_mut()
            .filter(|f| f.node != 0)
            .map(|f| &mut f.name)
    }
    pub(super) fn file(&self, frame: usize) -> Option<(u16, usize, &Name)> {
        if frame < FIRST {
            return None;
        }
        let i = Self::index(frame);
        let slot = (*self.slot.get(i)? as usize).checked_sub(1)?;
        let file = &self.files[slot];
        Some((file.node, self.offsets[i] as usize * PAGE, &file.name))
    }
    pub(super) fn retained(&self, node: u16) -> bool {
        self.files.iter().any(|f| f.node == node)
    }
    pub(super) fn busy(&self, v: usize) -> bool {
        self.files
            .iter()
            .any(|f| f.node != 0 && (f.node >> 13) as usize == v)
    }
    pub(super) fn retired(&mut self) -> Option<u16> {
        let file = self
            .files
            .iter_mut()
            .find(|f| f.node != 0 && f.pages == 0)?;
        Some(core::mem::replace(file, File::EMPTY).node)
    }
}
