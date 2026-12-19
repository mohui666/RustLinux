//! Each bit represents a private anonymous page in an address space.
//! Sparse masks allow partial unregister and MAP_FIXED replacements to
//! split a registration without requiring allocation in teardown paths.
use super::*;

const PAGES: usize = 512;
const BLOCKS: usize = 64;
const BYTES: usize = PAGES * PAGE;

#[derive(Clone, Copy)]
struct Block {
    root: usize,
    file: usize,
    number: usize,
    pages: [u64; PAGES / 64],
}

impl Block {
    const EMPTY: Self = Self {
        root: 0,
        file: 0,
        number: 0,
        pages: [0; PAGES / 64],
    };

    fn contains(&self, va: usize) -> bool {
        let page = va % BYTES / PAGE;
        self.number == va / BYTES && self.pages[page / 64] & (1 << (page % 64)) != 0
    }

    fn mark(&mut self, range: &Range<usize>, add: bool) {
        let first = self.number * BYTES;
        let begin = range.start.max(first);
        let end = range.end.min(first + BYTES);
        for va in (begin..end).step_by(PAGE) {
            let page = (va - first) / PAGE;
            let bit = 1 << (page % 64);
            if add {
                self.pages[page / 64] |= bit;
            } else {
                self.pages[page / 64] &= !bit;
            }
        }
    }
}

pub(in crate::io::events) struct Registry {
    blocks: [Block; BLOCKS],
    used: usize,
}

impl Registry {
    pub(in crate::io::events) fn new() -> Self {
        Self {
            blocks: [Block::EMPTY; BLOCKS],
            used: 0,
        }
    }

    pub(super) fn empty(&self) -> bool {
        self.used == 0
    }

    pub(super) fn owner(&self, root: usize, addr: usize) -> Option<usize> {
        self.blocks[..self.used]
            .iter()
            .find(|b| b.root == root && b.contains(addr))
            .map(|b| b.file)
    }

    pub(super) fn fits(range: &Range<usize>) -> bool {
        range.end.div_ceil(BYTES) - range.start / BYTES <= BLOCKS
    }

    pub(super) fn add(&mut self, root: usize, file: usize, range: Range<usize>) -> Result<()> {
        let sections = range.start / BYTES..range.end.div_ceil(BYTES);
        let mut needed = 0;
        for section in sections.clone() {
            if !self.blocks[..self.used]
                .iter()
                .any(|b| b.root == root && b.file == file && b.number == section)
            {
                needed += 1;
            }
        }
        if self.used + needed > BLOCKS {
            return Err(ENOMEM);
        }
        if range
            .clone()
            .step_by(PAGE)
            .any(|va| self.owner(root, va).is_some_and(|f| f != file))
        {
            return Err(EBUSY);
        }
        for number in sections {
            let pos = self.blocks[..self.used]
                .iter()
                .position(|b| b.root == root && b.file == file && b.number == number)
                .unwrap_or(self.used);
            if pos == self.used {
                self.blocks[pos] = Block {
                    root,
                    file,
                    number,
                    ..Block::EMPTY
                };
                self.used += 1;
            }
            self.blocks[pos].mark(&range, true);
        }
        Ok(())
    }

    pub(super) fn remove(&mut self, root: usize, file: Option<usize>, range: &Range<usize>) {
        let mut i = 0;
        while i < self.used {
            let b = &mut self.blocks[i];
            if b.root == root && file.is_none_or(|f| f == b.file) {
                b.mark(range, false);
                if b.pages == [0; PAGES / 64] {
                    self.used -= 1;
                    self.blocks.swap(i, self.used);
                    continue;
                }
            }
            i += 1;
        }
    }
}
