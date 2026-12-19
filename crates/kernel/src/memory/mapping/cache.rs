//! A frame indexes at most one file page. References belong to live PTEs,
//! never to the lookup table, so unmapping the last alias frees the frame.
use super::*;

const BUCKETS: usize = 256;
const _: () = assert!(COUNT <= u16::MAX as usize);

pub(in crate::memory) struct Cache {
    heads: [u16; BUCKETS],
    next: [u16; COUNT],
    node: [u16; COUNT],
    offset: [u32; COUNT],
    writable: [bool; COUNT],
}

fn bucket(node: u16, page: u32) -> usize {
    (usize::from(node) ^ page as usize) % BUCKETS
}
impl Cache {
    pub(in crate::memory) const fn new() -> Self {
        Self {
            heads: [0; BUCKETS],
            next: [0; COUNT],
            node: [0; COUNT],
            offset: [0; COUNT],
            writable: [false; COUNT],
        }
    }
    pub(in crate::memory) fn contains(&self, frame: usize) -> bool {
        self.node[(frame - FIRST) / PAGE] != 0
    }
    fn chain(&self, mut head: u16) -> impl Iterator<Item = usize> + '_ {
        core::iter::from_fn(move || {
            let idx = usize::from(head).checked_sub(1)?;
            head = self.next[idx];
            Some(idx)
        })
    }
    pub(super) fn pages(&self) -> impl Iterator<Item = Backing> + '_ {
        self.heads
            .iter()
            .flat_map(|&head| self.chain(head))
            .map(|idx| Backing {
                frame: FIRST + idx * PAGE,
                node: self.node[idx],
                offset: self.offset[idx] as usize * PAGE,
                writable: self.writable[idx],
            })
    }
    pub(super) fn find(&self, node: u16, offset: usize) -> Option<usize> {
        let page = (offset / PAGE) as u32;
        let idx = self
            .chain(self.heads[bucket(node, page)])
            .find(|&i| self.node[i] == node && self.offset[i] == page)?;
        Some(FIRST + idx * PAGE)
    }
    fn insert(&mut self, page: Backing) {
        let idx = (page.frame - FIRST) / PAGE;
        let offset = (page.offset / PAGE) as u32;
        let head = &mut self.heads[bucket(page.node, offset)];
        self.next[idx] = *head;
        *head = (idx + 1) as u16;
        self.node[idx] = page.node;
        self.offset[idx] = offset;
        self.writable[idx] = page.writable;
    }
    pub(in crate::memory) fn forget(&mut self, frame: usize) {
        let idx = (frame - FIRST) / PAGE;
        let node = core::mem::take(&mut self.node[idx]);
        if node == 0 {
            return;
        }
        let mut link = &mut self.heads[bucket(node, self.offset[idx])];
        let next = self.next[idx];
        while usize::from(*link) != idx + 1 {
            link = &mut self.next[usize::from(*link) - 1];
        }
        *link = next;
    }
}

impl Memory {
    // Private mappings read from the same up-to-date frame until the first
    // private write. Only a shared writer can dirty the cached version.
    pub(super) fn file_page(
        &mut self,
        fs: &Vfs<'_>,
        node: u16,
        offset: usize,
        writable: bool,
    ) -> Result<(usize, bool)> {
        if offset >= fs.len(node)? {
            return Err(EFAULT);
        }
        if let Some(frame) = self.cache.find(node, offset) {
            let count = self.count(frame);
            *count = count.checked_add(1).ok_or(ENOMEM)?;
            self.cache.writable[(frame - FIRST) / PAGE] |= writable;
            return Ok((frame, false));
        }
        let frame = self.alloc()?;
        let page = Backing {
            node,
            offset,
            frame,
            writable,
        };
        if let Err(error) = page.read(fs) {
            self.release(frame);
            return Err(error);
        }
        self.cache.insert(page);
        Ok((frame, true))
    }
}
