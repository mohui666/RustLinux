//! Sparse ext2 ranges. The block tree itself is the source of truth for
//! both seeks and allocation. A zero-filled block is still allocated data.
use super::*;
use core::ops::Range;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RangeOp {
    Allocate,
    Zero,
    Punch,
}

impl Fs<'_> {
    pub fn seek_sparse(&self, n: u16, start: usize, data: bool) -> Result<usize> {
        if self.mode(n)? & 0xf000 != FILE {
            return Err(EINVAL);
        }
        let len = self.len(n)?;
        if start >= len {
            return Err(ENXIO);
        }
        for index in start / BLOCK..len.div_ceil(BLOCK) {
            if (self.data_block(n, index)? != 0) == data {
                return Ok(start.max(index * BLOCK));
            }
        }
        if data { Err(ENXIO) } else { Ok(len) }
    }

    // Walk each requested path before allocating or zeroing. Adjacent
    // leaves share the last visited indirect table at each depth. Count
    // a missing ancestor once, including both levels of double indirection.
    fn range_cost(&self, n: u16, blocks: Range<usize>) -> Result<usize> {
        let root = self.inode(n)? + 40;
        let mut last = [usize::MAX; 2];
        let mut cost = 0;
        for index in blocks {
            let (path, depth) = Self::indices(index)?;
            let mut base = root;
            for (level, &slot) in path[..depth].iter().enumerate() {
                if base != 0 {
                    base = self.zone(base + slot * 4)?;
                }
                if base != 0 {
                    continue;
                }
                if level + 1 == depth {
                    cost += 1;
                } else if last[level] != slot {
                    last[level] = slot;
                    cost += 1;
                }
            }
        }
        Ok(cost)
    }

    // Remove a leaf first, then empty index blocks up to the inode.
    fn punch_block(&mut self, n: u16, index: usize) -> Result<()> {
        let inode = self.inode(n)?;
        let (path, depth) = Self::indices(index)?;
        let mut base = inode + 40;
        let mut slots = [0; 3];
        for (pos, &offset) in path[..depth].iter().enumerate() {
            slots[pos] = base + offset * 4;
            base = self.zone(slots[pos])?;
            if base == 0 {
                return Ok(());
            }
        }
        self.free_zone(inode, slots[depth - 1])?;
        for &slot in slots[..depth - 1].iter().rev() {
            let table = self.zone(slot)?;
            if self.disk[table..table + BLOCK].iter().any(|&v| v != 0) {
                break;
            }
            self.free_zone(inode, slot)?;
        }
        Ok(())
    }

    pub fn change_range(&mut self, n: u16, range: Range<usize>, op: RangeOp) -> Result<()> {
        if self.mode(n)? & 0xf000 != FILE || range.start >= range.end {
            return Err(EINVAL);
        }
        if range.end > MAX_FILE {
            return Err(EFBIG);
        }
        self.remove_file_caps(n)?;
        let size = self.len(n)?;
        let blocks = range.start / BLOCK..range.end.div_ceil(BLOCK);
        let cost = if op == RangeOp::Punch {
            0
        } else {
            self.range_cost(n, blocks.clone())?
        };
        if cost > self.counts()[1] {
            return Err(ENOSPC);
        }
        let before = self.allocated(n)?;
        self.reserve_range(n, cost)?;
        let result = self.apply_range(n, range, op, size, blocks);
        self.end_reservation(n, before, cost)?;
        result
    }
    fn apply_range(
        &mut self,
        n: u16,
        range: Range<usize>,
        op: RangeOp,
        size: usize,
        blocks: Range<usize>,
    ) -> Result<()> {
        for index in blocks {
            let start = index * BLOCK;
            if op == RangeOp::Punch && start >= size {
                break;
            }
            let first = range.start.saturating_sub(start);
            let last = BLOCK.min(range.end - start);
            if op == RangeOp::Punch && first == 0 && last == BLOCK {
                self.punch_block(n, index)?;
                continue;
            }
            let block = if op == RangeOp::Punch {
                self.data_block(n, index)?
            } else {
                self.grow(n, index)?
            };
            if op != RangeOp::Allocate && block != 0 {
                self.bytes(block + first, last - first).fill(0);
            }
        }
        if op != RangeOp::Punch && range.end > size {
            self.resize(n, range.end)?;
        }
        Ok(())
    }
}
