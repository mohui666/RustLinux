//! The volume buffer permanently retains all allocated ext2 blocks. Holes
//! have no backing block. Dirty state is tracked by *physical block*.
use super::*;
use core::ops::Range;
impl Fs<'_> {
    pub fn cached_block(&self, n: u16, page: usize) -> Result<Option<(&[u8], bool)>> {
        let pos = self.data_block(n, page)?;
        if pos == 0 {
            return Ok(None);
        }
        let index = pos / BLOCK;
        let dirty = self.dirty[index / 64] & (1 << (index % 64)) != 0;
        Ok(Some((&self.disk[pos..pos + BLOCK], dirty)))
    }

    // Write file data only, excluding unrelated data and metadata. If the
    // transport fails, leave the rejected block dirty for the next sync.
    pub fn flush_data(
        &mut self,
        n: u16,
        pages: Range<usize>,
        mut write: impl FnMut(usize, &[u8]) -> Result<()>,
    ) -> Result<()> {
        if self.mode(n)? & 0xf000 != FILE {
            return Err(EINVAL);
        }
        for page in pages.start..pages.end.min(self.len(n)?.div_ceil(BLOCK)) {
            let pos = self.data_block(n, page)?;
            if pos == 0 {
                continue;
            }
            let index = pos / BLOCK;
            let bit = 1 << (index % 64);
            if self.dirty[index / 64] & bit != 0 {
                write(index, &self.disk[pos..pos + BLOCK])?;
                self.dirty[index / 64] &= !bit;
            }
        }
        Ok(())
    }
}
