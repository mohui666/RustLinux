//! Unnamed files and atomic exchange of two directory entries.
use super::*;

impl Fs<'_> {
    /// Allocate a live regular inode without adding a directory entry.
    /// Its first link publishes it, otherwise the final close reclaims it.
    pub fn tmpfile(&mut self, mode: u16) -> Result<u16> {
        self.tmpfile_owned(mode, [0; 2])
    }
    pub fn tmpfile_owned(&mut self, mode: u16, owner: [u32; 2]) -> Result<u16> {
        if mode & 0xf000 != FILE {
            return Err(EINVAL);
        }
        let n = self.new_inode(mode, owner)?;
        self.links(n, -1)?;
        Ok(n)
    }
    // Resolve '..' and reject ancestor cycles before changing either side.
    fn exchange_parent(&self, node: u16, src: u16, dst: u16) -> Result<Option<usize>> {
        if !self.is_dir(node)? || src == dst {
            return Ok(None);
        }
        let (parent, pos) = self.find(node, "..")?;
        if parent != src || self.meta(src)?.links < 3 {
            return Err(EIO);
        }
        let mut ancestor = dst;
        for _ in 0..INODES {
            if ancestor == node {
                return Err(EINVAL);
            }
            if ancestor == ROOT {
                return Ok(Some(self.entry_location(node, pos)?));
            }
            ancestor = self.find(ancestor, "..")?.0;
        }
        Err(ELOOP)
    }
    pub fn exchange(&mut self, src: u16, from: &str, dst: u16, to: &str) -> Result<()> {
        if from.contains('/') || to.contains('/') {
            return Err(EINVAL);
        }
        self.parent(src, from)?;
        self.parent(dst, to)?;
        let (a, first) = self.find(src, from)?;
        let (b, second) = self.find(dst, to)?;
        if a == ROOT || b == ROOT {
            return Err(EBUSY);
        }
        if a == b {
            return Ok(());
        }
        let left = self.entry_location(src, first)?;
        let right = self.entry_location(dst, second)?;
        let parent_a = self.exchange_parent(a, src, dst)?;
        let parent_b = self.exchange_parent(b, dst, src)?;
        let delta = i16::from(parent_b.is_some()) - i16::from(parent_a.is_some());
        let src_slot = self.inode(src)? + 26;
        let dst_slot = self.inode(dst)? + 26;
        let src_links = self.u16(src_slot).checked_add_signed(delta).ok_or(EMLINK)?;
        let dst_links = self
            .u16(dst_slot)
            .checked_add_signed(-delta)
            .ok_or(EMLINK)?;
        // Every lookup and count adjustment has succeeded. Swapping inode
        // numbers fits the original slots, even on a completely full disk.
        self.put32(left, u32::from(b));
        self.put32(right, u32::from(a));
        if let Some(offset) = parent_a {
            self.put32(offset, u32::from(dst));
        }
        if let Some(offset) = parent_b {
            self.put32(offset, u32::from(src));
        }
        if delta != 0 {
            self.put16(src_slot, src_links);
            self.put16(dst_slot, dst_links);
        }
        Ok(())
    }
}
