//! A private volatile volume backs memfd inodes. Keep seals outside
//! the block format. A recycled inode starts with a new empty seal set.
use super::*;

pub(super) const ANON: usize = 2;
pub(super) const ANON_DEVICE: u16 = 0x00fd;
const SEAL: u8 = 1;
const SHRINK: u8 = 2;
const GROW: u8 = 4;
const WRITE_SEAL: u8 = 8;
const FUTURE_WRITE: u8 = 16;
const EXEC_SEAL: u8 = 32;
const WRITE_MASK: u8 = WRITE_SEAL | FUTURE_WRITE;
const ALL: u8 = SEAL | SHRINK | GROW | WRITE_MASK | EXEC_SEAL;

pub fn memfd(node: u16) -> bool {
    volume(node) == ANON
}

impl Vfs<'_> {
    pub fn seals(&self, node: u16) -> u8 {
        if memfd(node) {
            self.seals[usize::from(node & MASK)]
        } else {
            0
        }
    }
    pub(super) fn seal_mode(&self, node: u16, mode: u16) -> Result<()> {
        if self.seals(node) & EXEC_SEAL != 0 && (self.meta(node)?.mode ^ mode) & 0o111 != 0 {
            return Err(EPERM);
        }
        Ok(())
    }
    pub(super) fn seal_resize(&self, node: u16, len: usize) -> Result<()> {
        let seals = self.seals(node);
        if seals & (GROW | SHRINK) != 0 {
            let old = self.len(node)?;
            if (len > old && seals & GROW != 0) || (len < old && seals & SHRINK != 0) {
                return Err(EPERM);
            }
        }
        Ok(())
    }
    // F_SEAL_FUTURE_WRITE preserves mappings acquired before the seal.
    // Apply it at the write syscall and mmap boundaries, never during
    // writeback from an already established mapping.
    pub fn seal_write(&self, node: u16, pos: usize, len: usize) -> Result<()> {
        let seals = self.seals(node);
        if seals & WRITE_MASK != 0
            || (seals & GROW != 0 && pos.saturating_add(len) > self.len(node)?)
        {
            return Err(EPERM);
        }
        Ok(())
    }
    pub fn allow_shared_write(&self, node: u16) -> Result<()> {
        self.allow_write(node, false)?;
        if self.seals(node) & WRITE_MASK != 0 {
            return Err(EPERM);
        }
        Ok(())
    }
    pub fn seal_range(&self, node: u16, end: usize, op: sparse::RangeOp) -> Result<()> {
        let seals = self.seals(node);
        if (op != sparse::RangeOp::Allocate && seals & WRITE_MASK != 0)
            || (op != sparse::RangeOp::Punch && seals & GROW != 0 && end > self.len(node)?)
        {
            return Err(EPERM);
        }
        Ok(())
    }
}

impl Kernel<'_> {
    pub fn alloc_memfd(&mut self, noexec: bool, sealable: bool) -> Result<u16> {
        let permission = if noexec { 0o666 } else { 0o777 };
        let ino = self.fs.disks[ANON].tmpfile(FILE | permission)?;
        let node = encode(ANON, ino);
        self.fs.seals[usize::from(ino)] = if noexec {
            EXEC_SEAL
        } else if sealable {
            0
        } else {
            SEAL
        };
        let gid = self.tasks[self.current].id.fsgid;
        if let Err(e) = self.init_metadata(node, 0, gid, 0) {
            self.fs.reclaim(node)?;
            return Err(e);
        }
        Ok(node)
    }

    pub fn add_seals(&mut self, node: u16, requested: u32) -> Result<usize> {
        if requested & !u32::from(ALL) != 0 || !memfd(node) {
            return Err(EINVAL);
        }
        let old = self.fs.seals(node);
        if old & SEAL != 0 {
            return Err(EPERM);
        }
        let mut add = requested as u8;
        if add & EXEC_SEAL != 0 && self.fs.meta(node)?.mode & 0o111 != 0 {
            add |= SHRINK | GROW | WRITE_MASK;
        }
        if add & !old & WRITE_SEAL != 0 && self.writable_shared(node) {
            return Err(EBUSY);
        }
        self.fs.seals[usize::from(node & MASK)] = old | add;
        Ok(0)
    }
}
