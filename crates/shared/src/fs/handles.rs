//! Linux ext2 file handles. Each inode slot retains i_generation on free;
//! a later allocation advances it even if the disk was remounted in between.
use super::*;

pub(super) const GENERATION: usize = 100;

impl Fs<'_> {
    pub(super) fn generation(&self, n: u16) -> Result<u32> {
        Ok(self.word(self.inode(n)? + GENERATION))
    }

    pub(super) fn new_generation(&self, n: u16) -> Result<u32> {
        let old = self.generation(n)?;
        let next = if old == 0 {
            self.generation(ROOT)?.wrapping_add(u32::from(n))
        } else {
            old.wrapping_add(1)
        };
        Ok(next.max(1))
    }

    pub fn file_handle(&self, n: u16) -> Result<[u32; 2]> {
        Ok([u32::from(n), self.generation(n)?])
    }

    pub fn decode_handle(&self, [number, generation]: [u32; 2]) -> Result<u16> {
        let n = u16::try_from(number).map_err(|_| ESTALE)?;
        let current = self.generation(n).map_err(|_| ESTALE)?;
        if generation != current || self.meta(n)?.links == 0 {
            return Err(ESTALE);
        }
        Ok(n)
    }

    // Regular files have no '..'. Find live entries and let the VFS choose
    // one that is reachable from the caller's root and optional anchor.
    pub fn aliases(&self, child: u16) -> impl Iterator<Item = Result<(u16, &str)>> {
        (ROOT..=INODES as u16).filter_map(move |parent| {
            let i = usize::from(parent);
            if (i <= RESERVED && parent != ROOT) || !self.used(IMAP, i - 1) {
                return None;
            }
            let off = TABLE + (i - 1) * INODE_SIZE;
            if self.u16(off) & 0xf000 != DIR || self.u16(off + 26) == 0 {
                return None;
            }
            match self.child_name(parent, child) {
                Ok(name) => Some(Ok((parent, name))),
                Err(ENOENT) => None,
                Err(error) => Some(Err(error)),
            }
        })
    }
}
