//! The security.capability xattr contains interleaved low and high halves
//! of two 64-bit sets. A revision 3 record also identifies the UID of the
//! user namespace's root as seen from the filesystem.
use super::*;

pub const KEY: &[u8] = b"security.capability";
pub(super) const PREFIX: &[u8] = b"security.";
pub(super) const SHORT: &[u8] = b"capability";
pub(super) const INDEX: u8 = 6;
const EFFECTIVE: u32 = 1;
const REV2: u32 = 0x0200_0000;
const REV3: u32 = 0x0300_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileCaps {
    pub permitted: u64,
    pub inheritable: u64,
    pub effective: bool,
}

impl FileCaps {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let (words, tail) = bytes.as_chunks::<4>();
        let Some(([header, lo_p, lo_i, hi_p, hi_i], rest)) = words.split_first_chunk() else {
            return Err(EINVAL);
        };
        if !tail.is_empty() {
            return Err(EINVAL);
        }
        let magic = u32::from_le_bytes(*header);
        match (magic & !EFFECTIVE, rest) {
            (REV2, []) => {}
            (REV3, [uid]) => match u32::from_le_bytes(*uid) {
                0 => {}
                u32::MAX => return Err(EINVAL),
                // Only the initial user namespace is implemented.
                _ => return Err(EOPNOTSUPP),
            },
            _ => return Err(EINVAL),
        }
        let merge =
            |lo, hi| u64::from(u32::from_le_bytes(lo)) | u64::from(u32::from_le_bytes(hi)) << 32;
        Ok(Self {
            permitted: merge(*lo_p, *hi_p),
            inheritable: merge(*lo_i, *hi_i),
            effective: magic & EFFECTIVE != 0,
        })
    }

    /// Reads from the owning namespace return a revision 2 record even
    /// if the on-disk record has an explicit root ID of zero.
    pub fn xattr(self) -> [u8; 20] {
        let mut result = [0; 20];
        let fields = [
            REV2 | u32::from(self.effective),
            self.permitted as u32,
            self.inheritable as u32,
            (self.permitted >> 32) as u32,
            (self.inheritable >> 32) as u32,
        ];
        for (chunk, word) in result.as_chunks_mut::<4>().0.iter_mut().zip(fields) {
            *chunk = word.to_le_bytes();
        }
        result
    }
}

impl Fs<'_> {
    pub fn file_caps(&self, n: u16) -> Result<Option<FileCaps>> {
        match self.get_xattr(n, KEY) {
            Err(ENODATA) => Ok(None),
            Err(e) => Err(e),
            Ok(raw) => match FileCaps::parse(raw) {
                // An external filesystem can contain a record scoped to a
                // different namespace. It never grants capabilities here.
                Err(EOPNOTSUPP) => Ok(None),
                value => value.map(Some),
            },
        }
    }

    /// Revoke before mutating bytes, including writes through shared maps.
    /// A shared xattr block can require copy-on-write. If that fails the
    /// file data must not change while the old capabilities remain valid.
    pub fn remove_file_caps(&mut self, n: u16) -> Result<()> {
        match self.get_xattr(n, KEY) {
            Err(ENODATA) => Ok(()),
            Err(e) => Err(e),
            Ok(_) => self.set_xattr(n, KEY, None, 0),
        }
    }
}
