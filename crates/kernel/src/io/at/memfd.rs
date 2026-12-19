//! Anonymous files have ordinary open file descriptions. Their name is
//! for procfs diagnostics only, and never participates in path lookup.
use super::*;
use crate::vfs::memfd;

const MFD_CLOEXEC: u32 = 1;
const MFD_ALLOW_SEALING: u32 = 2;
const MFD_HUGETLB: u32 = 4;
const MFD_NOEXEC_SEAL: u32 = 8;
const MFD_EXEC: u32 = 16;
const MFD_FLAGS: u32 = MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_HUGETLB | MFD_NOEXEC_SEAL | MFD_EXEC;
const HUGE_SIZE: u32 = 63 << 26;

impl Kernel<'_> {
    fn memfd_label(&self, pointer: usize) -> Result<Name> {
        let mut bytes = [0u8; NAME + 1];
        let prefix = b"memfd:";
        bytes[..prefix.len()].copy_from_slice(prefix);
        let space = &self.tasks[self.current].space;
        for i in prefix.len()..bytes.len() {
            let address = pointer.checked_add(i - prefix.len()).ok_or(EFAULT)?;
            space.read(address, &mut bytes[i..=i])?;
            if bytes[i] == 0 {
                return Name::memory(&bytes[..i]);
            }
        }
        Err(EINVAL)
    }

    pub fn memfd_create(&mut self, pointer: usize, flags: usize) -> Result<usize> {
        let flags = flags as u32;
        let huge = flags & MFD_HUGETLB != 0;
        let supported = if huge {
            MFD_FLAGS | HUGE_SIZE
        } else {
            MFD_FLAGS
        };
        if flags & !supported != 0
            || flags & (MFD_NOEXEC_SEAL | MFD_EXEC) == MFD_NOEXEC_SEAL | MFD_EXEC
        {
            return Err(EINVAL);
        }
        if huge {
            return Err(EOPNOTSUPP);
        }
        let name = self.memfd_label(pointer)?;
        self.free_fd()?;
        self.files.available()?;
        let node =
            self.alloc_memfd(flags & MFD_NOEXEC_SEAL != 0, flags & MFD_ALLOW_SEALING != 0)?;
        let mode = RDWR | LARGEFILE | if flags & MFD_CLOEXEC != 0 { CLOEXEC } else { 0 };
        match self.finish_open(node, true, name, mode) {
            Ok(fd) => Ok(fd),
            Err(e) => {
                self.fs.reclaim(node)?;
                Err(e)
            }
        }
    }

    pub(in crate::io) fn memfd_seals(
        &mut self,
        index: usize,
        op: usize,
        arg: usize,
    ) -> Result<usize> {
        let f = self.files.table[index];
        if f.flags & O_PATH != 0 {
            return Err(EBADF);
        }
        let Kind::Disk(node) = f.kind else {
            return Err(EINVAL);
        };
        if op == 1033 {
            if f.flags & 3 == RDONLY {
                return Err(EPERM);
            }
            self.add_seals(node, arg as u32)
        } else if memfd(node) {
            Ok(self.fs.seals(node).into())
        } else {
            Err(EINVAL)
        }
    }
}
