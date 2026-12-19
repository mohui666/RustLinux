//! ext2 inode flags. The x86-64 file_attr and fsxattr interfaces use
//! XFS flag numbers. FS_IOC_*FLAGS uses ext2 i_flags even on 64-bit hosts.
use super::*;

const FILE_ATTR_SIZE: usize = 24;
const FSXATTR_SIZE: usize = 28;
const GETFLAGS: u32 = 0x8008_6601;
const SETFLAGS: u32 = 0x4008_6602;
const FSGETXATTR: u32 = 0x801c_581f;
const FSSETXATTR: u32 = 0x401c_5820;
const PROTECTED: u32 = IMMUTABLE | APPEND_ONLY;
const SUPPORTED: u32 = PROTECTED | NO_DUMP | NO_ATIME;
const XFLAGS: [(u32, u32); 4] = [
    (IMMUTABLE, 0x08),
    (APPEND_ONLY, 0x10),
    (NO_ATIME, 0x40),
    (NO_DUMP, 0x80),
];
const XFLAGS_VALID: u32 = 0x8001_fffb;
const XFLAGS_READONLY: u32 = 0x8000_0002;

fn xflags(flags: u32) -> u32 {
    let mut result = 0;
    for (disk, xflag) in XFLAGS {
        if flags & disk != 0 {
            result |= xflag;
        }
    }
    result
}

fn from_xflags(mut bits: u32, fields: &[u8]) -> Result<u32> {
    // extsize, nextents, projid and cowextsize. nextents is output only.
    if fields[..4] != [0; 4] || fields[8..16] != [0; 8] {
        return Err(EOPNOTSUPP);
    }
    bits &= !XFLAGS_READONLY;
    let mut result = 0;
    for (disk, xflag) in XFLAGS {
        if bits & xflag != 0 {
            result |= disk;
            bits &= !xflag;
        }
    }
    if bits != 0 {
        return Err(EOPNOTSUPP);
    }
    Ok(result)
}

impl Kernel<'_> {
    fn inode_flags(&self, node: u16) -> Result<u32> {
        let m = self.fs.meta(node)?;
        if procfs::virtual_node(node) || !matches!(m.mode & 0xf000, FILE | DIR) {
            return Err(EOPNOTSUPP);
        }
        Ok(m.flags & SUPPORTED)
    }

    fn set_inode_flags(&mut self, node: u16, name: Name, flags: u32) -> Result<usize> {
        self.fs.writable(node)?;
        let old = self.inode_flags(node)?;
        let id = self.tasks[self.current].id;
        let mut m = self.fs.meta(node)?;
        id.owner(m)?;
        if flags & !SUPPORTED != 0 {
            return Err(EOPNOTSUPP);
        }
        if (flags ^ old) & PROTECTED != 0 {
            id.require(caps::LINUX_IMMUTABLE)?;
            // Never leave a writable alias that can change a protected inode
            // between a user store and the next page-cache writeback.
            if flags & PROTECTED != 0 && self.writable_shared(node) {
                return Err(EBUSY);
            }
        }
        m.flags = (m.flags & !SUPPORTED) | flags;
        m.changed = self.now() as u32;
        self.fs.update(node, m)?;
        self.notify_named(node, Some(name), IN_ATTRIB);
        Ok(0)
    }

    pub(super) fn file_attr_call(
        &mut self,
        op: usize,
        [fd, path, ptr, len, at, _]: [usize; 6],
    ) -> Result<usize> {
        let at = at as u32 as usize;
        validate_flags(at, AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)?;
        if len > PAGE {
            return Err(E2BIG);
        }
        if len < FILE_ATTR_SIZE {
            return Err(EINVAL);
        }
        let mut buf = [0u8; PAGE];
        let task = &self.tasks[self.current];
        let flags = if op == FILE_SETATTR {
            task.space.read(ptr, &mut buf[..len])?;
            if buf[FILE_ATTR_SIZE..len].iter().any(|&byte| byte != 0) {
                return Err(E2BIG);
            }
            let bits = u64::from_le_bytes(buf.as_chunks::<8>().0[0]);
            if bits & !u64::from(XFLAGS_VALID) != 0 {
                return Err(EINVAL);
            }
            Some(from_xflags(bits as u32, &buf[8..FILE_ATTR_SIZE])?)
        } else {
            None
        };
        let mut text = [0; MAX_PATH];
        let path = if path == 0 && at & AT_EMPTY_PATH != 0 {
            ""
        } else {
            task.space.cstr(path, &mut text)?
        };
        let (node, name) = self.resolve_named(dirfd(fd), path, at, task.id)?;
        if let Some(flags) = flags {
            return self.set_inode_flags(node, name, flags);
        }
        buf[..8].copy_from_slice(&u64::from(xflags(self.inode_flags(node)?)).to_le_bytes());
        self.tasks[self.current]
            .space
            .write(&mut self.mem, ptr, &buf[..len])?;
        Ok(0)
    }

    pub(in crate::io) fn attr_ioctl(
        &mut self,
        index: usize,
        node: u16,
        request: usize,
        ptr: usize,
    ) -> Result<usize> {
        if self.files.table[index].flags & O_PATH != 0 {
            return Err(EBADF);
        }
        let req = request as u32;
        let len = match req {
            // The request encodes a long, but the argument is an int pointer.
            GETFLAGS | SETFLAGS => 4,
            FSGETXATTR | FSSETXATTR => FSXATTR_SIZE,
            _ => return Err(ENOTTY),
        };
        let flags = self
            .inode_flags(node)
            .map_err(|e| if e == EOPNOTSUPP { ENOTTY } else { e })?;
        let mut data = [0u8; FSXATTR_SIZE];
        let space = &mut self.tasks[self.current].space;
        if matches!(req, GETFLAGS | FSGETXATTR) {
            let bits = if req == GETFLAGS {
                flags
            } else {
                xflags(flags)
            };
            data[..4].copy_from_slice(&bits.to_le_bytes());
            space.write(&mut self.mem, ptr, &data[..len])?;
            return Ok(0);
        }
        space.read(ptr, &mut data[..len])?;
        let bits = u32::from_le_bytes(data.as_chunks::<4>().0[0]);
        let flags = if req == SETFLAGS {
            bits
        } else {
            from_xflags(bits, &data[4..20])?
        };
        self.set_inode_flags(node, self.files.names[index], flags)
    }
}
