//! Native file_handle ABI. The ext2 payload is an inode/generation pair,
//! followed by the same pair for the parent of a connectable non-directory.
use super::*;
use crate::vfs::UNIQUE_ID_BASE;

const FID: usize = 0x200;
const MOUNT_UNIQUE: usize = 1;
const CONNECTABLE: usize = 2;
const MAX_HANDLE: usize = 128;
const INO_GEN: u32 = 1;
const INO_GEN_PARENT: u32 = 2;
const IS_CONNECTED: u32 = 0x1_0000;
const IS_DIR: u32 = 0x2_0000;

impl Kernel<'_> {
    fn handle_header(&self, ptr: usize) -> Result<(usize, u32)> {
        let mut bytes = [0u8; 8];
        self.tasks[self.current].space.read(ptr, &mut bytes)?;
        let words = bytes.as_chunks::<4>().0;
        let size = u32::from_le_bytes(words[0]) as usize;
        if size > MAX_HANDLE {
            return Err(EINVAL);
        }
        Ok((size, u32::from_le_bytes(words[1])))
    }

    fn name_handle(
        &mut self,
        fd: usize,
        ptr: usize,
        out: usize,
        mount: usize,
        flags: usize,
    ) -> Result<usize> {
        validate_flags(
            flags,
            AT_SYMLINK_FOLLOW | AT_EMPTY_PATH | FID | MOUNT_UNIQUE | CONNECTABLE,
        )?;
        let connected = flags & CONNECTABLE != 0;
        if connected && flags & (AT_EMPTY_PATH | FID) != 0 {
            return Err(EINVAL);
        }
        let task = &self.tasks[self.current];
        let mut path = [0; MAX_PATH];
        let path = if ptr == 0 && flags & AT_EMPTY_PATH != 0 {
            ""
        } else {
            task.space.cstr(ptr, &mut path)?
        };
        let follow = if flags & AT_SYMLINK_FOLLOW == 0 {
            AT_SYMLINK_NOFOLLOW
        } else {
            0
        };
        let (node, name) =
            self.resolve_named(fd, path, follow | (flags & AT_EMPTY_PATH), task.id)?;
        if procfs::virtual_node(node) || crate::vfs::memfd(node) {
            return Err(EOPNOTSUPP);
        }
        let directory = self.fs.is_dir(node)?;
        if directory {
            self.in_root(node)?;
        } else if name.parent != 0 {
            self.in_root(name.parent)?;
        }
        let (capacity, _) = self.handle_header(out)?;
        let (disk, index) = self.fs.split(node);
        let [ino, generation] = disk.file_handle(index)?;
        let mut fields = [8, INO_GEN, ino, generation, 0, 0];
        if connected {
            if directory {
                fields[1] |= IS_CONNECTED | IS_DIR;
            } else {
                if name.parent == 0 || name.is_deleted() {
                    return Err(ESTALE);
                }
                let (fs, d) = self.fs.split(name.parent);
                let [parent, pgen] = fs.file_handle(d)?;
                fields = [
                    16,
                    INO_GEN_PARENT | IS_CONNECTED,
                    ino,
                    generation,
                    parent,
                    pgen,
                ];
            }
        }
        let mut bytes = [0; 24];
        for (word, field) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(fields) {
            *word = field.to_le_bytes();
        }
        let id = self.fs.mount_id(self.fs.dev(node)).ok_or(ESTALE)?;
        let space = &mut self.tasks[self.current].space;
        if flags & MOUNT_UNIQUE != 0 {
            space.write(&mut self.mem, mount, &(id + UNIQUE_ID_BASE).to_le_bytes())?;
        } else {
            space.write(&mut self.mem, mount, &(id as u32).to_le_bytes())?;
        }
        let required = fields[0] as usize;
        if capacity < required {
            space.write(&mut self.mem, out, &bytes[..8])?;
            return Err(EOVERFLOW);
        }
        space.write(&mut self.mem, out, &bytes[..8 + required])?;
        Ok(0)
    }

    fn open_handle(&mut self, fd: usize, ptr: usize, flags: usize) -> Result<usize> {
        let (len, kind) = self.handle_header(ptr)?;
        if len == 0 || kind & 0xfffc_0000 != 0 {
            return Err(EINVAL);
        }
        let anchor = self.empty_node(fd)?;
        let t = &self.tasks[self.current];
        t.id.require(caps::DAC_READ_SEARCH)?;
        let mut payload = [0; MAX_HANDLE];
        t.space
            .read(ptr.checked_add(8).ok_or(EFAULT)?, &mut payload[..len])?;
        let words = payload.as_chunks::<4>().0;
        let object = [u32::from_le_bytes(words[0]), u32::from_le_bytes(words[1])];
        let parent = match kind & 0xffff {
            INO_GEN if len >= 8 => None,
            INO_GEN_PARENT if len >= 16 => {
                Some([u32::from_le_bytes(words[2]), u32::from_le_bytes(words[3])])
            }
            _ => return Err(ESTALE),
        };
        let (node, name) = self.resolve_handle(
            anchor,
            object,
            parent,
            kind & IS_CONNECTED != 0,
            kind & IS_DIR != 0,
        )?;
        let flags = if flags & O_PATH != 0 {
            flags & PATH_FLAGS
        } else {
            flags
        };
        validate_flags(flags, OPEN_FLAGS & !(TMPFILE_BIT | CREAT))?;
        if flags & 3 == 3 {
            return Err(EINVAL);
        }
        let kind = self.fs.meta(node)?.mode & 0xf000;
        if kind == LINK_MODE && flags & O_PATH == 0 {
            return Err(ELOOP);
        }
        if flags & DIRECTORY != 0 && kind != DIR {
            return Err(ENOTDIR);
        }
        self.finish_open(node, false, name, flags)
    }

    pub fn handle_call(
        &mut self,
        op: usize,
        a: usize,
        b: usize,
        c: usize,
        d: usize,
        e: usize,
    ) -> Result<usize> {
        let fd = dirfd(a);
        if op == NAME_TO_HANDLE_AT {
            self.name_handle(fd, b, c, d, e as u32 as usize)
        } else {
            self.open_handle(fd, b, c as u32 as usize)
        }
    }
}
