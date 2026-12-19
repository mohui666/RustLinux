//! Native x86-64 listmount and statmount. Paths use the same namespace and
//! live directory chain as procfs. The binary ABI returns unescaped strings.
use super::*;
use crate::vfs::{MountView, UNIQUE_ID_BASE};

const NAMESPACE: u64 = 1;
const ALL_MOUNTS: u64 = u64::MAX;
const REVERSE: u32 = 1;
const MAX_RESULTS: usize = 1_000_000;
const FIXED: usize = 512;
const SB_BASIC: u64 = 1;
const MNT_BASIC: u64 = 2;
const PROPAGATE_FROM: u64 = 4;
const MNT_ROOT: u64 = 8;
const MNT_POINT: u64 = 16;
const FS_TYPE: u64 = 32;
const MNT_NS_ID: u64 = 64;
const SB_SOURCE: u64 = 512;
const SUPPORTED_MASK: u64 = 4096;
const STRINGS: u64 = MNT_ROOT | MNT_POINT | FS_TYPE | SB_SOURCE;
const SUPPORTED: u64 = SB_BASIC | MNT_BASIC | PROPAGATE_FROM | MNT_NS_ID | STRINGS | SUPPORTED_MASK;

struct Request {
    id: u64,
    param: u64,
}

struct Record {
    bytes: [u8; FIXED + 2 * MAX_PATH + 16],
    size: usize,
}

impl Record {
    fn put32(&mut self, offset: usize, value: u32) {
        self.bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put64(&mut self, offset: usize, value: u64) {
        self.bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    fn string(&mut self, offset: usize, value: &[u8]) -> Result<()> {
        // Offsets are relative to the flexible array, immediately after
        // the 512-byte fixed header. Every string ends in a separate NUL.
        self.put32(offset, (self.size - FIXED) as u32);
        let end = self.size + value.len();
        self.bytes
            .get_mut(self.size..end)
            .ok_or(EOVERFLOW)?
            .copy_from_slice(value);
        *self.bytes.get_mut(end).ok_or(EOVERFLOW)? = 0;
        self.size = end + 1;
        Ok(())
    }
    fn encode(&mut self, mount: MountView<'_>, path: &[u8], mask: u64, limit: usize) -> Result<()> {
        self.put64(8, mask & SUPPORTED);
        if mask & SB_BASIC != 0 {
            self.put32(16, u32::from(mount.device >> 8));
            self.put32(20, u32::from(mount.device & 255));
            self.put64(24, mount.magic);
            self.put32(32, u32::from(mount.sb_readonly));
        }
        if mask & MNT_BASIC != 0 {
            self.put64(40, mount.unique());
            self.put64(48, UNIQUE_ID_BASE + mount.parent);
            self.put32(56, mount.id as u32);
            self.put32(60, mount.parent as u32);
            // The only namespace has private mounts and no propagation groups.
            self.put64(64, u64::from(mount.readonly));
            self.put64(72, 1 << 18);
        }
        if mask & MNT_NS_ID != 0 {
            self.put64(112, NAMESPACE);
        }
        if mask & SUPPORTED_MASK != 0 {
            self.put64(144, SUPPORTED);
        }
        for (bit, offset, value) in [
            (FS_TYPE, 36, mount.kind.as_bytes()),
            (MNT_ROOT, 104, b"/".as_slice()),
            (MNT_POINT, 108, path),
            (SB_SOURCE, 124, mount.source.as_bytes()),
        ] {
            if mask & bit != 0 {
                self.string(offset, value)?;
            }
        }
        if self.size > limit {
            if self.size > FIXED {
                return Err(EOVERFLOW);
            }
            // Older userspace can request a prefix of the fixed fields.
            self.size = limit;
        }
        self.put32(0, self.size as u32);
        Ok(())
    }
}

impl Kernel<'_> {
    fn mount_request(&self, pointer: usize) -> Result<Request> {
        let space = &self.tasks[self.current].space;
        let mut bytes = [0u8; PAGE];
        let mut size = [0; 4];
        space.read(pointer, &mut size)?;
        let len = u32::from_le_bytes(size) as usize;
        if len < 24 {
            return Err(EINVAL);
        }
        if len > PAGE {
            return Err(E2BIG);
        }
        space.read(pointer, &mut bytes[..len])?;
        if bytes[32..len.max(32)].iter().any(|&n| n != 0) {
            return Err(E2BIG);
        }
        let fields = bytes.as_chunks::<8>().0;
        let fd = (u64::from_le_bytes(fields[0]) >> 32) as usize;
        let id = u64::from_le_bytes(fields[1]);
        let param = u64::from_le_bytes(fields[2]);
        let namespace = u64::from_le_bytes(fields[3]);
        if id <= UNIQUE_ID_BASE || fd != 0 && namespace != 0 {
            return Err(EINVAL);
        }
        if fd != 0 {
            // No mount-namespace file descriptors currently exist.
            self.file(fd)?;
            return Err(EINVAL);
        }
        if namespace != 0 && namespace != NAMESPACE {
            return Err(ENOENT);
        }
        Ok(Request { id, param })
    }

    fn visible_mount(&self, id: u64) -> Result<MountView<'_>> {
        let mount = self
            .fs
            .mount_views()?
            .find(|m| m.unique() == id)
            .ok_or(ENOENT)?;
        self.in_root(mount.root)
            .map_err(|e| if e == EACCES { EPERM } else { e })?;
        Ok(mount)
    }

    fn list_mounts(
        &mut self,
        request: Request,
        out: usize,
        count: usize,
        reverse: bool,
    ) -> Result<usize> {
        if request.param != 0 && request.param <= UNIQUE_ID_BASE {
            return Err(EINVAL);
        }
        if request.id != ALL_MOUNTS {
            self.visible_mount(request.id)?;
        }
        let mut ids = [0u8; 3 * 8];
        let mut num = 0;
        // A namespace has at most the ext2 root, procfs and one RAM disk.
        let views = self.fs.mount_views()?;
        for entry in views {
            if request.id != ALL_MOUNTS
                && (entry.unique() == request.id || UNIQUE_ID_BASE + entry.parent != request.id)
            {
                continue;
            }
            let id = entry.unique();
            if request.param != 0
                && if reverse {
                    id >= request.param
                } else {
                    id <= request.param
                }
            {
                continue;
            }
            match self.in_root(entry.root) {
                Ok(()) => {}
                Err(EACCES | ENOENT) => continue,
                Err(err) => return Err(err),
            }
            ids[8 * num..8 * num + 8].copy_from_slice(&id.to_le_bytes());
            num += 1;
        }
        if reverse {
            ids[..8 * num].as_chunks_mut::<8>().0.reverse();
        }
        num = num.min(count);
        self.tasks[self.current]
            .space
            .write(&mut self.mem, out, &ids[..8 * num])?;
        Ok(num)
    }

    pub fn mount_query(
        &mut self,
        op: usize,
        req: usize,
        buf: usize,
        limit: usize,
        flags: usize,
    ) -> Result<usize> {
        let flags = flags as u32;
        let list = op == LISTMOUNT;
        if flags != 0 && !(list && flags == REVERSE) {
            return Err(EINVAL);
        }
        if list && limit > MAX_RESULTS {
            return Err(EOVERFLOW);
        }
        let request = self.mount_request(req)?;
        let bytes = if list { limit * 8 } else { limit };
        if buf.checked_add(bytes).is_none_or(|end| end > USER_END) {
            return Err(EFAULT);
        }
        if list {
            return self.list_mounts(request, buf, limit, flags == REVERSE);
        }
        let mount = self.visible_mount(request.id)?;
        let mut path = [0u8; MAX_PATH];
        let len = if request.param & MNT_POINT == 0 {
            0
        } else {
            self.dir_path(mount.root, &mut path)?
        };
        let mut result = Record {
            bytes: [0; FIXED + 2 * MAX_PATH + 16],
            size: FIXED,
        };
        result.encode(mount, &path[..len], request.param, limit)?;
        self.tasks[self.current]
            .space
            .write(&mut self.mem, buf, &result.bytes[..result.size])?;
        Ok(0)
    }
}
