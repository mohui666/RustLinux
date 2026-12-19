//! Linux x86-64 extended attribute entry points. Normalize the four
//! calling conventions before resolving paths and checking permissions.
use super::*;
use shared::fs::{acl, file_caps};

#[derive(Clone, Copy, PartialEq)]
enum Action {
    Set,
    Get,
    List,
    Remove,
}
struct Request {
    action: Action,
    fd: usize,
    path: usize,
    at: usize,
    name: usize,
    value: usize,
    size: usize,
    flags: usize,
}
impl Kernel<'_> {
    // xattr_args is a 64-bit user pointer followed by two 32-bit fields.
    fn xattr_args(&self, ptr: usize, len: usize) -> Result<[usize; 3]> {
        if len < 16 {
            return Err(EINVAL);
        }
        if len > PAGE {
            return Err(E2BIG);
        }
        let mut bytes = [0; PAGE];
        self.tasks[self.current]
            .space
            .read(ptr, &mut bytes[..len])?;
        if bytes[16..len].iter().any(|&byte| byte != 0) {
            return Err(E2BIG);
        }
        let [ptr, args] = *bytes.as_chunks::<8>().0.first_chunk::<2>().ok_or(EINVAL)?;
        let pair = args.as_chunks::<4>().0;
        Ok([
            usize::from_le_bytes(ptr),
            u32::from_le_bytes(pair[0]) as usize,
            u32::from_le_bytes(pair[1]) as usize,
        ])
    }
    fn xattr_request(&self, op: usize, [a, b, c, d, e, f]: [usize; 6]) -> Result<Request> {
        let action = match op {
            SETXATTR | LSETXATTR | FSETXATTR | SETXATTRAT => Action::Set,
            GETXATTR | LGETXATTR | FGETXATTR | GETXATTRAT => Action::Get,
            LISTXATTR | LLISTXATTR | FLISTXATTR | LISTXATTRAT => Action::List,
            REMOVEXATTR | LREMOVEXATTR | FREMOVEXATTR | REMOVEXATTRAT => Action::Remove,
            _ => return Err(ENOSYS),
        };
        let (fd, path, at, name, [value, size, flags]) = match op {
            SETXATTRAT | GETXATTRAT => (dirfd(a), b, c, d, self.xattr_args(e, f)?),
            LISTXATTRAT => (dirfd(a), b, c, 0, [d, e, 0]),
            REMOVEXATTRAT => (dirfd(a), b, c, d, [0; 3]),
            _ => {
                let (fd, path, at) = match op {
                    FSETXATTR | FGETXATTR | FLISTXATTR | FREMOVEXATTR => {
                        (dirfd(a), 0, AT_EMPTY_PATH)
                    }
                    LSETXATTR | LGETXATTR | LLISTXATTR | LREMOVEXATTR => {
                        (AT_FDCWD, a, AT_SYMLINK_NOFOLLOW)
                    }
                    _ => (AT_FDCWD, a, 0),
                };
                let args = match action {
                    Action::List => [b, c, 0],
                    Action::Set => [c, d, e as u32 as usize],
                    _ => [c, d, 0],
                };
                (fd, path, at, b, args)
            }
        };
        validate_flags(at, AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)?;
        if flags > 2 || (action != Action::Set && flags != 0) {
            return Err(EINVAL);
        }
        Ok(Request {
            action,
            fd,
            path,
            at,
            name,
            value,
            size,
            flags,
        })
    }
    fn xattr_node(&self, req: &Request) -> Result<(u16, Name)> {
        let mut bytes = [0; MAX_PATH];
        let path = if req.path == 0 && req.at & AT_EMPTY_PATH != 0 {
            ""
        } else {
            self.tasks[self.current].space.cstr(req.path, &mut bytes)?
        };
        if path.is_empty() {
            if req.at & AT_EMPTY_PATH == 0 {
                return Err(ENOENT);
            }
            let file = self.files.table[self.file(req.fd)?];
            if file.flags & O_PATH != 0 {
                return Err(EBADF);
            }
        }
        self.resolve_named(req.fd, path, req.at, self.tasks[self.current].id)
    }
    fn xattr_key<'b>(&self, ptr: usize, out: &'b mut [u8; NAME + 1]) -> Result<&'b [u8]> {
        // A Linux xattr name is a byte string. Do not require UTF-8.
        let space = &self.tasks[self.current].space;
        for i in 0..out.len() {
            space.read(ptr.checked_add(i).ok_or(EFAULT)?, &mut out[i..=i])?;
            if out[i] == 0 {
                if i == 0 {
                    return Err(ERANGE);
                }
                let key = &out[..i];
                if !key.starts_with(b"user.") && acl::index(key).is_none() && key != file_caps::KEY
                {
                    return Err(EOPNOTSUPP);
                }
                if i == 5 {
                    return Err(EINVAL);
                }
                return Ok(key);
            }
        }
        Err(ERANGE)
    }
    pub(super) fn xattr_call(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        let req = self.xattr_request(op, args)?;
        let mut key = [0; NAME + 1];
        let name = if req.action == Action::List {
            &[][..]
        } else {
            self.xattr_key(req.name, &mut key)?
        };
        let (node, entry) = self.xattr_node(&req)?;
        let writing = matches!(req.action, Action::Set | Action::Remove);
        if procfs::virtual_node(node) {
            return match req.action {
                Action::List => Ok(0),
                Action::Get => Err(EOPNOTSUPP),
                _ => Err(EROFS),
            };
        }
        let meta = self.fs.meta(node)?;
        let id = self.tasks[self.current].id;
        let is_acl = acl::index(name).is_some();
        let is_caps = name == file_caps::KEY;
        if req.action == Action::List || is_caps {
            // A dirty MAP_SHARED page revokes the capability xattr even
            // if the writer did not explicitly call msync.
            let now = self.now() as u32;
            self.mem.flush_pages(&mut self.fs, Some(node), now)?;
        } else if !is_acl {
            let kind = meta.mode & 0xf000;
            if !matches!(kind, FILE | DIR) {
                return Err(if writing { EPERM } else { ENODATA });
            }
            if writing && kind == DIR && meta.mode & 0o1000 != 0 {
                id.owner(meta)?;
            }
            self.fs.permit(node, &id, if writing { 2 } else { 4 })?;
        }
        let mut buf = [0; BLOCK];
        if writing {
            let value = if req.action == Action::Set {
                if req.size > 65536 {
                    return Err(E2BIG);
                }
                if req.size > BLOCK {
                    return Err(ERANGE);
                }
                self.tasks[self.current]
                    .space
                    .read(req.value, &mut buf[..req.size])?;
                Some(&buf[..req.size])
            } else {
                None
            };
            self.fs
                .set_xattr(node, name, value, req.flags, &id, self.now() as u32)?;
            self.notify_named(node, Some(entry), IN_ATTRIB);
            return Ok(0);
        }
        let (disk, index) = self.fs.split(node);
        let data = if req.action == Action::List {
            let len = disk.list_xattrs(index, &mut buf)?;
            &buf[..len]
        } else if is_caps {
            let data = disk.file_caps(index)?.ok_or(ENODATA)?.xattr();
            buf[..data.len()].copy_from_slice(&data);
            &buf[..data.len()]
        } else if is_acl {
            let len = disk.get_acl_xattr(index, name, &mut buf)?;
            &buf[..len]
        } else {
            disk.get_xattr(index, name)?
        };
        if req.size != 0 {
            if req.size < data.len() {
                return Err(ERANGE);
            }
            self.tasks[self.current]
                .space
                .write(&mut self.mem, req.value, data)?;
        }
        Ok(data.len())
    }
}
