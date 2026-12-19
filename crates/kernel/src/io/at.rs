//! Native x86-64 directory-relative operations and batched directory reads.
mod attr;
mod handles;
mod memfd;
mod mount_api;
pub(super) use mount_api::Context;
mod mounts;
mod sparse;
mod xattr;
use super::*;
use crate::io::inotify::{IN_ATTRIB, IN_MODIFY, IN_OPEN};
use crate::system::{Credentials, caps};
use crate::vfs::{IN_ROOT, Location, Name};
use shared::fs::LINK_MODE;

const NO_AUTOMOUNT: usize = 0x800;
const STATX_SYNC: usize = 0x6000;
const STATX_RESERVED: usize = 1 << 31;
const STATX_BASIC_STATS: u32 = 0x07ff;
const STATX_MNT_ID: u32 = 0x1000;
const STATX_MNT_ID_UNIQUE: u32 = 0x4000;
const STATX_ATTR_MOUNT_ROOT: u64 = 0x2000;
const NOCTTY: usize = 0o400;
pub(super) const LARGEFILE: usize = 0o100000;
const SYNC_FLAGS: usize = 0o4010000;
const PATH_FLAGS: usize = O_PATH | DIRECTORY | CLOEXEC | NOFOLLOW;
const TMPFILE_BIT: usize = TMPFILE & !DIRECTORY;
const OPEN_FLAGS: usize = 3
    | CREAT
    | TMPFILE_BIT
    | EXCL
    | NOCTTY
    | TRUNC
    | APPEND
    | NONBLOCK
    | PATH_FLAGS
    | LARGEFILE
    | SYNC_FLAGS;
const UTIME_NOW: i64 = (1 << 30) - 1;
const UTIME_OMIT: i64 = UTIME_NOW - 1;

fn validate_flags(flags: usize, allowed: usize) -> Result<()> {
    if flags & !allowed != 0 {
        Err(EINVAL)
    } else {
        Ok(())
    }
}

// Empty-path hard links need the opener's credentials or CAP_DAC_READ_SEARCH. umask
// affects creation modes, and unused supplementary slots do not identify a user.
fn same_opener(a: &Credentials, b: &Credentials) -> bool {
    (a.uid, a.euid, a.saved_uid) == (b.uid, b.euid, b.saved_uid)
        && (a.gid, a.egid, a.saved_gid) == (b.gid, b.egid, b.saved_gid)
        && (a.fsuid, a.fsgid) == (b.fsuid, b.fsgid)
        && a.caps == b.caps
        && a.groups[..a.count] == b.groups[..b.count]
}

// Syscall arguments declared as int can arrive zero- or sign-extended.
fn dirfd(raw: usize) -> usize {
    raw as i32 as isize as usize
}

impl Kernel<'_> {
    fn base_at(&self, fd: usize, path: &str, policy: usize) -> Result<u16> {
        let t = &self.tasks[self.current];
        if path.starts_with('/') && policy & IN_ROOT == 0 {
            return Ok(t.root);
        }
        if fd == AT_FDCWD {
            return Ok(t.cwd);
        }
        let f = self.files.table[self.file(fd)?];
        let Kind::Disk(n) = f.kind else {
            return Err(ENOTDIR);
        };
        if procfs::virtual_node(n) && self.proc_id(n)? != f.proc_pid {
            return Err(ENOENT);
        }
        self.in_root(n)?;
        Ok(n)
    }

    fn empty_node(&self, fd: usize) -> Result<u16> {
        if fd == AT_FDCWD {
            return Ok(self.tasks[self.current].cwd);
        }
        let (n, _) = self.disk_fd(fd)?;
        if procfs::virtual_node(n) && self.proc_id(n)? != self.files.table[self.file(fd)?].proc_pid
        {
            return Err(ENOENT);
        }
        Ok(n)
    }

    pub(crate) fn resolve_named(
        &self,
        fd: usize,
        path: &str,
        flags: usize,
        id: Credentials,
    ) -> Result<(u16, Name)> {
        if path.is_empty() {
            if flags & AT_EMPTY_PATH == 0 {
                return Err(ENOENT);
            }
            let name = if fd == AT_FDCWD {
                Name::EMPTY
            } else {
                self.files.names[self.file(fd)?]
            };
            return Ok((self.empty_node(fd)?, name));
        }
        let start = self.base_at(fd, path, 0)?;
        match self.locate(start, path, flags, 0, id, &mut [0; MAX_PATH])? {
            Location::Found(n, name) => Ok((n, name)),
            Location::Missing(_) => Err(ENOENT),
        }
    }

    /// Select the inode and the exact linked name in one walk. The ELF
    /// loader still checks execute permissions for the program and loader.
    pub fn exec_target(&self, fd: usize, path: &str, flags: usize) -> Result<(u16, Name)> {
        validate_flags(flags, AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW)?;
        let fd = dirfd(fd);
        let target = if path.is_empty() {
            if flags & AT_EMPTY_PATH == 0 {
                return Err(ENOENT);
            }
            if fd == AT_FDCWD {
                return Err(EACCES);
            }
            let index = self.file(fd)?;
            let Kind::Disk(node) = self.files.table[index].kind else {
                return Err(EACCES);
            };
            if procfs::virtual_node(node) && self.proc_id(node)? != self.files.table[index].proc_pid
            {
                return Err(ENOENT);
            }
            let name = self.files.names[index];
            if name.parent != 0 {
                self.in_root(name.parent)?;
            }
            (node, name)
        } else {
            self.resolve_named(fd, path, flags, self.tasks[self.current].id)?
        };
        match self.fs.meta(target.0)?.mode & 0xf000 {
            LINK_MODE if flags & AT_SYMLINK_NOFOLLOW != 0 => Err(ELOOP),
            FILE if !procfs::virtual_node(target.0) => Ok(target),
            _ => Err(EACCES),
        }
    }

    /// Linux passes a synthetic /dev/fd path to script interpreters and
    /// AT_EXECFN when execution is relative to a descriptor.
    pub fn exec_path<'a>(
        &self,
        fd: usize,
        path: &'a str,
        out: &'a mut [u8; MAX_PATH],
    ) -> Result<&'a str> {
        use core::fmt::Write;
        let fd = dirfd(fd);
        if path.starts_with('/') || fd == AT_FDCWD {
            return Ok(path);
        }
        let mut text = crate::syscall::Text::new();
        write!(text, "/dev/fd/{fd}").map_err(|_| ENAMETOOLONG)?;
        if !path.is_empty() {
            write!(text, "/{path}").map_err(|_| ENAMETOOLONG)?;
        }
        let data = text.as_bytes();
        if data.len() >= out.len() {
            return Err(ENAMETOOLONG);
        }
        out[..data.len()].copy_from_slice(data);
        core::str::from_utf8(&out[..data.len()]).map_err(|_| EINVAL)
    }

    pub(super) fn open_at(
        &mut self,
        fd: usize,
        path: &str,
        flags: usize,
        mode: usize,
        policy: usize,
    ) -> Result<usize> {
        let flags = if flags & O_PATH != 0 {
            flags & PATH_FLAGS
        } else {
            flags
        };
        validate_flags(flags, OPEN_FLAGS)?;
        let temporary = flags & TMPFILE_BIT != 0;
        if flags & 3 == 3
            || flags & (DIRECTORY | CREAT) == DIRECTORY | CREAT
            || temporary && (flags & DIRECTORY == 0 || flags & 3 == RDONLY)
        {
            return Err(EINVAL);
        }
        self.free_fd()?;
        self.files.available()?;
        let start = self.base_at(dirfd(fd), path, policy)?;
        let exclusive = flags & (CREAT | EXCL) == CREAT | EXCL;
        let follow = if exclusive || flags & NOFOLLOW != 0 {
            AT_SYMLINK_NOFOLLOW
        } else {
            0
        };
        let mut buf = [0; MAX_PATH];
        let id = self.tasks[self.current].id;
        let (n, new, name) = match self.locate(start, path, follow, policy, id, &mut buf)? {
            Location::Found(..) if exclusive => return Err(EEXIST),
            Location::Found(n, name) => {
                let kind = self.fs.meta(n)?.mode & 0xf000;
                if kind == LINK_MODE && flags & O_PATH == 0 {
                    return Err(ELOOP);
                }
                if flags & DIRECTORY != 0 && kind != DIR {
                    return Err(ENOTDIR);
                }
                if flags & CREAT != 0 && kind == DIR {
                    return Err(EISDIR);
                }
                if temporary {
                    self.landlock_new_file(n, flags)?;
                    let child = self.create_tmpfile(n, mode, flags & EXCL == 0)?;
                    (child, true, Name::anonymous(n, child))
                } else {
                    (n, false, name)
                }
            }
            Location::Missing(name) if flags & CREAT != 0 => {
                self.landlock_new_file(name.parent, flags)?;
                let node =
                    self.create_child(name.parent, name.as_str()?, FILE | (mode as u16 & 0o7777))?;
                (node, true, name)
            }
            Location::Missing(..) => return Err(ENOENT),
        };
        self.finish_open(n, new, name, flags)
    }
    fn finish_open(&mut self, n: u16, new: bool, name: Name, flags: usize) -> Result<usize> {
        let fd = match self.open_node(n, new, flags, &name) {
            Ok(fd) => fd,
            Err(error) => {
                if flags & TMPFILE_BIT != 0 {
                    self.fs.reclaim(n)?;
                }
                return Err(error);
            }
        };
        let index = self.file(fd)?;
        self.files.names[index] = name;
        self.files.opened_by[index] = self.tasks[self.current].id;
        if !new && flags & TRUNC != 0 {
            self.notify_file(index, IN_MODIFY);
        }
        self.notify_file(index, IN_OPEN);
        Ok(fd)
    }
    pub fn proc_fd_label(
        &self,
        task: usize,
        fd: usize,
        out: &mut crate::syscall::Text,
    ) -> Result<bool> {
        use core::fmt::Write;
        let index = self.files.views[self.tasks[task].files_id]
            .fds
            .get(fd)
            .copied()
            .flatten()
            .ok_or(ENOENT)?;
        match self.files.table[index].kind {
            // A pipe's two descriptions share a single pipe slot. A socket
            // retains its description index through dup and fork.
            Kind::Reader(p) | Kind::Writer(p) => write!(out, "pipe:[{}]", p + 1),
            Kind::Socket(_) => write!(out, "socket:[{}]", index + 1),
            Kind::FsContext(_) => out.write_str("anon_inode:[fscontext]"),
            Kind::Ruleset(_) => out.write_str("anon_inode:[landlock-ruleset]"),
            Kind::Secret(_) => out.write_str("/secretmem (deleted)"),
            Kind::Event => self.files.events.proc_event_link(index, out),
            Kind::Console => {
                let tty = self.resolve("/dev/tty0")?;
                let meta = self.fs.meta(tty)?;
                if meta.mode & 0xf000 != CHAR || meta.device != 0x400 {
                    return Err(ENOENT);
                }
                out.write_str("/dev/tty0")
            }
            _ => return Ok(false),
        }
        .map_err(|_| EIO)?;
        Ok(true)
    }

    pub fn proc_fd_info(&self, i: usize, fd: usize) -> Result<(usize, usize, Option<u16>, Name)> {
        let task = &self.tasks[i];
        let index = self.files.views[task.files_id]
            .fds
            .get(fd)
            .copied()
            .flatten()
            .ok_or(ENOENT)?;
        let file = self.files.table[index];
        let node = match file.kind {
            Kind::Disk(n) | Kind::Terminal(n, _) | Kind::Device(n, _) => Some(n),
            _ => None,
        };
        if let Some(n) = node
            && procfs::virtual_node(n)
            && self.proc_id(n)? != file.proc_pid
        {
            return Err(ENOENT);
        }
        let cloexec = if self.files.views[task.files_id].cloexec & (1 << fd) != 0 {
            CLOEXEC
        } else {
            0
        };
        Ok((
            file.pos,
            file.flags | cloexec,
            node,
            self.files.names[index],
        ))
    }

    pub(super) fn open_how(&self, ptr: usize, size: usize) -> Result<[usize; 3]> {
        if size < 24 {
            return Err(EINVAL);
        }
        if size > PAGE {
            return Err(E2BIG);
        }
        let mut bytes = [0; PAGE];
        self.tasks[self.current]
            .space
            .read(ptr, &mut bytes[..size])?;
        if bytes[24..size].iter().any(|&x| x != 0) {
            return Err(E2BIG);
        }
        let words = bytes.as_chunks::<8>().0;
        let flags = usize::from_le_bytes(words[0]);
        let mode = usize::from_le_bytes(words[1]);
        validate_flags(
            flags,
            if flags & O_PATH != 0 {
                PATH_FLAGS
            } else {
                OPEN_FLAGS
            },
        )?;
        if mode & !0o7777 != 0 || mode != 0 && flags & (CREAT | TMPFILE_BIT) == 0 {
            return Err(EINVAL);
        }
        Ok([flags, mode, usize::from_le_bytes(words[2])])
    }

    fn at_stat(&self, fd: usize, path: &str, flags: usize) -> Result<(Stat, Option<u32>)> {
        if path.is_empty() {
            if flags & AT_EMPTY_PATH == 0 {
                return Err(ENOENT);
            }
            if fd != AT_FDCWD {
                return self.stat_data(None, fd);
            }
            return self.stat_data(Some(self.tasks[self.current].cwd), 0);
        }
        let start = self.base_at(fd, path, 0)?;
        self.stat_data(Some(self.resolve_at(start, path, flags)?), 0)
    }

    fn times_at(&mut self, n: u16, name: Name, pointer: usize, micros: bool) -> Result<usize> {
        let now = self.now() as u32;
        let mut times = [(0i64, UTIME_NOW); 2];
        let task = &self.tasks[self.current];
        if pointer != 0 {
            let mut bytes = [0; 32];
            task.space.read(pointer, &mut bytes)?;
            for (time, raw) in times.iter_mut().zip(bytes.as_chunks::<16>().0) {
                let words = raw.as_chunks::<8>().0;
                *time = (i64::from_le_bytes(words[0]), i64::from_le_bytes(words[1]));
                if micros {
                    if !(0..1_000_000).contains(&time.1) {
                        return Err(EINVAL);
                    }
                    time.1 *= 1000;
                } else if !matches!(time.1, UTIME_NOW | UTIME_OMIT | 0..=999_999_999) {
                    return Err(EINVAL);
                }
            }
        }
        if times.iter().all(|&(_, nsec)| nsec == UTIME_OMIT) {
            return Ok(0);
        }
        self.fs.allow_write(n, false)?;
        let mut meta = self.fs.meta(n)?;
        if times.iter().all(|&(_, nsec)| nsec == UTIME_NOW) {
            task.id
                .owner(meta)
                .or_else(|_| self.fs.permit(n, &task.id, 2))?;
        } else {
            task.id.owner(meta)?;
        }
        // This ext2 format has one-second timestamp resolution.
        for (field, (sec, nsec)) in [&mut meta.accessed, &mut meta.time].into_iter().zip(times) {
            *field = match nsec {
                UTIME_OMIT => *field,
                UTIME_NOW => now,
                _ => u32::try_from(sec).map_err(|_| EOVERFLOW)?,
            };
        }
        meta.changed = now;
        self.fs.update(n, meta)?;
        self.notify_named(n, Some(name), IN_ATTRIB);
        Ok(0)
    }

    pub(super) fn at_metadata(
        &mut self,
        op: usize,
        fd: usize,
        path: &str,
        [c, d, e]: [usize; 3],
    ) -> Result<usize> {
        let allowed = AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW;
        let flags = match op {
            FCHOWNAT => e,
            FCHMODAT2 | FACCESSAT2 | UTIMENSAT => d,
            READLINKAT => allowed,
            _ => 0,
        };
        validate_flags(
            flags,
            if op == FACCESSAT2 {
                allowed | AT_EACCESS
            } else {
                allowed
            },
        )?;
        let mut id = self.tasks[self.current].id;
        let access = matches!(op, FACCESSAT | FACCESSAT2);
        if access {
            validate_flags(c, 7)?;
            if flags & AT_EACCESS == 0 {
                id = id.for_access();
            }
        }
        let (n, name) = self.resolve_named(fd, path, flags, id)?;
        match op {
            FCHOWNAT => self.attributes(CHOWN, n, c, d, Some(name)),
            FCHMODAT | FCHMODAT2 => {
                if self.fs.meta(n)?.mode & 0xf000 == LINK_MODE {
                    return Err(EOPNOTSUPP);
                }
                self.attributes(CHMOD, n, c, 0, Some(name))
            }
            FACCESSAT | FACCESSAT2 => {
                let m = self.fs.meta(n)?;
                self.fs.permit(n, &id, c as u16)?;
                if c & 1 != 0 && m.mode & 0xf000 == FILE && self.fs.options(n).noexec() {
                    return Err(EACCES);
                }
                if c & 2 != 0 && matches!(m.mode & 0xf000, FILE | DIR) {
                    if m.flags & IMMUTABLE != 0 {
                        return Err(EACCES);
                    }
                    self.fs.writable(n)?;
                }
                Ok(0)
            }
            READLINKAT => self.readlink_node(n, c, d),
            UTIMENSAT | FUTIMESAT | UTIMES => self.times_at(n, name, c, op != UTIMENSAT),
            _ => Err(ENOSYS),
        }
    }

    fn at_pair(
        &mut self,
        op: usize,
        fd: usize,
        old: &str,
        new_fd: usize,
        new: &str,
        flags: usize,
    ) -> Result<usize> {
        if new.is_empty() {
            return Err(ENOENT);
        }
        let dest = self.base_at(new_fd, new, 0)?;
        if op == LINKAT {
            validate_flags(flags, AT_EMPTY_PATH | AT_SYMLINK_FOLLOW)?;
            let (node, name) = if old.is_empty() {
                if flags & AT_EMPTY_PATH == 0 {
                    return Err(ENOENT);
                }
                let t = &self.tasks[self.current];
                let (node, name) = self.resolve_named(fd, old, flags, t.id)?;
                if !t.id.has(caps::DAC_READ_SEARCH)
                    && (fd == AT_FDCWD
                        || !same_opener(&self.files.opened_by[self.file(fd)?], &t.id))
                {
                    return Err(ENOENT);
                }
                if t.root != shared::fs::ROOT {
                    if name.parent == 0 {
                        return Err(ENOENT);
                    }
                    self.in_root(name.parent)?;
                }
                (node, name)
            } else {
                let follow = if flags & AT_SYMLINK_FOLLOW != 0 {
                    0
                } else {
                    AT_SYMLINK_NOFOLLOW
                };
                self.resolve_named(fd, old, follow, self.tasks[self.current].id)?
            };
            return self.link_at(node, name.parent, dest, new);
        }
        validate_flags(flags, 7)?;
        if flags & 2 != 0 && flags & 5 != 0 {
            return Err(EINVAL);
        }
        if flags & 4 != 0 {
            return Err(EOPNOTSUPP);
        }
        let source = self.base_at(fd, old, 0)?;
        self.rename_at(source, old, dest, new, flags)
    }

    pub(super) fn create_special_at(
        &mut self,
        op: usize,
        fd: usize,
        path: &str,
        mode: usize,
        dev: usize,
    ) -> Result<usize> {
        if path.is_empty() {
            return Err(ENOENT);
        }
        let start = self.base_at(fd, path, 0)?;
        let directory = matches!(op, MKDIR | MKDIRAT);
        let (kind, device, name, perms) = if directory {
            (DIR, 0, path.trim_end_matches('/'), mode as u16 & 0o1777)
        } else {
            let kind = match mode as u16 & 0xf000 {
                0 | FILE => FILE,
                DIR => return Err(EPERM),
                k @ (CHAR | BLK) => {
                    self.tasks[self.current].id.require(caps::MKNOD)?;
                    k
                }
                _ => return Err(EINVAL),
            };
            let device = if kind == FILE {
                0
            } else {
                u16::try_from(dev).map_err(|_| EOVERFLOW)?
            };
            (kind, device, path, mode as u16 & 0o7777)
        };
        if name.is_empty() {
            return Err(EEXIST);
        }
        if matches!(name.rsplit('/').next(), Some("." | "..")) || name.ends_with('/') {
            self.resolve_at(start, name, 0)?;
            return Err(EEXIST);
        }
        self.create_at(start, name, kind | perms, device)?;
        Ok(0)
    }

    pub fn at_call(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        if matches!(op, FILE_GETATTR | FILE_SETATTR) {
            return self.file_attr_call(op, args);
        }
        if matches!(op,SETXATTR..=FREMOVEXATTR|SETXATTRAT..=REMOVEXATTRAT) {
            return self.xattr_call(op, args);
        }
        let [a, b, c, d, e, _] = args;
        if matches!(op, GETDENTS | GETDENTS64) {
            return self.getdents(op, a as u32 as usize, b, c as u32 as usize);
        }
        let space = &self.tasks[self.current].space;
        let mut first = [0; MAX_PATH];
        let mut second = [0; MAX_PATH];
        if op == LCHOWN {
            let name = space.cstr(a, &mut first)?;
            return self.at_metadata(FCHOWNAT, AT_FDCWD, name, [b, c, AT_SYMLINK_NOFOLLOW]);
        }
        if op == SYMLINKAT {
            let target = space.cstr(a, &mut first)?;
            let name = space.cstr(c, &mut second)?;
            let dir = self.base_at(dirfd(b), name, 0)?;
            return self.symlink_at(target, dir, name);
        }
        let fd = dirfd(a);
        if op == UTIMES {
            let path = space.cstr(a, &mut first)?;
            return self.at_metadata(op, AT_FDCWD, path, [b, 0, 0]);
        }
        if matches!(op, UTIMENSAT | FUTIMESAT) && b == 0 {
            if op == UTIMENSAT && d != 0 {
                return Err(EINVAL);
            }
            if fd == AT_FDCWD {
                return Err(EFAULT);
            }
            let index = self.file(fd)?;
            if self.files.table[index].flags & O_PATH != 0 {
                return Err(EBADF);
            }
            return self.times_at(
                self.empty_node(fd)?,
                self.files.names[index],
                c,
                op == FUTIMESAT,
            );
        }
        let path = if b == 0
            && ((op == STATX && c & AT_EMPTY_PATH != 0)
                || (op == NEWFSTATAT && d & AT_EMPTY_PATH != 0))
        {
            ""
        } else {
            space.cstr(b, &mut first)?
        };
        match op {
            OPENAT => self.open_at(fd, path, c as u32 as usize, d, 0),
            OPENAT2 => {
                let [flags, mode, policy] = self.open_how(c, d)?;
                self.open_at(fd, path, flags, mode, policy)
            }
            LINKAT | RENAMEAT | RENAMEAT2 => {
                let new = space.cstr(d, &mut second)?;
                self.at_pair(
                    op,
                    fd,
                    path,
                    dirfd(c),
                    new,
                    if op == RENAMEAT { 0 } else { e },
                )
            }
            NEWFSTATAT => {
                validate_flags(d, AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | NO_AUTOMOUNT)?;
                let (data, _) = self.at_stat(fd, path, d)?;
                self.tasks[self.current]
                    .space
                    .write(&mut self.mem, c, data.as_bytes())?;
                Ok(0)
            }
            STATX => {
                validate_flags(
                    c,
                    AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH | NO_AUTOMOUNT | STATX_SYNC,
                )?;
                if c & STATX_SYNC == STATX_SYNC || d & STATX_RESERVED != 0 {
                    return Err(EINVAL);
                }
                let (stat, flags) = self.at_stat(fd, path, c)?;
                let data = statx(&stat, self.fs.stat_mount(&stat), flags, d as u32);
                self.tasks[self.current]
                    .space
                    .write(&mut self.mem, e, &data)?;
                Ok(0)
            }
            MKDIRAT | MKNODAT => self.create_special_at(op, fd, path, c, d),
            UNLINKAT => {
                validate_flags(c, AT_REMOVEDIR)?;
                let start = self.base_at(fd, path, 0)?;
                let op = if c == AT_REMOVEDIR { RMDIR } else { UNLINK };
                self.remove_at(start, path, op)?;
                Ok(0)
            }
            FCHMODAT | FCHMODAT2 | FCHOWNAT | FACCESSAT | FACCESSAT2 | READLINKAT | UTIMENSAT
            | FUTIMESAT => self.at_metadata(op, fd, path, [c, d, e]),
            _ => Err(ENOSYS),
        }
    }

    fn getdents(&mut self, op: usize, fd: usize, addr: usize, count: usize) -> Result<usize> {
        let idx = self.file(fd)?;
        let file = self.files.table[idx];
        if file.flags & O_PATH != 0 {
            return Err(EBADF);
        }
        let Kind::Disk(n) = file.kind else {
            return Err(ENOTDIR);
        };
        if !self.fs.is_dir(n)? {
            return Err(ENOTDIR);
        }
        self.in_root(n)?;
        let mut out = [0; PAGE];
        let limit = count.min(out.len());
        let mut used = 0;
        let mut pos = file.pos;
        // Build procfs once per batch. File descriptor and task directories
        // may change before the next syscall, never between these records.
        let mut entries = [0; PAGE];
        let total = if procfs::virtual_node(n) {
            self.proc_dir(n, file.proc_pid, &mut entries)?
        } else {
            0
        };
        loop {
            let (next, ino, name, mode) = if procfs::virtual_node(n) {
                if !pos.is_multiple_of(procfs::ENTRY) {
                    return Err(EINVAL);
                }
                if pos >= total {
                    break;
                }
                let record = &entries[pos..pos + procfs::ENTRY];
                let name = core::str::from_utf8(&record[2..])
                    .map_err(|_| EIO)?
                    .trim_end_matches('\0');
                let node = u16::from_le_bytes([record[0], record[1]]);
                (
                    pos + procfs::ENTRY,
                    crate::vfs::inode(node),
                    name,
                    self.fs.meta(node)?.mode,
                )
            } else {
                let (vol, index) = self.fs.split(n);
                let Some((next, ino, name)) = vol.next_entry(index, pos)? else {
                    break;
                };
                (next, ino, name, vol.meta(ino)?.mode)
            };
            // Both native x86-64 layouts use 64-bit inode numbers and
            // offsets. linux_dirent stores d_type in the last record byte;
            // linux_dirent64 places it directly before the name.
            let size = (20 + name.len()).next_multiple_of(8);
            if size > limit - used {
                if used == 0 {
                    return Err(EINVAL);
                }
                break;
            }
            let entry = &mut out[used..used + size];
            entry[..8].copy_from_slice(&u64::from(ino).to_le_bytes());
            entry[8..16].copy_from_slice(&next.to_le_bytes());
            entry[16..18].copy_from_slice(&(size as u16).to_le_bytes());
            let (kind, start) = if op == GETDENTS64 {
                (18, 19)
            } else {
                (size - 1, 18)
            };
            entry[kind] = (mode >> 12) as u8;
            entry[start..start + name.len()].copy_from_slice(name.as_bytes());
            pos = next;
            used += size;
            if used == limit {
                break;
            }
        }
        // One checked copy means EFAULT cannot advance a shared position.
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, &out[..used])?;
        if used != 0 {
            self.fs.access_time(n, self.now() as u32)?;
        }
        self.files.table[idx].pos = pos;
        Ok(used)
    }
}

// Only advertise fields provided by this VFS. In particular, ext2 in this
// configuration does not record birth time or subsecond file timestamps.
fn statx(stat: &Stat, mount: Option<(u64, bool)>, flags: Option<u32>, requested: u32) -> [u8; 256] {
    let mut data = [0u8; 256];
    let mut mask = STATX_BASIC_STATS;
    // These three STATX_ATTR values match their ext2 i_flags bits.
    let supported = IMMUTABLE | APPEND_ONLY | NO_DUMP;
    let mut attr_mask = u64::from(if flags.is_some() { supported } else { 0 });
    let mut attrs = u64::from(flags.unwrap_or(0) & supported);
    if let Some((id, root)) = mount {
        let id = if requested & STATX_MNT_ID_UNIQUE != 0 {
            mask |= STATX_MNT_ID_UNIQUE;
            crate::vfs::UNIQUE_ID_BASE + id
        } else {
            mask |= STATX_MNT_ID;
            id
        };
        if root {
            attrs |= STATX_ATTR_MOUNT_ROOT;
        }
        attr_mask |= STATX_ATTR_MOUNT_ROOT;
        data[144..152].copy_from_slice(&id.to_le_bytes());
    }
    data[8..16].copy_from_slice(&attrs.to_le_bytes());
    data[56..64].copy_from_slice(&attr_mask.to_le_bytes());
    data[..4].copy_from_slice(&mask.to_le_bytes());
    data[4..8].copy_from_slice(&(stat.blksize as u32).to_le_bytes());
    data[16..20].copy_from_slice(&(stat.nlink as u32).to_le_bytes());
    data[20..24].copy_from_slice(&stat.uid.to_le_bytes());
    data[24..28].copy_from_slice(&stat.gid.to_le_bytes());
    data[28..30].copy_from_slice(&(stat.mode as u16).to_le_bytes());
    data[32..40].copy_from_slice(&stat.ino.to_le_bytes());
    data[40..48].copy_from_slice(&stat.size.to_le_bytes());
    data[48..56].copy_from_slice(&stat.blocks.to_le_bytes());
    data[64..72].copy_from_slice(&stat.atime.to_le_bytes());
    data[96..104].copy_from_slice(&stat.ctime.to_le_bytes());
    data[112..120].copy_from_slice(&stat.mtime.to_le_bytes());
    for (pos, device) in [(128, stat.rdev), (136, stat.dev)] {
        data[pos..pos + 4].copy_from_slice(&((device >> 8) as u32).to_le_bytes());
        data[pos + 4..pos + 8].copy_from_slice(&((device & 255) as u32).to_le_bytes());
    }
    data
}
