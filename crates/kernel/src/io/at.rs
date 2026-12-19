//! Native x86-64 directory-relative operations and batched directory reads.
use super::*;
use crate::vfs::{IN_ROOT, Location, Name};
use shared::fs::LINK_MODE;

const NO_AUTOMOUNT: usize = 0x800;
const STATX_SYNC: usize = 0x6000;
const STATX_RESERVED: usize = 1 << 31;
const STATX_BASIC_STATS: u32 = 0x07ff;
const NOCTTY: usize = 0o400;
const LARGEFILE: usize = 0o100000;
const SYNC_FLAGS: usize = 0o4010000;
const PATH_FLAGS: usize = O_PATH | DIRECTORY | CLOEXEC | NOFOLLOW;
const OPEN_FLAGS: usize =
    3 | CREAT | EXCL | NOCTTY | TRUNC | APPEND | NONBLOCK | PATH_FLAGS | LARGEFILE | SYNC_FLAGS;
const UTIME_NOW: i64 = (1 << 30) - 1;
const UTIME_OMIT: i64 = UTIME_NOW - 1;

fn validate_flags(flags: usize, allowed: usize) -> Result<()> {
    if flags & !allowed != 0 {
        Err(EINVAL)
    } else {
        Ok(())
    }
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
        if flags & 3 == 3 || flags & (DIRECTORY | CREAT) == DIRECTORY | CREAT {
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
                (n, false, name)
            }
            Location::Missing(name) if flags & CREAT != 0 => (
                self.create_child(name.parent, name.as_str()?, FILE | (mode as u16 & 0o7777))?,
                true,
                name,
            ),
            Location::Missing(..) => return Err(ENOENT),
        };
        let fd = self.open_node(n, new, flags)?;
        let index = self.file(fd)?;
        self.files.names[index] = name;
        Ok(fd)
    }
    pub fn proc_fd_label(
        &self,
        task: usize,
        fd: usize,
        out: &mut crate::syscall::Text,
    ) -> Result<bool> {
        use core::fmt::Write;
        let index = self.tasks[task]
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
            Kind::Event => write!(
                out,
                "anon_inode:{}",
                self.files.events.proc_name(index).ok_or(ENOENT)?
            ),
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
        let index = task.fds.get(fd).copied().flatten().ok_or(ENOENT)?;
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
        let cloexec = if task.cloexec & (1 << fd) != 0 {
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

    fn open_how(&self, ptr: usize, size: usize) -> Result<[usize; 3]> {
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
        if mode & !0o7777 != 0 || mode != 0 && flags & CREAT == 0 {
            return Err(EINVAL);
        }
        Ok([flags, mode, usize::from_le_bytes(words[2])])
    }

    fn at_stat(&self, fd: usize, path: &str, flags: usize) -> Result<Stat> {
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

    fn times_at(&mut self, n: u16, pointer: usize) -> Result<usize> {
        let now = self.now() as u32;
        let mut times = [(0i64, UTIME_NOW); 2];
        let task = &self.tasks[self.current];
        if pointer != 0 {
            let mut bytes = [0; 32];
            task.space.read(pointer, &mut bytes)?;
            for (time, raw) in times.iter_mut().zip(bytes.as_chunks::<16>().0) {
                let words = raw.as_chunks::<8>().0;
                *time = (i64::from_le_bytes(words[0]), i64::from_le_bytes(words[1]));
                if !matches!(time.1, UTIME_NOW | UTIME_OMIT | 0..=999_999_999) {
                    return Err(EINVAL);
                }
            }
        }
        if times.iter().all(|&(_, nsec)| nsec == UTIME_OMIT) {
            return Ok(0);
        }
        let mut meta = self.fs.meta(n)?;
        if times.iter().all(|&(_, nsec)| nsec == UTIME_NOW) {
            task.id.owner(meta).or_else(|_| task.id.permit(meta, 2))?;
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
                id.euid = id.uid;
                id.egid = id.gid;
            }
        }
        let n = if path.is_empty() {
            if flags & AT_EMPTY_PATH == 0 {
                return Err(ENOENT);
            }
            self.empty_node(fd)?
        } else {
            let start = self.base_at(fd, path, 0)?;
            self.resolve_as(start, path, flags, id)?
        };
        match op {
            FCHOWNAT => self.attributes(CHOWN, n, c, d),
            FCHMODAT | FCHMODAT2 => {
                if self.fs.meta(n)?.mode & 0xf000 == LINK_MODE {
                    return Err(EOPNOTSUPP);
                }
                self.attributes(CHMOD, n, c, 0)
            }
            FACCESSAT | FACCESSAT2 => {
                let m = self.fs.meta(n)?;
                id.permit(m, c as u16)?;
                if c & 2 != 0 && matches!(m.mode & 0xf000, FILE | DIR) {
                    self.fs.writable(n)?;
                }
                Ok(0)
            }
            READLINKAT => self.readlink_node(n, c, d),
            UTIMENSAT => self.times_at(n, c),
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
            let node = if old.is_empty() {
                if flags & AT_EMPTY_PATH == 0 {
                    return Err(ENOENT);
                }
                let t = &self.tasks[self.current];
                if t.id.euid != 0 || t.root != shared::fs::ROOT {
                    return Err(ENOENT);
                }
                self.empty_node(fd)?
            } else {
                let source = self.base_at(fd, old, 0)?;
                let follow = if flags & AT_SYMLINK_FOLLOW != 0 {
                    0
                } else {
                    AT_SYMLINK_NOFOLLOW
                };
                self.resolve_at(source, old, follow)?
            };
            return self.link_at(node, dest, new);
        }
        validate_flags(flags, 7)?;
        if flags & 2 != 0 && flags & 5 != 0 {
            return Err(EINVAL);
        }
        if flags & !1 != 0 {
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
                    self.tasks[self.current].id.root()?;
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

    pub fn at_call(&mut self, op: usize, [a, b, c, d, e, _]: [usize; 6]) -> Result<usize> {
        if op == GETDENTS64 {
            return self.getdents64(a as u32 as usize, b, c as u32 as usize);
        }
        let space = &self.tasks[self.current].space;
        let mut first = [0; MAX_PATH];
        let mut second = [0; MAX_PATH];
        if op == SYMLINKAT {
            let target = space.cstr(a, &mut first)?;
            let name = space.cstr(c, &mut second)?;
            let dir = self.base_at(dirfd(b), name, 0)?;
            return self.symlink_at(target, dir, name);
        }
        let fd = dirfd(a);
        if op == UTIMENSAT && b == 0 {
            if d != 0 || fd == AT_FDCWD {
                return Err(EINVAL);
            }
            return self.times_at(self.empty_node(fd)?, c);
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
                let data = self.at_stat(fd, path, d)?;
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
                let data = statx(&self.at_stat(fd, path, c)?);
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
            FCHMODAT | FCHMODAT2 | FCHOWNAT | FACCESSAT | FACCESSAT2 | READLINKAT | UTIMENSAT => {
                self.at_metadata(op, fd, path, [c, d, e])
            }
            _ => Err(ENOSYS),
        }
    }

    fn getdents64(&mut self, fd: usize, addr: usize, count: usize) -> Result<usize> {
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
        loop {
            let mut record = [0; procfs::ENTRY];
            let (next, ino, name, mode) = if procfs::virtual_node(n) {
                if !pos.is_multiple_of(procfs::ENTRY) {
                    return Err(EINVAL);
                }
                match self.proc_read(n, file.proc_pid, pos, &mut record)? {
                    0 => break,
                    procfs::ENTRY => {}
                    _ => return Err(EIO),
                }
                let name = core::str::from_utf8(&record[2..])
                    .map_err(|_| EIO)?
                    .trim_end_matches('\0');
                let node = self.proc_step(n, name)?;
                (
                    pos + procfs::ENTRY,
                    u16::from_le_bytes([record[0], record[1]]),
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
            // d_ino, d_off, d_reclen, d_type, d_name plus its NUL.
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
            entry[18] = (mode >> 12) as u8;
            entry[19..19 + name.len()].copy_from_slice(name.as_bytes());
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
        self.files.table[idx].pos = pos;
        Ok(used)
    }
}

// Only advertise fields provided by this VFS. In particular, ext2 in this
// configuration does not record birth time, subsecond precision or mount ID.
fn statx(stat: &Stat) -> [u8; 256] {
    let mut data = [0u8; 256];
    data[..4].copy_from_slice(&STATX_BASIC_STATS.to_le_bytes());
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
