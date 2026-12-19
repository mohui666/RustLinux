//! Mount identity shared by mountinfo, fdinfo and statx. There is a single
//! namespace and one live mount per volume. IDs never repeat during a boot.
use super::*;
use core::fmt::{self, Display, Write};

pub(super) const PROC_DEVICE: u16 = 0x00ff;
const ROOT_ID: u64 = 1;
const PROC_ID: u64 = 2;
pub(super) const FIRST_MOUNT: u64 = PROC_ID + 1;

struct Path<'a>(&'a str);
impl Display for Path<'_> {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        for c in self.0.chars() {
            match c {
                ' ' => out.write_str("\\040")?,
                '\t' => out.write_str("\\011")?,
                '\n' => out.write_str("\\012")?,
                '\\' => out.write_str("\\134")?,
                _ => out.write_char(c)?,
            }
        }
        Ok(())
    }
}

impl Vfs<'_> {
    pub fn mount_id(&self, device: u16) -> Option<u64> {
        match device {
            d if d == self.root_dev => Some(ROOT_ID),
            PROC_DEVICE if self.proc_point != 0 => Some(PROC_ID),
            RAM if self.mounts[1].point != 0 => Some(self.mounts[1].id),
            _ => None,
        }
    }

    pub fn stat_mount(&self, stat: &Stat) -> Option<(u64, bool)> {
        if stat.ino == 0 {
            return None;
        }
        let device = u16::try_from(stat.dev).ok()?;
        let root = if device == PROC_DEVICE {
            procfs::ROOT & MASK
        } else {
            ROOT
        };
        Some((self.mount_id(device)?, stat.ino == u64::from(root)))
    }
}

impl Kernel<'_> {
    pub fn proc_mounts(&self, info: bool, out: &mut impl Write) -> Result<()> {
        let mut buf = [0u8; MAX_PATH];
        for (root, source, kind) in [
            (ROOT, "/dev/vda", "ext2"),
            (procfs::ROOT, "proc", "proc"),
            (
                encode(1, ROOT),
                core::str::from_utf8(&self.fs.mounts[1].source)
                    .map_err(|_| EIO)?
                    .trim_end_matches('\0'),
                "ext2",
            ),
        ] {
            let dev = self.fs.dev(root);
            let Some(id) = self.fs.mount_id(dev) else {
                continue;
            };
            let len = match self.dir_path(root, &mut buf) {
                Ok(len) => len,
                // A chroot only exposes mountpoints reachable below it.
                Err(EACCES | ENOENT) => continue,
                Err(error) => return Err(error),
            };
            let source = Path(source);
            let path = Path(core::str::from_utf8(&buf[..len]).map_err(|_| EIO)?);
            let mode = if self.fs.writable(root).is_ok() {
                "rw"
            } else {
                "ro"
            };
            if info {
                let major = dev >> 8;
                let minor = dev & 255;
                writeln!(
                    out,
                    "{id} {ROOT_ID} {major}:{minor} / {path} {mode} - {kind} {source} {mode}"
                )
            } else {
                writeln!(out, "{source} {path} {kind} {mode} 0 0")
            }
            .map_err(|_| EIO)?;
        }
        Ok(())
    }
    pub fn mount(&mut self, path: &str, target: Option<&str>, flags: usize) -> Result<usize> {
        self.tasks[self.current].id.require(caps::SYS_ADMIN)?;
        let Some(target) = target else {
            return self.unmount(path, flags);
        };
        const RDONLY: usize = 1;
        const SILENT: usize = 1 << 15;
        if flags & !(RDONLY | SILENT) != 0 {
            return Err(EOPNOTSUPP);
        }
        let m = self.fs.meta(self.resolve(path)?)?;
        if m.mode & 0xf000 != BLK {
            return Err(ENOTBLK);
        }
        let v = index(m.device, self.fs.root_dev)?;
        let point = self.resolve(target)?;
        if !self.fs.is_dir(point)? {
            return Err(ENOTDIR);
        }
        if v == 0 || point & MASK == ROOT || self.fs.mounts[v].point != 0 || volume(point) != 0 {
            return Err(EBUSY);
        }
        self.fs.block(m.device)?.validate()?;
        let mut source = [0; MAX_PATH];
        source
            .get_mut(..path.len())
            .ok_or(ENAMETOOLONG)?
            .copy_from_slice(path.as_bytes());
        let id = self.fs.next_mount;
        self.fs.next_mount = id.checked_add(1).ok_or(ENOSPC)?;
        self.fs.mounts[v] = Mount {
            point,
            readonly: flags & RDONLY != 0,
            id,
            source,
        };
        Ok(0)
    }

    fn unmount(&mut self, path: &str, flags: usize) -> Result<usize> {
        const NOFOLLOW: usize = 8;
        if flags & !15 != 0 {
            return Err(EINVAL);
        }
        if flags & !NOFOLLOW != 0 {
            return Err(EOPNOTSUPP);
        }
        let root = if flags & NOFOLLOW != 0 {
            self.nofollow(path)?
        } else {
            self.resolve(path)?
        };
        if matches!(root, ROOT | procfs::ROOT) {
            return Err(EBUSY);
        }
        let v = volume(root);
        if procfs::virtual_node(root) || root & MASK != ROOT || self.fs.mounts[v].point == 0 {
            return Err(EINVAL);
        }
        if self.tasks.iter().any(|t| {
            !matches!(t.state, State::Free | State::Zombie(_))
                && (volume(t.cwd) == v
                    || volume(t.root) == v
                    || volume(t.exe) == v
                    || volume(t.space.library) == v
                    || volume(t.space.interp) == v)
        }) || self.files.volume_busy(v)
            || self.mem.mapped_volume(v)
        {
            return Err(EBUSY);
        }
        self.fs.sync()?;
        self.fs.mounts[v] = Mount::default();
        self.notify_unmount(v);
        Ok(0)
    }
}
