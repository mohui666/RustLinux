//! On-disk inode handles use a volume index and a local inode number.
//! Procfs has its own larger range for task and descriptor entries.
//! Paths are traversed component by component, including mount crossings.
mod handles;
mod management;
mod mounts;
mod name;
mod options;
mod path;
mod permission;
mod seals;
use crate::{
    disk,
    io::inotify::{IN_ATTRIB, IN_CREATE, IN_DELETE},
    process::{Kernel, State},
    procfs,
    system::caps,
};
pub use mounts::{MountView, UNIQUE_ID_BASE};
pub use name::Name;
pub use options::{MountChange, MountFlags};
pub use path::{IN_ROOT, Location};
use seals::ANON_DEVICE;
pub use seals::memfd;
use shared::{abi::*, fs::*};

pub const RAM: u16 = 0x0101;
pub const HD: u16 = 0xfe00;
pub const MEDIA: u16 = 0xfe20;
const MASK: u16 = 0x1fff;
const LINK_WORDS: usize = MASK as usize / 64 + 1;
static mut RAM_DISK: [u8; RAM_SIZE] = [0; RAM_SIZE];
#[derive(Clone, Copy)]
struct Mount {
    point: u16,
    flags: MountFlags,
    sb_readonly: bool,
    id: u64,
    source: [u8; MAX_PATH],
}
impl Default for Mount {
    fn default() -> Self {
        Self {
            point: 0,
            flags: MountFlags::DEFAULT,
            sb_readonly: false,
            id: 0,
            source: [0; MAX_PATH],
        }
    }
}
pub struct Vfs<'a> {
    device: disk::Disk,
    media: Option<disk::Disk>,
    pub root_dev: u16,
    proc_point: u16,
    disks: [Fs<'a>; 3],
    seals: [u8; INODES + 1],
    mounts: [Mount; 2],
    next_mount: u64,
    // Only unlinked O_TMPFILE inodes without O_EXCL can gain a first link.
    linkable: [[u64; LINK_WORDS]; 2],
}
pub(crate) fn inode(node: u16) -> u16 {
    if procfs::virtual_node(node) {
        node - procfs::ROOT + 1
    } else {
        node & MASK
    }
}
fn volume(n: u16) -> usize {
    usize::from(n >> 13)
}
fn encode(v: usize, n: u16) -> u16 {
    (v as u16) << 13 | n
}
fn index(dev: u16, root: u16) -> Result<usize> {
    match dev {
        d if d == root => Ok(0),
        RAM => Ok(1),
        _ => Err(ENODEV),
    }
}
impl<'a> Vfs<'a> {
    pub fn dev(&self, n: u16) -> u16 {
        if procfs::virtual_node(n) {
            return mounts::PROC_DEVICE;
        }
        [self.root_dev, RAM, ANON_DEVICE][volume(n)]
    }
    pub fn new(root: Fs<'a>, device: disk::Disk, seed: [u8; 16]) -> Result<Self> {
        use crate::handoff::{ARENA_END, ROOT_END};
        let ram_seed = u32::from_le_bytes(seed.as_chunks::<4>().0[0]) | (1 << 31);
        let anon_seed = u32::from_le_bytes(seed.as_chunks::<4>().0[1]);
        // SAFETY: UEFI reserved this independent, identity-mapped region past
        // the root disk cache. Only this VFS instance owns it until shutdown.
        let anon = unsafe {
            let base = ROOT_END as *mut u8;
            let len = ARENA_END - ROOT_END;
            core::ptr::write_bytes(base, 0, len);
            core::slice::from_raw_parts_mut(base, len)
        };
        // SAFETY: only the boot-time VFS owns this kernel-resident RAM volume.
        let ram = unsafe { &mut *core::ptr::addr_of_mut!(RAM_DISK) };
        Ok(Self {
            device,
            media: match disk::Disk::open(crate::virtio::MEDIA) {
                Ok(media) => Some(media),
                Err(ENODEV) => None,
                Err(e) => return Err(e),
            },
            root_dev: HD,
            proc_point: root.lookup(ROOT, "/proc").unwrap_or(0),
            disks: [
                root,
                Fs::format_seeded(ram, ram_seed)?,
                Fs::format_seeded(anon, anon_seed)?,
            ],
            seals: [0; INODES + 1],
            mounts: [Mount::default(); 2],
            next_mount: mounts::FIRST_MOUNT,
            linkable: [[0; LINK_WORDS]; 2],
        })
    }
    fn touch(&mut self, n: u16, now: u32, modified: bool) -> Result<()> {
        let mut meta = self.meta(n)?;
        meta.changed = now;
        if modified {
            meta.time = now;
        }
        self.update(n, meta)
    }
    pub fn split(&self, n: u16) -> (&Fs<'a>, u16) {
        (&self.disks[volume(n)], n & MASK)
    }
    pub fn quota_context(&mut self, now: u64, privileged: bool) {
        for disk in &mut self.disks[..2] {
            disk.quota_context(now, privileged);
        }
    }
    pub fn quota_mount(&self, dev: u16) -> Result<u16> {
        let root = encode(index(dev, self.root_dev)?, ROOT);
        self.mount_id(dev).ok_or(ENODEV)?;
        Ok(root)
    }
    fn quota_file(&self, node: u16) -> bool {
        !procfs::virtual_node(node) && self.disks[volume(node)].quota_file(node & MASK)
    }
    pub fn writable(&self, n: u16) -> Result<()> {
        if self.options(n).readonly() {
            Err(EROFS)
        } else if self.quota_file(n) {
            Err(EPERM)
        } else {
            Ok(())
        }
    }
    // Opening an append-only file with O_APPEND and creating a new
    // directory entry both add data. Removal and replacement never do.
    pub fn allow_write(&self, n: u16, append: bool) -> Result<()> {
        self.writable(n)?;
        let flags = self.meta(n)?.flags;
        if flags & IMMUTABLE != 0 || (!append && flags & APPEND_ONLY != 0) {
            return Err(EPERM);
        }
        Ok(())
    }
    pub fn meta(&self, n: u16) -> Result<Meta> {
        if procfs::virtual_node(n) {
            return Ok(procfs::meta(n));
        }
        self.disks[volume(n)].meta(n & MASK)
    }
    pub fn update(&mut self, n: u16, m: Meta) -> Result<()> {
        self.writable(n)?;
        self.seal_mode(n, m.mode)?;
        self.disks[volume(n)].update(n & MASK, m)
    }
    pub fn len(&self, n: u16) -> Result<usize> {
        if n == procfs::MOUNT_LINK {
            return Ok(procfs::MOUNT_TARGET.len());
        }
        if procfs::virtual_node(n) {
            return Ok(0);
        }
        self.disks[volume(n)].len(n & MASK)
    }
    pub fn is_dir(&self, n: u16) -> Result<bool> {
        if procfs::virtual_node(n) {
            return Ok(procfs::is_dir(n));
        }
        self.disks[volume(n)].is_dir(n & MASK)
    }
    pub fn resize(&mut self, n: u16, len: usize) -> Result<()> {
        self.allow_write(n, false)?;
        self.seal_resize(n, len)?;
        self.disks[volume(n)].resize(n & MASK, len)
    }
    pub fn change_range(
        &mut self,
        n: u16,
        range: core::ops::Range<usize>,
        op: sparse::RangeOp,
    ) -> Result<()> {
        self.allow_write(n, false)?;
        self.disks[volume(n)].change_range(n & MASK, range, op)
    }
    pub fn truncate(&mut self, n: u16) -> Result<()> {
        self.resize(n, 0)
    }
    pub fn read(&self, n: u16, pos: usize, out: &mut [u8]) -> Result<usize> {
        if n == procfs::MOUNT_LINK {
            let bytes = procfs::MOUNT_TARGET.get(pos..).unwrap_or_default();
            let len = bytes.len().min(out.len());
            out[..len].copy_from_slice(&bytes[..len]);
            return Ok(len);
        }
        if procfs::virtual_node(n) {
            return Err(EINVAL);
        }
        self.disks[volume(n)].read(n & MASK, pos, out)
    }
    pub fn write(&mut self, n: u16, pos: usize, buf: &[u8]) -> Result<usize> {
        self.allow_write(n, pos == self.len(n)?)?;
        self.disks[volume(n)].write(n & MASK, pos, buf)
    }
    pub fn may_publish(&self, n: u16) -> bool {
        !procfs::virtual_node(n)
            && !memfd(n)
            && self.linkable[volume(n)][usize::from(n & MASK) / 64] & (1 << (n % 64)) != 0
    }
    fn set_publish(&mut self, n: u16, allow: bool) {
        let word = &mut self.linkable[volume(n)][usize::from(n & MASK) / 64];
        let bit = 1 << (n % 64);
        if allow {
            *word |= bit;
        } else {
            *word &= !bit;
        }
    }
    pub fn reclaim(&mut self, n: u16) -> Result<()> {
        if procfs::virtual_node(n) {
            return Ok(());
        }
        self.disks[volume(n)].reclaim(n & MASK)?;
        if memfd(n) {
            self.seals[usize::from(n & MASK)] = 0;
        } else {
            self.set_publish(n, false);
        }
        Ok(())
    }
    pub fn setup(&mut self) -> Result<()> {
        for disk in &self.disks {
            disk.validate()?;
        }
        Ok(())
    }
    pub fn sync_volume(&mut self, node: u16) -> Result<()> {
        if !procfs::virtual_node(node) && volume(node) == 0 {
            self.sync()?;
        }
        Ok(())
    }
    pub fn sync_range(&mut self, node: u16, pages: core::ops::Range<usize>) -> Result<()> {
        let dev = &mut self.device;
        let volume = volume(node);
        self.disks[volume].flush_data(node & MASK, pages, |block, data| {
            if volume == 0 {
                dev.write(block * (BLOCK / 512), data)?;
            }
            Ok(())
        })
    }
    pub fn sync(&mut self) -> Result<()> {
        self.device.sync(&mut self.disks[0])?;
        Ok(())
    }
    pub fn media(&mut self) -> Result<&mut disk::Disk> {
        self.media.as_mut().ok_or(ENODEV)
    }
    pub fn block(&mut self, device: u16) -> Result<&mut Fs<'a>> {
        let v = index(device, self.root_dev)?;
        Ok(&mut self.disks[v])
    }
    fn up(&self, n: u16) -> u16 {
        if n & MASK == ROOT && volume(n) == 1 && !self.detached(n) {
            self.mounts[volume(n)].point
        } else {
            n
        }
    }
    fn step(&self, cur: u16, name: &str, root: u16) -> Result<u16> {
        if name == ".." && cur == root {
            return Ok(cur);
        }
        let base = if name == ".." { self.up(cur) } else { cur };
        let (fs, n) = self.split(base);
        let next = encode(volume(base), fs.lookup(n, name)?);
        if next == self.proc_point {
            return Ok(procfs::ROOT);
        }
        for (v, m) in self.mounts.iter().enumerate().skip(1) {
            if next == m.point {
                return Ok(encode(v, ROOT));
            }
        }
        Ok(next)
    }
}
impl Kernel<'_> {
    pub fn cwd(&self, out: &mut [u8]) -> Result<usize> {
        self.dir_path(self.tasks[self.current].cwd, out)
    }
    pub fn dir_path(&self, mut n: u16, out: &mut [u8]) -> Result<usize> {
        self.in_root(n)?;
        let mut root = self.tasks[self.current].root;
        if root == ROOT && self.fs.detached(n) {
            root = management::RAM_ROOT;
        }
        let mut p = out.len();
        if n == root {
            *out.first_mut().ok_or(ENAMETOOLONG)? = b'/';
            return Ok(1);
        }
        while n != root {
            if procfs::virtual_node(n) {
                let mut buf = crate::syscall::Text::new();
                self.proc_name(n, &mut buf)?;
                let name = buf.as_bytes();
                let pos = p.checked_sub(1 + name.len()).ok_or(ENAMETOOLONG)?;
                out[pos] = b'/';
                out[pos + 1..p].copy_from_slice(name);
                n = self.proc_step(n, "..")?;
                p = pos;
                continue;
            }
            let child = self.fs.up(n);
            let parent = self.fs.step(n, "..", root)?;
            let (fs, d) = self.fs.split(parent);
            let name = fs.child_name(d, child & MASK)?.as_bytes();
            let pos = p.checked_sub(1 + name.len()).ok_or(ENAMETOOLONG)?;
            out[pos] = b'/';
            out[pos + 1..p].copy_from_slice(name);
            n = parent;
            p = pos;
        }
        out.copy_within(p.., 0);
        Ok(out.len() - p)
    }
    fn parent_at<'b>(&self, start: u16, path: &'b str) -> Result<(u16, &'b str)> {
        if path.is_empty() {
            return Err(ENOENT);
        }
        let (dir, name) = match path.rsplit_once('/') {
            Some(("", name)) => (self.tasks[self.current].root, name),
            Some((parent, name)) => (self.resolve_at(start, parent, 0)?, name),
            None => (start, path),
        };
        self.check_parent(dir, name)?;
        Ok((dir, name))
    }
    fn check_parent(&self, d: u16, name: &str) -> Result<()> {
        if matches!(name, "" | "." | "..") {
            return Err(EINVAL);
        }
        if name.len() > NAME {
            return Err(ENAMETOOLONG);
        }
        self.in_root(d)?;
        self.fs.permit(d, &self.tasks[self.current].id, 3)?;
        self.fs.allow_write(d, true)
    }
    pub fn create_at(&mut self, start: u16, path: &str, mode: u16, device: u16) -> Result<u16> {
        let (dir, name) = self.parent_at(start, path)?;
        self.insert_node(dir, name, mode, device)
    }
    pub fn create_child(&mut self, dir: u16, name: &str, mode: u16) -> Result<u16> {
        self.check_parent(dir, name)?;
        self.insert_node(dir, name, mode, 0)
    }
    fn creation_mode(&self, parent: Meta, mut mode: u16) -> (u16, u32) {
        let id = self.tasks[self.current].id;
        let kind = mode & 0xf000;
        let mut gid = id.fsgid;
        if parent.mode & 0o2000 != 0 {
            gid = parent.gid;
            if kind == DIR {
                mode |= 0o2000;
            } else if mode & 0o2010 == 0o2010 && !id.in_group(gid) && !id.has(caps::FSETID) {
                // Check the requested group execute bit before applying umask.
                mode &= !0o2000;
            }
        }
        (mode, gid)
    }
    fn insert_node(&mut self, d: u16, name: &str, mode: u16, device: u16) -> Result<u16> {
        self.landlock_create_entry(d, mode)?;
        let parent = self.fs.meta(d)?;
        let (mode, gid) = self.creation_mode(parent, mode);
        let v = volume(d);
        let id = self.tasks[self.current].id;
        let n = encode(
            v,
            self.fs.disks[v].create_owned(d & MASK, name, mode, id.mask, [id.fsuid, gid])?,
        );
        self.init_metadata(n, device, gid, parent.flags)?;
        self.fs.touch(d, self.now() as u32, true)?;
        // A symlink also needs its target stored before it becomes visible.
        if mode & 0xf000 != LINK_MODE {
            self.notify_entry(d, n, name, IN_CREATE);
        }
        Ok(n)
    }
    pub fn create_tmpfile(&mut self, dir: u16, mode: usize, linkable: bool) -> Result<u16> {
        let id = self.tasks[self.current].id;
        self.in_root(dir)?;
        let parent = self.fs.meta(dir)?;
        self.fs.permit(dir, &id, 3)?;
        self.fs.allow_write(dir, true)?;
        let v = volume(dir);
        let (mode, gid) = self.creation_mode(parent, FILE | (mode as u16 & 0o7777));
        let n = encode(v, self.fs.disks[v].tmpfile_owned(mode, [id.fsuid, gid])?);
        if let Err(error) = self.fs.disks[v]
            .inherit_acl(dir & MASK, n & MASK, id.mask)
            .and_then(|()| self.init_metadata(n, 0, gid, parent.flags))
        {
            self.fs.reclaim(n)?;
            return Err(error);
        }
        self.fs.set_publish(n, linkable);
        Ok(n)
    }
    fn init_metadata(&mut self, n: u16, device: u16, gid: u32, parent_flags: u32) -> Result<()> {
        let id = self.tasks[self.current].id;
        let mut m = self.fs.meta(n)?;
        m.flags = parent_flags & (NO_ATIME | NO_DUMP);
        m.uid = id.fsuid;
        m.gid = gid;
        m.time = self.now() as u32;
        m.device = device;
        m.accessed = m.time;
        m.changed = m.time;
        self.fs.update(n, m)
    }
    pub fn symlink(&mut self, target: &str, new: &str) -> Result<usize> {
        self.symlink_at(target, self.tasks[self.current].cwd, new)
    }
    pub fn symlink_at(&mut self, target: &str, dir: u16, new: &str) -> Result<usize> {
        if target.is_empty() {
            return Err(ENOENT);
        }
        let (parent, name) = self.parent_at(dir, new)?;
        let n = self.insert_node(parent, name, LINK_MODE | 0o777, 0)?;
        let result = self.fs.write(n, 0, target.as_bytes());
        if result != Ok(target.len()) {
            self.fs.disks[volume(parent)].unlink(parent & MASK, name, Remove::File)?;
            self.fs.reclaim(n)?;
            return Err(result.err().unwrap_or(ENOSPC));
        }
        self.notify_entry(parent, n, name, IN_CREATE);
        Ok(0)
    }
    pub fn readlink(&mut self, path: &str, addr: usize, count: usize) -> Result<usize> {
        self.readlink_node(self.nofollow(path)?, addr, count)
    }
    pub fn readlink_node(&mut self, n: u16, addr: usize, count: usize) -> Result<usize> {
        if count == 0 {
            return Err(EINVAL);
        }
        if self.fs.meta(n)?.mode & 0xf000 != LINK_MODE {
            return Err(EINVAL);
        }
        let mut data = [0; BLOCK];
        let len = if procfs::is_link(n) && n != procfs::MOUNT_LINK {
            self.proc_readlink(n, &mut data)?.min(count)
        } else {
            self.fs.read(n, 0, &mut data[..count.min(BLOCK)])?
        };
        let len = data[..len].iter().position(|b| *b == 0).unwrap_or(len);
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, &data[..len])?;
        self.fs.access_time(n, self.now() as u32)?;
        Ok(len)
    }
    pub fn hard_link(&mut self, old: &str, new: &str) -> Result<usize> {
        let t = &self.tasks[self.current];
        let (n, name) = self.resolve_named(AT_FDCWD, old, AT_SYMLINK_NOFOLLOW, t.id)?;
        self.link_at(n, name.parent, t.cwd, new)
    }
    pub fn link_at(&mut self, n: u16, src: u16, dir: u16, new: &str) -> Result<usize> {
        let (d, name) = self.parent_at(dir, new)?;
        if memfd(n) {
            return Err(EXDEV);
        }
        if self.fs.meta(n)?.links == 0 && !self.fs.may_publish(n) {
            return Err(ENOENT);
        }
        if volume(d) != volume(n) {
            return Err(EXDEV);
        }
        self.fs.allow_write(n, false)?;
        self.landlock_link(src, d, n)?;
        self.fs.disks[volume(n)].link_inode(n & MASK, d & MASK, name)?;
        self.fs.set_publish(n, false);
        let now = self.now() as u32;
        self.fs.touch(n, now, false)?;
        self.fs.touch(d, now, true)?;
        self.notify_node(n, IN_ATTRIB);
        self.notify_entry(d, n, name, IN_CREATE);
        Ok(0)
    }
    fn may_replace(&self, d: u16, n: u16) -> Result<()> {
        let m = self.fs.meta(d)?;
        let id = self.tasks[self.current].id;
        if volume(d) != volume(n) || n & MASK == ROOT {
            return Err(EBUSY);
        }
        self.fs.allow_write(d, false)?;
        self.fs.allow_write(n, false)?;
        if m.mode & 0o1000 != 0
            && id.fsuid != m.uid
            && id.fsuid != self.fs.meta(n)?.uid
            && !id.has(caps::FOWNER)
        {
            return Err(EPERM);
        }
        Ok(())
    }
    pub fn rename(&mut self, old: &str, new: &str) -> Result<usize> {
        let cwd = self.tasks[self.current].cwd;
        self.rename_at(cwd, old, cwd, new, 0)
    }
    pub fn rename_at(
        &mut self,
        old_dir: u16,
        old: &str,
        new_dir: u16,
        new: &str,
        flags: usize,
    ) -> Result<usize> {
        if old.is_empty() || new.is_empty() {
            return Err(ENOENT);
        }
        let old_name = old.trim_end_matches('/');
        let new_name = new.trim_end_matches('/');
        if old_name.is_empty() || new_name.is_empty() {
            return Err(EBUSY);
        }
        let (src, from) = self.parent_at(old_dir, old_name)?;
        let (dst, to) = self.parent_at(new_dir, new_name)?;
        if volume(src) != volume(dst) {
            return Err(EXDEV);
        }
        let n = self.resolve_at(src, from, AT_SYMLINK_NOFOLLOW)?;
        let exchange = flags & 2 != 0;
        if (old.ends_with('/') || (new.ends_with('/') && !exchange)) && !self.fs.is_dir(n)? {
            return Err(ENOTDIR);
        }
        self.may_replace(src, n)?;
        let other = match self.resolve_at(dst, to, AT_SYMLINK_NOFOLLOW) {
            Ok(_) if flags & 1 != 0 => return Err(EEXIST),
            Ok(m) if exchange && new.ends_with('/') && !self.fs.is_dir(m)? => return Err(ENOTDIR),
            Ok(m) if m == n => return Ok(0),
            Ok(m) => {
                self.may_replace(dst, m)?;
                if !exchange
                    && self.fs.is_dir(m)?
                    && self.tasks.iter().any(|t| {
                        !matches!(t.state, State::Free | State::Zombie(_))
                            && (t.root == m || t.cwd == m)
                    })
                {
                    return Err(EBUSY);
                }
                Some(m)
            }
            Err(ENOENT) if !exchange => None,
            Err(e) => return Err(e),
        };
        self.landlock_rename(src, dst, n, other, exchange)?;
        let id = self.tasks[self.current].id;
        if src != dst && self.fs.is_dir(n)? {
            self.fs.permit(n, &id, 2)?;
        }
        let v = volume(src);
        let now = self.now() as u32;
        let dest = Name::new(dst, to)?;
        if exchange {
            let m = other.ok_or(ENOENT)?;
            if src != dst && self.fs.is_dir(m)? {
                self.fs.permit(m, &id, 2)?;
            }
            let source = Name::new(src, from)?;
            self.fs.disks[v].exchange(src & MASK, from, dst & MASK, to)?;
            self.exchange_names(source, dest);
            self.fs.touch(m, now, false)?;
            self.notify_move((src, from), (dst, to), n, None);
            self.notify_move((dst, to), (src, from), m, None);
        } else {
            let replaced = self.fs.disks[v]
                .rename(src & MASK, from, dst & MASK, to)?
                .map(|m| encode(v, m));
            self.update_names(dst, to, None);
            self.update_names(src, from, Some(dest));
            self.notify_move((src, from), (dst, to), n, replaced);
            if let Some(m) = replaced {
                self.fs.touch(m, now, false)?;
                if self.unused(m) {
                    self.fs.reclaim(m)?;
                }
            }
        }
        self.fs.touch(src, now, true)?;
        if src != dst {
            self.fs.touch(dst, now, true)?;
        }
        self.fs.touch(n, now, false)?;
        Ok(0)
    }
    pub fn remove(&mut self, path: &str, op: usize) -> Result<()> {
        self.remove_at(self.tasks[self.current].cwd, path, op)
    }
    pub fn remove_at(&mut self, start: u16, path: &str, op: usize) -> Result<()> {
        if path.ends_with('/') {
            self.resolve_at(start, path, 0)?;
            if op == UNLINK {
                return Err(EISDIR);
            }
            if path.trim_end_matches('/').is_empty() {
                return Err(EBUSY);
            }
        }
        let (d, name) = self.parent_at(start, path.trim_end_matches('/'))?;
        let n = self.resolve_at(d, name, AT_SYMLINK_NOFOLLOW)?;
        if volume(n) != volume(d)
            || n & MASK == ROOT
            || (op == RMDIR
                && self.tasks.iter().any(|t| {
                    !matches!(t.state, State::Free | State::Zombie(_))
                        && (t.cwd == n || t.root == n)
                }))
        {
            return Err(EBUSY);
        }
        self.may_replace(d, n)?;
        self.landlock_remove_entry(d, self.fs.meta(n)?.mode)?;
        self.fs.disks[volume(d)].unlink(
            d & MASK,
            name,
            if op == RMDIR {
                Remove::Directory
            } else {
                Remove::File
            },
        )?;
        self.update_names(d, name, None);
        let now = self.now() as u32;
        self.fs.touch(n, now, false)?;
        self.fs.touch(d, now, true)?;
        self.notify_entry(d, n, name, IN_DELETE);
        if self.unused(n) {
            self.fs.reclaim(n)?;
        }
        Ok(())
    }
}
