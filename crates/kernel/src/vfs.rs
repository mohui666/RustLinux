//! Inode handles reserve the upper three bits for the volume index.
//! Paths are traversed component by component, including mount crossings.
use crate::{
    disk,
    process::{Kernel, State},
    procfs,
};
use shared::{abi::*, fs::*};

pub const RAM: u16 = 0x0101;
pub const HD: u16 = 0xfe00;
pub const MEDIA: u16 = 0xfe20;
const MASK: u16 = 0x1fff;
static mut RAM_DISK: [u8; RAM_SIZE] = [0; RAM_SIZE];
#[derive(Clone, Copy, Default)]
struct Mount {
    point: u16,
    readonly: bool,
}
pub struct Vfs<'a> {
    device: disk::Disk,
    media: Option<disk::Disk>,
    pub root_dev: u16,
    proc_point: u16,
    disks: [Fs<'a>; 2],
    mounts: [Mount; 2],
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
            return 0x00ff;
        }
        [self.root_dev, RAM][volume(n)]
    }
    pub fn new(root: Fs<'a>, device: disk::Disk) -> Result<Self> {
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
            disks: [root, Fs::format(ram)?],
            mounts: [Mount::default(); 2],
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
    pub fn writable(&self, n: u16) -> Result<()> {
        if procfs::virtual_node(n) || self.mounts[volume(n)].readonly {
            Err(EROFS)
        } else {
            Ok(())
        }
    }
    pub fn meta(&self, n: u16) -> Result<Meta> {
        if procfs::virtual_node(n) {
            return Ok(procfs::meta(n));
        }
        self.disks[volume(n)].meta(n & MASK)
    }
    pub fn update(&mut self, n: u16, m: Meta) -> Result<()> {
        self.writable(n)?;
        self.disks[volume(n)].update(n & MASK, m)
    }
    pub fn len(&self, n: u16) -> Result<usize> {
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
        self.writable(n)?;
        self.disks[volume(n)].resize(n & MASK, len)
    }
    pub fn truncate(&mut self, n: u16) -> Result<()> {
        self.writable(n)?;
        self.disks[volume(n)].truncate(n & MASK)
    }
    pub fn read(&self, n: u16, pos: usize, out: &mut [u8]) -> Result<usize> {
        if procfs::virtual_node(n) {
            return Err(EINVAL);
        }
        self.disks[volume(n)].read(n & MASK, pos, out)
    }
    pub fn write(&mut self, n: u16, pos: usize, buf: &[u8]) -> Result<usize> {
        self.writable(n)?;
        self.disks[volume(n)].write(n & MASK, pos, buf)
    }
    pub fn reclaim(&mut self, n: u16) -> Result<()> {
        if procfs::virtual_node(n) {
            return Ok(());
        }
        self.disks[volume(n)].reclaim(n & MASK)
    }
    pub fn setup(&mut self) -> Result<()> {
        self.disks[0].validate()?;
        self.disks[1].validate()?;
        Ok(())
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
        if n & MASK == ROOT && volume(n) != 0 {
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
enum FinalLink {
    Follow,
    Preserve,
}
impl Kernel<'_> {
    pub fn resolve(&self, path: &str) -> Result<u16> {
        self.resolve_from(
            self.tasks[self.current].cwd,
            path,
            FinalLink::Follow,
            &mut 16,
        )
    }
    pub fn nofollow(&self, path: &str) -> Result<u16> {
        self.resolve_from(
            self.tasks[self.current].cwd,
            path,
            FinalLink::Preserve,
            &mut 16,
        )
    }
    fn resolve_from(
        &self,
        start: u16,
        path: &str,
        last: FinalLink,
        links: &mut usize,
    ) -> Result<u16> {
        if path.is_empty() {
            return Err(ENOENT);
        }
        let t = &self.tasks[self.current];
        let mut n = if path.starts_with('/') { t.root } else { start };
        let mut parts = path.split('/').filter(|p| !p.is_empty()).peekable();
        while let Some(part) = parts.next() {
            if !self.fs.is_dir(n)? {
                return Err(ENOTDIR);
            }
            t.id.permit(self.fs.meta(n)?, 1)?;
            let parent = n;
            n = if procfs::virtual_node(n) {
                self.proc_step(n, part)?
            } else {
                self.fs.step(n, part, t.root)?
            };
            if (matches!(last, FinalLink::Follow) || parts.peek().is_some() || path.ends_with('/'))
                && self.fs.meta(n)?.mode & 0xf000 == LINK_MODE
            {
                *links = links.checked_sub(1).ok_or(ELOOP)?;
                let mut buf = [0u8; BLOCK];
                let len = self.fs.read(n, 0, &mut buf)?;
                let raw = &buf[..len];
                let target = core::str::from_utf8(raw.split(|b| *b == 0).next().ok_or(EINVAL)?)
                    .map_err(|_| EINVAL)?;
                n = self.resolve_from(parent, target, FinalLink::Follow, links)?;
            }
        }
        if path.ends_with('/') && !self.fs.is_dir(n)? {
            return Err(ENOTDIR);
        }
        Ok(n)
    }
    pub fn cwd(&self, out: &mut [u8]) -> Result<usize> {
        let t = &self.tasks[self.current];
        let mut n = t.cwd;
        let mut p = out.len();
        if n == t.root {
            *out.first_mut().ok_or(ENAMETOOLONG)? = b'/';
            return Ok(1);
        }
        while n != t.root {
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
            let parent = self.fs.step(n, "..", t.root)?;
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
    fn parent<'b>(&self, path: &'b str) -> Result<(u16, &'b str)> {
        let (d, name) = match path.rsplit_once('/') {
            Some(("", n)) => (self.tasks[self.current].root, n),
            Some((dir, n)) => (self.resolve(dir)?, n),
            None => (self.tasks[self.current].cwd, path),
        };
        if matches!(name, "" | "." | "..") {
            return Err(EINVAL);
        }
        if !self.fs.is_dir(d)? {
            return Err(ENOTDIR);
        }
        self.tasks[self.current].id.permit(self.fs.meta(d)?, 3)?;
        self.fs.writable(d)?;
        Ok((d, name))
    }
    pub fn create_node(&mut self, path: &str, mode: u16, device: u16) -> Result<u16> {
        let (d, name) = self.parent(path)?;
        let id = self.tasks[self.current].id;
        let mode = mode & !id.mask;
        let v = volume(d);
        let n = encode(v, self.fs.disks[v].create(d & MASK, name, mode)?);
        let mut m = self.fs.meta(n)?;
        m.uid = id.euid;
        m.gid = id.egid;
        m.time = self.now() as u32;
        m.device = device;
        m.accessed = m.time;
        m.changed = m.time;
        self.fs.update(n, m)?;
        self.fs.touch(d, m.time, true)?;
        Ok(n)
    }
    pub fn symlink(&mut self, target: &str, new: &str) -> Result<usize> {
        if target.is_empty() {
            return Err(ENOENT);
        }
        let n = self.create_node(new, LINK_MODE | 0o777, 0)?;
        let result = self.fs.write(n, 0, target.as_bytes());
        if result != Ok(target.len()) {
            self.remove(new, UNLINK)?;
            return Err(result.err().unwrap_or(ENOSPC));
        }
        Ok(0)
    }
    pub fn readlink(&mut self, path: &str, addr: usize, count: usize) -> Result<usize> {
        if count == 0 {
            return Err(EINVAL);
        }
        let n = self.nofollow(path)?;
        if self.fs.meta(n)?.mode & 0xf000 != LINK_MODE {
            return Err(EINVAL);
        }
        let mut data = [0; BLOCK];
        let len = self.fs.read(n, 0, &mut data[..count.min(BLOCK)])?;
        let len = data[..len].iter().position(|b| *b == 0).unwrap_or(len);
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, &data[..len])?;
        Ok(len)
    }
    pub fn hard_link(&mut self, old: &str, new: &str) -> Result<usize> {
        let n = self.resolve(old)?;
        let (d, name) = self.parent(new)?;
        if volume(d) != volume(n) {
            return Err(EXDEV);
        }
        self.fs.disks[volume(n)].link_inode(n & MASK, d & MASK, name)?;
        let now = self.now() as u32;
        self.fs.touch(n, now, false)?;
        self.fs.touch(d, now, true)?;
        Ok(0)
    }
    fn may_replace(&self, d: u16, n: u16) -> Result<()> {
        let m = self.fs.meta(d)?;
        let uid = self.tasks[self.current].id.euid;
        if volume(d) != volume(n) || n & MASK == ROOT {
            return Err(EBUSY);
        }
        if m.mode & 0o1000 != 0 && uid != 0 && uid != m.uid && uid != self.fs.meta(n)?.uid {
            return Err(EPERM);
        }
        Ok(())
    }
    pub fn rename(&mut self, old: &str, new: &str) -> Result<usize> {
        let (src, from) = self.parent(old)?;
        let (dst, to) = self.parent(new)?;
        if volume(src) != volume(dst) {
            return Err(EXDEV);
        }
        let n = self.nofollow(old)?;
        self.may_replace(src, n)?;
        match self.nofollow(new) {
            Ok(m) if m == n => return Ok(0),
            Ok(m) => {
                self.may_replace(dst, m)?;
                if self.fs.is_dir(m)?
                    && self.tasks.iter().any(|t| {
                        !matches!(t.state, State::Free | State::Zombie(_))
                            && (t.root == m || t.cwd == m)
                    })
                {
                    return Err(EBUSY);
                }
            }
            Err(ENOENT) => {}
            Err(e) => return Err(e),
        }
        if src != dst && self.fs.is_dir(n)? {
            self.tasks[self.current].id.permit(self.fs.meta(n)?, 2)?;
        }
        let v = volume(src);
        if let Some(index) = self.fs.disks[v].rename(src & MASK, from, dst & MASK, to)? {
            let m = encode(v, index);
            if self.unused(m) {
                self.fs.reclaim(m)?;
            }
        }
        let now = self.now() as u32;
        for d in [src, dst] {
            self.fs.touch(d, now, true)?;
        }
        self.fs.touch(n, now, false)?;
        Ok(0)
    }
    pub fn remove(&mut self, path: &str, op: usize) -> Result<()> {
        let (d, name) = self.parent(path)?;
        let n = self.nofollow(path)?;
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
        self.fs.disks[volume(d)].unlink(
            d & MASK,
            name,
            if op == RMDIR {
                Remove::Directory
            } else {
                Remove::File
            },
        )?;
        let now = self.now() as u32;
        self.fs.touch(n, now, false)?;
        self.fs.touch(d, now, true)?;
        if self.unused(n) {
            self.fs.reclaim(n)?;
        }
        Ok(())
    }
    pub fn mount(&mut self, path: &str, target: Option<&str>, flags: usize) -> Result<usize> {
        self.tasks[self.current].id.root()?;
        let m = self.fs.meta(self.resolve(path)?)?;
        if m.mode & 0xf000 != BLK {
            return Err(ENODEV);
        }
        let v = index(m.device, self.fs.root_dev)?;
        if v == 0 {
            return Err(EBUSY);
        }
        if let Some(dir) = target {
            let point = self.resolve(dir)?;
            if !self.fs.is_dir(point)? {
                return Err(ENOTDIR);
            }
            if point & MASK == ROOT || self.fs.mounts[v].point != 0 || volume(point) != 0 {
                return Err(EBUSY);
            }
            self.fs.block(m.device)?.validate()?;
            self.fs.mounts[v] = Mount {
                point,
                readonly: flags & 1 != 0,
            };
        } else {
            if self.fs.mounts[v].point == 0 {
                return Err(EINVAL);
            }
            if self.tasks.iter().any(|t| {
                !matches!(t.state, State::Free | State::Zombie(_))
                    && (volume(t.cwd) == v
                        || volume(t.root) == v
                        || volume(t.exe) == v
                        || volume(t.space.library) == v)
            }) || self.files.volume_busy(v)
                || self.mem.mapped_volume(v)
            {
                return Err(EBUSY);
            }
            self.fs.sync()?;
            self.fs.mounts[v] = Mount::default();
        }
        Ok(0)
    }
}
