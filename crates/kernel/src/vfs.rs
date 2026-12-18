//! Inode handles reserve the upper three bits for the volume index.
//! Paths are traversed component by component, including mount crossings.
use crate::{
    disk,
    process::{Kernel, State},
};
use shared::{abi::*, fs::*};

pub const RAM: u16 = 0x0101;
pub const FLOPPY: u16 = 0x021c;
// The archived /etc/rc records /dev/fd1 as its root device.
pub const ROOT_FD: u16 = 0x021d;
pub const HD: u16 = 0x0305;
const MASK: u16 = 0x1fff;
static mut RAM_DISK: [u8; SIZE] = [0; SIZE];
static mut FD_CACHE: [u8; 1440 * BLOCK] = [0; 1440 * BLOCK];
#[derive(Clone, Copy, Default)]
struct Mount {
    point: u16,
    readonly: bool,
}
// Minix v1 stores only mtime on disk. Cache the other two timestamps
// separately, as in the 32 resident inodes of the 0.11 kernel.
#[derive(Clone, Copy, Default)]
pub struct Times {
    inode: u16,
    pub accessed: u32,
    pub changed: u32,
}
pub struct Vfs<'a> {
    pub root_dev: u16,
    times: [Times; 32],
    disks: [Fs<'a>; 3],
    mounts: [Mount; 3],
    floppy_ready: bool,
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
        FLOPPY | 0x0200 | 0x0208 => Ok(2),
        _ => Err(ENODEV),
    }
}
impl<'a> Vfs<'a> {
    pub fn dev(&self, n: u16) -> u16 {
        [self.root_dev, RAM, FLOPPY][volume(n)]
    }
    pub fn new(root: Fs<'a>, root_dev: u16) -> Result<Self> {
        // SAFETY: boot constructs one VFS; these disjoint BSS allocations
        // are exclusively held by its two additional volumes.
        let (ram, fd) = unsafe {
            (
                &mut *core::ptr::addr_of_mut!(RAM_DISK),
                &mut *core::ptr::addr_of_mut!(FD_CACHE),
            )
        };
        Ok(Self {
            root_dev,
            times: [Times::default(); 32],
            disks: [root, Fs::format(ram)?, Fs::format(fd)?],
            mounts: [Mount::default(); 3],
            floppy_ready: false,
        })
    }
    pub fn times(&mut self, n: u16, mtime: u32) -> &mut Times {
        let slot = self
            .times
            .iter()
            .position(|t| t.inode == n)
            .unwrap_or(self.times.len() - 1);
        self.times[..=slot].rotate_right(1);
        if self.times[0].inode != n {
            self.times[0] = Times {
                inode: n,
                accessed: mtime,
                changed: mtime,
            };
        }
        &mut self.times[0]
    }
    pub fn split(&self, n: u16) -> (&Fs<'a>, u16) {
        (&self.disks[volume(n)], n & MASK)
    }
    pub fn writable(&self, n: u16) -> Result<()> {
        if self.mounts[volume(n)].readonly {
            Err(EROFS)
        } else {
            Ok(())
        }
    }
    pub fn meta(&self, n: u16) -> Result<Meta> {
        self.disks[volume(n)].meta(n & MASK)
    }
    pub fn update(&mut self, n: u16, m: Meta) -> Result<()> {
        self.writable(n)?;
        self.disks[volume(n)].update(n & MASK, m)
    }
    pub fn len(&self, n: u16) -> Result<usize> {
        self.disks[volume(n)].len(n & MASK)
    }
    pub fn is_dir(&self, n: u16) -> Result<bool> {
        self.disks[volume(n)].is_dir(n & MASK)
    }
    pub fn truncate(&mut self, n: u16) -> Result<()> {
        self.writable(n)?;
        self.disks[volume(n)].truncate(n & MASK)
    }
    pub fn read(&self, n: u16, pos: usize, out: &mut [u8]) -> Result<usize> {
        self.disks[volume(n)].read(n & MASK, pos, out)
    }
    pub fn write(&mut self, n: u16, pos: usize, buf: &[u8]) -> Result<usize> {
        self.writable(n)?;
        self.disks[volume(n)].write(n & MASK, pos, buf)
    }
    pub fn reclaim(&mut self, n: u16) -> Result<()> {
        self.disks[volume(n)].reclaim(n & MASK)
    }
    pub fn setup(&mut self) -> Result<()> {
        if self.root_dev == HD {
            disk::setup()?;
        }
        self.disks[0].validate()?;
        self.disks[1].validate()?;
        Ok(())
    }
    pub fn sync(&mut self) -> Result<()> {
        if self.root_dev == ROOT_FD {
            self.disks[0].flush(|i, b| crate::floppy::write_block(1, i, b))?;
        } else {
            disk::sync(&mut self.disks[0])?;
        }
        if self.floppy_ready {
            self.disks[2].flush(|i, b| crate::floppy::write_block(0, i, b))?;
        }
        Ok(())
    }
    pub fn block(&mut self, device: u16) -> Result<&mut Fs<'a>> {
        let v = index(device, self.root_dev)?;
        if v == 2 && !self.floppy_ready {
            self.disks[v].reload(|i, b| crate::floppy::read_track(0, i, b))?;
            self.floppy_ready = true;
        }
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
            n = self.fs.step(n, part, t.root)?;
            if V012
                && (matches!(last, FinalLink::Follow)
                    || parts.peek().is_some()
                    || path.ends_with('/'))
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
        self.fs.update(n, m)?;
        let times = self.fs.times(n, m.time);
        times.accessed = m.time;
        times.changed = m.time;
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
        self.fs.times(n, self.fs.meta(n)?.time).changed = self.now() as u32;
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
        let m = self.fs.meta(d)?;
        let uid = self.tasks[self.current].id.euid;
        if m.mode & 0o1000 != 0 && uid != 0 && uid != m.uid && uid != self.fs.meta(n)?.uid {
            return Err(EPERM);
        }
        self.fs.disks[volume(d)].unlink(
            d & MASK,
            name,
            if op == RMDIR {
                Remove::Directory
            } else {
                Remove::File
            },
        )?;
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
            {
                return Err(EBUSY);
            }
            self.fs.sync()?;
            self.fs.mounts[v] = Mount::default();
            for t in &mut self.fs.times {
                if volume(t.inode) == v {
                    *t = Times::default();
                }
            }
            if v == 2 {
                self.fs.floppy_ready = false;
            }
        }
        Ok(0)
    }
}
