//! Directory-relative path resolution. An anchor is an inode handle, so a
//! renamed directory stays usable without rewriting the process cwd.
use super::*;
use crate::system::Credentials;

const NO_XDEV: usize = 1;
const NO_MAGICLINKS: usize = 2;
const NO_SYMLINKS: usize = 4;
const BENEATH: usize = 8;
pub const IN_ROOT: usize = 16;
const CACHED: usize = 32;
const LINK_LIMIT: usize = 40;

pub enum Location {
    Found(u16, Name),
    Missing(Name),
}

impl Kernel<'_> {
    // A Landlock grant can be anchored above a task's chroot, or at
    // a mountpoint covered after the rule was created. Visit both dentries
    // at a mount boundary, stopping at a detached tree's own root.
    pub(crate) fn landlock_parent(&self, node: u16) -> Result<u16> {
        if node == ROOT {
            return Ok(0);
        }
        if node == procfs::ROOT {
            return Ok(self.fs.proc_point);
        }
        if procfs::virtual_node(node) {
            let parent = self.proc_step(node, "..")?;
            return Ok(if parent == node { 0 } else { parent });
        }
        if node & MASK == ROOT {
            let point = self.fs.up(node);
            return Ok(if point == node { 0 } else { point });
        }
        let (fs, index) = self.fs.split(node);
        Ok(encode(volume(node), fs.lookup(index, "..")?))
    }

    fn step_from(&self, dir: u16, name: &str, root: u16) -> Result<u16> {
        if name == ".." && dir == root {
            return Ok(dir);
        }
        if procfs::virtual_node(dir) {
            self.proc_step(dir, name)
        } else {
            self.fs.step(dir, name, root)
        }
    }

    /// A directory descriptor can outlive chroot or be renamed by a parent
    /// task. Never give the lookup walker a base outside the current root.
    pub fn in_root(&self, mut n: u16) -> Result<()> {
        if !self.fs.is_dir(n)? {
            return Err(ENOTDIR);
        }
        if self.fs.meta(n)?.links == 0 {
            return Err(ENOENT);
        }
        let root = self.tasks[self.current].root;
        if root == ROOT {
            return Ok(());
        }
        // Each path component consumes a directory inode. Bound the walk
        // even when a damaged volume contains cycles in '..' entries.
        for _ in 0..=MASK {
            if n == root {
                return Ok(());
            }
            if n == ROOT {
                return Err(EACCES);
            }
            let parent = self.step_from(n, "..", root)?;
            if parent == n {
                return Err(EACCES);
            }
            n = parent;
        }
        Err(ELOOP)
    }

    pub fn resolve(&self, path: &str) -> Result<u16> {
        self.resolve_at(self.tasks[self.current].cwd, path, 0)
    }

    pub fn nofollow(&self, path: &str) -> Result<u16> {
        self.resolve_at(self.tasks[self.current].cwd, path, AT_SYMLINK_NOFOLLOW)
    }

    pub fn resolve_at(&self, start: u16, path: &str, flags: usize) -> Result<u16> {
        let id = self.tasks[self.current].id;
        self.resolve_as(start, path, flags, id)
    }

    pub fn resolve_as(&self, start: u16, path: &str, flags: usize, id: Credentials) -> Result<u16> {
        match self.locate(start, path, flags, 0, id, &mut [0; MAX_PATH])? {
            Location::Found(n, _) => Ok(n),
            Location::Missing(..) => Err(ENOENT),
        }
    }

    /// Follow intermediate symlinks and return a vacant *final* component
    /// for O_CREAT. The suffix stays intact when a symlink rewrites a prefix.
    pub fn locate(
        &self,
        start: u16,
        path: &str,
        flags: usize,
        policy: usize,
        id: Credentials,
        buf: &mut [u8; MAX_PATH],
    ) -> Result<Location> {
        if path.is_empty() {
            return Err(ENOENT);
        }
        if policy & !(NO_XDEV | NO_MAGICLINKS | NO_SYMLINKS | BENEATH | IN_ROOT | CACHED) != 0
            || policy & (BENEATH | IN_ROOT) == BENEATH | IN_ROOT
        {
            return Err(EINVAL);
        }
        if policy & CACHED != 0 {
            return Err(EAGAIN);
        }
        if path.len() >= MAX_PATH {
            return Err(ENAMETOOLONG);
        }
        if policy & BENEATH != 0 && path.starts_with('/') {
            return Err(EXDEV);
        }
        let root = if policy & (BENEATH | IN_ROOT) != 0 {
            start
        } else {
            self.tasks[self.current].root
        };
        let mut dir = if path.starts_with('/') { root } else { start };
        self.in_root(dir)?;
        let mut len = path.len();
        buf[..len].copy_from_slice(path.as_bytes());
        let mut pos = 0;
        let mut links = 0;
        loop {
            while pos < len && buf[pos] == b'/' {
                pos += 1;
            }
            if pos == len {
                if buf[len - 1] == b'/' && !self.fs.is_dir(dir)? {
                    return Err(ENOTDIR);
                }
                return Ok(Location::Found(dir, Name::EMPTY));
            }
            if !self.fs.is_dir(dir)? {
                return Err(ENOTDIR);
            }
            id.permit(self.fs.meta(dir)?, 1)?;
            let begin = pos;
            while pos < len && buf[pos] != b'/' {
                pos += 1;
            }
            if pos - begin > NAME {
                return Err(ENAMETOOLONG);
            }
            let component = core::str::from_utf8(&buf[begin..pos]).map_err(|_| EINVAL)?;
            if policy & BENEATH != 0 && component == ".." && dir == root {
                return Err(EXDEV);
            }
            let node = match self.step_from(dir, component, root) {
                Err(ENOENT) if pos == len => {
                    return Ok(Location::Missing(Name::new(dir, component)?));
                }
                result => result?,
            };
            if policy & NO_XDEV != 0 && self.fs.dev(node) != self.fs.dev(dir) {
                return Err(EXDEV);
            }
            if self.fs.meta(node)?.mode & 0xf000 != LINK_MODE
                || (pos == len && flags & AT_SYMLINK_NOFOLLOW != 0)
            {
                if pos == len {
                    return Ok(Location::Found(node, Name::new(dir, component)?));
                }
                dir = node;
                continue;
            }
            if policy & NO_SYMLINKS != 0
                || links >= LINK_LIMIT
                || self.fs.options(node).nosymfollow()
            {
                return Err(ELOOP);
            }
            links += 1;
            // /proc/self is an ordinary relative link to a decimal PID.
            // exe, cwd, root and fd/N below it are inode-based magic links.
            if matches!(node, procfs::SELF | procfs::THREAD_SELF) {
                dir = self.proc_self(node)?;
                continue;
            }
            // /proc/mounts is an ordinary relative symlink to self/mounts.
            if procfs::is_link(node) && node != procfs::MOUNT_LINK {
                if policy & NO_MAGICLINKS != 0 {
                    return Err(ELOOP);
                }
                if policy & (BENEATH | IN_ROOT | NO_XDEV) != 0 {
                    return Err(EXDEV);
                }
                let (target, name) = self.proc_link(node)?;
                if pos == len {
                    return Ok(Location::Found(target, name));
                }
                dir = target;
                continue;
            }
            let target = self.fs.len(node)?;
            if target == 0 {
                return Err(ENOENT);
            }
            let suffix = len - pos;
            if target >= MAX_PATH - suffix {
                return Err(ENAMETOOLONG);
            }
            buf.copy_within(pos..len, target);
            if self.fs.read(node, 0, &mut buf[..target])? != target || buf[..target].contains(&0) {
                return Err(EIO);
            }
            if buf[0] == b'/' {
                if policy & BENEATH != 0
                    || (policy & NO_XDEV != 0 && self.fs.dev(root) != self.fs.dev(dir))
                {
                    return Err(EXDEV);
                }
                dir = root;
            }
            pos = 0;
            len = target + suffix;
        }
    }
}
