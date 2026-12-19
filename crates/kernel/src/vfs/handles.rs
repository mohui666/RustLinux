//! Resolve exported ext2 inode identities against the current mount tree.
//! Capability checks are done by the open_by_handle_at entry point.
use super::*;

impl Kernel<'_> {
    fn handle_visible(&self, mut dir: u16, anchor: Option<u16>) -> Result<bool> {
        match self.in_root(dir) {
            Ok(()) => {}
            Err(EACCES | ENOENT | ENOTDIR) => return Ok(false),
            Err(e) => return Err(e),
        }
        let v = volume(dir);
        for _ in 0..=MASK {
            // A directory underneath a mounted filesystem is no longer an
            // alias through which a handle can be reconnected.
            if dir == self.fs.proc_point || self.fs.mounts.iter().any(|m| m.point == dir) {
                return Ok(false);
            }
            if Some(dir) == anchor {
                return Ok(true);
            }
            if dir & MASK == ROOT || dir == self.tasks[self.current].root {
                return Ok(anchor.is_none());
            }
            dir = encode(v, self.fs.disks[v].lookup(dir & MASK, "..")?);
        }
        Err(ELOOP)
    }

    pub fn resolve_handle(
        &self,
        mount: u16,
        object: [u32; 2],
        parent: Option<[u32; 2]>,
        connected: bool,
        directory: bool,
    ) -> Result<(u16, Name)> {
        if procfs::virtual_node(mount) || memfd(mount) {
            return Err(ESTALE);
        }
        let v = volume(mount);
        let fs = &self.fs.disks[v];
        let index = fs.decode_handle(object)?;
        let n = encode(v, index);
        let anchor = connected.then_some(mount);
        if fs.is_dir(index)? {
            if !self.handle_visible(n, anchor)? {
                return Err(ESTALE);
            }
            if index == ROOT || n == self.tasks[self.current].root {
                return Ok((n, Name::EMPTY));
            }
            let d = fs.lookup(index, "..")?;
            let name = fs.child_name(d, index)?;
            return Ok((n, Name::new(encode(v, d), name)?));
        }
        if directory {
            return Err(ESTALE);
        }
        if let Some(parent) = parent {
            let d = fs.decode_handle(parent)?;
            let dir = encode(v, d);
            if fs.is_dir(d)?
                && self.handle_visible(dir, anchor)?
                && let Ok(name) = fs.child_name(d, index)
            {
                return Ok((n, Name::new(dir, name)?));
            }
            return Err(ESTALE);
        }
        for alias in fs.aliases(index) {
            let (d, name) = alias?;
            let dir = encode(v, d);
            if self.handle_visible(dir, anchor)? {
                return Ok((n, Name::new(dir, name)?));
            }
        }
        Err(ESTALE)
    }
}
