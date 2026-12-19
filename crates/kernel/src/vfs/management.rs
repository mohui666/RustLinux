//! A volume has a stable mount identity from fsmount until the final
//! reference is dropped. A detached root has no parent in the namespace.
use super::*;

pub(super) const RAM_ROOT: u16 = (1 << 13) | ROOT;

impl Vfs<'_> {
    pub fn detached(&self, node: u16) -> bool {
        volume(node) == 1 && self.mounts[1].id != 0 && self.mounts[1].point == 0
    }

    pub fn mount_root_id(&self, node: u16) -> Result<u64> {
        if !matches!(node, ROOT | RAM_ROOT) {
            return Err(EINVAL);
        }
        self.mount_id(self.dev(node)).ok_or(ESTALE)
    }

    fn check_point(&self, point: u16) -> Result<()> {
        if !self.is_dir(point)? {
            return Err(ENOTDIR);
        }
        if volume(point) != 0
            || point == ROOT
            || point == self.proc_point
            || self.meta(point)?.links == 0
        {
            return Err(EBUSY);
        }
        Ok(())
    }
}

impl Kernel<'_> {
    pub(super) fn volume_busy(&self, v: usize) -> bool {
        self.tasks.iter().any(|t| {
            !matches!(t.state, State::Free | State::Zombie(_))
                && (volume(t.cwd) == v
                    || volume(t.root) == v
                    || volume(t.exe) == v
                    || volume(t.space.library) == v
                    || volume(t.space.interp) == v)
        }) || self.files.volume_busy(v)
            || self.mem.mapped_volume(v)
    }

    pub fn reap_detached(&mut self) {
        if self.fs.detached(RAM_ROOT) && !self.volume_busy(1) {
            self.fs.disks[1].stop_quotas();
            self.fs.mounts[1] = Mount::default();
            self.notify_unmount(1);
        }
    }

    pub fn check_mount_source(&mut self, path: &str) -> Result<()> {
        let node = self.resolve(path)?;
        let m = self.fs.meta(node)?;
        if m.mode & 0xf000 != BLK {
            return Err(ENOTBLK);
        }
        if self.fs.options(node).nodev() {
            return Err(EACCES);
        }
        if index(m.device, self.fs.root_dev)? == 0 {
            return Err(EBUSY);
        }
        self.reap_detached();
        if self.fs.mounts[1].id != 0 {
            return Err(EBUSY);
        }
        self.fs.block(m.device)?.validate()
    }

    pub fn install_mount(
        &mut self,
        source: &str,
        point: Option<u16>,
        flags: MountFlags,
        sb_readonly: bool,
    ) -> Result<u16> {
        self.landlock_mount()?;
        self.reap_detached();
        if self.fs.mounts[1].id != 0 {
            return Err(EBUSY);
        }
        if let Some(target) = point {
            self.fs.check_point(target)?;
        }
        let id = self.fs.next_mount;
        if id >= UNIQUE_ID_BASE {
            return Err(ENOSPC);
        }
        let mut mount = Mount {
            point: point.unwrap_or(0),
            flags,
            sb_readonly,
            id,
            ..Mount::default()
        };
        mount
            .source
            .get_mut(..source.len())
            .ok_or(ENAMETOOLONG)?
            .copy_from_slice(source.as_bytes());
        self.fs.mounts[1] = mount;
        self.fs.next_mount += 1;
        Ok(RAM_ROOT)
    }

    pub fn attach_mount(&mut self, source: u16, target: u16) -> Result<usize> {
        self.landlock_mount()?;
        if source != RAM_ROOT || self.fs.mounts[1].id == 0 {
            return Err(EINVAL);
        }
        self.fs.check_point(target)?;
        self.in_root(target)?;
        self.fs.mounts[1].point = target;
        Ok(0)
    }

    pub fn set_mount_mode(&mut self, node: u16, change: MountChange) -> Result<()> {
        self.landlock_mount()?;
        self.fs.mount_root_id(node)?;
        let v = volume(node);
        let (old, sb) = self.fs.mount_flags(node);
        let (flags, sb) = change.apply(old, sb);
        if (flags.readonly() || sb) && self.fs.writable(node).is_ok() {
            if self.files.volume_writers(v) || self.writable_volume(v) {
                return Err(EBUSY);
            }
            self.fs.sync_volume(node)?;
        }
        let mount = &mut self.fs.mounts[v];
        mount.flags = flags;
        mount.sb_readonly = sb;
        Ok(())
    }
}
