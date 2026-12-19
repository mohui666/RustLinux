//! Optional rights attach to the open file description, including after
//! dup and SCM_RIGHTS transfer. Device-driver commands are distinct from
//! generic descriptor and filesystem ioctls handled by the VFS.
use super::*;

#[derive(Clone, Copy, Default)]
pub(in crate::io) struct OpenRights(pub(super) u16);

impl OpenRights {
    pub(in crate::io) fn truncate(self) -> Result<()> {
        if self.0 & RESIZE != 0 {
            Err(EACCES)
        } else {
            Ok(())
        }
    }

    pub(in crate::io) fn ioctl(self, req: usize) -> Result<()> {
        if self.0 & IOCTL_DEV == 0 {
            return Ok(());
        }
        match req {
            // FIONBIO, FIONCLEX, FIOCLEX, FIOASYNC, FIOQSIZE.
            0x5421 | 0x5450..=0x5452 | 0x5460 => Ok(()),
            // FIGETBSZ, FIFREEZE, FITHAW, FIEMAP, GETFSUUID and GETFSSYSFSPATH.
            2 | 0xc004_5877 | 0xc004_5878 | 0xc020_660b | 0x8011_1500 | 0x8081_1501 => Ok(()),
            // FICLONE, FICLONERANGE, FIDEDUPERANGE.
            0x4004_9409 | 0x4020_940d | 0xc018_9436 => Ok(()),
            _ => Err(EACCES),
        }
    }
}

impl Kernel<'_> {
    pub(in crate::io) fn landlock_open(
        &self,
        node: u16,
        name: &Name,
        flags: usize,
        new: bool,
        kind: u16,
    ) -> Result<OpenRights> {
        if self.tasks[self.current].landlock == 0 || flags & O_PATH != 0 || memfd(node) {
            return Ok(OpenRights::default());
        }
        if kind == DIR {
            self.landlock_access(node, None, READ_DIR)?;
            return Ok(OpenRights::default());
        }
        let parent = if new {
            name.parent
        } else {
            linked_parent(name)
        };
        let mut required = open_rights(flags);
        if !new && flags & TRUNC != 0 {
            required |= RESIZE;
        }
        let mut requested = required | RESIZE;
        if matches!(kind, CHAR | BLK) {
            requested |= IOCTL_DEV;
        }
        let denied = self
            .landlock_denied(node, Some(parent), requested)?
            .into_iter()
            .fold(0, |a, b| a | b);
        if denied & required != 0 {
            return Err(EACCES);
        }
        Ok(OpenRights(denied))
    }
}
