//! ACLs participate in the same access decision for pathname traversal,
//! open, exec and access(2). The caller supplies real or effective credentials.
use super::*;
use crate::system::Credentials;

impl Vfs<'_> {
    pub fn permit(&self, node: u16, id: &Credentials, need: u16) -> Result<()> {
        let meta = self.meta(node)?;
        if !procfs::virtual_node(node) && need != 0 && id.fsuid != meta.uid {
            let (disk, index) = self.split(node);
            if let Some(acl) = disk.access_acl(index)? {
                if acl.allows(meta, id.fsuid, need, |gid| id.in_group(gid))? {
                    return Ok(());
                }
                return id.override_access(meta, need);
            }
        }
        id.permit(meta, need)
    }

    pub fn remove_file_caps(&mut self, n: u16) -> Result<()> {
        self.disks[volume(n)].remove_file_caps(n & MASK)
    }

    pub fn set_xattr(
        &mut self,
        n: u16,
        name: &[u8],
        value: Option<&[u8]>,
        flags: usize,
        id: &Credentials,
        now: u32,
    ) -> Result<()> {
        self.allow_write(n, false)?;
        if acl::index(name).is_some() {
            let acl = acl::Acl::from_xattr(value.unwrap_or_default())?;
            let meta = self.meta(n)?;
            if meta.mode & 0xf000 == LINK_MODE {
                return Err(EOPNOTSUPP);
            }
            if name == acl::DEFAULT && meta.mode & 0xf000 != DIR {
                return if acl.is_none() { Ok(()) } else { Err(EACCES) };
            }
            id.owner(meta)?;
            if name == acl::ACCESS
                && let Some(access) = acl
            {
                self.seal_mode(n, access.mode())?;
            }
            let keep_setgid = id.in_group(meta.gid) || id.has(caps::FSETID);
            // Linux's set_acl operation ignores CREATE and REPLACE.
            self.disks[volume(n)].set_acl(n & MASK, name, acl, keep_setgid)?;
        } else {
            if name == file_caps::KEY {
                id.require(caps::SETFCAP)?;
            }
            self.disks[volume(n)].set_xattr(n & MASK, name, value, flags)?;
        }
        self.touch(n, now, false)
    }
}
