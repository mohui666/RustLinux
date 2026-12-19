//! Linux userspace ACLs always include a 32-bit ID. On ext2 only named
//! users and groups have that field. Keep a borrowed view of either format
//! so path traversal does not allocate or construct an ACL on the stack.
use super::*;

const USER_OBJ: u16 = 1;
const USER: u16 = 2;
const GROUP_OBJ: u16 = 4;
const GROUP: u16 = 8;
const MASK: u16 = 16;
const OTHER: u16 = 32;

pub const ACCESS: &[u8] = b"system.posix_acl_access";
pub const DEFAULT: &[u8] = b"system.posix_acl_default";

pub fn index(name: &[u8]) -> Option<u8> {
    match name {
        ACCESS => Some(2),
        DEFAULT => Some(3),
        _ => None,
    }
}

pub(super) fn name(index: u8) -> Option<&'static [u8]> {
    match index {
        2 => Some(ACCESS),
        3 => Some(DEFAULT),
        _ => None,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Format {
    Ext2 = 1,
    Xattr = 2,
}

#[derive(Clone, Copy)]
struct Entries<'a> {
    format: Format,
    bytes: &'a [u8],
}

struct Entry {
    tag: u16,
    perm: u16,
    id: u32,
}

impl Entries<'_> {
    fn next(&mut self) -> Result<Option<Entry>> {
        if self.bytes.is_empty() {
            return Ok(None);
        }
        let (&[a, b, c, d], rest) = self.bytes.split_first_chunk().ok_or(EINVAL)?;
        let tag = u16::from_le_bytes([a, b]);
        let perm = u16::from_le_bytes([c, d]);
        let named = matches!(tag, USER | GROUP);
        self.bytes = rest;
        let mut id = u32::MAX;
        if named || self.format == Format::Xattr {
            let (&raw, rest) = self.bytes.split_first_chunk().ok_or(EINVAL)?;
            self.bytes = rest;
            if named {
                id = u32::from_le_bytes(raw);
                if id == u32::MAX {
                    return Err(EINVAL);
                }
            }
        }
        Ok(Some(Entry { tag, perm, id }))
    }
}

#[derive(Clone, Copy)]
pub struct Acl<'a> {
    entries: Entries<'a>,
    mode: u16,
    extended: bool,
}

impl<'a> Acl<'a> {
    pub fn from_xattr(data: &'a [u8]) -> Result<Option<Self>> {
        if data.is_empty() {
            return Ok(None);
        }
        Self::parse(data, Format::Xattr)
    }

    pub(super) fn disk(data: &'a [u8]) -> Result<Self> {
        Self::parse(data, Format::Ext2).map_err(|_| EIO)?.ok_or(EIO)
    }

    fn parse(data: &'a [u8], format: Format) -> Result<Option<Self>> {
        let (&version, bytes) = data.split_first_chunk().ok_or(EINVAL)?;
        if u32::from_le_bytes(version) != format as u32 {
            return Err(EOPNOTSUPP);
        }
        if bytes.is_empty() {
            return Ok(None);
        }
        let entries = Entries { format, bytes };
        let mut cursor = entries;
        let mut state = USER_OBJ;
        let mut mode = 0;
        let mut named = false;
        let mut extended = false;
        while let Some(Entry { tag, perm, .. }) = cursor.next()? {
            if perm > 7 {
                return Err(EINVAL);
            }
            match (state, tag) {
                (USER_OBJ, USER_OBJ) => {
                    mode = perm << 6;
                    state = USER;
                }
                (USER, USER) | (GROUP, GROUP) => named = true,
                (USER, GROUP_OBJ) => {
                    mode |= perm << 3;
                    state = GROUP;
                }
                (GROUP, MASK) => {
                    mode = mode & !0o070 | perm << 3;
                    extended = true;
                    state = OTHER;
                }
                (OTHER, OTHER) | (GROUP, OTHER) if extended || !named => {
                    mode |= perm;
                    state = 0;
                }
                _ => return Err(EINVAL),
            }
        }
        if state != 0 {
            return Err(EINVAL);
        }
        Ok(Some(Self {
            entries,
            mode,
            extended,
        }))
    }

    pub fn mode(self) -> u16 {
        self.mode
    }

    /// Owner and named user matches are final. All requested bits must
    /// come from one matching group. Only unmatched callers fall back
    /// to OTHER. The group bits of mode carry the effective mask.
    pub fn allows(
        self,
        meta: Meta,
        fsuid: u32,
        need: u16,
        in_group: impl Fn(u32) -> bool,
    ) -> Result<bool> {
        let mask = (self.mode >> 3) & 7;
        let mut matched = false;
        let mut entries = self.entries;
        while let Some(Entry { tag, perm, id }) = entries.next()? {
            match tag {
                USER_OBJ if meta.uid == fsuid => return Ok(perm & need == need),
                USER if id == fsuid => return Ok(perm & mask & need == need),
                GROUP_OBJ | GROUP if in_group(if tag == GROUP { id } else { meta.gid }) => {
                    matched = true;
                    if perm & mask & need == need {
                        return Ok(true);
                    }
                }
                OTHER => return Ok(!matched && perm & need == need),
                _ => {}
            }
        }
        Err(EIO)
    }

    // chmod and inheritance change only owner, group class and other.
    // Preserve the owning group's independent entry if there is a mask.
    fn encode(self, format: Format, mode: u16, out: &mut [u8]) -> Result<usize> {
        out.get_mut(..4)
            .ok_or(ERANGE)?
            .copy_from_slice(&(format as u32).to_le_bytes());
        let mut at = 4;
        let mut entries = self.entries;
        while let Some(Entry { tag, perm, id }) = entries.next()? {
            let perm = match tag {
                USER_OBJ => (mode >> 6) & 7,
                GROUP_OBJ if !self.extended => (mode >> 3) & 7,
                MASK => (mode >> 3) & 7,
                OTHER => mode & 7,
                _ => perm,
            };
            let long = format == Format::Xattr || matches!(tag, USER | GROUP);
            let end = at + if long { 8 } else { 4 };
            let entry = out.get_mut(at..end).ok_or(ERANGE)?;
            entry[..2].copy_from_slice(&tag.to_le_bytes());
            entry[2..4].copy_from_slice(&perm.to_le_bytes());
            if long {
                entry[4..].copy_from_slice(&id.to_le_bytes());
            }
            at = end;
        }
        Ok(at)
    }
}

impl Fs<'_> {
    fn acl(&self, n: u16, key: &[u8]) -> Result<Option<Acl<'_>>> {
        match self.get_acl_ea(n, key) {
            Err(ENODATA) => Ok(None),
            Err(e) => Err(e),
            Ok(raw) => Ok(Some(Acl::disk(raw)?)),
        }
    }

    pub fn access_acl(&self, n: u16) -> Result<Option<Acl<'_>>> {
        self.acl(n, ACCESS)
    }

    pub fn get_acl_xattr(&self, n: u16, key: &[u8], out: &mut [u8]) -> Result<usize> {
        if index(key).is_none() || self.mode(n)? & 0xf000 == LINK_MODE {
            return Err(EOPNOTSUPP);
        }
        let acl = self.acl(n, key)?.ok_or(ENODATA)?;
        acl.encode(Format::Xattr, acl.mode, out)
    }

    /// Store the ACL block before publishing new mode bits. A minimal
    /// access ACL can be represented by the inode mode alone.
    pub fn set_acl(
        &mut self,
        n: u16,
        key: &[u8],
        value: Option<Acl<'_>>,
        keep_setgid: bool,
    ) -> Result<()> {
        let inode = self.inode(n)?;
        let mut mode = self.u16(inode);
        if index(key).is_none() || mode & 0xf000 == LINK_MODE {
            return Err(EOPNOTSUPP);
        }
        if key == DEFAULT && mode & 0xf000 != DIR {
            return if value.is_some() { Err(EACCES) } else { Ok(()) };
        }
        let mut buf = [0; BLOCK];
        let mut data = None;
        if let Some(acl) = value {
            if key == ACCESS {
                mode = mode & !0o777 | acl.mode;
                if !keep_setgid {
                    mode &= !0o2000;
                }
            }
            if key == DEFAULT || acl.extended {
                let len = acl.encode(Format::Ext2, acl.mode, &mut buf)?;
                data = Some(&buf[..len]);
            }
        }
        match self.set_acl_ea(n, key, data) {
            Err(ENODATA) if data.is_none() => {}
            result => result?,
        }
        self.put16(inode, mode);
        Ok(())
    }

    pub(super) fn chmod_acl(&mut self, n: u16, mode: u16) -> Result<()> {
        if let Some(acl) = self.access_acl(n)? {
            let mut buf = [0; BLOCK];
            let len = acl.encode(Format::Ext2, mode, &mut buf)?;
            self.set_acl_ea(n, ACCESS, Some(&buf[..len]))?;
        }
        Ok(())
    }

    /// Run before a directory entry becomes visible. The caller discards
    /// the new inode (and any assigned blocks) on an allocation failure.
    pub fn inherit_acl(&mut self, parent: u16, n: u16, umask: u16) -> Result<()> {
        let inode = self.inode(n)?;
        let mode = self.u16(inode);
        if mode & 0xf000 == LINK_MODE {
            return Ok(());
        }
        let Some(acl) = self.acl(parent, DEFAULT)? else {
            self.put16(inode, mode & !(umask & 0o777));
            return Ok(());
        };
        let inherited = mode & (!0o777 | acl.mode);
        let mut buf = [0; BLOCK];
        if acl.extended {
            let len = acl.encode(Format::Ext2, inherited, &mut buf)?;
            self.set_acl_ea(n, ACCESS, Some(&buf[..len]))?;
        }
        if mode & 0xf000 == DIR {
            let raw = self.get_acl_ea(parent, DEFAULT)?;
            let len = raw.len();
            buf[..len].copy_from_slice(raw);
            self.set_acl_ea(n, DEFAULT, Some(&buf[..len]))?;
        }
        self.put16(inode, inherited);
        Ok(())
    }
}
