//! ext2 external extended attributes. The inode's i_file_acl points to a
//! block containing a sorted directory of entries followed by packed values.
//! Build replacements off-disk so a full block never loses the old value.
use super::*;
use core::cmp::Ordering;

const FEATURE: u32 = 0x0008;
const XATTR_MAGIC: u32 = 0xea02_0000;
const FILE_ACL: usize = 104;
const HEADER: usize = 32;
const ENTRY: usize = 16;
const USER_INDEX: u8 = 1;
const PREFIX: &[u8] = b"user.";
const CREATE: usize = 1;
const REPLACE: usize = 2;

#[derive(Clone, Copy)]
struct Key<'a> {
    index: u8,
    name: &'a [u8],
}
impl<'a> Key<'a> {
    fn attribute(full: &'a [u8]) -> Result<Self> {
        if full == file_caps::KEY {
            return Ok(Self {
                index: file_caps::INDEX,
                name: file_caps::SHORT,
            });
        }
        if full.len() > NAME {
            return Err(ERANGE);
        }
        let name = full.strip_prefix(PREFIX).ok_or(EOPNOTSUPP)?;
        if name.is_empty() || name.contains(&0) {
            return Err(EINVAL);
        }
        Ok(Self {
            index: USER_INDEX,
            name,
        })
    }
    fn acl(name: &[u8]) -> Result<Self> {
        Ok(Self {
            index: acl::index(name).ok_or(EOPNOTSUPP)?,
            name: &[],
        })
    }
    fn cmp(self, rhs: Self) -> Ordering {
        (self.index, self.name.len(), self.name).cmp(&(rhs.index, rhs.name.len(), rhs.name))
    }
}

fn word(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
}
fn set(data: &mut [u8], at: usize, value: u32) {
    data[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

// Metadata hashes are the ext2 cache comparison keys. Values include their
// zero padding up to an integral number of little-endian 32-bit words.
fn entry_hash(name: &[u8], padded: &[u8]) -> u32 {
    let mut hash = 0u32;
    for &b in name {
        hash = hash.rotate_left(5) ^ u32::from(b);
    }
    for &part in padded.as_chunks::<4>().0 {
        hash = hash.rotate_left(16) ^ u32::from_le_bytes(part);
    }
    hash
}

// Verify bounds, sort order, the four-byte terminator and disjoint value
// ranges before interpreting any range as file data. Other namespace
// entries are copied intact when a user attribute changes.
fn walk<'a>(data: &'a [u8], mut visit: impl FnMut(Key<'a>, &'a [u8]) -> Result<()>) -> Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    if data.len() != BLOCK
        || word(data, 0) != XATTR_MAGIC
        || !(1..=1024).contains(&word(data, 4))
        || word(data, 8) != 1
    {
        return Err(EIO);
    }
    let mut occupied = [0u64; BLOCK / 4 / 64];
    let mut end = BLOCK;
    let mut pos = HEADER;
    let mut prev: Option<Key<'a>> = None;
    loop {
        if pos + 4 > end {
            return Err(EIO);
        }
        if word(data, pos) == 0 {
            return Ok(());
        }
        if pos + ENTRY > end || word(data, pos + 4) != 0 {
            return Err(EIO);
        }
        let len = usize::from(data[pos]);
        let next = pos + ENTRY + len.next_multiple_of(4);
        if next + 4 > end {
            return Err(EIO);
        }
        let key = Key {
            index: data[pos + 1],
            name: &data[pos + ENTRY..pos + ENTRY + len],
        };
        if key.index == 0
            || key.name.contains(&0)
            || (key.index == USER_INDEX && len == 0)
            || (acl::name(key.index).is_some() && len != 0)
            || prev.is_some_and(|k| k.cmp(key) != Ordering::Less)
        {
            return Err(EIO);
        }
        let value = usize::from(u16::from_le_bytes([data[pos + 2], data[pos + 3]]));
        let size = word(data, pos + 8) as usize;
        let stop = value + size.next_multiple_of(4);
        if !value.is_multiple_of(4) || stop > BLOCK {
            return Err(EIO);
        }
        if size != 0 {
            if value < next + 4 {
                return Err(EIO);
            }
            end = end.min(value);
            for i in value / 4..stop / 4 {
                let mask = 1u64 << (i % 64);
                if occupied[i / 64] & mask != 0 {
                    return Err(EIO);
                }
                occupied[i / 64] |= mask;
            }
        }
        visit(key, &data[value..value + size])?;
        prev = Some(key);
        pos = next;
    }
}

struct Block {
    bytes: [u8; BLOCK],
    head: usize,
    tail: usize,
    hash: Option<u32>,
}
impl Block {
    fn new() -> Self {
        let mut output = Self {
            bytes: [0; BLOCK],
            head: HEADER,
            tail: BLOCK,
            hash: Some(0),
        };
        set(&mut output.bytes, 0, XATTR_MAGIC);
        set(&mut output.bytes, 4, 1);
        set(&mut output.bytes, 8, 1);
        output
    }
    fn push(&mut self, key: Key<'_>, value: &[u8]) -> Result<()> {
        let next = self.head + ENTRY + key.name.len().next_multiple_of(4);
        let start = self
            .tail
            .checked_sub(value.len().next_multiple_of(4))
            .ok_or(ENOSPC)?;
        if next + 4 > start {
            return Err(ENOSPC);
        }
        self.bytes[start..start + value.len()].copy_from_slice(value);
        let hash = entry_hash(key.name, &self.bytes[start..self.tail]);
        let field = &mut self.bytes[self.head..next];
        field[0] = key.name.len() as u8;
        field[1] = key.index;
        if !value.is_empty() {
            field[2..4].copy_from_slice(&(start as u16).to_le_bytes());
        }
        set(field, 8, value.len() as u32);
        set(field, 12, hash);
        field[ENTRY..ENTRY + key.name.len()].copy_from_slice(key.name);
        self.hash = self
            .hash
            .filter(|_| hash != 0)
            .map(|h| h.rotate_left(16) ^ hash);
        self.tail = start;
        self.head = next;
        Ok(())
    }
}

impl Fs<'_> {
    fn attributes(&self, inode: usize) -> Result<&[u8]> {
        let at = self.zone(inode + FILE_ACL)?;
        if at == 0 {
            return Ok(&[]);
        }
        if self.word(SUPER + 92) & FEATURE == 0 || self.word(inode + 28) < SECTORS as u32 {
            return Err(EIO);
        }
        Ok(&self.disk[at..at + BLOCK])
    }
    pub(super) fn validate_xattrs(&self) -> Result<()> {
        let compat = self.word(SUPER + 92);
        match self.word(SUPER + 76) {
            0 if compat == 0 => {}
            1 if compat & !FEATURE == 0
                && self.word(SUPER + 84) == (RESERVED + 1) as u32
                && usize::from(self.u16(SUPER + 88)) == INODE_SIZE => {}
            _ => return Err(EIO),
        }
        let mut blocks = [0u16; INODES];
        let mut count = 0;
        for i in 1..=INODES {
            if (i <= RESERVED && i != usize::from(ROOT)) || !self.used(IMAP, i - 1) {
                continue;
            }
            let inode = TABLE + (i - 1) * INODE_SIZE;
            if self.word(inode + FILE_ACL) == 0 {
                continue;
            }
            let data = self.attributes(inode)?;
            walk(data, |key, data| {
                if let Some(name) = acl::name(key.index) {
                    let mode = self.u16(inode);
                    let value = acl::Acl::disk(data)?;
                    if mode & 0xf000 == LINK_MODE
                        || (name == acl::DEFAULT && mode & 0xf000 != DIR)
                        || (name == acl::ACCESS && value.mode() != mode & 0o777)
                    {
                        return Err(EIO);
                    }
                }
                Ok(())
            })?;
            blocks[count] = self.word(inode + FILE_ACL) as u16;
            count += 1;
        }
        blocks[..count].sort_unstable();
        for refs in blocks[..count].chunk_by(|a, b| a == b) {
            if self.word(usize::from(refs[0]) * BLOCK + 4) as usize != refs.len() {
                return Err(EIO);
            }
        }
        Ok(())
    }
    fn enable_attrs(&mut self) {
        if self.word(SUPER + 76) == 0 {
            self.put32(SUPER + 76, 1);
            self.put32(SUPER + 84, (RESERVED + 1) as u32);
            self.put16(SUPER + 88, INODE_SIZE as u16);
        }
        self.put32(SUPER + 92, self.word(SUPER + 92) | FEATURE);
    }
    pub(super) fn drop_xattrs(&mut self, inode: usize) -> Result<()> {
        let slot = inode + FILE_ACL;
        let at = self.zone(slot)?;
        if at == 0 {
            return Ok(());
        }
        let refs = self.word(at + 4);
        if self.word(at) != XATTR_MAGIC || !(1..=1024).contains(&refs) || self.word(at + 8) != 1 {
            return Err(EIO);
        }
        if refs == 1 {
            return self.free_zone(inode, slot);
        }
        let sectors = self
            .word(inode + 28)
            .checked_sub(SECTORS as u32)
            .ok_or(EIO)?;
        self.charge_blocks(inode, -1)?;
        self.put32(at + 4, refs - 1);
        self.put32(inode + 28, sectors);
        self.put32(slot, 0);
        Ok(())
    }
    pub fn get_xattr(&self, n: u16, name: &[u8]) -> Result<&[u8]> {
        self.get_key(n, Key::attribute(name)?)
    }
    pub(super) fn get_acl_ea(&self, n: u16, name: &[u8]) -> Result<&[u8]> {
        self.get_key(n, Key::acl(name)?)
    }
    fn get_key(&self, n: u16, key: Key<'_>) -> Result<&[u8]> {
        let mut found = None;
        walk(self.attributes(self.inode(n)?)?, |k, value| {
            if k.cmp(key) == Ordering::Equal {
                found = Some(value);
            }
            Ok(())
        })?;
        found.ok_or(ENODATA)
    }
    pub fn list_xattrs(&self, n: u16, output: &mut [u8]) -> Result<usize> {
        let mut used = 0;
        walk(self.attributes(self.inode(n)?)?, |key, _| {
            let prefix = if key.index == USER_INDEX {
                Some(PREFIX)
            } else if key.index == file_caps::INDEX && key.name == file_caps::SHORT {
                Some(file_caps::PREFIX)
            } else {
                acl::name(key.index)
            };
            if let Some(prefix) = prefix {
                for part in [prefix, key.name, b"\0"] {
                    let end = used + part.len();
                    if !output.is_empty() {
                        output
                            .get_mut(used..end)
                            .ok_or(ERANGE)?
                            .copy_from_slice(part);
                    }
                    used = end;
                }
            }
            Ok(())
        })?;
        Ok(used)
    }
    /// None removes the entry. Some(&[]) stores a real zero-length value.
    pub fn set_xattr(
        &mut self,
        n: u16,
        name: &[u8],
        value: Option<&[u8]>,
        flags: usize,
    ) -> Result<()> {
        if !matches!(flags, 0 | CREATE | REPLACE) {
            return Err(EINVAL);
        }
        if name == file_caps::KEY {
            if let Some(raw) = value {
                file_caps::FileCaps::parse(raw)?;
            }
        } else if !matches!(self.mode(n)? & 0xf000, FILE | DIR) {
            return Err(EPERM);
        }
        self.set_key(n, Key::attribute(name)?, value, flags)
    }
    pub(super) fn set_acl_ea(&mut self, n: u16, name: &[u8], value: Option<&[u8]>) -> Result<()> {
        self.set_key(n, Key::acl(name)?, value, 0)
    }
    fn set_key(&mut self, n: u16, key: Key<'_>, value: Option<&[u8]>, flags: usize) -> Result<()> {
        if value.is_some_and(|v| v.len() > BLOCK) {
            return Err(ERANGE);
        }
        let inode = self.inode(n)?;
        let mut output = Block::new();
        let mut handled = false;
        walk(self.attributes(inode)?, |k, v| {
            match k.cmp(key) {
                Ordering::Equal => {
                    if flags == CREATE {
                        return Err(EEXIST);
                    }
                    if let Some(value) = value {
                        output.push(key, value)?;
                    }
                    handled = true;
                    return Ok(());
                }
                Ordering::Greater if !handled => {
                    if flags == REPLACE {
                        return Err(ENODATA);
                    }
                    output.push(key, value.ok_or(ENODATA)?)?;
                    handled = true;
                }
                _ => {}
            }
            output.push(k, v)
        })?;
        if !handled {
            if flags == REPLACE {
                return Err(ENODATA);
            }
            output.push(key, value.ok_or(ENODATA)?)?;
        }
        if output.head == HEADER {
            return self.drop_xattrs(inode);
        }
        set(&mut output.bytes, 12, output.hash.unwrap_or(0));
        let slot = inode + FILE_ACL;
        let old = self.zone(slot)?;
        let at = if old == 0 {
            self.take_zone(inode, slot)?
        } else if self.word(old + 4) > 1 {
            // A Linux-created image can share a block between inodes. Split
            // the reference only after the new allocation succeeds.
            let block = self.allocate(BMAP)?;
            self.put32(old + 4, self.word(old + 4) - 1);
            self.put32(slot, block as u32);
            block * BLOCK
        } else {
            old
        };
        self.bytes(at, BLOCK).copy_from_slice(&output.bytes);
        self.enable_attrs();
        Ok(())
    }
}
