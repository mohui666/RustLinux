//! Single-group ext2 for the kernel and the host image builder. The two
//! use the same 4 KiB block layout and variable-length directory records.
pub mod acl;
mod cache;
mod entries;
pub mod file_caps;
mod handles;
pub mod quota;
pub mod sparse;
mod xattr;
use crate::abi::*;

pub const BLOCK: usize = 4096;
pub const SUPER: usize = 1024;
pub const BLOCKS: usize = BLOCK * 8;
pub const RAM_SIZE: usize = 2 << 20;
const SECTORS: usize = BLOCK / 512;
pub const SIZE: usize = BLOCK * BLOCKS;
pub const ROOT: u16 = 2;
pub const MAGIC: u16 = 0xef53;
pub const NAME: usize = 255;
const DIRECT: usize = 12;
const FANOUT: usize = BLOCK / 4;
pub const MAX_FILE: usize = SIZE;
const _: () = assert!((DIRECT + FANOUT + FANOUT * FANOUT) * BLOCK >= MAX_FILE);
pub const INODES: usize = 4096;
const RESERVED: usize = 10;
const INODE_SIZE: usize = 128;
const GROUP: usize = BLOCK;
const BMAP: usize = 2 * BLOCK;
const IMAP: usize = 3 * BLOCK;
pub const TABLE: usize = 4 * BLOCK;
const FIRST: usize = (TABLE + INODES * INODE_SIZE) / BLOCK;
const GEOMETRY: &[(usize, usize)] = &[
    (SUPER, INODES),
    (SUPER + 20, 0),
    (SUPER + 24, 2),
    (SUPER + 28, 2),
    (SUPER + 32, BLOCK * 8),
    (SUPER + 36, BLOCK * 8),
    (SUPER + 40, INODES),
    (GROUP, BMAP / BLOCK),
    (GROUP + 4, IMAP / BLOCK),
    (GROUP + 8, TABLE / BLOCK),
];

enum Bit {
    Occupied,
    Free,
}
pub enum Remove {
    File,
    Directory,
}
pub const CHAR: u16 = 0o020000;
pub const BLK: u16 = 0o060000;
pub const DIR: u16 = 0o040000;
pub const LINK_MODE: u16 = 0o120000;
pub const FILE: u16 = 0o100000;

// The flags stored in ext2 i_flags are also the FS_IOC_GETFLAGS values.
pub const IMMUTABLE: u32 = 0x10;
pub const APPEND_ONLY: u32 = 0x20;
pub const NO_DUMP: u32 = 0x40;
pub const NO_ATIME: u32 = 0x80;

#[derive(Clone, Copy, Default)]
pub struct Meta {
    pub flags: u32,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub time: u32,
    pub accessed: u32,
    pub changed: u32,
    pub device: u16,
    pub links: u16,
}

pub struct Fs<'a> {
    disk: &'a mut [u8],
    dirty: [u64; BLOCKS / 64],
    next_block: usize,
    quotas: quota::State,
}

fn valid_size(bytes: usize) -> bool {
    (RAM_SIZE..=SIZE).contains(&bytes) && bytes.is_multiple_of(BLOCK)
}
impl<'a> Fs<'a> {
    /// Bootstrap a full-size root from an already zeroed cache. Fetch the
    /// superblock, group records and allocation map before reading used blocks.
    pub fn load_root(
        disk: &'a mut [u8],
        mut read: impl FnMut(usize, &mut [u8]) -> Result<()>,
    ) -> Result<Self> {
        if disk.len() != SIZE {
            return Err(EINVAL);
        }
        let (prefix, remaining) = disk.split_at_mut(IMAP);
        for (n, part) in prefix.chunks_mut(BLOCK).enumerate() {
            read(n, part)?;
        }
        let bitmap = &prefix[BMAP..];
        for (i, part) in remaining.chunks_mut(BLOCK).enumerate() {
            let n = IMAP / BLOCK + i;
            if bitmap[n / 8] & (1 << (n % 8)) != 0 {
                read(n, part)?;
            }
        }
        Self::mount(disk)
    }
    pub fn format(disk: &'a mut [u8]) -> Result<Self> {
        Self::format_seeded(disk, 1)
    }
    pub fn format_seeded(disk: &'a mut [u8], generation: u32) -> Result<Self> {
        if !valid_size(disk.len()) {
            return Err(EINVAL);
        }
        disk.fill(0);
        let mut fs = Self {
            disk,
            dirty: [u64::MAX; BLOCKS / 64],
            next_block: FIRST,
            quotas: quota::State::default(),
        };
        let blocks = fs.disk.len() / BLOCK;
        fs.put32(SUPER + 4, blocks as u32);
        for &(offset, val) in GEOMETRY {
            fs.put32(offset, val as u32);
        }
        fs.put16(SUPER + 54, u16::MAX);
        fs.put16(SUPER + 56, MAGIC);
        fs.put16(SUPER + 58, 1);
        fs.put16(SUPER + 60, 1);
        fs.free_count(BMAP, blocks - FIRST);
        fs.free_count(IMAP, INODES - RESERVED);
        // Each bit is relative to the first block or inode of this group.
        for (map, begin, end) in [(BMAP, FIRST, blocks), (IMAP, RESERVED, INODES)] {
            fs.bytes(map, BLOCK).fill(0xff);
            for i in begin..end {
                fs.bit(map, i, Bit::Free);
            }
        }
        fs.init_inode(ROOT, DIR | 0o755)?;
        // The root never gets recycled. Its generation seeds new inode slots
        // on this volume, even across cold boots.
        fs.put32(fs.inode(ROOT)? + handles::GENERATION, generation.max(1));
        fs.init_directory(ROOT, ROOT)?;
        Ok(fs)
    }
    pub fn mount(disk: &'a mut [u8]) -> Result<Self> {
        let fs = Self {
            disk,
            dirty: [0; BLOCKS / 64],
            next_block: FIRST,
            quotas: quota::State::default(),
        };
        fs.validate()?;
        Ok(fs)
    }
    pub fn validate(&self) -> Result<()> {
        let blocks = self.disk.len() / BLOCK;
        if !valid_size(self.disk.len())
            || self.word(SUPER + 4) as usize != blocks
            || self.u16(SUPER + 56) != MAGIC
            || GEOMETRY.iter().any(|&(i, n)| self.word(i) as usize != n)
            || self.word(SUPER + 96) != 0
            || self.word(SUPER + 100) != 0
            || self.u16(SUPER + 58) != 1
        {
            return Err(EIO);
        }
        for (map, begin, end) in [(BMAP, FIRST, blocks), (IMAP, RESERVED, INODES)] {
            if (0..begin).any(|i| !self.used(map, i)) || (end..BLOCKS).any(|i| !self.used(map, i)) {
                return Err(EIO);
            }
            let free = (begin..end).filter(|&i| !self.used(map, i)).count();
            let (s, g) = Self::count_offsets(map);
            if self.word(s) as usize != free || usize::from(self.u16(g)) != free {
                return Err(EIO);
            }
        }
        self.validate_xattrs()?;
        if !self.is_dir(ROOT)?
            || self.lookup(ROOT, ".")? != ROOT
            || self.lookup(ROOT, "..")? != ROOT
        {
            return Err(EIO);
        }
        Ok(())
    }
    pub fn flush(&mut self, mut write_block: impl FnMut(usize, &[u8]) -> Result<()>) -> Result<()> {
        let blocks = self.disk.len() / BLOCK;
        for (group, bits) in self.dirty.iter_mut().enumerate() {
            while *bits != 0 {
                let i = group * 64 + bits.trailing_zeros() as usize;
                if i < blocks {
                    write_block(i, &self.disk[i * BLOCK..(i + 1) * BLOCK])?;
                }
                *bits &= *bits - 1;
            }
        }
        Ok(())
    }

    fn mark(&mut self, i: usize) {
        self.dirty[i / 64] |= 1 << (i % 64);
    }
    fn bytes(&mut self, start: usize, len: usize) -> &mut [u8] {
        debug_assert!(start % BLOCK + len <= BLOCK);
        self.mark(start / BLOCK);
        &mut self.disk[start..start + len]
    }
    fn u16(&self, i: usize) -> u16 {
        u16::from_le_bytes([self.disk[i], self.disk[i + 1]])
    }
    fn put16(&mut self, i: usize, val: u16) {
        self.bytes(i, 2).copy_from_slice(&val.to_le_bytes());
    }
    fn put32(&mut self, i: usize, val: u32) {
        self.bytes(i, 4).copy_from_slice(&val.to_le_bytes());
    }
    fn used(&self, map: usize, idx: usize) -> bool {
        self.disk[map + idx / 8] & (1 << (idx % 8)) != 0
    }
    fn bit(&mut self, map: usize, idx: usize, value: Bit) {
        let byte = &mut self.bytes(map + idx / 8, 1)[0];
        let mask = 1 << (idx % 8);
        if matches!(value, Bit::Occupied) {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
    }
    fn word(&self, i: usize) -> u32 {
        u32::from(self.u16(i)) | (u32::from(self.u16(i + 2)) << 16)
    }
    fn count_offsets(map: usize) -> (usize, usize) {
        if map == IMAP {
            (SUPER + 16, GROUP + 14)
        } else {
            (SUPER + 12, GROUP + 12)
        }
    }
    fn free_count(&mut self, map: usize, count: usize) {
        let (superblock, group) = Self::count_offsets(map);
        self.put32(superblock, count as u32);
        self.put16(group, count as u16);
    }
    fn allocate(&mut self, map: usize) -> Result<usize> {
        let free = self.word(Self::count_offsets(map).0) as usize;
        if free == 0 {
            return Err(ENOSPC);
        }
        // Blocks start at zero for ext2 with 4 KiB blocks. Inodes start at one.
        let bit = if map == IMAP {
            (RESERVED..INODES)
                .find(|&i| !self.used(map, i))
                .ok_or(EIO)?
        } else {
            let end = self.disk.len() / BLOCK;
            let pos = (self.next_block..end)
                .chain(FIRST..self.next_block)
                .find(|&i| !self.used(map, i))
                .ok_or(EIO)?;
            self.next_block = pos + 1;
            pos
        };
        self.bit(map, bit, Bit::Occupied);
        self.free_count(map, free - 1);
        Ok(bit + usize::from(map == IMAP))
    }
    fn release(&mut self, map: usize, idx: usize) {
        let free = self.word(Self::count_offsets(map).0) as usize;
        self.bit(map, idx - usize::from(map == IMAP), Bit::Free);
        if map == BMAP {
            self.next_block = self.next_block.min(idx);
        }
        self.free_count(map, free + 1);
    }
    fn inode(&self, n: u16) -> Result<usize> {
        let i = usize::from(n);
        if (i <= RESERVED && n != ROOT) || i > INODES || !self.used(IMAP, i - 1) {
            return Err(EIO);
        }
        Ok(TABLE + (i - 1) * INODE_SIZE)
    }
    fn init_inode(&mut self, n: u16, mode: u16) -> Result<()> {
        let off = self.inode(n)?;
        let generation = self.new_generation(n)?;
        self.bytes(off, INODE_SIZE).fill(0);
        self.put32(off + handles::GENERATION, generation);
        self.put16(off, mode);
        self.put16(off + 26, 1);
        if mode & 0xf000 == DIR {
            self.put16(GROUP + 16, self.u16(GROUP + 16).checked_add(1).ok_or(EIO)?);
        }
        Ok(())
    }
    fn new_inode(&mut self, mode: u16, owner: [u32; 2]) -> Result<u16> {
        let n = self.allocate(IMAP)? as u16;
        if let Err(error) = self.init_inode(n, mode) {
            self.release(IMAP, usize::from(n));
            return Err(error);
        }
        let at = self.inode(n)?;
        self.set_owner(at, owner);
        if let Err(error) = self.charge_inode(n, [0, 1]) {
            self.release_inode(n)?;
            return Err(error);
        }
        Ok(n)
    }
    fn set_owner(&mut self, at: usize, [uid, gid]: [u32; 2]) {
        self.put16(at + 2, uid as u16);
        self.put16(at + 24, gid as u16);
        self.put16(at + 120, (uid >> 16) as u16);
        self.put16(at + 122, (gid >> 16) as u16);
    }
    pub fn mode(&self, n: u16) -> Result<u16> {
        Ok(self.u16(self.inode(n)?))
    }
    pub fn is_dir(&self, n: u16) -> Result<bool> {
        Ok(self.mode(n)? & 0xf000 == DIR)
    }
    pub fn len(&self, n: u16) -> Result<usize> {
        let size = self.word(self.inode(n)? + 4) as usize;
        if size > MAX_FILE {
            return Err(EIO);
        }
        Ok(size)
    }
    pub fn meta(&self, n: u16) -> Result<Meta> {
        let o = self.inode(n)?;
        let mode = self.u16(o);
        Ok(Meta {
            mode,
            flags: self.word(o + 32),
            // Linux keeps both high halves in the OS-specific inode tail.
            uid: u32::from(self.u16(o + 2)) | (u32::from(self.u16(o + 120)) << 16),
            gid: u32::from(self.u16(o + 24)) | (u32::from(self.u16(o + 122)) << 16),
            links: self.u16(o + 26),
            accessed: self.word(o + 8),
            changed: self.word(o + 12),
            time: self.word(o + 16),
            device: if matches!(mode & 0xf000, CHAR | BLK) {
                self.u16(o + 40)
            } else {
                0
            },
        })
    }
    pub fn update(&mut self, n: u16, m: Meta) -> Result<()> {
        let o = self.inode(n)?;
        if m.mode & 0xf000 != self.u16(o) & 0xf000 {
            return Err(EINVAL);
        }
        if (m.mode ^ self.u16(o)) & 0o777 != 0 {
            self.chmod_acl(n, m.mode)?;
        }
        self.transfer_owner(n, [m.uid, m.gid])?;
        self.put16(o, m.mode);
        self.set_owner(o, [m.uid, m.gid]);
        self.put32(o + 8, m.accessed);
        self.put32(o + 12, m.changed);
        self.put32(o + 16, m.time);
        self.put32(o + 32, m.flags);
        if matches!(m.mode & 0xf000, CHAR | BLK) {
            self.put16(o + 40, m.device);
        }
        Ok(())
    }
    fn zone(&self, slot: usize) -> Result<usize> {
        let zone = self.word(slot) as usize;
        if zone == 0 {
            return Ok(0);
        }
        if !(FIRST..self.disk.len() / BLOCK).contains(&zone) || !self.used(BMAP, zone) {
            return Err(EIO);
        }
        Ok(zone * BLOCK)
    }
    fn take_zone(&mut self, inode: usize, slot: usize) -> Result<usize> {
        let old = self.zone(slot)?;
        if old != 0 {
            return Ok(old);
        }
        let sectors = self
            .word(inode + 28)
            .checked_add(SECTORS as u32)
            .ok_or(EIO)?;
        let block = self.allocate(BMAP)?;
        if let Err(error) = self.charge_blocks(inode, 1) {
            self.release(BMAP, block);
            return Err(error);
        }
        self.bytes(block * BLOCK, BLOCK).fill(0);
        self.put32(slot, block as u32);
        self.put32(inode + 28, sectors);
        Ok(block * BLOCK)
    }
    fn free_zone(&mut self, inode: usize, slot: usize) -> Result<()> {
        let zone = self.zone(slot)? / BLOCK;
        if zone != 0 {
            let sectors = self
                .word(inode + 28)
                .checked_sub(SECTORS as u32)
                .ok_or(EIO)?;
            self.charge_blocks(inode, -1)?;
            self.release(BMAP, zone);
            self.put32(slot, 0);
            self.put32(inode + 28, sectors);
        }
        Ok(())
    }
    pub fn raw_read(&self, pos: usize, buf: &mut [u8]) -> Result<usize> {
        let n = buf.len().min(self.disk.len().saturating_sub(pos));
        if n > 0 {
            buf[..n].copy_from_slice(&self.disk[pos..pos + n]);
        }
        Ok(n)
    }
    pub fn raw_write(&mut self, pos: usize, buf: &[u8]) -> Result<usize> {
        if self.quotas_enabled() {
            return Err(EBUSY);
        }
        let n = buf.len().min(self.disk.len().saturating_sub(pos));
        if n > 0 {
            self.disk[pos..pos + n].copy_from_slice(&buf[..n]);
            for i in pos / BLOCK..=(pos + n - 1) / BLOCK {
                self.mark(i);
            }
        }
        Ok(n)
    }
    // Return the inode slot followed by zero, one or two index slots.
    fn indices(index: usize) -> Result<([usize; 3], usize)> {
        if index < DIRECT {
            Ok(([index, 0, 0], 1))
        } else if index < DIRECT + FANOUT {
            Ok(([DIRECT, index - DIRECT, 0], 2))
        } else if index < MAX_FILE / BLOCK {
            let i = index - DIRECT - FANOUT;
            Ok(([DIRECT + 1, i / FANOUT, i % FANOUT], 3))
        } else {
            Err(EFBIG)
        }
    }
    fn data_block(&self, n: u16, index: usize) -> Result<usize> {
        let mut base = self.inode(n)? + 40;
        let (indices, count) = Self::indices(index)?;
        for i in &indices[..count] {
            base = self.zone(base + 4 * i)?;
            if base == 0 {
                break;
            }
        }
        Ok(base)
    }
    fn grow(&mut self, n: u16, index: usize) -> Result<usize> {
        let inode = self.inode(n)?;
        let mut base = inode + 40;
        let (indices, count) = Self::indices(index)?;
        let mut allocated = [0; 3];
        let mut fresh = 0;
        for i in &indices[..count] {
            let slot = base + 4 * i;
            let empty = self.word(slot) == 0;
            base = match self.take_zone(inode, slot) {
                Ok(block) => block,
                Err(e) => {
                    for pos in allocated[..fresh].iter().rev() {
                        self.free_zone(inode, *pos)?;
                    }
                    return Err(e);
                }
            };
            if empty {
                allocated[fresh] = slot;
                fresh += 1;
            }
        }
        Ok(base)
    }
    fn prune(&mut self, inode: usize, slot: usize, depth: u32, keep: usize) -> Result<()> {
        let block = self.zone(slot)?;
        if block == 0 || keep >= FANOUT.pow(depth) {
            return Ok(());
        }
        if depth > 0 {
            let stride = FANOUT.pow(depth - 1);
            for i in keep / stride..FANOUT {
                self.prune(
                    inode,
                    block + 4 * i,
                    depth - 1,
                    keep.saturating_sub(i * stride),
                )?;
            }
            if self.disk[block..block + BLOCK].iter().any(|&b| b != 0) {
                return Ok(());
            }
        }
        self.free_zone(inode, slot)
    }
    pub fn allocated(&self, n: u16) -> Result<usize> {
        Ok(self.word(self.inode(n)? + 28) as usize / SECTORS)
    }
    pub fn counts(&self) -> [usize; 4] {
        [
            self.disk.len() / BLOCK - FIRST,
            self.word(SUPER + 12) as usize,
            INODES,
            self.word(SUPER + 16) as usize,
        ]
    }
    pub fn truncate(&mut self, n: u16) -> Result<()> {
        self.resize(n, 0)
    }
    fn inline_link(&self, off: usize) -> bool {
        let attributes = if self.word(off + 104) != 0 {
            SECTORS as u32
        } else {
            0
        };
        self.u16(off) & 0xf000 == LINK_MODE
            && self.word(off + 28) == attributes
            && self.word(off + 4) < 60
    }
    pub fn resize(&mut self, n: u16, len: usize) -> Result<()> {
        if len > MAX_FILE {
            return Err(EFBIG);
        }
        let off = self.inode(n)?;
        let kind = self.mode(n)? & 0xf000;
        if !matches!(kind, FILE | DIR | LINK_MODE) || (kind == LINK_MODE && len != 0) {
            return Err(EINVAL);
        }
        if kind == FILE {
            self.remove_file_caps(n)?;
        }
        if self.inline_link(off) {
            self.bytes(off + 40, 60).fill(0);
        } else if len < self.len(n)? {
            let first = off + 40;
            let keep = len.div_ceil(BLOCK);
            for idx in keep..DIRECT {
                self.free_zone(off, first + idx * 4)?;
            }
            self.prune(off, first + DIRECT * 4, 1, keep.saturating_sub(DIRECT))?;
            self.prune(
                off,
                first + (DIRECT + 1) * 4,
                2,
                keep.saturating_sub(DIRECT + FANOUT),
            )?;
            let tail = len % BLOCK;
            if tail != 0 {
                let zone = self.data_block(n, len / BLOCK)?;
                if zone != 0 {
                    self.bytes(zone + tail, BLOCK - tail).fill(0);
                }
            }
        }
        self.put32(off + 4, len as u32);
        Ok(())
    }
    pub fn read(&self, n: u16, pos: usize, out: &mut [u8]) -> Result<usize> {
        let count = out.len().min(self.len(n)?.saturating_sub(pos));
        let inode = self.inode(n)?;
        if count > 0 && self.inline_link(inode) {
            out[..count].copy_from_slice(&self.disk[inode + 40 + pos..inode + 40 + pos + count]);
            return Ok(count);
        }
        let mut done = 0;
        while done < count {
            let offset = (pos + done) % BLOCK;
            let chunk = (BLOCK - offset).min(count - done);
            let zone = self.data_block(n, (pos + done) / BLOCK)?;
            if zone == 0 {
                out[done..done + chunk].fill(0);
            } else {
                out[done..done + chunk]
                    .copy_from_slice(&self.disk[zone + offset..zone + offset + chunk]);
            }
            done += chunk;
        }
        Ok(done)
    }
    pub fn write(&mut self, n: u16, pos: usize, data: &[u8]) -> Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        if pos >= MAX_FILE {
            return Err(EFBIG);
        }
        let inode = self.inode(n)?;
        if self.mode(n)? & 0xf000 == LINK_MODE {
            if pos != 0 || self.len(n)? != 0 || data.len() >= BLOCK {
                return Err(EINVAL);
            }
            if data.len() < 60 {
                self.bytes(inode + 40, data.len()).copy_from_slice(data);
                self.put32(inode + 4, data.len() as u32);
                return Ok(data.len());
            }
        }
        if self.u16(inode) & 0xf000 == FILE {
            self.remove_file_caps(n)?;
        }
        let size_slot = inode + 4;
        let mut size = self.len(n)?;
        let mut done = 0;
        while done < data.len() {
            let offset = (pos + done) % BLOCK;
            let chunk = (BLOCK - offset).min(data.len() - done);
            let zone = match self.grow(n, (pos + done) / BLOCK) {
                Ok(zone) => zone,
                Err(ENOSPC | EFBIG | EDQUOT) if done != 0 => break,
                Err(err) => return Err(err),
            };
            self.bytes(zone + offset, chunk)
                .copy_from_slice(&data[done..done + chunk]);
            done += chunk;
            if pos + done > size {
                size = pos + done;
                self.put32(size_slot, size as u32);
            }
        }
        Ok(done)
    }
    fn record_len(name: &str) -> usize {
        (8 + name.len()).next_multiple_of(4)
    }
    fn dirent(&self, dir: u16, pos: usize) -> Result<(usize, u16, &str)> {
        let block = self.data_block(dir, pos / BLOCK)?;
        let rest = BLOCK - pos % BLOCK;
        if block == 0 || rest < 8 || !pos.is_multiple_of(4) {
            return Err(EIO);
        }
        let off = block + pos % BLOCK;
        let span = self.u16(off + 4) as usize;
        let len = self.u16(off + 6) as usize;
        if span < 8
            || span > rest
            || !span.is_multiple_of(4)
            || len > NAME
            || 8 + len > span
            || pos + span > self.len(dir)?
        {
            return Err(EIO);
        }
        let ino = u16::try_from(self.word(off)).map_err(|_| EIO)?;
        if ino == 0 {
            return Ok((span, 0, ""));
        }
        self.inode(ino)?;
        let name = core::str::from_utf8(&self.disk[off + 8..off + 8 + len]).map_err(|_| EIO)?;
        if name.is_empty() || name.contains(['/', '\0']) {
            return Err(EIO);
        }
        Ok((span, ino, name))
    }
    /// Return an opaque resume offset and the next live directory entry.
    pub fn next_entry(&self, dir: u16, mut pos: usize) -> Result<Option<(usize, u16, &str)>> {
        if !self.is_dir(dir)? {
            return Err(ENOTDIR);
        }
        let len = self.len(dir)?;
        while pos < len {
            let (span, n, name) = self.dirent(dir, pos)?;
            pos += span;
            if n != 0 {
                return Ok(Some((pos, n, name)));
            }
        }
        Ok(None)
    }
    fn find(&self, dir: u16, name: &str) -> Result<(u16, usize)> {
        if !self.is_dir(dir)? {
            return Err(ENOTDIR);
        }
        if name.len() > NAME {
            return Err(ENAMETOOLONG);
        }
        let mut pos = 0;
        let end = self.len(dir)?;
        while pos < end {
            let (span, ino, entry) = self.dirent(dir, pos)?;
            if ino != 0 && entry == name {
                return Ok((ino, pos));
            }
            pos += span;
        }
        Err(ENOENT)
    }
    fn put_entry(&mut self, off: usize, span: usize, n: u16, name: &str) {
        self.bytes(off, span).fill(0);
        self.put32(off, n.into());
        self.put16(off + 4, span as u16);
        self.put16(off + 6, name.len() as u16);
        self.bytes(off + 8, name.len())
            .copy_from_slice(name.as_bytes());
    }
    fn entry_location(&self, dir: u16, pos: usize) -> Result<usize> {
        let block = self.data_block(dir, pos / BLOCK)?;
        if block == 0 {
            return Err(EIO);
        }
        Ok(block + pos % BLOCK)
    }
    fn set_entry(&mut self, dir: u16, pos: usize, n: u16) -> Result<()> {
        let off = self.entry_location(dir, pos)?;
        self.put32(off, n.into());
        if n == 0 {
            let span = self.u16(off + 4) as usize;
            self.bytes(off + 6, span - 6).fill(0);
        }
        Ok(())
    }
    fn insert(&mut self, dir: u16, name: &str, n: u16) -> Result<()> {
        let mut pos = 0;
        let end = self.len(dir)?;
        let need = Self::record_len(name);
        while pos < end {
            let (span, ino, current) = self.dirent(dir, pos)?;
            let used = if ino == 0 {
                0
            } else {
                Self::record_len(current)
            };
            if used + need <= span {
                let off = self.entry_location(dir, pos)?;
                if used != 0 {
                    self.put16(off + 4, used as u16);
                }
                self.put_entry(off + used, span - used, n, name);
                return Ok(());
            }
            pos += span;
        }
        if !end.is_multiple_of(BLOCK) {
            return Err(EIO);
        }
        let block = self.grow(dir, end / BLOCK)?;
        self.put_entry(block, BLOCK, n, name);
        self.put32(self.inode(dir)? + 4, (end + BLOCK) as u32);
        Ok(())
    }
    fn ensure_empty(&self, dir: u16) -> Result<()> {
        let mut off = 0;
        while let Some((next, _, name)) = self.next_entry(dir, off)? {
            if !matches!(name, "." | "..") {
                return Err(ENOTEMPTY);
            }
            off = next;
        }
        Ok(())
    }
    pub fn lookup(&self, cwd: u16, path: &str) -> Result<u16> {
        if path.is_empty() {
            return Err(ENOENT);
        }
        let mut n = if path.starts_with('/') { ROOT } else { cwd };
        for part in path.split('/').filter(|p| !p.is_empty()) {
            n = self.find(n, part)?.0;
        }
        if path.ends_with('/') && !self.is_dir(n)? {
            return Err(ENOTDIR);
        }
        Ok(n)
    }
    fn parent<'b>(&self, cwd: u16, path: &'b str) -> Result<(u16, &'b str)> {
        let (dir, name) = match path.rsplit_once('/') {
            Some(("", name)) => (ROOT, name),
            Some((dir, name)) => (self.lookup(cwd, dir)?, name),
            None => (cwd, path),
        };
        if !self.is_dir(dir)? {
            return Err(ENOTDIR);
        }
        if matches!(name, "" | "." | "..") || name.contains('\0') {
            return Err(EINVAL);
        }
        if name.len() > NAME {
            return Err(ENAMETOOLONG);
        }
        Ok((dir, name))
    }
    fn vacant<'b>(&self, cwd: u16, path: &'b str) -> Result<(u16, &'b str)> {
        let (dir, name) = self.parent(cwd, path)?;
        match self.find(dir, name) {
            Err(ENOENT) => Ok((dir, name)),
            Err(e) => Err(e),
            Ok(_) => Err(EEXIST),
        }
    }
    fn init_directory(&mut self, n: u16, parent: u16) -> Result<()> {
        self.insert(n, ".", n)?;
        self.insert(n, "..", parent)?;
        self.links(n, 1)
    }
    fn links(&mut self, n: u16, change: i8) -> Result<()> {
        let off = self.inode(n)? + 26;
        let val = self
            .u16(off)
            .checked_add_signed(i16::from(change))
            .ok_or(if change > 0 { EMLINK } else { EIO })?;
        self.put16(off, val);
        Ok(())
    }
    pub fn create(&mut self, cwd: u16, path: &str, mode: u16) -> Result<u16> {
        self.create_masked(cwd, path, mode, 0)
    }
    pub fn create_masked(&mut self, cwd: u16, path: &str, mode: u16, umask: u16) -> Result<u16> {
        self.create_owned(cwd, path, mode, umask, [0; 2])
    }
    pub fn create_owned(
        &mut self,
        cwd: u16,
        path: &str,
        mode: u16,
        umask: u16,
        owner: [u32; 2],
    ) -> Result<u16> {
        let (dir, name) = self.vacant(cwd, path)?;
        if mode & 0xf000 == DIR && self.meta(dir)?.links == u16::MAX {
            return Err(EMLINK);
        }
        let n = self.new_inode(mode, owner)?;
        let directory = self.is_dir(n)?;
        let result = if directory {
            self.init_directory(n, dir)
        } else {
            Ok(())
        };
        if let Err(e) = result
            .and_then(|()| self.inherit_acl(dir, n, umask))
            .and_then(|()| self.insert(dir, name, n))
        {
            self.discard(n)?;
            return Err(e);
        }
        if directory {
            self.links(dir, 1)?;
        }
        Ok(n)
    }
    pub fn link(&mut self, cwd: u16, old: &str, new: &str) -> Result<()> {
        let n = self.lookup(cwd, old)?;
        self.link_inode(n, cwd, new)
    }
    pub fn link_inode(&mut self, n: u16, cwd: u16, new: &str) -> Result<()> {
        if self.is_dir(n)? {
            return Err(EPERM);
        }
        let (dir, name) = self.vacant(cwd, new)?;
        self.links(n, 1)?;
        if let Err(e) = self.insert(dir, name, n) {
            self.links(n, -1)?;
            return Err(e);
        }
        Ok(())
    }
    /// Replace a directory entry. The caller reclaims an overwritten inode
    /// only after its final open descriptor has gone away.
    pub fn rename(&mut self, src: u16, old: &str, dst: u16, new: &str) -> Result<Option<u16>> {
        if old.contains('/') || new.contains('/') {
            return Err(EINVAL);
        }
        self.parent(src, old)?;
        self.parent(dst, new)?;
        let (n, from) = self.find(src, old)?;
        if n == ROOT {
            return Err(EBUSY);
        }
        let directory = self.is_dir(n)?;
        let target = match self.find(dst, new) {
            Ok((m, _)) if m == n => return Ok(None),
            Ok((m, pos)) => {
                if m == ROOT {
                    return Err(EBUSY);
                }
                if self.is_dir(m)? != directory {
                    return Err(if directory { ENOTDIR } else { EISDIR });
                }
                if directory {
                    self.ensure_empty(m)?;
                }
                if self.meta(m)?.links < 1 + u16::from(directory) {
                    return Err(EIO);
                }
                Some((m, pos))
            }
            Err(ENOENT) => None,
            Err(err) => return Err(err),
        };
        let mut parent_offset = None;
        if directory {
            let (parent, pos) = self.find(n, "..")?;
            if parent != src || self.meta(src)?.links < 2 {
                return Err(EIO);
            }
            let mut ancestor = dst;
            for _ in 0..INODES {
                if ancestor == n {
                    return Err(EINVAL);
                }
                if ancestor == ROOT {
                    break;
                }
                ancestor = self.find(ancestor, "..")?.0;
            }
            if ancestor != ROOT {
                return Err(ELOOP);
            }
            if src != dst {
                if target.is_none() && self.meta(dst)?.links == u16::MAX {
                    return Err(EMLINK);
                }
                parent_offset = Some(pos);
            }
        }
        // All existing slots are backed by allocated blocks. Reserve any
        // new slot first so an ENOSPC result leaves the source intact.
        if let Some((m, pos)) = target {
            self.set_entry(dst, pos, n)?;
            self.links(m, if directory { -2 } else { -1 })?;
        } else if src == dst && Self::record_len(new) <= self.dirent(src, from)?.0 {
            let off = self.entry_location(src, from)?;
            self.put_entry(off, self.u16(off + 4) as usize, n, new);
            return Ok(None);
        } else {
            self.insert(dst, new, n)?;
        }
        if let Some(pos) = parent_offset {
            self.set_entry(n, pos, dst)?;
        }
        if directory {
            self.links(src, -1)?;
            if target.is_none() {
                self.links(dst, 1)?;
            }
        }
        self.set_entry(src, from, 0)?;
        Ok(target.map(|t| t.0))
    }
    fn discard(&mut self, n: u16) -> Result<()> {
        self.drop_xattrs(self.inode(n)?)?;
        if matches!(self.mode(n)? & 0xf000, FILE | DIR | LINK_MODE) {
            self.truncate(n)?;
        }
        self.charge_inode(n, [0, -1])?;
        self.release_inode(n)
    }
    fn release_inode(&mut self, n: u16) -> Result<()> {
        let off = self.inode(n)?;
        if self.is_dir(n)? {
            self.put16(GROUP + 16, self.u16(GROUP + 16).checked_sub(1).ok_or(EIO)?);
        }
        let generation = self.generation(n)?;
        self.bytes(off, INODE_SIZE).fill(0);
        self.put32(off + handles::GENERATION, generation);
        self.release(IMAP, usize::from(n));
        Ok(())
    }
    pub fn unlink(&mut self, cwd: u16, path: &str, kind: Remove) -> Result<u16> {
        let directory = matches!(kind, Remove::Directory);
        let (dir, name) = self.parent(cwd, path)?;
        let (n, pos) = self.find(dir, name)?;
        if n == ROOT {
            return Err(EBUSY);
        }
        if self.is_dir(n)? != directory {
            return Err(if directory { ENOTDIR } else { EISDIR });
        }
        if directory {
            self.ensure_empty(n)?;
            self.links(dir, -1)?;
            self.links(n, -1)?;
        }
        self.set_entry(dir, pos, 0)?;
        self.links(n, -1)?;
        // The last close releases an unlinked file that is still open.
        Ok(n)
    }
    pub fn reclaim(&mut self, n: u16) -> Result<()> {
        if self.meta(n)?.links == 0 {
            self.discard(n)?;
        }
        Ok(())
    }
    pub fn child_name(&self, parent: u16, child: u16) -> Result<&str> {
        let mut pos = 0;
        while let Some((next, n, name)) = self.next_entry(parent, pos)? {
            if n == child && !matches!(name, "." | "..") {
                return Ok(name);
            }
            pos = next;
        }
        Err(ENOENT)
    }
    pub fn cwd(&self, mut n: u16, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Err(ENAMETOOLONG);
        }
        if n == ROOT {
            buf[0] = b'/';
            return Ok(1);
        }
        let mut start = buf.len();
        while n != ROOT {
            let dir = self.lookup(n, "..")?;
            let name = self.child_name(dir, n)?;
            let new = start.checked_sub(name.len() + 1).ok_or(ENAMETOOLONG)?;
            buf[new] = b'/';
            buf[new + 1..start].copy_from_slice(name.as_bytes());
            start = new;
            n = dir;
        }
        buf.copy_within(start.., 0);
        Ok(buf.len() - start)
    }
}
