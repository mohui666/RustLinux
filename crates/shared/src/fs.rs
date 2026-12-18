//! Small Minix v1 filesystem shared by the image builder and the guest.
//! All on-disk integers are little-endian. One zone is one 1 KiB block.
use crate::abi::*;

pub const BLOCK: usize = 1024;
pub const BLOCKS: usize = 2048;
pub const SIZE: usize = BLOCK * BLOCKS;
pub const ROOT: u16 = 1;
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
#[derive(Clone, Copy, Default)]
pub struct Meta {
    pub uid: u16,
    pub gid: u8,
    pub mode: u16,
    pub time: u32,
    pub device: u16,
    pub links: u8,
}
pub const DIR: u16 = 0o040000;
pub const LINK_MODE: u16 = 0o120000;
pub const FILE: u16 = 0o100000;
pub const NAME: usize = 14;
pub const ENTRY: usize = NAME + 2;
pub const MAX_FILE: usize = (7 + 512 + 512 * 512) * BLOCK;
const INODES: usize = 480;
const IMAP: usize = 2 * BLOCK;
const ZMAP: usize = 3 * BLOCK;
const TABLE: usize = 4 * BLOCK;
const FIRST: usize = 4 + INODES * 32 / BLOCK;
const MAGIC: u16 = 0x137f;
const TAG: &[u8] = b"RustLinux-Minix1";
const HEADER: [u16; 6] = [INODES as u16, BLOCKS as u16, 1, 1, FIRST as u16, 0];

pub struct Fs<'a> {
    disk: &'a mut [u8],
    dirty: [bool; BLOCKS],
    first: usize,
    zones: usize,
    nodes: usize,
}

impl<'a> Fs<'a> {
    pub fn format(disk: &'a mut [u8]) -> Result<Self> {
        if ![SIZE, 1440 * BLOCK].contains(&disk.len()) {
            return Err(EINVAL);
        }
        let blocks = disk.len() / BLOCK;
        disk.fill(0);
        disk[..TAG.len()].copy_from_slice(TAG);
        let mut fs = Self {
            disk,
            dirty: core::array::from_fn(|i| i < blocks),
            first: FIRST,
            zones: blocks,
            nodes: INODES,
        };
        for (i, x) in HEADER.iter().enumerate() {
            fs.put16(BLOCK + i * 2, *x);
        }
        fs.put16(BLOCK + 2, blocks as u16);
        fs.put32(BLOCK + 12, MAX_FILE as u32);
        fs.put16(BLOCK + 16, MAGIC);
        fs.put16(BLOCK + 18, 1);
        for (map, count) in [(IMAP, INODES), (ZMAP, blocks - FIRST)] {
            fs.bit(map, 0, Bit::Occupied);
            for i in count + 1..BLOCK * 8 {
                fs.bit(map, i, Bit::Occupied);
            }
        }
        fs.allocate(IMAP, INODES)?;
        fs.init_inode(ROOT, DIR | 0o755)?;
        fs.init_directory(ROOT, ROOT)?;
        Ok(fs)
    }

    pub fn mount(disk: &'a mut [u8]) -> Result<Self> {
        if disk.len() < 8 * BLOCK || disk.len() > SIZE {
            return Err(EINVAL);
        }
        let field = |i: usize| u16::from_le_bytes([disk[BLOCK + i], disk[BLOCK + i + 1]]) as usize;
        let (nodes, zones, first) = (field(0), field(2), field(8));
        if nodes == 0
            || nodes > 8191
            || zones * BLOCK > disk.len()
            || first < 4 + nodes.div_ceil(32)
            || first >= zones
            || field(4) != 1
            || field(6) != 1
            || field(10) != 0
            || field(16) != MAGIC as usize
        {
            return Err(EIO);
        }
        let fs = Self {
            disk,
            dirty: [false; BLOCKS],
            first,
            zones,
            nodes,
        };
        if !fs.is_dir(ROOT)? || fs.lookup(ROOT, ".")? != ROOT {
            return Err(EIO);
        }
        Ok(fs)
    }

    pub fn validate(&self) -> Result<()> {
        if self.u16(BLOCK + 16) != MAGIC
            || self.u16(BLOCK) as usize != self.nodes
            || self.u16(BLOCK + 2) as usize != self.zones
            || self.u16(BLOCK + 8) as usize != self.first
            || self.lookup(ROOT, ".")? != ROOT
        {
            return Err(EIO);
        }
        Ok(())
    }
    pub fn reload(&mut self, mut read: impl FnMut(usize, &mut [u8]) -> Result<()>) -> Result<()> {
        for (i, track) in self.disk.chunks_mut(9216).enumerate() {
            read(i, track)?;
        }
        self.dirty.fill(false);
        let tmp = Fs::mount(self.disk)?;
        self.first = tmp.first;
        self.zones = tmp.zones;
        self.nodes = tmp.nodes;
        Ok(())
    }
    pub fn flush(&mut self, mut write_block: impl FnMut(usize, &[u8]) -> Result<()>) -> Result<()> {
        for (i, dirty) in self.dirty.iter_mut().enumerate() {
            if *dirty {
                write_block(i, &self.disk[i * BLOCK..(i + 1) * BLOCK])?;
                *dirty = false;
            }
        }
        Ok(())
    }

    fn bytes(&mut self, start: usize, len: usize) -> &mut [u8] {
        debug_assert!(start % BLOCK + len <= BLOCK);
        self.dirty[start / BLOCK] = true;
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
    fn allocate(&mut self, map: usize, limit: usize) -> Result<usize> {
        let idx = (1..=limit).find(|&i| !self.used(map, i)).ok_or(ENOSPC)?;
        self.bit(map, idx, Bit::Occupied);
        Ok(idx)
    }
    fn inode(&self, n: u16) -> Result<usize> {
        let i = usize::from(n);
        if i == 0 || i > self.nodes || !self.used(IMAP, i) {
            return Err(EIO);
        }
        Ok(TABLE + (i - 1) * 32)
    }
    fn init_inode(&mut self, n: u16, mode: u16) -> Result<()> {
        let off = self.inode(n)?;
        self.bytes(off, 32).fill(0);
        self.put16(off, mode);
        self.bytes(off + 13, 1)[0] = 1;
        Ok(())
    }
    pub fn mode(&self, n: u16) -> Result<u16> {
        Ok(self.u16(self.inode(n)?))
    }
    pub fn is_dir(&self, n: u16) -> Result<bool> {
        Ok(self.mode(n)? & 0xf000 == DIR)
    }
    pub fn len(&self, n: u16) -> Result<usize> {
        let i = self.inode(n)? + 4;
        let len = self.u16(i) as usize | ((self.u16(i + 2) as usize) << 16);
        if len > MAX_FILE {
            return Err(EIO);
        }
        Ok(len)
    }
    fn zone(&self, slot: usize) -> Result<usize> {
        let zone = usize::from(self.u16(slot));
        if zone == 0 {
            return Ok(0);
        }
        if !(self.first..self.zones).contains(&zone) || !self.used(ZMAP, zone + 1 - self.first) {
            return Err(EIO);
        }
        Ok(zone * BLOCK)
    }
    fn take_zone(&mut self, slot: usize) -> Result<usize> {
        let old = self.zone(slot)?;
        if old != 0 {
            return Ok(old);
        }
        let zone = self.allocate(ZMAP, self.zones - self.first)? + self.first - 1;
        self.bytes(zone * BLOCK, BLOCK).fill(0);
        self.put16(slot, zone as u16);
        Ok(zone * BLOCK)
    }
    fn free_zone(&mut self, slot: usize) -> Result<()> {
        let zone = self.zone(slot)? / BLOCK;
        if zone != 0 {
            self.bit(ZMAP, zone + 1 - self.first, Bit::Free);
            self.put16(slot, 0);
        }
        Ok(())
    }
    pub fn raw_read(&self, pos: usize, buf: &mut [u8]) -> Result<usize> {
        let n = buf.len().min((self.zones * BLOCK).saturating_sub(pos));
        if n > 0 {
            buf[..n].copy_from_slice(&self.disk[pos..pos + n]);
        }
        Ok(n)
    }
    pub fn raw_write(&mut self, pos: usize, buf: &[u8]) -> Result<usize> {
        let n = buf.len().min((self.zones * BLOCK).saturating_sub(pos));
        if n > 0 {
            self.disk[pos..pos + n].copy_from_slice(&buf[..n]);
            self.dirty[pos / BLOCK..=(pos + n - 1) / BLOCK].fill(true);
        }
        Ok(n)
    }
    pub fn meta(&self, n: u16) -> Result<Meta> {
        let o = self.inode(n)?;
        Ok(Meta {
            mode: self.u16(o),
            uid: self.u16(o + 2),
            gid: self.disk[o + 12],
            links: self.disk[o + 13],
            time: self.u16(o + 8) as u32 | ((self.u16(o + 10) as u32) << 16),
            device: self.u16(o + 14),
        })
    }
    pub fn update(&mut self, n: u16, m: Meta) -> Result<()> {
        let o = self.inode(n)?;
        self.put16(o, m.mode);
        self.put16(o + 2, m.uid);
        self.put32(o + 8, m.time);
        self.bytes(o + 12, 1)[0] = m.gid;
        if matches!(m.mode & 0xf000, CHAR | BLK) {
            self.put16(o + 14, m.device);
        }
        Ok(())
    }
    fn data_block(&self, n: u16, index: usize) -> Result<usize> {
        let first = self.inode(n)? + 14;
        if index < 7 {
            return self.zone(first + index * 2);
        }
        if index >= MAX_FILE / BLOCK {
            return Err(EFBIG);
        }
        if index >= 519 {
            let outer = self.zone(first + 16)?;
            if outer == 0 {
                return Ok(0);
            }
            let inner = self.zone(outer + 2 * ((index - 519) / 512))?;
            if inner == 0 {
                return Ok(0);
            }
            return self.zone(inner + 2 * ((index - 519) % 512));
        }
        let indirect = self.zone(first + 14)?;
        if indirect == 0 {
            return Ok(0);
        }
        self.zone(indirect + (index - 7) * 2)
    }
    fn grow(&mut self, n: u16, index: usize) -> Result<usize> {
        let first = self.inode(n)? + 14;
        if index < 7 {
            return self.take_zone(first + index * 2);
        }
        if index >= MAX_FILE / BLOCK {
            return Err(EFBIG);
        }
        if index >= 519 {
            let fresh = self.zone(first + 16)? == 0;
            let outer = self.take_zone(first + 16)?;
            let loc = outer + 2 * ((index - 519) / 512);
            let inner_new = self.zone(loc)? == 0;
            let result = self
                .take_zone(loc)
                .and_then(|inner| self.take_zone(inner + 2 * ((index - 519) % 512)));
            if result.is_err() {
                if inner_new {
                    self.free_zone(loc)?;
                }
                if fresh {
                    self.free_zone(first + 16)?;
                }
            }
            return result;
        }
        let new_indirect = self.zone(first + 14)? == 0;
        let indirect = self.take_zone(first + 14)?;
        let result = self.take_zone(indirect + (index - 7) * 2);
        if result.is_err() && new_indirect {
            self.free_zone(first + 14)?;
        }
        result
    }
    pub fn truncate(&mut self, n: u16) -> Result<()> {
        let off = self.inode(n)?;
        let first = off + 14;
        for idx in 0..7 {
            self.free_zone(first + idx * 2)?;
        }
        let indirect = self.zone(first + 14)?;
        if indirect != 0 {
            for idx in 0..BLOCK / 2 {
                self.free_zone(indirect + idx * 2)?;
            }
            self.free_zone(first + 14)?;
        }
        let outer = self.zone(first + 16)?;
        if outer != 0 {
            for j in 0..512 {
                let loc = outer + j * 2;
                let inner = self.zone(loc)?;
                if inner != 0 {
                    for k in 0..512 {
                        self.free_zone(inner + k * 2)?;
                    }
                    self.free_zone(loc)?;
                }
            }
            self.free_zone(first + 16)?;
        }
        self.put32(off + 4, 0);
        Ok(())
    }
    pub fn read(&self, n: u16, pos: usize, out: &mut [u8]) -> Result<usize> {
        let count = out.len().min(self.len(n)?.saturating_sub(pos));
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
        let size_slot = self.inode(n)? + 4;
        let mut size = self.len(n)?;
        let mut done = 0;
        while done < data.len() {
            let offset = (pos + done) % BLOCK;
            let chunk = (BLOCK - offset).min(data.len() - done);
            let zone = match self.grow(n, (pos + done) / BLOCK) {
                Ok(zone) => zone,
                Err(ENOSPC | EFBIG) if done != 0 => break,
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
    fn dirent(&self, dir: u16, pos: usize) -> Result<(u16, &str)> {
        let block = self.data_block(dir, pos / BLOCK)?;
        if block == 0 {
            return Err(EIO);
        }
        let offset = block + pos % BLOCK;
        let name = &self.disk[offset + 2..offset + ENTRY];
        let len = name.iter().position(|&b| b == 0).unwrap_or(NAME);
        Ok((
            self.u16(offset),
            core::str::from_utf8(&name[..len]).map_err(|_| EIO)?,
        ))
    }
    fn find(&self, dir: u16, name: &str) -> Result<(u16, usize)> {
        if !self.is_dir(dir)? {
            return Err(ENOTDIR);
        }
        if name.len() > NAME {
            return Err(ENAMETOOLONG);
        }
        for pos in (0..self.len(dir)?).step_by(ENTRY) {
            let (n, entry) = self.dirent(dir, pos)?;
            if n != 0 && entry == name {
                self.inode(n)?;
                return Ok((n, pos));
            }
        }
        Err(ENOENT)
    }
    fn insert(&mut self, dir: u16, name: &str, n: u16) -> Result<()> {
        let mut pos = 0;
        let len = self.len(dir)?;
        while pos < len && self.dirent(dir, pos)?.0 != 0 {
            pos += ENTRY;
        }
        let mut entry = [0u8; ENTRY];
        entry[..2].copy_from_slice(&n.to_le_bytes());
        entry[2..2 + name.len()].copy_from_slice(name.as_bytes());
        self.write(dir, pos, &entry)?;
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
        let off = self.inode(n)? + 13;
        let val = self.disk[off].checked_add_signed(change).ok_or(EIO)?;
        self.bytes(off, 1)[0] = val;
        Ok(())
    }
    pub fn create(&mut self, cwd: u16, path: &str, mode: u16) -> Result<u16> {
        let (dir, name) = self.vacant(cwd, path)?;
        let n = self.allocate(IMAP, self.nodes)? as u16;
        self.init_inode(n, mode)?;
        let directory = self.is_dir(n)?;
        let result = if directory {
            self.init_directory(n, dir)
        } else {
            Ok(())
        };
        if let Err(e) = result.and_then(|()| self.insert(dir, name, n)) {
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
    fn discard(&mut self, n: u16) -> Result<()> {
        if matches!(self.mode(n)? & 0xf000, FILE | DIR | LINK_MODE) {
            self.truncate(n)?;
        }
        let off = self.inode(n)?;
        self.bytes(off, 32).fill(0);
        self.bit(IMAP, usize::from(n), Bit::Free);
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
            for p in (2 * ENTRY..self.len(n)?).step_by(ENTRY) {
                if self.dirent(n, p)?.0 != 0 {
                    return Err(ENOTEMPTY);
                }
            }
            self.links(dir, -1)?;
            self.links(n, -1)?;
        }
        self.write(dir, pos, &[0; ENTRY])?;
        self.links(n, -1)?;
        // The last close releases an unlinked file that is still open.
        Ok(n)
    }
    pub fn reclaim(&mut self, n: u16) -> Result<()> {
        if self.disk[self.inode(n)? + 13] == 0 {
            self.discard(n)?;
        }
        Ok(())
    }
    pub fn child_name(&self, parent: u16, child: u16) -> Result<&str> {
        for pos in (2 * ENTRY..self.len(parent)?).step_by(ENTRY) {
            let (n, name) = self.dirent(parent, pos)?;
            if n == child {
                return Ok(name);
            }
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
            let mut item = None;
            for pos in (2 * ENTRY..self.len(dir)?).step_by(ENTRY) {
                let (ino, name) = self.dirent(dir, pos)?;
                if ino == n {
                    item = Some(name);
                    break;
                }
            }
            let name = item.ok_or(ENOENT)?;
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
