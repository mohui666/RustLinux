//! Linux vfsv1: four radix-256 levels lead to 1 KiB data blocks,
//! each holding up to fourteen 72-byte records. All links are quota
//! block numbers within the file, independent of ext2 block geometry.
use super::*;

const UNIT: usize = 1024;
const RECORD: usize = 72;
const START: usize = 16;
const SLOTS: usize = (UNIT - START) / RECORD;
const MAGIC: [u32; 2] = [0xd9c0_1f11, 0xd9c0_1927];
const ROOT_BLOCK: u32 = 1;
const BLOCK_COUNT: usize = 20;
const FREE: usize = 24;
const PARTIAL: usize = 28;
const ORDER: [usize; 8] = [3, 4, 5, 0, 1, 2, 6, 7];

#[derive(Clone, Copy)]
pub(super) struct Tree {
    pub(super) file: u16,
    header: usize,
}

impl Tree {
    pub(super) fn load(fs: &Fs<'_>, file: u16, kind: usize) -> Result<Self> {
        let header = fs.data_block(file, 0)?;
        if header == 0 || fs.word(header) != MAGIC[kind] || fs.word(header + 4) != 1 {
            return Err(EINVAL);
        }
        let tree = Self { file, header };
        let count = tree.count(fs);
        if count < 2 || count as usize > fs.len(file)? / UNIT {
            return Err(EINVAL);
        }
        tree.validate(fs)?;
        Ok(tree)
    }

    fn count(self, fs: &Fs<'_>) -> u32 {
        fs.word(self.header + BLOCK_COUNT)
    }
    fn addr(self, fs: &Fs<'_>, block: u32) -> Result<usize> {
        if block == 0 || block >= self.count(fs) {
            return Err(EIO);
        }
        let pos = block as usize * UNIT;
        let base = fs.data_block(self.file, pos / BLOCK)?;
        if base == 0 {
            return Err(EIO);
        }
        Ok(base + pos % BLOCK)
    }
    pub(super) fn grace(self, fs: &Fs<'_>) -> [u32; 2] {
        [fs.word(self.header + 8), fs.word(self.header + 12)]
    }
    pub(super) fn set_grace(self, fs: &mut Fs<'_>, grace: [u32; 2]) {
        fs.put32(self.header + 8, grace[0]);
        fs.put32(self.header + 12, grace[1]);
    }
    fn slots(at: usize) -> impl Iterator<Item = usize> {
        (0..SLOTS).map(move |i| at + START + i * RECORD)
    }
    fn occupied(fs: &Fs<'_>, off: usize) -> bool {
        fs.disk[off..off + RECORD].iter().any(|&b| b != 0)
    }
    fn slot(fs: &Fs<'_>, at: usize, id: u32) -> Result<usize> {
        Self::slots(at)
            .find(|&off| fs.word(off) == id && Self::occupied(fs, off))
            .ok_or(EIO)
    }

    // Check ownership of every referenced block and both free lists once
    // when accounting starts. No walk of the filesystem is needed on write.
    #[inline(never)]
    fn validate(self, fs: &Fs<'_>) -> Result<()> {
        const INDEX: u8 = 255;
        const UNUSED: u8 = 254;
        const LINKED: u8 = 128;
        let mut refs = [0u8; MAX_FILE / UNIT];
        let refs = &mut refs[..self.count(fs) as usize];
        refs[1] = INDEX;
        self.validate_branch(fs, refs, ROOT_BLOCK, 0, 0)?;
        let mut next = fs.word(self.header + FREE);
        while next != 0 {
            let at = self.addr(fs, next)?;
            let mark = &mut refs[next as usize];
            if *mark != 0 || fs.u16(at + 8) != 0 {
                return Err(EIO);
            }
            *mark = UNUSED;
            next = fs.word(at);
        }
        let mut prev = 0;
        next = fs.word(self.header + PARTIAL);
        while next != 0 {
            let at = self.addr(fs, next)?;
            let mark = &mut refs[next as usize];
            if *mark == 0 || usize::from(*mark) >= SLOTS || fs.word(at + 4) != prev {
                return Err(EIO);
            }
            *mark |= LINKED;
            prev = next;
            next = fs.word(at);
        }
        for (block, &mark) in refs.iter().enumerate().skip(2) {
            if matches!(mark, INDEX | UNUSED) {
                continue;
            }
            let at = self.addr(fs, block as u32)?;
            let count = usize::from(mark & !LINKED);
            if count == 0
                || (count < SLOTS) != (mark & LINKED != 0)
                || usize::from(fs.u16(at + 8)) != count
                || Self::slots(at)
                    .filter(|&off| Self::occupied(fs, off))
                    .count()
                    != count
            {
                return Err(EIO);
            }
        }
        Ok(())
    }

    fn validate_branch(
        self,
        fs: &Fs<'_>,
        refs: &mut [u8],
        block: u32,
        depth: usize,
        prefix: u32,
    ) -> Result<()> {
        let at = self.addr(fs, block)?;
        for k in 0..256 {
            let next = fs.word(at + k * 4);
            if next == 0 {
                continue;
            }
            let target = self.addr(fs, next)?;
            let id = prefix << 8 | k as u32;
            let mark = &mut refs[next as usize];
            if depth == 3 {
                if usize::from(*mark) >= SLOTS || id == u32::MAX {
                    return Err(EIO);
                }
                Self::slot(fs, target, id)?;
                *mark += 1;
            } else {
                if *mark != 0 {
                    return Err(EIO);
                }
                *mark = 255;
                self.validate_branch(fs, refs, next, depth + 1, id)?;
            }
        }
        Ok(())
    }

    fn path(self, fs: &Fs<'_>, id: u32) -> Result<[u32; 5]> {
        let mut path = [0; 5];
        path[0] = ROOT_BLOCK;
        for (depth, key) in id.to_be_bytes().into_iter().enumerate() {
            let at = self.addr(fs, path[depth])?;
            path[depth + 1] = fs.word(at + usize::from(key) * 4);
            if path[depth + 1] == 0 {
                break;
            }
        }
        Ok(path)
    }

    fn lower_bound(
        self,
        fs: &Fs<'_>,
        block: u32,
        depth: usize,
        prefix: u32,
        start: u32,
    ) -> Result<Option<u32>> {
        let at = self.addr(fs, block)?;
        let shift = 24 - depth * 8;
        for k in ((start >> shift) & 255)..256 {
            let next = fs.word(at + k as usize * 4);
            if next == 0 {
                continue;
            }
            let id = prefix | (k << shift);
            if depth == 3 {
                return Ok(Some(id));
            }
            if let Some(found) = self.lower_bound(fs, next, depth + 1, id, start.max(id))? {
                return Ok(Some(found));
            }
        }
        Ok(None)
    }
    pub(super) fn next(self, fs: &Fs<'_>, start: u32) -> Result<u32> {
        self.lower_bound(fs, ROOT_BLOCK, 0, 0, start)?.ok_or(ENOENT)
    }
    pub(super) fn get(self, fs: &Fs<'_>, id: u32) -> Result<Record> {
        let leaf = self.path(fs, id)?[4];
        if leaf == 0 {
            return Ok(Record::default());
        }
        let at = Self::slot(fs, self.addr(fs, leaf)?, id)?;
        let mut record = Record::default();
        let fields = fs.disk[at + 8..at + RECORD].as_chunks::<8>().0;
        for (k, field) in ORDER.into_iter().zip(fields) {
            record.0[k] = u64::from_le_bytes(*field);
        }
        // Linux reserves one nonzero bit to distinguish an empty UID 0
        // record from an unused slot.
        if id == 0 && record.0 == [0, 0, 0, 0, 0, 0, 0, 1] {
            record.0[7] = 0;
        }
        Ok(record)
    }

    fn alloc(self, fs: &mut Fs<'_>) -> Result<u32> {
        let free = fs.word(self.header + FREE);
        if free != 0 {
            let at = self.addr(fs, free)?;
            fs.put32(self.header + FREE, fs.word(at));
            fs.bytes(at, UNIT).fill(0);
            return Ok(free);
        }
        let b = self.count(fs);
        let pos = b as usize * UNIT;
        if pos >= MAX_FILE {
            return Err(EFBIG);
        }
        let at = fs.grow(self.file, pos / BLOCK)? + pos % BLOCK;
        fs.bytes(at, UNIT).fill(0);
        if pos + UNIT > fs.len(self.file)? {
            fs.put32(fs.inode(self.file)? + 4, (pos + UNIT) as u32);
        }
        fs.put32(self.header + BLOCK_COUNT, b + 1);
        Ok(b)
    }

    fn release(self, fs: &mut Fs<'_>, block: u32) -> Result<()> {
        let at = self.addr(fs, block)?;
        fs.bytes(at, UNIT).fill(0);
        fs.put32(at, fs.word(self.header + FREE));
        fs.put32(self.header + FREE, block);
        Ok(())
    }

    fn unlink_partial(self, fs: &mut Fs<'_>, at: usize) -> Result<()> {
        let next = fs.word(at);
        let prev = fs.word(at + 4);
        let link = if prev == 0 {
            self.header + PARTIAL
        } else {
            self.addr(fs, prev)?
        };
        fs.put32(link, next);
        if next != 0 {
            fs.put32(self.addr(fs, next)? + 4, prev);
        }
        fs.bytes(at, 8).fill(0);
        Ok(())
    }
    fn partial(self, fs: &mut Fs<'_>, block: u32) -> Result<()> {
        let head = fs.word(self.header + PARTIAL);
        let at = self.addr(fs, block)?;
        fs.put32(at, head);
        fs.put32(at + 4, 0);
        if head != 0 {
            fs.put32(self.addr(fs, head)? + 4, block);
        }
        fs.put32(self.header + PARTIAL, block);
        Ok(())
    }

    fn insert(self, fs: &mut Fs<'_>, id: u32, mut path: [u32; 5]) -> Result<usize> {
        let first = path.iter().position(|&b| b == 0).ok_or(EIO)?;
        let partial = fs.word(self.header + PARTIAL);
        let stop = if partial == 0 { 5 } else { 4 };
        // Allocate the whole missing suffix before publishing any link.
        for i in first..stop {
            match self.alloc(fs) {
                Ok(b) => path[i] = b,
                Err(err) => {
                    for &b in &path[first..i] {
                        self.release(fs, b)?;
                    }
                    return Err(err);
                }
            }
        }
        if partial == 0 {
            self.partial(fs, path[4])?;
        } else {
            path[4] = partial;
        }
        let at = self.addr(fs, path[4])?;
        let slot = Self::slots(at)
            .find(|&off| !Self::occupied(fs, off))
            .ok_or(EIO)?;
        let count = fs.u16(at + 8) + 1;
        if usize::from(count) == SLOTS {
            self.unlink_partial(fs, at)?;
        }
        fs.put16(at + 8, count);
        let bytes = id.to_be_bytes();
        for depth in (first - 1..4).rev() {
            let base = self.addr(fs, path[depth])?;
            fs.put32(base + 4 * usize::from(bytes[depth]), path[depth + 1]);
        }
        Ok(slot)
    }

    fn remove(self, fs: &mut Fs<'_>, id: u32, path: [u32; 5]) -> Result<()> {
        let at = self.addr(fs, path[4])?;
        let slot = Self::slot(fs, at, id)?;
        let count = fs.u16(at + 8);
        fs.bytes(slot, RECORD).fill(0);
        fs.put16(at + 8, count - 1);
        if count == 1 {
            self.unlink_partial(fs, at)?;
            self.release(fs, path[4])?;
        } else if usize::from(count) == SLOTS {
            self.partial(fs, path[4])?;
        }
        for (depth, key) in id.to_be_bytes().into_iter().enumerate().rev() {
            let base = self.addr(fs, path[depth])?;
            fs.put32(base + 4 * usize::from(key), 0);
            if depth == 0 || fs.disk[base..base + UNIT].iter().any(|&b| b != 0) {
                break;
            }
            self.release(fs, path[depth])?;
        }
        Ok(())
    }
    pub(super) fn put(self, fs: &mut Fs<'_>, id: u32, record: Record) -> Result<()> {
        let path = self.path(fs, id)?;
        if record.0[..6].iter().all(|&n| n == 0) {
            if path[4] != 0 {
                self.remove(fs, id, path)?;
            }
            return Ok(());
        }
        let at = if path[4] == 0 {
            self.insert(fs, id, path)?
        } else {
            Self::slot(fs, self.addr(fs, path[4])?, id)?
        };
        fs.put32(at, id);
        fs.put32(at + 4, 0);
        let fields = fs.bytes(at + 8, RECORD - 8).as_chunks_mut::<8>().0;
        for (k, field) in ORDER.into_iter().zip(fields) {
            *field = record.0[k].to_le_bytes();
        }
        Ok(())
    }
}
