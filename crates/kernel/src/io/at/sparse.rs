//! Block-accurate SEEK_DATA / SEEK_HOLE and x86-64 fallocate.
use super::*;
use shared::fs::sparse::RangeOp;

const KEEP_SIZE: u32 = 1;
const PUNCH_HOLE: u32 = 2;
const ZERO_RANGE: u32 = 16;

impl Kernel<'_> {
    pub(in crate::io) fn seek_sparse(
        &mut self,
        index: usize,
        offset: usize,
        data: bool,
    ) -> Result<usize> {
        let file = self.files.table[index];
        if file.flags & O_PATH != 0 {
            return Err(EBADF);
        }
        let node = match file.kind {
            Kind::Disk(n) if !procfs::virtual_node(n) => n,
            Kind::Disk(_) | Kind::Device(..) => return Err(EINVAL),
            _ => return Err(ESPIPE),
        };
        if (offset as isize) < 0 {
            return Err(EINVAL);
        }
        let now = self.now() as u32;
        self.mem.flush_pages(&mut self.fs, Some(node), now)?;
        let (disk, number) = self.fs.split(node);
        let pos = disk.seek_sparse(number, offset, data)?;
        self.files.table[index].pos = pos;
        Ok(pos)
    }

    pub fn fallocate(
        &mut self,
        fd: usize,
        flags: usize,
        offset: usize,
        len: usize,
    ) -> Result<usize> {
        self.allocate_by_index(self.file(fd as u32 as usize)?, flags, offset, len)
    }

    pub(in crate::io) fn allocate_by_index(
        &mut self,
        index: usize,
        flags: usize,
        offset: usize,
        len: usize,
    ) -> Result<usize> {
        let file = self.files.table[index];
        let mode = flags as u32;
        if (offset as isize) < 0 || (len as isize) <= 0 {
            return Err(EINVAL);
        }
        let keep = mode & KEEP_SIZE != 0;
        let op = match mode & !KEEP_SIZE {
            0 => RangeOp::Allocate,
            PUNCH_HOLE if keep => RangeOp::Punch,
            ZERO_RANGE => RangeOp::Zero,
            _ => return Err(EOPNOTSUPP),
        };
        if file.flags & O_PATH != 0 || file.flags & 3 == RDONLY {
            return Err(EBADF);
        }
        let node = match file.kind {
            Kind::Disk(n) => n,
            Kind::Writer(_) | Kind::Reader(_) => return Err(ESPIPE),
            _ => return Err(ENODEV),
        };
        if self.fs.is_dir(node)? {
            return Err(EISDIR);
        }
        self.check_text_write(node)?;
        self.fs.allow_write(node, false)?;
        let end = offset
            .checked_add(len)
            .filter(|&n| n <= MAX_FILE)
            .ok_or(EFBIG)?;
        self.fs.seal_range(node, end, op)?;
        let size = self.fs.len(node)?;
        if op != RangeOp::Punch && end > size {
            // ext2 has no unwritten extents. An unrecorded reservation
            // past EOF would leave a block tree inconsistent with i_size.
            if keep {
                return Err(EOPNOTSUPP);
            }
            let task = &mut self.tasks[self.current];
            if end > task.limits[1][0] as usize {
                task.post(25);
                return Err(EFBIG);
            }
        }
        let now = self.now() as u32;
        self.mem.flush_pages(&mut self.fs, Some(node), now)?;
        self.fs.change_range(node, offset..end, op)?;
        self.mem.refresh(&self.fs, node)?;
        let mut meta = self.fs.meta(node)?;
        if !self.tasks[self.current].id.has(caps::FSETID) {
            clear_setid(&mut meta);
        }
        meta.time = now;
        meta.changed = now;
        self.fs.update(node, meta)?;
        self.notify_file(index, IN_MODIFY);
        Ok(0)
    }
}
