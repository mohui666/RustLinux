//! Data writeback, resident-page statistics and open-description hints.
//! The current disk is pinned in RAM. Readahead can warm its cache lines
//! and validate the ext2 tree, but never allocates a page for a hole.
use super::*;
use crate::vfs::Vfs;
use core::{
    arch::x86_64::{_MM_HINT_NTA, _MM_HINT_T0, _mm_prefetch},
    ops::Range,
};

#[derive(Clone, Copy, Default)]
pub(super) struct Advice {
    mode: u8,
    once: bool,
    end: usize,
}
fn warm(fs: &Vfs<'_>, node: u16, pages: Range<usize>, once: bool) -> Result<()> {
    let (disk, ino) = fs.split(node);
    let end = pages.end.min(disk.len(ino)?.div_ceil(BLOCK));
    for page in pages.start..end {
        if let Some((data, _)) = disk.cached_block(ino, page)? {
            // SAFETY: each returned data block is a live nonempty slice.
            // The 64-bit x86 baseline includes SSE prefetch instructions.
            unsafe {
                if once {
                    _mm_prefetch::<_MM_HINT_NTA>(data.as_ptr().cast());
                } else {
                    _mm_prefetch::<_MM_HINT_T0>(data.as_ptr().cast());
                }
            }
        }
    }
    Ok(())
}
impl Advice {
    pub(super) fn read(&mut self, fs: &Vfs<'_>, node: u16, pos: usize, size: usize) {
        let next = (pos + size).div_ceil(BLOCK);
        let pages = match self.mode {
            1 => 0,
            2 => 4,
            _ => usize::from(self.end == pos),
        };
        self.end = pos + size;
        if pages != 0 {
            let _ = warm(fs, node, next..next + pages, self.once);
        }
    }
}
fn span(start: usize, len: usize, size: usize) -> Range<usize> {
    let end = if len == 0 {
        size
    } else {
        size.min(start.saturating_add(len))
    };
    start / BLOCK..end.div_ceil(BLOCK)
}
impl Kernel<'_> {
    fn write_range(&mut self, node: u16, pages: Range<usize>) -> Result<()> {
        let stamp = self.now() as u32;
        self.mem
            .flush_range(&mut self.fs, node, pages.clone(), stamp)?;
        self.fs.sync_range(node, pages)
    }
    pub fn cache_call(
        &mut self,
        op: usize,
        fd: usize,
        b: usize,
        c: usize,
        d: usize,
    ) -> Result<usize> {
        self.cache_by_index(op, self.file(fd as u32 as usize)?, b, c, d)
    }
    pub(super) fn cache_by_index(
        &mut self,
        op: usize,
        index: usize,
        b: usize,
        c: usize,
        d: usize,
    ) -> Result<usize> {
        let file = self.files.table[index];
        let i = self.current;
        if file.flags & O_PATH != 0 {
            return Err(EBADF);
        }
        if op == SYNCFS {
            if let Kind::Disk(node) | Kind::Terminal(node, _) | Kind::Device(node, _) = file.kind
                && !procfs::virtual_node(node)
            {
                let stamp = self.now() as u32;
                self.mem.flush_volume(&mut self.fs, node, stamp)?;
                self.fs.sync_volume(node)?;
            }
            return Ok(0);
        }
        let node = match file.kind {
            Kind::Disk(n) if !procfs::virtual_node(n) => n,
            Kind::Reader(_) | Kind::Writer(_) | Kind::Socket(_) if op != READAHEAD => {
                return Err(ESPIPE);
            }
            _ => return Err(EINVAL),
        };
        let meta = self.fs.meta(node)?;
        if meta.mode & 0xf000 != FILE {
            return Err(EINVAL);
        }
        let size = self.fs.len(node)?;
        if op == CACHESTAT {
            if d as u32 != 0 {
                return Err(EINVAL);
            }
            let task = &mut self.tasks[i];
            if file.flags & 3 == RDONLY
                && task.id.owner(meta).is_err()
                && self.fs.permit(node, &task.id, 2).is_err()
            {
                return Err(EPERM);
            }
            let mut range = [0; 16];
            task.space.read(b, &mut range)?;
            let [start, len] = range
                .as_chunks::<8>()
                .0
                .first_chunk::<2>()
                .ok_or(EINVAL)?
                .map(usize::from_le_bytes);
            let counts = self
                .mem
                .cache_stats(&self.fs, node, span(start, len, size))?;
            let mut out = [0u8; 40];
            for (value, slot) in counts.into_iter().zip(out.as_chunks_mut::<8>().0) {
                *slot = value.to_ne_bytes();
            }
            task.space.write(&mut self.mem, c, &out)?;
            return Ok(0);
        }
        if b > isize::MAX as usize || op != READAHEAD && c > isize::MAX as usize {
            return Err(EINVAL);
        }
        let pages = span(b, c, size);
        match op {
            READAHEAD => {
                if file.flags & 3 == WRONLY {
                    return Err(EBADF);
                }
                if c != 0 {
                    warm(&self.fs, node, pages, self.files.advice[index].once)?;
                }
            }
            FADVISE64 => match d as u32 {
                0 => self.files.advice[index] = Advice::default(),
                1 | 2 => self.files.advice[index].mode = d as u8,
                3 => warm(&self.fs, node, pages, self.files.advice[index].once)?,
                4 => self.write_range(node, pages)?,
                5 => self.files.advice[index].once = true,
                _ => return Err(EINVAL),
            },
            SYNC_FILE_RANGE => {
                let flags = d as u32;
                if flags & !7 != 0 || b + c > isize::MAX as usize {
                    return Err(EINVAL);
                }
                // Requests finish synchronously. There can be no pending
                // I/O for WAIT_BEFORE/WAIT_AFTER to drain on this CPU.
                if flags & 2 != 0 {
                    self.write_range(node, pages)?;
                }
            }
            _ => return Err(ENOSYS),
        }
        Ok(0)
    }
}
