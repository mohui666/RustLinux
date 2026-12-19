//! Synchronous SQEs reuse the submitter's credential, path and mapping
//! checks. A fixed file is an open description, never an fd to re-resolve.
use super::*;

const WRITE_RANGE: usize = 8;
const ALLOCATE: usize = 17;
const OPEN: usize = 18;
const STAT: usize = 21;
const FILE_ADVICE: usize = 24;
const MEMORY_ADVICE: usize = 25;
const OPEN_HOW: usize = 28;
const RENAME: usize = 35;
const UNLINK: usize = 36;
const MKDIR: usize = 37;
const SYMLINK: usize = 38;
const LINK: usize = 39;
const INSTALL: usize = 54;
const TRUNCATE: usize = 55;
const NEW_PIPE: usize = 62;
const AUTO: usize = u32::MAX as usize;

pub(super) fn direct(op: usize) -> bool {
    matches!(op, OPEN | OPEN_HOW)
}
pub(super) fn supported(op: usize) -> bool {
    direct(op)
        || matches!(
            op,
            WRITE_RANGE
                | ALLOCATE
                | STAT
                | FILE_ADVICE
                | MEMORY_ADVICE
                | RENAME
                | UNLINK
                | MKDIR
                | SYMLINK
                | LINK
                | INSTALL
                | TRUNCATE
                | NEW_PIPE
        )
}

impl Kernel<'_> {
    fn install_fixed(&mut self, index: usize, flags: usize) -> Result<usize> {
        if flags & !1 != 0 {
            return Err(EINVAL);
        }
        let fd = self.free_fd()?;
        self.files.retain(index);
        let view = &mut self.files.views[self.tasks[self.current].files_id];
        view.fds[fd] = Some(index);
        view.cloexec = (view.cloexec & !(1 << fd)) | (u128::from(flags == 0) << fd);
        Ok(fd)
    }

    // Direct opens use one-based explicit slots, or an allocated zero-based
    // result. Reserve capacity before an O_CREAT or O_TRUNC can take effect.
    fn uring_open(
        &mut self,
        slot: usize,
        op: usize,
        args: [usize; 6],
        dest: usize,
    ) -> Result<usize> {
        if dest == 0 {
            return self.at_call(op, args);
        }
        let flags = if op == OPENAT2 {
            self.open_how(args[2], args[3])?[0]
        } else {
            args[2]
        };
        if flags & CLOEXEC != 0 {
            return Err(EINVAL);
        }
        let ring = &self.files.events.uring.rings[slot];
        let place = if dest == AUTO {
            ring.fixed[..ring.count]
                .iter()
                .position(Option::is_none)
                .ok_or(ENFILE)?
        } else if dest <= ring.count {
            dest - 1
        } else {
            return Err(EBADF);
        };
        let fd = self.at_call(op, args)?;
        let index = self.take_descriptor(self.current, fd)?;
        if let Some(old) = self.files.events.uring.rings[slot].fixed[place].replace(index) {
            let _ = self.put_file(old, None);
        }
        Ok(if dest == AUTO { place } else { 0 })
    }

    pub(super) fn uring_filesystem(
        &mut self,
        slot: usize,
        [word, off, addr, length, _, extra, ..]: [usize; 8],
    ) -> Result<usize> {
        let op = word & 0xff;
        let fd = word >> 32;
        let fixed = word & (FIXED << 8) != 0;
        let len = length as u32 as usize;
        let flags = length >> 32;
        if extra as u32 != 0 {
            return Err(EINVAL);
        }
        if matches!(
            op,
            WRITE_RANGE | FILE_ADVICE | ALLOCATE | INSTALL | TRUNCATE
        ) {
            let index = if fixed {
                self.files.events.uring.rings[slot]
                    .fixed
                    .get(fd)
                    .copied()
                    .flatten()
                    .ok_or(EBADF)?
            } else if op == INSTALL {
                return Err(EBADF);
            } else {
                self.file(fd)?
            };
            return match op {
                WRITE_RANGE if addr == 0 => {
                    self.cache_by_index(SYNC_FILE_RANGE, index, off, len, flags)
                }
                FILE_ADVICE => self.cache_by_index(
                    FADVISE64,
                    index,
                    off,
                    if addr == 0 { len } else { addr },
                    flags,
                ),
                ALLOCATE if flags == 0 => self.allocate_by_index(index, len, off, addr),
                INSTALL if off | addr | len == 0 => self.install_fixed(index, flags),
                TRUNCATE if addr | length == 0 => self.file_op_by_index(FTRUNCATE, index, off, 0),
                _ => Err(EINVAL),
            };
        }
        if fixed {
            return Err(EBADF);
        }
        // For path-pair operations off aliases addr2 and len is the second
        // signed dirfd. at_call normalizes both signed and unsigned fd words.
        match op {
            OPEN if off == 0 => {
                self.uring_open(slot, OPENAT, [fd, addr, flags, len, 0, 0], extra >> 32)
            }
            OPEN_HOW if flags == 0 => {
                self.uring_open(slot, OPENAT2, [fd, addr, off, len, 0, 0], extra >> 32)
            }
            STAT => self.at_call(STATX, [fd, addr, flags, len, off, 0]),
            MEMORY_ADVICE => self.mapping(
                MADVISE,
                [addr, if off == 0 { len } else { off }, flags, 0, 0, 0],
            ),
            RENAME => self.at_call(RENAMEAT2, [fd, addr, len, off, flags, 0]),
            UNLINK if off | len == 0 => self.at_call(UNLINKAT, [fd, addr, flags, 0, 0, 0]),
            MKDIR if off | flags == 0 => self.at_call(MKDIRAT, [fd, addr, len, 0, 0, 0]),
            SYMLINK if length == 0 => self.at_call(SYMLINKAT, [addr, fd, off, 0, 0, 0]),
            LINK => self.at_call(LINKAT, [fd, addr, len, off, flags, 0]),
            NEW_PIPE if off | len == 0 => self.pipe(addr, flags),
            _ => Err(EINVAL),
        }
    }
}
