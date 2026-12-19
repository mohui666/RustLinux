//! Native x86-64 positioned and scatter/gather I/O. The fourth syscall
//! register holds the entire offset on LP64. The fifth is ignored, and
//! preadv2/pwritev2 take their per-operation flags from the sixth.
use super::*;

const RWF_HIPRI: usize = 0x01;
const RWF_DSYNC: usize = 0x02;
const RWF_SYNC: usize = 0x04;
const RWF_NOWAIT: usize = 0x08;
const RWF_APPEND: usize = 0x10;
const RWF_NOAPPEND: usize = 0x20;
const RWF_NOSIGNAL: usize = 0x100;
const SUPPORTED: usize =
    RWF_HIPRI | RWF_DSYNC | RWF_SYNC | RWF_NOWAIT | RWF_APPEND | RWF_NOAPPEND | RWF_NOSIGNAL;
const MAX_IOV: usize = 1024;
const MAX_RW_COUNT: usize = (i32::MAX as usize) & !(PAGE - 1);

fn fields(raw: &[u8; 16]) -> (usize, usize) {
    let words = raw.as_chunks::<8>().0;
    (
        usize::from_le_bytes(words[0]),
        usize::from_le_bytes(words[1]),
    )
}

impl Kernel<'_> {
    pub fn vector_io(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        let flags = if matches!(op, PREADV2 | PWRITEV2) {
            args[5] as u32 as usize
        } else {
            0
        };
        self.io_with_flags(op, args, flags)
    }

    pub(super) fn io_with_flags(
        &mut self,
        op: usize,
        [fd, addr, count, offset, ..]: [usize; 6],
        flags: usize,
    ) -> Result<usize> {
        let v2 = matches!(op, PREADV2 | PWRITEV2);
        let positioned = !(matches!(op, READV | WRITEV) || (v2 && offset == usize::MAX));
        if positioned && offset > isize::MAX as usize {
            return Err(EINVAL);
        }
        let index = self.file(fd)?;
        let file = self.files.table[index];
        let writing = matches!(op, WRITEV | PWRITE64 | PWRITEV | PWRITEV2);
        if file.flags & O_PATH != 0 || file.flags & 3 == if writing { RDONLY } else { WRONLY } {
            return Err(EBADF);
        }
        if positioned && !matches!(file.kind, Kind::Disk(_) | Kind::Device(_, _)) {
            return Err(ESPIPE);
        }
        if flags & !SUPPORTED != 0 {
            return Err(EOPNOTSUPP);
        }
        if flags & RWF_APPEND != 0 && flags & RWF_NOAPPEND != 0 {
            return Err(EINVAL);
        }
        let nowait = flags & RWF_NOWAIT != 0;
        let nosignal = writing && flags & RWF_NOSIGNAL != 0;
        if matches!(file.kind, Kind::Socket(_)) {
            let op = if writing { WRITEV } else { READV };
            return self.socket_vector(op, fd, addr, count, nowait, nosignal);
        }
        if nowait && !matches!(file.kind, Kind::Reader(_) | Kind::Writer(_)) {
            return Err(EOPNOTSUPP);
        }

        // Dispatch cannot schedule another thread until we return. Restore
        // shared offsets and flags even after a blocked call or copy fault.
        let active = &mut self.files.table[index];
        if positioned {
            active.pos = offset;
        }
        if writing && flags & RWF_APPEND != 0 {
            active.flags |= APPEND;
        }
        if writing && flags & RWF_NOAPPEND != 0 {
            active.flags &= !APPEND;
        }
        if nowait {
            active.flags |= NONBLOCK;
        }
        let result = match op {
            PREAD64 | PWRITE64 => {
                let mut v = [0; 16];
                v[..8].copy_from_slice(&addr.to_le_bytes());
                v[8..].copy_from_slice(&count.to_le_bytes());
                self.transfer_vectors(fd, &[v], writing, nosignal)
            }
            _ => self.scatter_gather(fd, addr, count, writing, nosignal),
        };
        let active = &mut self.files.table[index];
        if positioned {
            active.pos = file.pos;
        }
        active.flags = file.flags;
        let n = result?;
        if n != 0
            && writing
            && flags & (RWF_SYNC | RWF_DSYNC) != 0
            && matches!(file.kind, Kind::Disk(_) | Kind::Device(_, _))
        {
            self.file_op(FSYNC, fd, 0, 0)?;
        }
        Ok(n)
    }

    fn scatter_gather(
        &mut self,
        fd: usize,
        addr: usize,
        count: usize,
        writing: bool,
        nosignal: bool,
    ) -> Result<usize> {
        if count > MAX_IOV {
            return Err(EINVAL);
        }
        let task = self.current;
        let mut storage = [[0; 16]; MAX_IOV];
        let vectors = &mut storage[..count];
        self.tasks[task]
            .space
            .read(addr, vectors.as_flattened_mut())?;
        self.transfer_vectors(fd, vectors, writing, nosignal)
    }

    fn transfer_vectors(
        &mut self,
        fd: usize,
        vectors: &[[u8; 16]],
        writing: bool,
        nosignal: bool,
    ) -> Result<usize> {
        let task = self.current;
        let mut bytes = 0usize;
        for raw in vectors {
            let (_, len) = fields(raw);
            if len > isize::MAX as usize {
                return Err(EINVAL);
            }
            bytes = (bytes + len).min(MAX_RW_COUNT);
        }
        if bytes == 0 {
            return Ok(0);
        }
        let file = self.files.table[self.file(fd)?];
        if let Kind::Writer(pipe) = file.kind {
            return self.pipe_writev(pipe, vectors, bytes, file.flags & NONBLOCK != 0, nosignal);
        }
        let chunked = matches!(file.kind, Kind::Disk(_) | Kind::Device(_, _));
        let mut total = 0;
        for raw in vectors {
            let (mut ptr, len) = fields(raw);
            let mut left = len.min(bytes - total);
            while left != 0 {
                let size = if chunked { left.min(CHUNK) } else { left };
                let result = if writing {
                    self.write(fd, ptr, size)
                } else {
                    self.read(fd, ptr, size)
                };
                if total != 0 && self.tasks[task].state == State::Io {
                    self.tasks[task].state = State::Ready;
                    self.tasks[task].tty_wait = None;
                    return Ok(total);
                }
                let n = match result {
                    Ok(n) => n,
                    Err(_) if total != 0 => return Ok(total),
                    Err(e) => return Err(e),
                };
                total += n;
                if n < size || total == bytes {
                    return Ok(total);
                }
                left -= n;
                ptr = ptr.checked_add(n).ok_or(EFAULT)?;
            }
        }
        Ok(total)
    }

    // PIPE_BUF applies to the whole writev. Reserve enough space for every
    // segment of a short write before exposing any byte to the reader.
    fn pipe_writev(
        &mut self,
        pipe: usize,
        vectors: &[[u8; 16]],
        count: usize,
        nonblock: bool,
        nosignal: bool,
    ) -> Result<usize> {
        let q = &mut self.files.pipes[pipe];
        let task = &mut self.tasks[self.current];
        if !q.reader {
            if !nosignal {
                task.post(13);
            }
            return Err(EPIPE);
        }
        let room = CHUNK - q.len;
        if room == 0 || count <= CHUNK && count > room {
            if nonblock {
                return Err(EAGAIN);
            }
            if task.pending_signal() {
                return Err(EINTR);
            }
            task.state = State::Io;
            return Ok(0);
        }
        let mut buf = [0; CHUNK];
        let mut used = 0;
        for raw in vectors {
            let (addr, len) = fields(raw);
            let n = len.min(room - used);
            task.space.read(addr, &mut buf[used..used + n])?;
            used += n;
            if used == room {
                break;
            }
        }
        q.append(&buf[..used])
    }
}
