//! Native x86-64 positioned and scatter/gather I/O. The fourth syscall
//! register holds the entire offset on LP64. The fifth is ignored, and
//! preadv2/pwritev2 take their per-operation flags from the sixth.
use super::*;

const RWF_HIPRI: usize = 0x01;
const RWF_DSYNC: usize = 0x02;
const RWF_SYNC: usize = 0x04;
pub(super) const RWF_NOWAIT: usize = 0x08;
const RWF_APPEND: usize = 0x10;
const RWF_NOAPPEND: usize = 0x20;
pub(super) const RWF_NOSIGNAL: usize = 0x100;
const SUPPORTED: usize =
    RWF_HIPRI | RWF_DSYNC | RWF_SYNC | RWF_NOWAIT | RWF_APPEND | RWF_NOAPPEND | RWF_NOSIGNAL;
pub(crate) const MAX_IOV: usize = 1024;
const MAX_RW_COUNT: usize = (i32::MAX as usize) & !(PAGE - 1);

pub(crate) fn fields(raw: &[u8; 16]) -> (usize, usize) {
    let words = raw.as_chunks::<8>().0;
    (
        usize::from_le_bytes(words[0]),
        usize::from_le_bytes(words[1]),
    )
}

pub(super) fn vector_size(vectors: &[[u8; 16]]) -> Result<usize> {
    let mut bytes = 0usize;
    for raw in vectors {
        let (_, len) = fields(raw);
        if len > isize::MAX as usize {
            return Err(EINVAL);
        }
        bytes = (bytes + len).min(MAX_RW_COUNT);
    }
    Ok(bytes)
}

impl Kernel<'_> {
    // Import the entire LP64 descriptor list before a syscall can modify
    // any of the user's memory or mappings. Preserve each original length.
    pub(crate) fn import_iov(&self, ptr: usize, vectors: &mut [[u8; 16]]) -> Result<usize> {
        if vectors.len() > MAX_IOV {
            return Err(EINVAL);
        }
        self.tasks[self.current]
            .space
            .read(ptr, vectors.as_flattened_mut())?;
        vector_size(vectors)
    }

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
        self.io_by_index(op, [self.file(fd)?, addr, count, offset, fd], flags)
    }

    // Registered io_uring files retain the description itself. No user
    // descriptor slot needs to be borrowed or overwritten for a request.
    pub(super) fn io_by_index(
        &mut self,
        op: usize,
        [index, addr, count, offset, fd]: [usize; 5],
        flags: usize,
    ) -> Result<usize> {
        let v2 = matches!(op, PREADV2 | PWRITEV2);
        let positioned =
            !(matches!(op, READ | WRITE | READV | WRITEV) || (v2 && offset == usize::MAX));
        if positioned && offset > isize::MAX as usize {
            return Err(EINVAL);
        }
        let file = self.files.table[index];
        let writing = matches!(op, WRITE | WRITEV | PWRITE64 | PWRITEV | PWRITEV2);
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
            READ | WRITE | PREAD64 | PWRITE64 => {
                let mut v = [0; 16];
                v[..8].copy_from_slice(&addr.to_le_bytes());
                v[8..].copy_from_slice(&count.to_le_bytes());
                vector_size(&[v])
                    .and_then(|n| self.transfer_vectors(index, &[v], n, writing, nosignal))
            }
            _ => self.scatter_gather(index, addr, count, writing, nosignal),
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
            self.flush_maps()?;
            self.fs.sync()?;
        }
        Ok(n)
    }

    fn scatter_gather(
        &mut self,
        index: usize,
        addr: usize,
        count: usize,
        writing: bool,
        nosignal: bool,
    ) -> Result<usize> {
        if count > MAX_IOV {
            return Err(EINVAL);
        }
        let mut storage = [[0; 16]; MAX_IOV];
        let vectors = &mut storage[..count];
        let bytes = self.import_iov(addr, vectors)?;
        self.transfer_vectors(index, vectors, bytes, writing, nosignal)
    }

    fn transfer_vectors(
        &mut self,
        index: usize,
        vectors: &[[u8; 16]],
        bytes: usize,
        writing: bool,
        nosignal: bool,
    ) -> Result<usize> {
        let task = self.current;
        if bytes == 0 {
            return Ok(0);
        }
        let file = self.files.table[index];
        if let Kind::Writer(pipe) = file.kind {
            return self.pipe_writev(
                task,
                pipe,
                vectors,
                bytes,
                file.flags & NONBLOCK != 0,
                nosignal,
            );
        }
        let chunked = matches!(file.kind, Kind::Disk(_) | Kind::Device(_, _));
        let mut total = 0;
        for raw in vectors {
            let (mut ptr, len) = fields(raw);
            let mut left = len.min(bytes - total);
            while left != 0 {
                let size = if chunked { left.min(CHUNK) } else { left };
                let result = if writing {
                    self.write_description(index, ptr, size)
                } else {
                    self.read_description(index, ptr, size)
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
    pub(super) fn pipe_writev(
        &mut self,
        owner: usize,
        pipe: usize,
        vectors: &[[u8; 16]],
        count: usize,
        nonblock: bool,
        nosignal: bool,
    ) -> Result<usize> {
        let q = &mut self.files.pipes[pipe];
        let task = &mut self.tasks[owner];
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
