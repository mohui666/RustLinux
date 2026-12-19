//! sendfile, splice, tee, vmsplice and copy_file_range. The kernel owns
//! a bounded staging buffer, not a userspace scratch mapping. A stream or
//! pipe is only consumed after the destination commits the bytes. If a
//! call sleeps, neither offsets nor input data have been advanced.
use super::*;

const MOVE: usize = 1;
const NOWAIT: usize = 2;
const MORE: usize = 4;
const GIFT: usize = 8;
const SPLICE_FLAGS: usize = MOVE | NOWAIT | MORE | GIFT;

#[derive(Clone, Copy)]
struct End {
    index: usize,
    file: File,
    pointer: usize,
    pos: usize,
}

impl Pipe {
    pub(super) fn preview(&self, out: &mut [u8]) -> usize {
        let len = self.len.min(out.len());
        let first = len.min(CHUNK - self.start);
        out[..first].copy_from_slice(&self.buf[self.start..self.start + first]);
        out[first..len].copy_from_slice(&self.buf[..len - first]);
        len
    }
    pub(super) fn consume(&mut self, count: usize) {
        self.start = (self.start + count) % CHUNK;
        self.len -= count;
    }
    pub(super) fn append(&mut self, data: &[u8]) -> Result<usize> {
        if !self.reader {
            return Err(EPIPE);
        }
        if self.len == CHUNK {
            return Err(EAGAIN);
        }
        let n = data.len().min(CHUNK - self.len);
        let at = (self.start + self.len) % CHUNK;
        let first = n.min(CHUNK - at);
        self.buf[at..at + first].copy_from_slice(&data[..first]);
        self.buf[..n - first].copy_from_slice(&data[first..n]);
        self.len += n;
        Ok(n)
    }
}

impl Kernel<'_> {
    pub fn transfer(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        let [a, b, c, d, _, _] = args;
        let [fd_in, off_in, fd_out, off_out, len, flags] = match op {
            SENDFILE => [b, c, a, 0, d, 0],
            TEE => [a, 0, b, 0, c, d],
            SPLICE | COPY_FILE_RANGE => args,
            VMSPLICE => return self.vmsplice(a, b, c, d),
            _ => return Err(ENOSYS),
        };
        if matches!(op, SPLICE | TEE) && len == 0 {
            return Ok(0);
        }
        if (op == COPY_FILE_RANGE && flags != 0) || flags & !SPLICE_FLAGS != 0 {
            return Err(EINVAL);
        }
        let input = self.transfer_end(fd_in, off_in, false)?;
        let output = self.transfer_end(fd_out, off_out, true)?;
        let count = self.transfer_length(op, input, output, len)?;
        if count == 0 {
            return Ok(0);
        }
        let nonblock =
            flags & NOWAIT != 0 || (input.file.flags | output.file.flags) & NONBLOCK != 0;
        let network = matches!(input.file.kind, Kind::Socket(_))
            || matches!(output.file.kind, Kind::Socket(_));
        if network {
            self.net.poll(self.ticks);
        }
        let result = self.transfer_once(input, output, count, op == TEE, nonblock);
        if network {
            self.net.poll(self.ticks);
        }
        match result {
            Err(EAGAIN) if !nonblock => {
                let t = &mut self.tasks[self.current];
                if t.pending_signal() {
                    return Err(EINTR);
                }
                t.state = State::Io;
                Ok(0)
            }
            Err(EPIPE) => {
                self.tasks[self.current].post(13);
                Err(EPIPE)
            }
            other => other,
        }
    }

    fn transfer_end(&mut self, fd: usize, pointer: usize, writing: bool) -> Result<End> {
        let index = self.file(fd)?;
        let file = self.files.table[index];
        if file.flags & O_PATH != 0 || file.flags & 3 == if writing { RDONLY } else { WRONLY } {
            return Err(EBADF);
        }
        let pos = if pointer == 0 {
            file.pos
        } else {
            if matches!(file.kind, Kind::Reader(_) | Kind::Writer(_)) {
                return Err(ESPIPE);
            }
            if !matches!(file.kind, Kind::Disk(_) | Kind::Device(_, _)) {
                return Err(EINVAL);
            }
            let space = &mut self.tasks[self.current].space;
            let mut data = [0; 8];
            space.read(pointer, &mut data)?;
            space.check_write(&mut self.mem, pointer, 8)?;
            usize::try_from(i64::from_le_bytes(data)).map_err(|_| EINVAL)?
        };
        Ok(End {
            index,
            file,
            pointer,
            pos,
        })
    }

    fn transfer_length(&self, op: usize, a: End, b: End, mut count: usize) -> Result<usize> {
        let (source, dest) = (a.file.kind, b.file.kind);
        if b.file.flags & APPEND != 0 {
            return Err(if op == COPY_FILE_RANGE { EBADF } else { EINVAL });
        }
        if let (Kind::Reader(input), Kind::Writer(output)) = (source, dest)
            && input == output
        {
            return Err(EINVAL);
        }
        match op {
            TEE if !matches!((source, dest), (Kind::Reader(_), Kind::Writer(_))) => {
                return Err(EINVAL);
            }
            SPLICE if !matches!(source, Kind::Reader(_)) && !matches!(dest, Kind::Writer(_)) => {
                return Err(EINVAL);
            }
            SENDFILE if !matches!(source, Kind::Disk(_)) => return Err(EINVAL),
            COPY_FILE_RANGE => {
                let (Kind::Disk(src), Kind::Disk(dst)) = (source, dest) else {
                    return Err(EINVAL);
                };
                for n in [src, dst] {
                    if self.fs.is_dir(n)? {
                        return Err(EISDIR);
                    }
                    if procfs::virtual_node(n) || self.fs.meta(n)?.mode & 0xf000 != FILE {
                        return Err(EINVAL);
                    }
                }
                if !core::ptr::eq(self.fs.split(src).0, self.fs.split(dst).0) {
                    return Err(EXDEV);
                }
                if a.pos.checked_add(count).is_none() || b.pos.checked_add(count).is_none() {
                    return Err(EOVERFLOW);
                }
                // Check the entire requested range before reducing to the
                // staging-buffer size, including for separate hard links.
                count = count.min(self.fs.len(src)?.saturating_sub(a.pos));
                if src == dst && a.pos.abs_diff(b.pos) < count {
                    return Err(EINVAL);
                }
            }
            _ => {}
        }
        Ok(count.min(CHUNK))
    }

    fn transfer_once(
        &mut self,
        a: End,
        b: End,
        count: usize,
        duplicate: bool,
        nonblock: bool,
    ) -> Result<usize> {
        let mut data = [0u8; CHUNK];
        let buf = &mut data[..count];
        let n = match a.file.kind {
            Kind::Reader(p) => {
                let pipe = &self.files.pipes[p];
                if pipe.len == 0 && pipe.writer {
                    return Err(EAGAIN);
                }
                pipe.preview(buf)
            }
            Kind::Disk(n) if procfs::virtual_node(n) => {
                self.proc_read(n, a.file.proc_pid, a.pos, buf)?
            }
            Kind::Disk(n) => self.read_disk(n, a.pos, buf)?,
            Kind::Device(_, 0x103) => 0,
            Kind::Device(_, 0x105) => count,
            Kind::Socket(socket) => self.stream_read(socket, buf, false)?,
            _ => return Err(EINVAL),
        };
        if n == 0 {
            return Ok(0);
        }
        let bytes = &buf[..n];
        let moved = match b.file.kind {
            Kind::Writer(p) => self.files.pipes[p].append(bytes)?,
            Kind::Disk(n) if procfs::virtual_node(n) => return Err(EROFS),
            Kind::Disk(n) => self.write_disk(n, b.pos, bytes, false)?,
            Kind::Device(_, 0x103 | 0x105) => n,
            Kind::Socket(socket) => self.net.stream_write(socket, bytes)?,
            Kind::Console | Kind::Terminal(_, _) => {
                let flags = if nonblock { NONBLOCK } else { 0 };
                self.write_tty(b.file.kind.channel(), flags, bytes)?
            }
            _ => return Err(EINVAL),
        };
        if moved == 0 {
            return Ok(0);
        }
        if !duplicate {
            match a.file.kind {
                Kind::Reader(p) => self.files.pipes[p].consume(moved),
                Kind::Socket(socket) => {
                    // No polling or task switch intervenes between preview
                    // and consumption. A socket source requires a pipe sink.
                    self.stream_read(socket, &mut buf[..moved], true)?;
                }
                _ => self.transfer_advance(a, moved)?,
            }
        }
        self.transfer_advance(b, moved)?;
        self.notify_file(a.index, inotify::IN_ACCESS);
        self.notify_file(b.index, inotify::IN_MODIFY);
        Ok(moved)
    }
    fn transfer_advance(&mut self, end: End, n: usize) -> Result<()> {
        if !matches!(end.file.kind, Kind::Disk(_) | Kind::Device(_, _)) {
            return Ok(());
        }
        let pos = end.pos + n;
        if end.pointer != 0 {
            self.tasks[self.current]
                .space
                .write(&mut self.mem, end.pointer, &pos.to_le_bytes())?;
        } else {
            self.files.table[end.index].pos = pos;
        }
        Ok(())
    }

    fn vmsplice(&mut self, fd: usize, iov: usize, count: usize, flags: usize) -> Result<usize> {
        if flags & !SPLICE_FLAGS != 0 {
            return Err(EINVAL);
        }
        // This kernel copies the data and does not accept page ownership.
        if flags & GIFT != 0 {
            return Err(EOPNOTSUPP);
        }
        let index = self.file(fd)?;
        let file = &mut self.files.table[index];
        let op = match file.kind {
            Kind::Reader(_) => READV,
            Kind::Writer(_) => WRITEV,
            _ => return Err(EBADF),
        };
        // Dispatch is serialized. Restore the shared status flags before
        // returning, including on EFAULT and on blocking retries.
        let saved = file.flags;
        if flags & NOWAIT != 0 {
            file.flags |= NONBLOCK;
        }
        let result = self.vector_io(op, [fd, iov, count, 0, 0, 0]);
        self.files.table[index].flags = saved;
        result
    }
}
