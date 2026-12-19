//! Positioned and scatter/gather I/O. The task scheduler runs only after
//! dispatch, so restoring a description offset here is atomic to other tasks.
use super::*;

impl Kernel<'_> {
    pub fn vector_io(
        &mut self,
        op: usize,
        [fd, addr, count, offset, ..]: [usize; 6],
    ) -> Result<usize> {
        if matches!(op, READV | WRITEV) && self.socket_fd(fd).is_ok() {
            return self.socket_io(op, [fd, addr, count, 0, 0, 0]);
        }
        let index = self.file(fd)?;
        let file = self.files.table[index];
        let writing = matches!(op, WRITEV | PWRITE64);
        if file.flags & O_PATH != 0 || file.flags & 3 == if writing { RDONLY } else { WRONLY } {
            return Err(EBADF);
        }
        if matches!(op, PREAD64 | PWRITE64) {
            if offset > isize::MAX as usize {
                return Err(EINVAL);
            }
            if !matches!(file.kind, Kind::Disk(_) | Kind::Device(_, _)) {
                return Err(ESPIPE);
            }
            self.files.table[index].pos = offset;
            let result = if writing {
                self.write(fd, addr, count)
            } else {
                self.read(fd, addr, count)
            };
            self.files.table[index].pos = file.pos;
            return result;
        }
        if count > 1024 {
            return Err(EINVAL);
        }
        let task = self.current;
        let mut vectors = [[0; 16]; 1024];
        self.tasks[task]
            .space
            .read(addr, vectors[..count].as_flattened_mut())?;
        let vectors = &vectors[..count];
        let mut bytes = 0usize;
        for raw in vectors {
            let len = usize::from_le_bytes(raw.as_chunks::<8>().0[1]);
            bytes = bytes
                .checked_add(len)
                .filter(|n| *n <= isize::MAX as usize)
                .ok_or(EINVAL)?;
        }
        let mut total = 0;
        for raw in vectors {
            let fields = raw.as_chunks::<8>().0;
            let ptr = usize::from_le_bytes(fields[0]);
            let len = usize::from_le_bytes(fields[1]);
            if len == 0 {
                continue;
            }
            let result = if writing {
                self.write(fd, ptr, len)
            } else {
                self.read(fd, ptr, len)
            };
            if total != 0 && self.tasks[task].state == State::Io {
                self.tasks[task].state = State::Ready;
                self.tasks[task].tty_wait = None;
                break;
            }
            match result {
                Ok(n) => {
                    total += n;
                    if n < len {
                        break;
                    }
                }
                Err(_) if total != 0 => break,
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    }
}
