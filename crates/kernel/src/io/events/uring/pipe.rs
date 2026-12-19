//! Pipe requests can complete after the original fd was closed, the
//! calling thread slept, or another process wrote to the pipe. Keep the
//! description and an immutable iovec snapshot, never a borrowed fd number.
use super::*;
use crate::io::vector::{MAX_IOV, RWF_NOSIGNAL, RWF_NOWAIT, fields, vector_size};
use crate::memory::Memory;

const FRAME_COUNT: usize = (MAX_IOV * 16).div_ceil(PAGE);

#[derive(Clone, Copy)]
enum Vectors {
    Single([u8; 16]),
    Many {
        frames: [usize; FRAME_COUNT],
        count: usize,
    },
}

#[derive(Clone, Copy)]
pub(super) struct PipeIo {
    pub target: usize,
    pub priority: u16,
    bytes: usize,
    vectors: Vectors,
    nosignal: bool,
}

impl Vectors {
    fn snapshot(mem: &mut Memory, vectors: &[[u8; 16]]) -> Result<Self> {
        if let [v] = vectors {
            return Ok(Self::Single(*v));
        }
        let count = vectors.len();
        let mut frames = [0; FRAME_COUNT];
        let pages = (count * 16).div_ceil(PAGE);
        mem.create_segment(&mut frames[..pages])?;
        for (chunk, &frame) in vectors.as_flattened().chunks(PAGE).zip(&frames) {
            // SAFETY: each destination is a fresh private frame. Its
            // source is a separate, bounded kernel iovec snapshot.
            unsafe {
                core::ptr::copy_nonoverlapping(chunk.as_ptr(), frame as *mut u8, chunk.len())
            };
        }
        Ok(Self::Many { frames, count })
    }
}

impl PipeIo {
    pub fn release(self, mem: &mut Memory) {
        if let Vectors::Many { frames, count } = self.vectors {
            mem.release_segment(&frames[..(count * 16).div_ceil(PAGE)]);
        }
    }

    pub fn retry(self, kernel: &mut Kernel<'_>, owner: usize) -> Result<usize> {
        let index = self.target;
        let pending = match kernel.files.table[index].kind {
            Kind::Reader(i) => {
                let pipe = &kernel.files.pipes[i];
                pipe.len == 0 && pipe.writer
            }
            Kind::Writer(i) => {
                let pipe = &kernel.files.pipes[i];
                let room = CHUNK - pipe.len;
                pipe.reader && (room == 0 || self.bytes <= CHUNK && self.bytes > room)
            }
            _ => return Err(EBADF),
        };
        if pending {
            return Err(EAGAIN);
        }
        match self.vectors {
            Vectors::Single(v) => self.attempt(kernel, owner, &[v]),
            Vectors::Many { frames, count } => self.resume_vectors(kernel, owner, &frames, count),
        }
    }

    #[inline(never)]
    fn resume_vectors(
        self,
        kernel: &mut Kernel<'_>,
        owner: usize,
        frames: &[usize],
        count: usize,
    ) -> Result<usize> {
        let mut storage = [[0; 16]; MAX_IOV];
        let vectors = &mut storage[..count];
        for (chunk, &frame) in vectors.as_flattened_mut().chunks_mut(PAGE).zip(frames) {
            // SAFETY: snapshot initialized exactly this range. Frames
            // remain pinned until completion or cancellation.
            unsafe {
                core::ptr::copy_nonoverlapping(frame as *const u8, chunk.as_mut_ptr(), chunk.len())
            };
        }
        self.attempt(kernel, owner, vectors)
    }

    fn attempt(self, kernel: &mut Kernel<'_>, owner: usize, vectors: &[[u8; 16]]) -> Result<usize> {
        loop {
            kernel.tasks[owner].space.missing.set(None);
            let result =
                kernel.uring_pipe_io(owner, self.target, vectors, self.bytes, self.nosignal);
            if result == Err(EFAULT)
                && let Some(va) = kernel.tasks[owner].space.missing.take()
                && kernel.page_in_for(owner, va).is_ok()
            {
                continue;
            }
            return result;
        }
    }
}

impl Kernel<'_> {
    pub(super) fn submit_pipe(
        &mut self,
        slot: usize,
        target: usize,
        [word, _, addr, length, data, ..]: [usize; 8],
        priority: u16,
    ) -> Result<Option<Await>> {
        let op = word & 255;
        let (writing, vectored) = submit::pipe_mode(op);
        let flags = length >> 32;
        if flags & !(RWF_NOWAIT | RWF_NOSIGNAL) != 0 {
            return Err(EOPNOTSUPP);
        }
        if writing != matches!(self.files.table[target].kind, Kind::Writer(_)) {
            return Err(EBADF);
        }
        let len = length as u32 as usize;
        let mut storage = [[0; 16]; MAX_IOV];
        let vectors = if vectored {
            let vectors = storage.get_mut(..len).ok_or(EINVAL)?;
            self.tasks[self.current]
                .space
                .read(addr, vectors.as_flattened_mut())?;
            vectors
        } else {
            storage[0][..8].copy_from_slice(&addr.to_le_bytes());
            storage[0][8..].copy_from_slice(&len.to_le_bytes());
            &mut storage[..1]
        };
        let bytes = vector_size(vectors)?;
        let nosignal = flags & RWF_NOSIGNAL != 0;
        let result = self.uring_pipe_io(self.current, target, vectors, bytes, nosignal);
        // Linux pipes advertise FMODE_NOWAIT, so O_NONBLOCK alone still
        // permits asynchronous retry. Only RWF_NOWAIT opts out.
        if result == Err(EAGAIN) && flags & RWF_NOWAIT == 0 {
            let vectors = Vectors::snapshot(&mut self.mem, vectors)?;
            return Ok(Some(Await::Pipe(PipeIo {
                target,
                priority,
                bytes,
                vectors,
                nosignal,
            })));
        }
        if result == Err(EFAULT) {
            return Err(EFAULT);
        }
        self.complete_uring(slot, data, result.map_or_else(|e| e, |n| n as isize));
        Ok(None)
    }

    fn uring_pipe_io(
        &mut self,
        owner: usize,
        index: usize,
        vectors: &[[u8; 16]],
        bytes: usize,
        nosignal: bool,
    ) -> Result<usize> {
        if bytes == 0 {
            return Ok(0);
        }
        let pipe = match self.files.table[index].kind {
            Kind::Writer(pipe) => {
                return self.pipe_writev(owner, pipe, vectors, bytes, true, nosignal);
            }
            Kind::Reader(pipe) => &mut self.files.pipes[pipe],
            _ => return Err(EBADF),
        };
        if pipe.len == 0 {
            return if pipe.writer { Err(EAGAIN) } else { Ok(0) };
        }
        let mut buffer = [0; CHUNK];
        let limit = pipe.preview(&mut buffer[..bytes.min(CHUNK)]);
        let mut n = 0;
        for v in vectors {
            let (addr, len) = fields(v);
            let end = n + len.min(limit - n);
            if let Err(e) = self.tasks[owner]
                .space
                .write(&mut self.mem, addr, &buffer[n..end])
            {
                if n == 0 {
                    return Err(e);
                }
                break;
            }
            n = end;
            if n == limit {
                break;
            }
        }
        pipe.consume(n);
        Ok(n)
    }
}
