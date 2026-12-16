use crate::{
    arch,
    process::{Kernel, State},
};
use shared::{
    abi::*,
    fs::{DIR, FILE, MAX_FILE, Remove},
};

const FILES: usize = 64;
const PIPES: usize = 8;
const CHUNK: usize = 4096;
#[derive(Clone, Copy, Default, PartialEq)]
enum Kind {
    #[default]
    Console,
    Disk(u16),
    Reader(usize),
    Writer(usize),
}
#[derive(Clone, Copy, Default)]
struct File {
    kind: Kind,
    flags: usize,
    refs: usize,
    pos: usize,
}
#[derive(Clone, Copy)]
struct Pipe {
    buf: [u8; CHUNK],
    start: usize,
    len: usize,
    reader: bool,
    writer: bool,
}
impl Pipe {
    const EMPTY: Self = Self {
        buf: [0; CHUNK],
        start: 0,
        len: 0,
        reader: false,
        writer: false,
    };
}
pub struct Files {
    table: [File; FILES],
    pipes: [Pipe; PIPES],
}
impl Files {
    pub fn new() -> Self {
        let mut files = Self {
            table: [File::default(); FILES],
            pipes: [Pipe::EMPTY; PIPES],
        };
        files.table[0].refs = 1;
        files.table[1].refs = 2;
        files.table[1].flags = WRONLY;
        files
    }
    pub fn retain(&mut self, idx: usize) {
        self.table[idx].refs += 1;
    }
    fn available(&self) -> Result<usize> {
        self.table.iter().position(|f| f.refs == 0).ok_or(EMFILE)
    }
    fn open(&self, n: u16) -> bool {
        self.table
            .iter()
            .any(|f| f.refs > 0 && f.kind == Kind::Disk(n))
    }
}

impl Kernel<'_> {
    fn free_fd(&self) -> Result<usize> {
        self.tasks[self.current]
            .fds
            .iter()
            .position(Option::is_none)
            .ok_or(EMFILE)
    }
    fn file(&self, fd: usize) -> Result<usize> {
        self.tasks[self.current]
            .fds
            .get(fd)
            .copied()
            .flatten()
            .ok_or(EBADF)
    }
    pub fn open(&mut self, path: &str, flags: usize) -> Result<usize> {
        let fd = self.free_fd()?;
        let idx = self.files.available()?;
        let t = &mut self.tasks[self.current];
        if flags & 3 == 3 {
            return Err(EINVAL);
        }
        let n = match self.fs.lookup(t.cwd, path) {
            Err(ENOENT) if flags & CREAT != 0 => self.fs.create(t.cwd, path, FILE | 0o644)?,
            other => other?,
        };
        if flags & 3 != RDONLY {
            if self.fs.is_dir(n)? {
                return Err(EISDIR);
            }
            if flags & TRUNC != 0 {
                self.fs.truncate(n)?;
            }
        }
        self.files.table[idx] = File {
            kind: Kind::Disk(n),
            flags,
            refs: 1,
            pos: 0,
        };
        t.fds[fd] = Some(idx);
        Ok(fd)
    }
    pub fn close(&mut self, i: usize, fd: usize) -> Result<usize> {
        let idx = self.tasks[i]
            .fds
            .get_mut(fd)
            .and_then(Option::take)
            .ok_or(EBADF)?;
        let file = &mut self.files.table[idx];
        file.refs -= 1;
        if file.refs == 0 {
            match file.kind {
                Kind::Disk(n) => {
                    if !self.files.open(n) {
                        self.fs.reclaim(n)?;
                    }
                }
                Kind::Reader(p) => self.files.pipes[p].reader = false,
                Kind::Writer(p) => self.files.pipes[p].writer = false,
                Kind::Console => {}
            }
        }
        Ok(0)
    }
    pub fn duplicate(&mut self, old: usize, target: Option<usize>) -> Result<usize> {
        let idx = self.file(old)?;
        let new = match target {
            Some(n) if n < FD_COUNT => n,
            Some(_) => return Err(EBADF),
            None => self.free_fd()?,
        };
        if old == new {
            return Ok(new);
        }
        if self.file(new).is_ok() {
            self.close(self.current, new)?;
        }
        self.files.retain(idx);
        self.tasks[self.current].fds[new] = Some(idx);
        Ok(new)
    }
    pub fn pipe(&mut self, addr: usize) -> Result<usize> {
        let p = self
            .files
            .pipes
            .iter()
            .position(|q| !q.reader && !q.writer)
            .ok_or(EMFILE)?;
        if self.tasks[self.current]
            .fds
            .iter()
            .filter(|fd| fd.is_none())
            .count()
            < 2
            || self.files.table.iter().filter(|f| f.refs == 0).count() < 2
        {
            return Err(EMFILE);
        }
        self.tasks[self.current]
            .space
            .check_write(&mut self.mem, addr, 8)?;
        let mut result = [0u8; 8];
        for (i, kind) in [Kind::Reader(p), Kind::Writer(p)].into_iter().enumerate() {
            let fd = self.free_fd()?;
            let idx = self.files.available()?;
            self.files.table[idx] = File {
                kind,
                flags: i,
                refs: 1,
                pos: 0,
            };
            self.tasks[self.current].fds[fd] = Some(idx);
            result[i * 4..i * 4 + 4].copy_from_slice(&(fd as u32).to_le_bytes());
        }
        self.files.pipes[p] = Pipe {
            reader: true,
            writer: true,
            ..Pipe::EMPTY
        };
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, &result)?;
        Ok(0)
    }
    pub fn read(&mut self, fd: usize, addr: usize, count: usize) -> Result<usize> {
        let idx = self.file(fd)?;
        let f = &mut self.files.table[idx];
        if f.flags & 3 == WRONLY {
            return Err(EBADF);
        }
        if count == 0 {
            return Ok(0);
        }
        let task = &mut self.tasks[self.current];
        let mut buf = [0u8; CHUNK];
        let len = count.min(CHUNK);
        task.space.check_write(&mut self.mem, addr, len)?;
        let n = match f.kind {
            Kind::Console => match self.tty.pop() {
                Some(4) if task.pid != 1 => 0,
                Some(byte) => {
                    buf[0] = if byte == b'\r' { b'\n' } else { byte };
                    1
                }
                None => {
                    task.state = State::Io;
                    return Ok(0);
                }
            },
            Kind::Disk(n) => {
                let size = self.fs.read(n, f.pos, &mut buf[..len])?;
                f.pos += size;
                size
            }
            Kind::Reader(p) => {
                let q = &mut self.files.pipes[p];
                if q.len == 0 && q.writer {
                    task.state = State::Io;
                    return Ok(0);
                }
                let bytes = len.min(q.len);
                for dest in &mut buf[..bytes] {
                    *dest = q.buf[q.start];
                    q.start = (q.start + 1) % CHUNK;
                }
                q.len -= bytes;
                bytes
            }
            _ => return Err(EBADF),
        };
        task.space.write(&mut self.mem, addr, &buf[..n])?;
        Ok(n)
    }
    pub fn write(&mut self, fd: usize, addr: usize, count: usize) -> Result<usize> {
        let idx = self.file(fd)?;
        let f = &mut self.files.table[idx];
        if f.flags & 3 == RDONLY {
            return Err(EBADF);
        }
        if count == 0 {
            return Ok(0);
        }
        let task = &mut self.tasks[self.current];
        let mut data = [0u8; CHUNK];
        let buf = &mut data[..count.min(CHUNK)];
        task.space.read(addr, buf)?;
        match f.kind {
            Kind::Console => {
                arch::serial_write(buf);
                Ok(buf.len())
            }
            Kind::Disk(n) => {
                if f.flags & APPEND != 0 {
                    f.pos = self.fs.len(n)?;
                }
                let size = self.fs.write(n, f.pos, buf)?;
                f.pos += size;
                Ok(size)
            }
            Kind::Writer(p) => {
                let q = &mut self.files.pipes[p];
                if !q.reader {
                    return Err(EPIPE);
                }
                if q.len == CHUNK {
                    task.state = State::Io;
                    return Ok(0);
                }
                let bytes = (CHUNK - q.len).min(buf.len());
                for &b in &buf[..bytes] {
                    q.buf[(q.start + q.len) % CHUNK] = b;
                    q.len += 1;
                }
                Ok(bytes)
            }
            _ => Err(EBADF),
        }
    }
    pub fn seek(&mut self, fd: usize, delta: usize, origin: usize) -> Result<usize> {
        let idx = self.file(fd)?;
        let file = &mut self.files.table[idx];
        let Kind::Disk(n) = file.kind else {
            return Err(EINVAL);
        };
        let base = match origin {
            0 => 0,
            1 => file.pos,
            2 => self.fs.len(n)?,
            _ => return Err(EINVAL),
        };
        let pos = base.checked_add_signed(delta as isize).ok_or(EINVAL)?;
        if pos > MAX_FILE {
            return Err(EINVAL);
        }
        file.pos = pos;
        Ok(pos)
    }
    pub fn path_op(&mut self, op: usize, path: &str) -> Result<usize> {
        let cwd = self.tasks[self.current].cwd;
        match op {
            MKDIR => {
                self.fs.create(cwd, path, DIR | 0o755)?;
            }
            CHDIR => {
                let n = self.fs.lookup(cwd, path)?;
                if !self.fs.is_dir(n)? {
                    return Err(ENOTDIR);
                }
                self.tasks[self.current].cwd = n;
            }
            RMDIR | UNLINK => {
                let n = self.fs.lookup(cwd, path)?;
                if op == RMDIR
                    && self
                        .tasks
                        .iter()
                        .any(|t| t.cwd == n && !matches!(t.state, State::Free | State::Zombie(_)))
                {
                    return Err(EBUSY);
                }
                self.fs.unlink(
                    cwd,
                    path,
                    if op == RMDIR {
                        Remove::Directory
                    } else {
                        Remove::File
                    },
                )?;
                if !self.files.open(n) {
                    self.fs.reclaim(n)?;
                }
            }
            _ => return Err(ENOSYS),
        }
        Ok(0)
    }
}
