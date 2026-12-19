use crate::{
    arch,
    process::{Kernel, State},
    procfs,
    vfs::MEDIA,
};
use shared::{
    abi::*,
    fs::{BLK, BLOCK, CHAR, DIR, FILE, MAX_FILE, Meta, NAME},
};

const FILES: usize = 64;
const PIPES: usize = 8;
const CHUNK: usize = 4096;
#[derive(Clone, Copy, Default, PartialEq)]
enum Kind {
    #[default]
    Console,
    Terminal(u16, usize),
    Disk(u16),
    Device(u16, u16),
    Reader(usize),
    Writer(usize),
    Socket(crate::net::Socket),
}
#[derive(Clone, Copy, Default)]
struct File {
    kind: Kind,
    flags: usize,
    refs: usize,
    pos: usize,
    proc_pid: usize,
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
    pub fn volume_busy(&self, v: usize) -> bool {
        self.table.iter().any(|f| {
            f.refs > 0 && matches!(f.kind,Kind::Disk(n)|Kind::Terminal(n,_)|Kind::Device(n,_) if (n>>13) as usize==v)
        })
    }
    pub fn open(&self, n: u16) -> bool {
        self.table.iter().any(|f| {
            f.refs > 0
                && matches!(f.kind,Kind::Disk(x)|Kind::Terminal(x,_)|Kind::Device(x,_) if x==n)
        })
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
    pub fn open(&mut self, path: &str, flags: usize, mode: usize) -> Result<usize> {
        let fd = self.free_fd()?;
        let idx = self.files.available()?;
        let i = self.current;
        if flags & 3 == 3 {
            return Err(EINVAL);
        }
        let (n, new) = match self.resolve(path) {
            Err(ENOENT) if flags & CREAT != 0 => (
                self.create_node(path, FILE | (mode as u16 & 0o777), 0)?,
                true,
            ),
            Ok(_) if flags & (CREAT | EXCL) == CREAT | EXCL => return Err(EEXIST),
            other => (other?, false),
        };
        let m = self.fs.meta(n)?;
        let kind = m.mode & 0xf000;
        if !new {
            self.tasks[i].id.permit(m, [4, 2, 6, 0][flags & 3])?;
        }
        if flags & 3 != RDONLY {
            if kind == DIR {
                return Err(EISDIR);
            }
            if kind == FILE {
                self.fs.writable(n)?;
                if flags & TRUNC != 0 {
                    self.fs.truncate(n)?;
                    self.mem.refresh(&self.fs, n)?;
                    let mut m = m;
                    m.time = self.now() as u32;
                    m.changed = m.time;
                    self.fs.update(n, m)?;
                }
            }
        }
        if kind == BLK && m.device == MEDIA {
            self.fs.media()?;
            if flags & 3 != RDONLY || flags & TRUNC != 0 {
                return Err(EROFS);
            }
        }
        if kind == CHAR && m.device == 0x500 && !self.tasks[i].has_tty {
            return Err(EPERM);
        }
        let kind = if kind == CHAR && matches!(m.device >> 8, 4 | 5) {
            let task = &mut self.tasks[i];
            let channel = match m.device {
                0x500 => task.channel,
                0x400 => self.active,
                0x401..=0x408 => usize::from(m.device - 0x401),
                0x440..=0x441 => usize::from(m.device - 0x440) + 8,
                0x480..=0x483 => usize::from(m.device - 0x480) + 10,
                0x4c0..=0x4c3 => usize::from(m.device - 0x4c0) + 14,
                _ => return Err(ENODEV),
            };
            if task.leader && !task.has_tty && flags & 0o400 == 0 {
                task.has_tty = true;
                task.channel = channel;
                self.terminals[channel].set_group(task.group);
            }
            Kind::Terminal(n, channel)
        } else if matches!(kind, CHAR | BLK) {
            Kind::Device(n, m.device)
        } else {
            Kind::Disk(n)
        };
        self.files.table[idx] = File {
            kind,
            flags,
            proc_pid: self.proc_id(n)?,
            refs: 1,
            pos: 0,
        };
        self.tasks[i].fds[fd] = Some(idx);
        Ok(fd)
    }
    pub fn close(&mut self, i: usize, fd: usize) -> Result<usize> {
        let idx = self.tasks[i]
            .fds
            .get_mut(fd)
            .and_then(Option::take)
            .ok_or(EBADF)?;
        self.tasks[i].cloexec &= !(1 << fd);
        let file = &mut self.files.table[idx];
        file.refs -= 1;
        if file.refs == 0 {
            match file.kind {
                Kind::Disk(n) | Kind::Terminal(n, _) | Kind::Device(n, _) => {
                    if self.unused(n) {
                        self.fs.reclaim(n)?;
                    }
                }
                Kind::Reader(p) => self.files.pipes[p].reader = false,
                Kind::Writer(p) => self.files.pipes[p].writer = false,
                Kind::Socket(s) => self.net.close(s)?,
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
                proc_pid: 0,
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
        let stamp = self.now() as u32;
        let idx = self.file(fd)?;
        if matches!(self.files.table[idx].kind, Kind::Socket(_)) {
            return self.socket_io(shared::socket::RECV, [fd, addr, count, 0, 0, 0]);
        }
        let saved = self.files.table[idx];
        if let Kind::Disk(node) = saved.kind
            && procfs::virtual_node(node)
        {
            let mut out = [0; 4096];
            let n = self.proc_read(node, saved.proc_pid, saved.pos, &mut out[..count.min(4096)])?;
            self.tasks[self.current]
                .space
                .write(&mut self.mem, addr, &out[..n])?;
            self.files.table[idx].pos += n;
            return Ok(n);
        }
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
            Kind::Console | Kind::Terminal(_, _) => {
                let channel = f.kind.channel();
                let tty = &mut self.terminals[channel];
                if task.has_tty && task.channel == channel && task.group != tty.pgrp {
                    return task.background(21, READ);
                }
                let Some(bytes) =
                    tty.read(&mut buf[..len], self.ticks, &mut task.tty_wait, f.flags)
                else {
                    if f.flags & NONBLOCK != 0 {
                        return Err(EAGAIN);
                    }
                    task.state = State::Io;
                    return Ok(0);
                };
                bytes
            }
            Kind::Device(n, d) => {
                let size = match self.fs.meta(n)?.mode & 0xf000 {
                    BLK if d == MEDIA => self.fs.media()?.read_at(f.pos, &mut buf[..len])?,
                    BLK => self.fs.block(d)?.raw_read(f.pos, &mut buf[..len])?,
                    CHAR if d == 0x103 => 0,
                    CHAR if d == 0x104 => {
                        task.id.root()?;
                        let k = len.min(65536usize.saturating_sub(f.pos));
                        for (j, b) in buf[..k].iter_mut().enumerate() {
                            *b = arch::in8((f.pos + j) as u16);
                        }
                        k
                    }
                    _ => return Err(EIO),
                };
                f.pos += size;
                size
            }
            Kind::Disk(n) => {
                self.mem.flush_pages(&mut self.fs, Some(n), stamp)?;
                let size = self.fs.read(n, f.pos, &mut buf[..len])?;
                if self.fs.writable(n).is_ok() {
                    let mut meta = self.fs.meta(n)?;
                    meta.accessed = stamp;
                    self.fs.update(n, meta)?;
                }
                f.pos += size;
                size
            }
            Kind::Reader(p) => {
                let q = &mut self.files.pipes[p];
                if q.len == 0 && q.writer {
                    if f.flags & NONBLOCK != 0 {
                        return Err(EAGAIN);
                    }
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
        let stamp = self.now() as u32;
        let idx = self.file(fd)?;
        if matches!(self.files.table[idx].kind, Kind::Socket(_)) {
            return self.socket_io(shared::socket::SEND, [fd, addr, count, 0, 0, 0]);
        }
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
            Kind::Device(n, d) => {
                let size = match self.fs.meta(n)?.mode & 0xf000 {
                    BLK if d == MEDIA => return Err(EROFS),
                    BLK => self.fs.block(d)?.raw_write(f.pos, buf)?,
                    CHAR if d == 0x103 => buf.len(),
                    CHAR if d == 0x104 => {
                        task.id.root()?;
                        let k = buf.len().min(65536usize.saturating_sub(f.pos));
                        for (j, &b) in buf[..k].iter().enumerate() {
                            arch::out8((f.pos + j) as u16, b);
                        }
                        k
                    }
                    _ => return Err(EIO),
                };
                f.pos += size;
                Ok(size)
            }
            Kind::Console | Kind::Terminal(_, _) => {
                let channel = f.kind.channel();
                let tty = &mut self.terminals[channel];
                if task.has_tty && task.channel == channel && task.group != tty.pgrp && tty.tostop()
                {
                    return task.background(22, WRITE);
                }
                if channel >= 10 {
                    let peer = if channel < 14 {
                        channel + 4
                    } else {
                        channel - 4
                    };
                    let n = self.terminals[peer].feed(buf);
                    if n > 0 {
                        return Ok(n);
                    }
                    if f.flags & NONBLOCK != 0 {
                        return Err(EAGAIN);
                    }
                    task.state = State::Io;
                    return Ok(0);
                }
                if tty.stopped() {
                    if f.flags & NONBLOCK != 0 {
                        return Err(EAGAIN);
                    }
                    task.state = State::Io;
                    return Ok(0);
                }
                tty.output(buf);
                Ok(buf.len())
            }
            Kind::Disk(n) => {
                if f.flags & APPEND != 0 {
                    f.pos = self.fs.len(n)?;
                }
                self.mem.flush_pages(&mut self.fs, Some(n), stamp)?;
                let size = self.fs.write(n, f.pos, buf)?;
                self.mem.refresh(&self.fs, n)?;
                let mut m = self.fs.meta(n)?;
                let now = stamp;
                m.changed = now;
                m.time = now;
                self.fs.update(n, m)?;
                f.pos += size;
                Ok(size)
            }
            Kind::Writer(p) => {
                let q = &mut self.files.pipes[p];
                if !q.reader {
                    task.post(13);
                    return Err(EPIPE);
                }
                if q.len == CHUNK {
                    if f.flags & NONBLOCK != 0 {
                        return Err(EAGAIN);
                    }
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
        let (Kind::Disk(n) | Kind::Device(n, _)) = file.kind else {
            return Err(EINVAL);
        };
        let media =
            matches!(file.kind, Kind::Device(_, MEDIA)) && self.fs.meta(n)?.mode & 0xf000 == BLK;
        let max = if media {
            self.fs.media()?.capacity()
        } else {
            MAX_FILE
        };
        let base = match origin {
            0 => 0,
            1 => file.pos,
            2 if media => max,
            2 => self.fs.len(n)?,
            _ => return Err(EINVAL),
        };
        let pos = base
            .checked_add_signed(if media {
                delta as isize
            } else {
                delta as i32 as isize
            })
            .ok_or(EINVAL)?;
        if pos > max {
            return Err(EINVAL);
        }
        file.pos = pos;
        Ok(pos)
    }

    pub fn fcntl(&mut self, fd: usize, op: usize, arg: usize) -> Result<usize> {
        let idx = self.file(fd)?;
        let t = &mut self.tasks[self.current];
        match op {
            0 => {
                if arg >= FD_COUNT {
                    return Err(EINVAL);
                }
                let slot = (arg..FD_COUNT)
                    .find(|&k| t.fds[k].is_none())
                    .ok_or(EMFILE)?;
                self.duplicate(fd, Some(slot))
            }
            1 => Ok(((t.cloexec >> fd) & 1) as usize),
            2 => {
                t.cloexec = (t.cloexec & !(1 << fd)) | (((arg & 1) as u32) << fd);
                Ok(0)
            }
            3 => Ok(self.files.table[idx].flags),
            4 => {
                let flags = &mut self.files.table[idx].flags;
                let mask = APPEND | NONBLOCK;
                *flags = (*flags & !mask) | (arg & mask);
                Ok(0)
            }
            _ => Err(EPERM),
        }
    }
    pub fn ioctl(&mut self, fd: usize, req: usize, ptr: usize) -> Result<usize> {
        let idx = self.file(fd)?;
        if let Kind::Socket(s) = self.files.table[idx].kind {
            return self.socket_ioctl(s, req, ptr);
        }
        if !matches!(
            self.files.table[idx].kind,
            Kind::Console | Kind::Terminal(_, _)
        ) {
            return Err(ENOTTY);
        }
        let tty = &mut self.terminals[self.files.table[idx].kind.channel()];
        tty.control(&mut self.tasks[self.current].space, &mut self.mem, req, ptr)
    }
    pub fn stat(&mut self, n: Option<u16>, fd: usize, addr: usize, op: usize) -> Result<usize> {
        let (n, m, len) = match n.map(Kind::Disk) {
            Some(k) => k,
            None => self.files.table[self.file(fd)?].kind,
        }
        .info(&self.fs)?;
        let task = &mut self.tasks[self.current];
        let mut data = [0u8; 32];
        let node = n & 0x1fff;
        let len = len as u32;
        if matches!(op, STAT | LSTAT | FSTAT) {
            let mut info = [0u8; 64];
            let blocks = if n == 0 || procfs::virtual_node(n) {
                0
            } else {
                let (disk, index) = self.fs.split(n);
                disk.allocated(index)? * (BLOCK / 512)
            };
            info[..2].copy_from_slice(&self.fs.dev(n).to_le_bytes());
            info[4..6].copy_from_slice(&node.to_le_bytes());
            info[8..10].copy_from_slice(&m.mode.to_le_bytes());
            info[10..12].copy_from_slice(&m.links.to_le_bytes());
            info[12..14].copy_from_slice(&m.uid.to_le_bytes());
            info[14] = m.gid;
            info[16..18].copy_from_slice(&m.device.to_le_bytes());
            for (offset, field) in [
                (20, len),
                (24, BLOCK as u32),
                (28, blocks as u32),
                (32, m.accessed),
                (40, m.time),
                (48, m.changed),
            ] {
                info[offset..offset + 4].copy_from_slice(&field.to_le_bytes());
            }
            task.space.write(&mut self.mem, addr, &info)?;
        } else if op == OLDSTAT {
            data[..2].copy_from_slice(&node.to_le_bytes());
            data[2..4].copy_from_slice(&m.mode.to_le_bytes());
            data[4..8].copy_from_slice(&len.to_le_bytes());
            task.space.write(&mut self.mem, addr, &data[..8])?;
        } else {
            data[..2].copy_from_slice(&self.fs.dev(n).to_le_bytes());
            data[2..4].copy_from_slice(&node.to_le_bytes());
            data[4..6].copy_from_slice(&m.mode.to_le_bytes());
            data[6..8].copy_from_slice(&m.links.to_le_bytes());
            data[8..10].copy_from_slice(&m.uid.to_le_bytes());
            data[10] = m.gid;
            data[12..14].copy_from_slice(&m.device.to_le_bytes());
            data[16..20].copy_from_slice(&len.to_le_bytes());
            data[20..24].copy_from_slice(&m.accessed.to_le_bytes());
            data[24..28].copy_from_slice(&m.time.to_le_bytes());
            data[28..32].copy_from_slice(&m.changed.to_le_bytes());
            task.space.write(&mut self.mem, addr, &data)?;
        }
        Ok(0)
    }
    pub fn readdir(&mut self, fd: usize, addr: usize) -> Result<usize> {
        let idx = self.file(fd)?;
        let f = self.files.table[idx];
        let Kind::Disk(n) = f.kind else {
            return Err(ENOTDIR);
        };
        if !self.fs.is_dir(n)? {
            return Err(ENOTDIR);
        }
        let mut entry = [0; procfs::ENTRY];
        let (next, ino, name) = if procfs::virtual_node(n) {
            if !f.pos.is_multiple_of(procfs::ENTRY) {
                return Err(EINVAL);
            }
            match self.proc_read(n, f.proc_pid, f.pos, &mut entry)? {
                0 => return Ok(0),
                procfs::ENTRY => {}
                _ => return Err(EIO),
            }
            let name = core::str::from_utf8(&entry[2..])
                .map_err(|_| EIO)?
                .trim_end_matches(char::from(0));
            (
                f.pos + procfs::ENTRY,
                u16::from_le_bytes([entry[0], entry[1]]),
                name,
            )
        } else {
            let (volume, index) = self.fs.split(n);
            let Some(record) = volume.next_entry(index, f.pos)? else {
                return Ok(0);
            };
            record
        };
        let len = name.len();
        let mut result = [0; 11 + NAME];
        result[..2].copy_from_slice(&ino.to_le_bytes());
        result[4..8].copy_from_slice(&(next as u32).to_le_bytes());
        result[8..10].copy_from_slice(&(len as u16).to_le_bytes());
        result[10..10 + len].copy_from_slice(name.as_bytes());
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, &result[..11 + len])?;
        self.files.table[idx].pos = next;
        Ok(len)
    }
    pub fn statfs(&mut self, n: u16, addr: usize) -> Result<usize> {
        let virtual_node = procfs::virtual_node(n);
        let [blocks, free, nodes, unused] = if virtual_node {
            [0; 4]
        } else {
            self.fs.split(n).0.counts()
        };
        let mut data = [0u8; 64];
        let fields = [
            if virtual_node {
                0x9fa0
            } else {
                usize::from(shared::fs::MAGIC)
            },
            BLOCK,
            blocks,
            free,
            free,
            nodes,
            unused,
            self.fs.dev(n) as usize,
            0,
            if virtual_node {
                procfs::ENTRY - 2
            } else {
                NAME
            },
        ];
        for (dest, val) in data.as_chunks_mut::<4>().0.iter_mut().zip(fields) {
            dest.copy_from_slice(&(val as u32).to_le_bytes());
        }
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, &data)?;
        Ok(0)
    }
    pub fn change_size(&mut self, n: u16, len: usize) -> Result<usize> {
        let mut meta = self.fs.meta(n)?;
        match meta.mode & 0xf000 {
            FILE => {}
            DIR => return Err(EISDIR),
            _ => return Err(EINVAL),
        }
        if len > self.tasks[self.current].limits[1][0] as usize {
            return Err(EFBIG);
        }
        self.flush_maps()?;
        self.fs.resize(n, len)?;
        self.mem.refresh(&self.fs, n)?;
        meta.time = self.now() as u32;
        meta.changed = meta.time;
        self.fs.update(n, meta)?;
        Ok(0)
    }
    pub fn disk_fd(&self, fd: usize) -> Result<(u16, usize)> {
        let f = self.files.table[self.file(fd)?];
        match f.kind {
            Kind::Disk(n) | Kind::Device(n, _) | Kind::Terminal(n, _) => Ok((n, f.flags)),
            _ => Err(EINVAL),
        }
    }
    pub fn file_op(&mut self, op: usize, fd: usize, b: usize, c: usize) -> Result<usize> {
        let (n, flags) = self.disk_fd(fd)?;
        let i = self.current;
        let id = self.tasks[i].id;
        match op {
            FSTATFS => return self.statfs(n, b),
            FCHDIR => {
                if !self.fs.is_dir(n)? {
                    return Err(ENOTDIR);
                }
                id.permit(self.fs.meta(n)?, 1)?;
                self.tasks[i].cwd = n;
            }
            FTRUNCATE => {
                if flags & 3 == RDONLY {
                    return Err(EINVAL);
                }
                return self.change_size(n, b);
            }
            FCHMOD | FCHOWN => return self.attributes(op, n, b, c),
            FSYNC => {
                self.flush_maps()?;
                self.fs.sync()?;
            }
            _ => return Err(EINVAL),
        }
        Ok(0)
    }
    fn attributes(&mut self, op: usize, n: u16, b: usize, c: usize) -> Result<usize> {
        let i = self.current;
        let id = self.tasks[i].id;
        let mut m = self.fs.meta(n)?;
        let mut atime = None;
        match op {
            ACCESS => {
                let mut real = id;
                real.euid = id.uid;
                real.egid = id.gid;
                real.permit(m, b as u16 & 7)?;
                return Ok(0);
            }
            CHMOD | FCHMOD => {
                id.owner(m)?;
                m.mode = (m.mode & 0xf000) | (b as u16 & 0o7777);
            }
            CHOWN | FCHOWN => {
                id.root()?;
                if b as i32 != -1 {
                    m.uid = u16::try_from(b).map_err(|_| EINVAL)?;
                }
                if c as i32 != -1 {
                    m.gid = u8::try_from(c).map_err(|_| EINVAL)?;
                }
            }
            _ => {
                if b == 0 {
                    id.owner(m).or_else(|_| id.permit(m, 2))?;
                    m.time = self.now() as u32;
                    atime = Some(m.time);
                } else {
                    id.owner(m)?;
                    let mut data = [0; 8];
                    self.tasks[i].space.read(b, &mut data)?;
                    atime = Some(u32::from_le_bytes(
                        data[..4].try_into().map_err(|_| EINVAL)?,
                    ));
                    m.time = u32::from_le_bytes(data[4..].try_into().map_err(|_| EINVAL)?);
                }
            }
        }
        m.changed = self.now() as u32;
        if let Some(a) = atime {
            m.accessed = a;
        }
        self.fs.update(n, m)?;
        Ok(0)
    }
    pub fn path_op(&mut self, op: usize, path: &str, b: usize, c: usize) -> Result<usize> {
        let i = self.current;
        let id = self.tasks[i].id;
        match op {
            MKDIR => {
                self.create_node(path, DIR | b as u16 & 0o777, 0)?;
            }
            MKNOD => {
                id.root()?;
                if !matches!(b as u16 & 0xf000, CHAR | BLK | FILE) {
                    return Err(EINVAL);
                }
                self.create_node(path, b as u16, c as u16)?;
            }
            CHDIR | CHROOT => {
                let n = self.resolve(path)?;
                if !self.fs.is_dir(n)? {
                    return Err(ENOTDIR);
                }
                id.permit(self.fs.meta(n)?, 1)?;
                if op == CHROOT {
                    id.root()?;
                    self.tasks[i].root = n;
                }
                self.tasks[i].cwd = n;
            }
            RMDIR | UNLINK => self.remove(path, op)?,
            STATFS => return self.statfs(self.resolve(path)?, b),
            TRUNCATE => {
                let n = self.resolve(path)?;
                id.permit(self.fs.meta(n)?, 2)?;
                return self.change_size(n, b);
            }
            ACCESS | CHMOD | CHOWN | UTIME => {
                let n = self.resolve(path)?;
                return self.attributes(op, n, b, c);
            }
            _ => return Err(ENOSYS),
        }
        Ok(0)
    }
}
impl Kind {
    fn channel(self) -> usize {
        if let Self::Terminal(_, ch) = self {
            ch
        } else {
            0
        }
    }
    fn info(self, fs: &crate::vfs::Vfs<'_>) -> Result<(u16, Meta, usize)> {
        match self {
            Self::Socket(_) => Ok((
                0,
                Meta {
                    mode: 0o140666,
                    links: 1,
                    ..Meta::default()
                },
                0,
            )),
            Self::Console => Ok((
                0,
                Meta {
                    mode: CHAR | 0o600,
                    device: 0x400,
                    links: 1,
                    ..Meta::default()
                },
                0,
            )),
            Self::Disk(n) | Self::Terminal(n, _) | Self::Device(n, _) => {
                Ok((n, fs.meta(n)?, fs.len(n)?))
            }
            _ => Ok((
                0,
                Meta {
                    mode: 0o010600,
                    links: 1,
                    ..Meta::default()
                },
                0,
            )),
        }
    }
}

impl Kernel<'_> {
    // The original select takes a single pointer to five machine words.
    // fd_set and timeval retain 32-bit fields.
    pub fn select(&mut self, ptr: usize) -> Result<usize> {
        let t = &mut self.tasks[self.current];
        let width = 8;
        let mut args = [0usize; 5];
        let mut raw = [0u8; 40];
        t.space.read(ptr, &mut raw[..5 * width])?;
        for (word, b) in args.iter_mut().zip(raw.chunks(width)) {
            let mut v = [0u8; 8];
            v[..width].copy_from_slice(b);
            *word = usize::from_le_bytes(v);
        }
        let [nfds, read, write, except, tv] = args;
        if nfds > FD_COUNT {
            return Err(EINVAL);
        }
        let mut sets = [0u32; 3];
        let mut output = [0u32; 3];
        for (slot, p) in sets.iter_mut().zip([read, write, except]) {
            if p != 0 {
                let mut value = [0; 4];
                t.space.read(p, &mut value)?;
                t.space.check_write(&mut self.mem, p, 4)?;
                *slot = u32::from_le_bytes(value) & ((1 << nfds) - 1);
            }
        }
        let mut end = usize::MAX;
        if tv != 0 {
            let mut data = [0u8; 8];
            t.space.read(tv, &mut data)?;
            t.space.check_write(&mut self.mem, tv, 8)?;
            let v = u64::from_le_bytes(data);
            if v >> 32 >= 1_000_000 || (v as i32) < 0 {
                return Err(EINVAL);
            }
            end = self.ticks + (v as u32 as usize) * HZ + ((v >> 32) as usize) / (1_000_000 / HZ);
        }
        let end = t.select_until.take().unwrap_or(end);
        let mut count = 0;
        for fd in 0..nfds {
            let bit = 1 << fd;
            if (sets[0] | sets[1] | sets[2]) & bit == 0 {
                continue;
            }
            let kind = self.files.table[t.fds[fd].ok_or(EBADF)?].kind;
            let ready = match kind {
                Kind::Socket(s) => self.net.ready(s)?,
                Kind::Disk(_) => [true, true, false],
                Kind::Reader(p) | Kind::Writer(p) => {
                    let q = &self.files.pipes[p];
                    [q.len != 0, q.len < CHUNK, !q.reader || !q.writer]
                }
                Kind::Console | Kind::Terminal(_, _) => {
                    let tty = &self.terminals[kind.channel()];
                    let ch = kind.channel();
                    let writable = match ch {
                        10..=13 => self.terminals[ch + 4].room() > 0,
                        14..=17 => self.terminals[ch - 4].room() > 0,
                        _ => !tty.stopped(),
                    };
                    [tty.has_input(), writable, false]
                }
                Kind::Device(n, _) if self.fs.meta(n)?.mode & 0xf000 == CHAR => [false; 3],
                _ => return Err(EBADF),
            };
            for k in 0..3 {
                if ready[k] && sets[k] & bit != 0 {
                    output[k] |= bit;
                    count += 1;
                }
            }
        }
        if count == 0 && self.ticks < end {
            t.select_until = Some(end);
            t.state = State::Io;
            return Ok(0);
        }
        for (v, p) in output.iter().zip([read, write, except]) {
            if p != 0 {
                t.space.write(&mut self.mem, p, &v.to_le_bytes())?;
            }
        }
        if tv != 0 {
            let left = end.saturating_sub(self.ticks);
            let v = (left / HZ) as u64 | (((left % HZ * (1_000_000 / HZ)) as u64) << 32);
            t.space.write(&mut self.mem, tv, &v.to_le_bytes())?;
        }
        Ok(count)
    }
}

impl Kernel<'_> {
    pub fn socket_slots(&self, count: usize) -> Result<()> {
        if self.tasks[self.current]
            .fds
            .iter()
            .filter(|slot| slot.is_none())
            .count()
            < count
            || self.files.table.iter().filter(|f| f.refs == 0).count() < count
        {
            return Err(EMFILE);
        }
        Ok(())
    }
    pub fn install_socket(&mut self, s: crate::net::Socket) -> Result<usize> {
        let fd = self.free_fd()?;
        let idx = self.files.available()?;
        self.files.table[idx] = File {
            kind: Kind::Socket(s),
            flags: RDWR,
            proc_pid: 0,
            refs: 1,
            pos: 0,
        };
        self.tasks[self.current].fds[fd] = Some(idx);
        Ok(fd)
    }
    pub fn socket_fd(&self, fd: usize) -> Result<(crate::net::Socket, usize)> {
        let file = self.files.table[self.file(fd)?];
        if let Kind::Socket(s) = file.kind {
            Ok((s, file.flags))
        } else {
            Err(ENOTSOCK)
        }
    }
}
