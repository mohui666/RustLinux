mod acct;
mod at;
mod cache;
mod descriptors;
mod events;
pub(crate) use events::{PendingFault, PerfStats, inotify};
mod landlock;
mod locks;
mod process_vm;
mod quota;
mod secret;
use descriptors::View;
mod transfer;
mod vector;
use crate::{
    arch,
    process::{Kernel, State},
    procfs,
    system::caps,
    vfs::MEDIA,
};
use shared::{
    abi::*,
    fs::{
        APPEND_ONLY, BLK, BLOCK, CHAR, DIR, FILE, IMMUTABLE, MAX_FILE, Meta, NAME, NO_ATIME,
        NO_DUMP,
    },
};
pub(crate) use vector::{MAX_IOV, fields as iov_fields};

fn clear_setid(meta: &mut Meta) {
    if meta.mode & 0xf000 == DIR {
        return;
    }
    meta.mode &= !0o4000;
    // Without group execution this bit does not confer privilege.
    if meta.mode & 0o010 != 0 {
        meta.mode &= !0o2000;
    }
}

const FILES: usize = 256;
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
    FsContext(at::Context),
    Ruleset(u8),
    Secret(usize),
    Event,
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
    pub views: [View; crate::process::SLOTS + 1],
    pub(crate) names: [crate::vfs::Name; FILES],
    opened_by: [crate::system::Credentials; FILES],
    accounting: Option<acct::Accounting>,
    table: [File; FILES],
    advice: [cache::Advice; FILES],
    pipes: [Pipe; PIPES],
    locks: locks::Locks,
    rules: landlock::Rules,
    open_rights: [landlock::OpenRights; FILES],
    unix_domains: [u64; FILES],
    events: events::Events,
}
impl Files {
    pub fn new() -> Self {
        let mut files = Self {
            views: [View::default(); crate::process::SLOTS + 1],
            names: [crate::vfs::Name::EMPTY; FILES],
            opened_by: [crate::system::Credentials::default(); FILES],
            accounting: None,
            table: [File::default(); FILES],
            advice: [cache::Advice::default(); FILES],
            pipes: [Pipe::EMPTY; PIPES],
            events: events::Events::new(),
            locks: locks::Locks::new(),
            rules: landlock::Rules::new(),
            open_rights: [landlock::OpenRights::default(); FILES],
            unix_domains: [0; FILES],
        };
        files.views[0].users = 1;
        files.views[0].fds[..3].copy_from_slice(&[Some(0), Some(1), Some(1)]);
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
    pub fn volume_writers(&self, v: usize) -> bool {
        self.table.iter().any(|f| {
            f.refs > 0
                && f.flags & 3 != RDONLY
                && matches!(f.kind, Kind::Disk(n) if (n >> 13) as usize == v)
        })
    }
    pub fn volume_busy(&self, v: usize) -> bool {
        if self.events.fan_holds(|n| (n >> 13) as usize == v) {
            return true;
        }
        // The accounting pin is detached by unmount itself. Ordinary
        // descriptors and pending fanotify events still keep the mount busy.
        self.table.iter().enumerate().any(|(i,f)| {
            f.refs > 0 && !self.accounting.as_ref().is_some_and(|a|a.index==i && f.refs==1)
                && matches!(f.kind,Kind::Disk(n)|Kind::Terminal(n,_)|Kind::Device(n,_) if (n>>13) as usize==v)
        })
    }
    pub fn open(&self, n: u16) -> bool {
        if self.events.fan_holds(|node| node == n) {
            return true;
        }
        self.table.iter().any(|f| {
            f.refs > 0
                && matches!(f.kind,Kind::Disk(x)|Kind::Terminal(x,_)|Kind::Device(x,_) if x==n)
        })
    }
}

impl Kernel<'_> {
    // Executable pages can be faulted in after exec. Keep their data
    // stable across all aliases including descriptors held by other tasks.
    pub(crate) fn check_text(&self, node: u16) -> Result<()> {
        if procfs::virtual_node(node) || self.fs.meta(node)?.mode & 0xf000 != FILE {
            return Err(EACCES);
        }
        let writer = !crate::vfs::memfd(node)
            && self
                .files
                .table
                .iter()
                .any(|f| f.refs != 0 && f.kind == Kind::Disk(node) && f.flags & 3 != RDONLY);
        if writer || self.writable_shared(node) {
            return Err(ETXTBSY);
        }
        Ok(())
    }
    // The original anonymous memfd is itself O_RDWR. Its retained aliases
    // must check for a live image at write time as well as at open.
    pub(crate) fn check_text_write(&self, node: u16) -> Result<()> {
        if self
            .tasks
            .iter()
            .any(|t| t.exe == node || t.space.library == node || t.space.interp == node)
        {
            return Err(ETXTBSY);
        }
        Ok(())
    }
    pub(crate) fn fd_limit(&self) -> usize {
        self.fd_limit_for(self.current)
    }
    fn fd_limit_for(&self, owner: usize) -> usize {
        (self.tasks[owner].limits[7][0] as usize).min(FD_COUNT)
    }
    fn free_fd(&self) -> Result<usize> {
        self.free_fd_for(self.current)
    }
    fn free_fd_for(&self, owner: usize) -> Result<usize> {
        self.files.views[self.tasks[owner].files_id].fds[..self.fd_limit_for(owner)]
            .iter()
            .position(Option::is_none)
            .ok_or(EMFILE)
    }
    fn file(&self, fd: usize) -> Result<usize> {
        self.files.views[self.tasks[self.current].files_id]
            .fds
            .get(fd)
            .copied()
            .flatten()
            .ok_or(EBADF)
    }
    pub fn open(&mut self, path: &str, flags: usize, mode: usize) -> Result<usize> {
        self.open_at(AT_FDCWD, path, flags, mode, 0)
    }
    fn open_node(
        &mut self,
        n: u16,
        new: bool,
        flags: usize,
        name: &crate::vfs::Name,
    ) -> Result<usize> {
        let fd = self.free_fd()?;
        let idx = self.open_description(n, new, flags, name)?;
        let view = &mut self.files.views[self.tasks[self.current].files_id];
        view.fds[fd] = Some(idx);
        if flags & CLOEXEC != 0 {
            view.cloexec |= 1 << fd;
        }
        Ok(fd)
    }
    // Internal owners take the open description directly. They neither
    // consume nor transiently expose a descriptor in the process's table.
    fn open_description(
        &mut self,
        n: u16,
        new: bool,
        flags: usize,
        name: &crate::vfs::Name,
    ) -> Result<usize> {
        let idx = self.files.available()?;
        let i = self.current;
        let path_only = flags & O_PATH != 0;
        if !path_only && flags & 3 == 3 {
            return Err(EINVAL);
        }
        let m = self.fs.meta(n)?;
        let kind = m.mode & 0xf000;
        let open_rights = self.landlock_open(n, name, flags, new, kind)?;
        if !path_only && matches!(kind, CHAR | BLK) && self.fs.options(n).nodev() {
            return Err(EACCES);
        }
        if !new && !path_only {
            let need = [4, 2, 6, 0][flags & 3] | if flags & TRUNC != 0 { 2 } else { 0 };
            self.fs.permit(n, &self.tasks[i].id, need)?;
        }
        if !path_only && (flags & 3 != RDONLY || flags & TRUNC != 0) {
            if kind == DIR {
                return Err(EISDIR);
            }
            if kind == FILE {
                self.check_text_write(n)?;
                self.fs.allow_write(n, flags & (APPEND | TRUNC) == APPEND)?;
                if flags & TRUNC != 0 {
                    self.fs.truncate(n)?;
                    self.invalidate_mappings(n, 0);
                    self.mem.refresh(&self.fs, n)?;
                    let mut m = m;
                    if !self.tasks[i].id.has(caps::FSETID) {
                        clear_setid(&mut m);
                    }
                    m.time = self.now() as u32;
                    m.changed = m.time;
                    self.fs.update(n, m)?;
                }
            }
        }
        if !path_only && kind == BLK && m.device == MEDIA {
            self.fs.media()?;
            if flags & 3 != RDONLY || flags & TRUNC != 0 {
                return Err(EROFS);
            }
        }
        if !path_only && kind == CHAR && m.device == 0x500 && !self.tasks[i].has_tty {
            return Err(EPERM);
        }
        let kind = if path_only {
            Kind::Disk(n)
        } else if kind == CHAR && matches!(m.device >> 8, 4 | 5) {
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
        self.files.advice[idx] = cache::Advice::default();
        self.files.open_rights[idx] = open_rights;
        self.files.table[idx] = File {
            kind,
            flags: if path_only {
                flags & (O_PATH | NOFOLLOW | DIRECTORY)
            } else {
                flags & !(CLOEXEC | CREAT | EXCL | TRUNC)
            },
            proc_pid: self.proc_id(n)?,
            refs: 1,
            pos: 0,
        };
        self.files.names[idx] = *name;
        self.files.opened_by[idx] = self.tasks[i].id;
        Ok(idx)
    }
    pub fn close(&mut self, i: usize, fd: usize) -> Result<usize> {
        let idx = self.take_descriptor(i, fd)?;
        self.put_file(idx, Some(i))?;
        Ok(0)
    }
    // Move the reference without closing the underlying file or dropping
    // process locks. The caller must install or release it exactly once.
    fn take_descriptor(&mut self, i: usize, fd: usize) -> Result<usize> {
        let idx = self.files.views[self.tasks[i].files_id]
            .fds
            .get_mut(fd)
            .and_then(Option::take)
            .ok_or(EBADF)?;
        self.files.views[self.tasks[i].files_id].cloexec &= !(1 << fd);
        Ok(idx)
    }
    // Kernel-owned references have no descriptor table. Drop process
    // locks and queue notification registrations only for a user close.
    pub(crate) fn put_file(&mut self, idx: usize, owner: Option<usize>) -> Result<()> {
        let (table, tgid) = owner
            .map(|i| (self.tasks[i].files_id, self.tasks[i].tgid))
            .unwrap_or((usize::MAX, 0));
        let file = &mut self.files.table[idx];
        file.refs -= 1;
        self.files
            .events
            .close_queue(idx, tgid, file.refs == 0, &mut self.mem);
        self.files
            .locks
            .close(table, idx, file.kind, file.refs == 0);
        if file.refs == 0 {
            let kind = file.kind;
            let mask = if file.flags & 3 == RDONLY {
                inotify::IN_CLOSE_NOWRITE
            } else {
                inotify::IN_CLOSE_WRITE
            };
            self.notify_file(idx, mask);
            self.mem.detach_origin(idx);
            self.release_uring(idx);
            self.release_fanotify(idx);
            self.release_perf(idx);
            self.release_uffd(idx);
            self.files.events.close(idx);
            self.files.names[idx] = crate::vfs::Name::EMPTY;
            match kind {
                Kind::Disk(n) | Kind::Terminal(n, _) | Kind::Device(n, _) => {
                    if self.unused(n) {
                        self.notify_unlinked(n);
                        self.fs.reclaim(n)?;
                    }
                    if self.fs.detached(n) {
                        self.reap_detached();
                    }
                }
                Kind::Secret(slot) => self.mem.put_secret(slot),
                Kind::Reader(p) => self.files.pipes[p].reader = false,
                Kind::Writer(p) => self.files.pipes[p].writer = false,
                Kind::Socket(s) => {
                    self.discard_ancillary(s)?;
                    self.net.close(s)?;
                }
                Kind::Console | Kind::Event | Kind::FsContext(_) | Kind::Ruleset(_) => {}
            }
        }
        Ok(())
    }
    pub fn duplicate(&mut self, old: usize, target: Option<usize>) -> Result<usize> {
        let idx = self.file(old)?;
        let new = match target {
            Some(n) if n < self.fd_limit() || n == old => n,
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
        self.files.views[self.tasks[self.current].files_id].fds[new] = Some(idx);
        Ok(new)
    }
    pub fn dup3(&mut self, old: usize, new: usize, flags: usize) -> Result<usize> {
        if old == new || flags & !CLOEXEC != 0 {
            return Err(EINVAL);
        }
        let fd = self.duplicate(old, Some(new))?;
        if flags & CLOEXEC != 0 {
            self.files.views[self.tasks[self.current].files_id].cloexec |= 1 << fd;
        }
        Ok(fd)
    }
    pub fn pipe(&mut self, addr: usize, flags: usize) -> Result<usize> {
        if flags & !(CLOEXEC | NONBLOCK) != 0 {
            return Err(EINVAL);
        }
        let p = self
            .files
            .pipes
            .iter()
            .position(|q| !q.reader && !q.writer)
            .ok_or(EMFILE)?;
        if self.files.views[self.tasks[self.current].files_id].fds[..self.fd_limit()]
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
                flags: i | (flags & NONBLOCK),
                proc_pid: 0,
                refs: 1,
                pos: 0,
            };
            self.files.views[self.tasks[self.current].files_id].fds[fd] = Some(idx);
            self.set_descriptor_flags(fd, flags)?;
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
    // Scalar and in-kernel transfers share the mapped-page cache,
    // file size limits, timestamps, and the tty job-control policy.
    fn read_disk(&mut self, node: u16, pos: usize, out: &mut [u8]) -> Result<usize> {
        if self.fs.is_dir(node)? {
            return Err(EISDIR);
        }
        let stamp = self.now() as u32;
        self.mem.flush_pages(&mut self.fs, Some(node), stamp)?;
        let size = self.fs.read(node, pos, out)?;
        self.fs.access_time(node, stamp)?;
        Ok(size)
    }
    fn write_disk(&mut self, node: u16, pos: usize, buf: &[u8], append: bool) -> Result<usize> {
        // Flags may have changed since open. A positioned write at EOF
        // without O_APPEND is not an append-only operation.
        self.check_text_write(node)?;
        self.fs.allow_write(node, append)?;
        let stamp = self.now() as u32;
        self.mem.flush_pages(&mut self.fs, Some(node), stamp)?;
        let task = &mut self.tasks[self.current];
        let limit = task.limits[1][0] as usize;
        if pos >= limit {
            task.post(25);
            return Err(EFBIG);
        }
        let buf = &buf[..buf.len().min(limit - pos)];
        self.fs.seal_write(node, pos, buf.len())?;
        let size = self.fs.write(node, pos, buf)?;
        self.mem.refresh(&self.fs, node)?;
        let mut meta = self.fs.meta(node)?;
        if size != 0 && !task.id.has(caps::FSETID) {
            clear_setid(&mut meta);
        }
        meta.changed = stamp;
        meta.time = stamp;
        self.fs.update(node, meta)?;
        Ok(size)
    }
    fn write_tty(&mut self, channel: usize, flags: usize, buf: &[u8]) -> Result<usize> {
        let task = &mut self.tasks[self.current];
        let tty = &mut self.terminals[channel];
        if task.has_tty && task.channel == channel && task.group != tty.pgrp && tty.tostop() {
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
            if flags & NONBLOCK != 0 {
                return Err(EAGAIN);
            }
            task.state = State::Io;
            return Ok(0);
        }
        if tty.stopped() {
            if flags & NONBLOCK != 0 {
                return Err(EAGAIN);
            }
            task.state = State::Io;
            return Ok(0);
        }
        tty.output(buf);
        Ok(buf.len())
    }
    pub fn read(&mut self, fd: usize, addr: usize, count: usize) -> Result<usize> {
        let idx = self.file(fd)?;
        if self.files.table[idx].flags & O_PATH != 0 {
            return Err(EBADF);
        }
        if matches!(self.files.table[idx].kind, Kind::Socket(_)) {
            return self.socket_io(RECVFROM, [fd, addr, count, 0, 0, 0]);
        }
        self.read_description(idx, addr, count)
    }
    fn read_description(&mut self, idx: usize, addr: usize, count: usize) -> Result<usize> {
        if self.files.table[idx].kind == Kind::Event {
            return self.event_io(idx, addr, count, READ);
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
            Kind::FsContext(_) => return Err(ENODATA),
            Kind::Ruleset(_) | Kind::Secret(_) => return Err(EINVAL),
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
                    CHAR if d == 0x105 => len,
                    CHAR if matches!(d, 0x108 | 0x109) => self
                        .entropy
                        .read(&mut buf[..len], f.flags & NONBLOCK != 0)?,

                    CHAR if d == 0x104 => {
                        task.id.require(caps::SYS_RAWIO)?;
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
                let pos = f.pos;
                let size = self.read_disk(n, pos, &mut buf[..len])?;
                if size != 0 {
                    self.files.advice[idx].read(&self.fs, n, pos, size);
                }
                self.files.table[idx].pos += size;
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
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, &buf[..n])?;
        if n != 0 {
            self.notify_file(idx, inotify::IN_ACCESS);
        }
        Ok(n)
    }
    pub fn write(&mut self, fd: usize, addr: usize, count: usize) -> Result<usize> {
        let idx = self.file(fd)?;
        if self.files.table[idx].flags & O_PATH != 0 {
            return Err(EBADF);
        }
        if matches!(self.files.table[idx].kind, Kind::Socket(_)) {
            return self.socket_io(SENDTO, [fd, addr, count, 0, 0, 0]);
        }
        self.write_description(idx, addr, count)
    }
    fn write_description(&mut self, idx: usize, addr: usize, count: usize) -> Result<usize> {
        if self.files.table[idx].kind == Kind::Event {
            return self.event_io(idx, addr, count, WRITE);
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
        let written = match f.kind {
            Kind::FsContext(_) | Kind::Ruleset(_) | Kind::Secret(_) => return Err(EINVAL),
            Kind::Device(n, d) => {
                let size = match self.fs.meta(n)?.mode & 0xf000 {
                    BLK if d == MEDIA => return Err(EROFS),
                    BLK => self.fs.block(d)?.raw_write(f.pos, buf)?,
                    CHAR if matches!(d, 0x103 | 0x105) => buf.len(),
                    CHAR if d == 0x104 => {
                        task.id.require(caps::SYS_RAWIO)?;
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
                let (channel, flags) = (f.kind.channel(), f.flags);
                self.write_tty(channel, flags, buf)
            }
            Kind::Disk(n) => {
                let append = f.flags & APPEND != 0;
                let pos = if append { self.fs.len(n)? } else { f.pos };
                let size = self.write_disk(n, pos, buf, append)?;
                self.files.table[idx].pos = pos + size;
                Ok(size)
            }
            Kind::Writer(p) => {
                let q = &mut self.files.pipes[p];
                if !q.reader {
                    task.post(13);
                    return Err(EPIPE);
                }
                if q.len == CHUNK || count <= CHUNK && CHUNK - q.len < count {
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
        }?;
        if written != 0 {
            self.notify_file(idx, inotify::IN_MODIFY);
        }
        Ok(written)
    }
    pub fn seek(&mut self, fd: usize, delta: usize, origin: usize) -> Result<usize> {
        let idx = self.file(fd)?;
        if matches!(origin, 3 | 4) {
            return self.seek_sparse(idx, delta, origin == 3);
        }
        let file = &mut self.files.table[idx];
        if file.flags & O_PATH != 0 {
            return Err(EBADF);
        }
        let (Kind::Disk(n) | Kind::Device(n, _)) = file.kind else {
            return Err(ESPIPE);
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
        let pos = base.checked_add_signed(delta as isize).ok_or(EINVAL)?;
        if pos > max {
            return Err(EINVAL);
        }
        file.pos = pos;
        Ok(pos)
    }

    pub fn fcntl(&mut self, fd: usize, op: usize, arg: usize) -> Result<usize> {
        let idx = self.file(fd)?;
        let limit = self.fd_limit();
        let t = &mut self.tasks[self.current];
        match op {
            5..=7 | 36..=38 => self.record_lock(fd, op, arg),
            1033 | 1034 => self.memfd_seals(idx, op, arg),
            0 | 1030 => {
                if arg >= limit {
                    return Err(EINVAL);
                }
                let slot = (arg..limit)
                    .find(|&k| self.files.views[t.files_id].fds[k].is_none())
                    .ok_or(EMFILE)?;
                self.dup3(fd, slot, if op == 1030 { CLOEXEC } else { 0 })
            }
            1 => Ok(((self.files.views[t.files_id].cloexec >> fd) & 1) as usize),
            2 => {
                self.files.views[t.files_id].cloexec = (self.files.views[t.files_id].cloexec
                    & !(1 << fd))
                    | (((arg & 1) as u128) << fd);
                Ok(0)
            }
            3 => Ok(self.files.table[idx].flags),
            4 => {
                let file = &mut self.files.table[idx];
                let flags = &mut file.flags;
                if *flags & O_PATH != 0 {
                    return Err(EBADF);
                }
                if let Kind::Disk(node) = file.kind
                    && arg & APPEND == 0
                    && *flags & 3 != RDONLY
                    && self.fs.meta(node)?.flags & APPEND_ONLY != 0
                {
                    return Err(EPERM);
                }
                let mask = APPEND | NONBLOCK;
                *flags = (*flags & !mask) | (arg & mask);
                Ok(0)
            }
            _ => Err(EINVAL),
        }
    }
    pub fn ioctl(&mut self, fd: usize, req: usize, ptr: usize) -> Result<usize> {
        let idx = self.file(fd)?;
        let file = self.files.table[idx];
        if file.flags & O_PATH != 0 {
            return Err(EBADF);
        }
        let req = req as u32 as usize;
        if matches!(file.kind, Kind::Device(..) | Kind::Terminal(..)) {
            self.files.open_rights[idx].ioctl(req)?;
        }
        match req {
            // FIONCLEX/FIOCLEX change the descriptor. FIONBIO changes
            // the shared open description and is visible through dup.
            0x5450 | 0x5451 => return self.fcntl(fd, 2, req & 1),
            0x5421 => {
                let mut value = [0u8; 4];
                self.tasks[self.current].space.read(ptr, &mut value)?;
                let flags = if i32::from_le_bytes(value) == 0 {
                    file.flags & !NONBLOCK
                } else {
                    file.flags | NONBLOCK
                };
                return self.fcntl(fd, 4, flags);
            }
            2 if matches!(
                file.kind,
                Kind::Disk(_) | Kind::Device(..) | Kind::Terminal(..)
            ) =>
            {
                self.tasks[self.current].space.write(
                    &mut self.mem,
                    ptr,
                    &(BLOCK as i32).to_le_bytes(),
                )?;
                return Ok(0);
            }
            _ => {}
        }
        if let Kind::Disk(node) = self.files.table[idx].kind {
            return self.attr_ioctl(idx, node, req, ptr);
        }
        if let Kind::Socket(s) = self.files.table[idx].kind {
            return self.socket_ioctl(s, req, ptr);
        }
        if self.files.table[idx].kind == Kind::Event {
            return self.event_ioctl(idx, req, ptr);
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
    fn stat_data(&self, n: Option<u16>, fd: usize) -> Result<(Stat, Option<u32>)> {
        if n.is_none()
            && let Some(slot) = self.secret_file(fd)?
        {
            return Ok((self.mem.secret_stat(slot), None));
        }
        if n.is_none()
            && let Some(stat) = self.files.events.queue_stat(self.file(fd)?)
        {
            return Ok((stat, None));
        }
        let (n, m, len) = match n.map(Kind::Disk) {
            Some(k) => k,
            None => self.files.table[self.file(fd)?].kind,
        }
        .info(&self.fs)?;
        let blocks = if n == 0 || procfs::virtual_node(n) {
            0
        } else {
            let (disk, index) = self.fs.split(n);
            disk.allocated(index)? * (BLOCK / 512)
        };
        let stat = Stat {
            dev: self.fs.dev(n).into(),
            ino: crate::vfs::inode(n).into(),
            mode: m.mode.into(),
            nlink: m.links.into(),
            uid: m.uid,
            gid: m.gid,
            rdev: m.device.into(),
            size: len as i64,
            blksize: BLOCK as i64,
            blocks: blocks as i64,
            atime: m.accessed.into(),
            mtime: m.time.into(),
            ctime: m.changed.into(),
            ..Stat::default()
        };
        let flags = (n != 0 && !procfs::virtual_node(n)).then_some(m.flags);
        Ok((stat, flags))
    }
    pub fn stat(&mut self, n: Option<u16>, fd: usize, addr: usize) -> Result<usize> {
        let (stat, _) = self.stat_data(n, fd)?;
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, stat.as_bytes())?;
        Ok(0)
    }
    pub fn statfs(&mut self, n: u16, addr: usize) -> Result<usize> {
        let virtual_node = procfs::virtual_node(n);
        let [blocks, free, nodes, unused] = if virtual_node {
            [0; 4]
        } else {
            self.fs.split(n).0.counts()
        };
        let mut data = [0u8; 120];
        let fields = [
            if virtual_node {
                0x9fa0
            } else if crate::vfs::memfd(n) {
                0x0102_1994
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
            if virtual_node {
                procfs::ENTRY - 2
            } else {
                NAME
            },
            BLOCK,
            self.fs.options(n).statfs(),
        ];
        for (dest, val) in data.as_chunks_mut::<8>().0.iter_mut().zip(fields) {
            dest.copy_from_slice(&val.to_le_bytes());
        }
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, &data)?;
        Ok(0)
    }
    fn change_size(
        &mut self,
        n: u16,
        len: usize,
        entry: Option<crate::vfs::Name>,
    ) -> Result<usize> {
        let mut meta = self.fs.meta(n)?;
        match meta.mode & 0xf000 {
            FILE => {}
            DIR => return Err(EISDIR),
            _ => return Err(EINVAL),
        }
        self.check_text_write(n)?;
        self.fs.allow_write(n, false)?;
        if len > self.tasks[self.current].limits[1][0] as usize {
            return Err(EFBIG);
        }
        self.flush_maps()?;
        self.fs.resize(n, len)?;
        self.invalidate_mappings(n, len);
        self.mem.refresh(&self.fs, n)?;
        if !self.tasks[self.current].id.has(caps::FSETID) {
            clear_setid(&mut meta);
        }
        meta.time = self.now() as u32;
        meta.changed = meta.time;
        self.fs.update(n, meta)?;
        self.notify_named(n, entry, inotify::IN_MODIFY);
        Ok(0)
    }
    pub fn disk_fd(&self, fd: usize) -> Result<(u16, usize)> {
        self.disk_by_index(self.file(fd)?)
    }
    fn disk_by_index(&self, idx: usize) -> Result<(u16, usize)> {
        let f = self.files.table[idx];
        match f.kind {
            Kind::Disk(n) | Kind::Device(n, _) | Kind::Terminal(n, _) => Ok((n, f.flags)),
            _ => Err(EINVAL),
        }
    }
    pub fn file_op(&mut self, op: usize, fd: usize, b: usize, c: usize) -> Result<usize> {
        self.file_op_by_index(op, self.file(fd)?, b, c)
    }
    fn file_op_by_index(&mut self, op: usize, idx: usize, b: usize, c: usize) -> Result<usize> {
        if let Kind::Secret(slot) = self.files.table[idx].kind {
            return self.secret_op(slot, op, b);
        }
        let (n, flags) = self.disk_by_index(idx)?;
        if flags & O_PATH != 0 && !matches!(op, FCHDIR | FSTATFS) {
            return Err(EBADF);
        }
        let i = self.current;
        let id = self.tasks[i].id;
        match op {
            FSTATFS => return self.statfs(n, b),
            FCHDIR => {
                self.in_root(n)?;
                if !self.fs.is_dir(n)? {
                    return Err(ENOTDIR);
                }
                self.fs.permit(n, &id, 1)?;
                self.tasks[i].cwd = n;
            }
            FTRUNCATE => {
                if flags & 3 == RDONLY {
                    return Err(EINVAL);
                }
                self.files.open_rights[idx].truncate()?;
                return self.change_size(n, b, Some(self.files.names[idx]));
            }
            FCHMOD | FCHOWN => {
                return self.attributes(op, n, b, c, Some(self.files.names[idx]));
            }
            FSYNC => {
                self.flush_maps()?;
                self.fs.sync()?;
            }
            _ => return Err(EINVAL),
        }
        Ok(0)
    }
    fn attributes(
        &mut self,
        op: usize,
        n: u16,
        b: usize,
        c: usize,
        entry: Option<crate::vfs::Name>,
    ) -> Result<usize> {
        let i = self.current;
        let id = self.tasks[i].id;
        self.fs.allow_write(n, false)?;
        let mut m = self.fs.meta(n)?;
        let mut atime = None;
        match op {
            CHMOD | FCHMOD => {
                id.owner(m)?;
                m.mode = (m.mode & 0xf000) | (b as u16 & 0o7777);
                if !id.in_group(m.gid) && !id.has(caps::FSETID) {
                    m.mode &= !0o2000;
                }
            }
            CHOWN | FCHOWN => {
                let uid = if b as u32 == u32::MAX {
                    m.uid
                } else {
                    b as u32
                };
                let gid = if c as u32 == u32::MAX {
                    m.gid
                } else {
                    c as u32
                };
                if id.fsuid != m.uid || uid != m.uid || (gid != m.gid && !id.in_group(gid)) {
                    id.require(caps::CHOWN)?;
                }
                if m.mode & 0xf000 != DIR {
                    self.fs.remove_file_caps(n)?;
                }
                m.uid = uid;
                m.gid = gid;
                clear_setid(&mut m);
            }
            _ => {
                if b == 0 {
                    id.owner(m).or_else(|_| self.fs.permit(n, &id, 2))?;
                    m.time = self.now() as u32;
                    atime = Some(m.time);
                } else {
                    id.owner(m)?;
                    let mut data = [0; 16];
                    self.tasks[i].space.read(b, &mut data)?;
                    let [at, mt] = *data.as_chunks::<8>().0.first_chunk::<2>().ok_or(EINVAL)?;
                    atime = Some(u32::try_from(u64::from_le_bytes(at)).map_err(|_| EOVERFLOW)?);
                    m.time = u32::try_from(u64::from_le_bytes(mt)).map_err(|_| EOVERFLOW)?;
                }
            }
        }
        m.changed = self.now() as u32;
        if let Some(a) = atime {
            m.accessed = a;
        }
        self.fs.update(n, m)?;
        self.notify_named(n, entry, inotify::IN_ATTRIB);
        Ok(0)
    }
    pub fn path_op(&mut self, op: usize, path: &str, b: usize, c: usize) -> Result<usize> {
        let i = self.current;
        let id = self.tasks[i].id;
        match op {
            MKDIR | MKNOD => return self.create_special_at(op, AT_FDCWD, path, b, c),
            ACCESS => return self.at_metadata(FACCESSAT, AT_FDCWD, path, [b, 0, 0]),
            CHDIR | CHROOT => {
                let n = self.resolve(path)?;
                if !self.fs.is_dir(n)? {
                    return Err(ENOTDIR);
                }
                self.fs.permit(n, &id, 1)?;
                if op == CHROOT {
                    id.require(caps::SYS_CHROOT)?;
                    self.tasks[i].root = n;
                }
                self.tasks[i].cwd = n;
            }
            RMDIR | UNLINK => self.remove(path, op)?,
            STATFS => return self.statfs(self.resolve(path)?, b),
            TRUNCATE => {
                let (n, entry) = self.resolve_named(AT_FDCWD, path, 0, id)?;
                self.fs.permit(n, &id, 2)?;
                self.landlock_resize(n, &entry)?;
                return self.change_size(n, b, Some(entry));
            }
            CHMOD | CHOWN | UTIME => {
                let n = self.resolve(path)?;
                let entry = self.file_name(self.tasks[i].cwd, path, n).ok();
                return self.attributes(op, n, b, c, entry);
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
    pub(crate) fn transferable_file(&self, fd: usize) -> Result<u8> {
        const _: () = assert!(FILES <= 256);
        let index = self.file(fd)?;
        // A ring can hold a registered reference back to the receiving
        // socket. Unix socket cycles also require a garbage collector.
        if self.files.events.is_ring(index) {
            return Err(EINVAL);
        }
        if matches!(
            self.files.table[index].kind,
            Kind::Socket(crate::net::Socket::Unix(_))
        ) {
            return Err(EOPNOTSUPP);
        }
        Ok(index as u8)
    }
    pub fn socket_slots(&self, owner: usize, count: usize, direct: bool) -> Result<()> {
        if !direct
            && self.files.views[self.tasks[owner].files_id].fds[..self.fd_limit_for(owner)]
                .iter()
                .filter(|slot| slot.is_none())
                .count()
                < count
        {
            return Err(EMFILE);
        }
        if self.files.table.iter().filter(|f| f.refs == 0).count() < count {
            return Err(ENFILE);
        }
        Ok(())
    }
    pub fn set_descriptor_flags(&mut self, fd: usize, flags: usize) -> Result<()> {
        let idx = self.file(fd)?;
        let file = &mut self.files.table[idx];
        file.flags = (file.flags & !NONBLOCK) | (flags & NONBLOCK);
        let task = &mut self.tasks[self.current];
        self.files.views[task.files_id].cloexec = (self.files.views[task.files_id].cloexec
            & !(1 << fd))
            | (u128::from(flags & CLOEXEC != 0) << fd);
        Ok(())
    }
    pub fn install_socket(
        &mut self,
        owner: usize,
        s: crate::net::Socket,
        flags: usize,
        direct: bool,
    ) -> Result<usize> {
        let fd = if direct {
            None
        } else {
            Some(self.free_fd_for(owner)?)
        };
        let idx = self.files.available()?;
        self.files.unix_domains[idx] = self.tasks[owner].landlock;
        self.files.table[idx] = File {
            kind: Kind::Socket(s),
            flags: RDWR | (flags & NONBLOCK),
            proc_pid: 0,
            refs: 1,
            pos: 0,
        };
        let Some(fd) = fd else {
            return Ok(idx);
        };
        let view = &mut self.files.views[self.tasks[owner].files_id];
        view.fds[fd] = Some(idx);
        view.cloexec = (view.cloexec & !(1 << fd)) | (u128::from(flags & CLOEXEC != 0) << fd);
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
