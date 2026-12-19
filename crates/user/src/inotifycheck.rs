//! Check the wire format, lifetime and pollability of Linux inotify fds.
use user::*;

const BASE: &str = "/tmp/inotifycheck";
const FIRST: &str = "/tmp/inotifycheck/first";
const SECOND: &str = "/tmp/inotifycheck/second";
const ALIAS: &str = "/tmp/inotifycheck/link";
const ACCESS_EVENT: u32 = 1;
const MODIFY: u32 = 2;
const ATTRIB: u32 = 4;
const CLOSE_WRITE: u32 = 8;
const CLOSE_READ: u32 = 16;
const OPEN_EVENT: u32 = 32;
const FROM: u32 = 64;
const TO: u32 = 128;
const CREATE: u32 = 256;
const DELETE: u32 = 512;
const DELETE_SELF: u32 = 1024;
const MOVE_SELF: u32 = 2048;
const UNMOUNT: u32 = 0x2000;
const OVERFLOW: u32 = 0x4000;
const IGNORED: u32 = 0x8000;
const ONLYDIR: u32 = 1 << 24;
const DONT_FOLLOW: u32 = 1 << 25;
const EXCL_UNLINK: u32 = 1 << 26;
const MASK_CREATE: u32 = 1 << 28;
const MASK_ADD: u32 = 1 << 29;
const ISDIR: u32 = 1 << 30;
const ONESHOT: u32 = 1 << 31;

macro_rules! ensure {
    ($condition:expr) => {
        if !($condition) {
            user::error!("inotifycheck failed on line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn add(fd: usize, path: &str, mask: u32) -> Result<i32> {
    let path = cstring(path)?;
    cvt(syscall(
        INOTIFY_ADD_WATCH,
        fd,
        path.as_ptr() as usize,
        mask as usize,
    ))
    .map(|wd| wd as i32)
}
fn remove(fd: usize, wd: i32) -> Result<usize> {
    cvt(syscall(INOTIFY_RM_WATCH, fd, wd as usize, 0))
}
fn pair(op: usize, from: &str, to: &str) -> Result<()> {
    let a = cstring(from)?;
    let b = cstring(to)?;
    cvt(syscall(op, a.as_ptr() as usize, b.as_ptr() as usize, 0))?;
    Ok(())
}
fn available(fd: usize) -> Result<usize> {
    let mut n = 0u32;
    cvt(syscall(IOCTL, fd, 0x541b, (&raw mut n) as usize))?;
    Ok(n as usize)
}

struct Event<'a> {
    wd: i32,
    mask: u32,
    cookie: u32,
    name: &'a [u8],
}

fn take<'a>(buf: &mut &'a [u8]) -> Result<Event<'a>> {
    ensure!(buf.len() >= 16);
    let (header, rest) = buf.split_at(16);
    let words = header.as_chunks::<4>().0;
    let len = u32::from_le_bytes(words[3]) as usize;
    ensure!(len.is_multiple_of(16) && len <= rest.len());
    let (name, next) = rest.split_at(len);
    *buf = next;
    let end = if len == 0 {
        0
    } else {
        name.iter().position(|&b| b == 0).ok_or(EIO)?
    };
    ensure!(name[end..].iter().all(|&b| b == 0));
    Ok(Event {
        wd: i32::from_le_bytes(words[0]),
        mask: u32::from_le_bytes(words[1]),
        cookie: u32::from_le_bytes(words[2]),
        name: &name[..end],
    })
}
fn event(buf: &mut &[u8], wd: i32, mask: u32, name: &str) -> Result<u32> {
    let item = take(buf)?;
    if item.wd != wd || item.mask != mask || item.name != name.as_bytes() {
        user::error!(
            "inotify wd={} mask={:x}, expected {} {:x} {}\n",
            item.wd,
            item.mask,
            wd,
            mask,
            name
        );
        return Err(EIO);
    }
    Ok(item.cookie)
}

fn consume(fd: usize, buf: &mut [u8]) -> Result<&[u8]> {
    let n = read(fd, buf)?;
    Ok(&buf[..n])
}
fn ep_ready(ep: usize) -> Result<bool> {
    let mut data = [0u8; 12];
    let n = cvt(syscall5(
        EPOLL_WAIT,
        ep,
        data.as_mut_ptr() as usize,
        1,
        0,
        0,
    ))?;
    Ok(n == 1 && data[0] == 1 && data[4] == 99)
}

fn files(fd: usize, wd: i32) -> Result<()> {
    let ep = cvt(syscall(EPOLL_CREATE1, 0, 0, 0))?;
    let interest = [0x8000_0001u32, 99, 0];
    cvt(syscall5(
        EPOLL_CTL,
        ep,
        1,
        fd,
        interest.as_ptr() as usize,
        0,
    ))?;
    ensure!(!ep_ready(ep)?);
    let file = open(FIRST, CREAT | RDWR | EXCL)?;
    ensure!(add(fd, FIRST, ONLYDIR | MODIFY) == Err(ENOTDIR));
    write(file, b"ab")?;
    write(file, b"cd")?;
    cvt(syscall(LSEEK, file, 0, 0))?;
    ensure!(read(file, &mut [0; 2])? == 2);
    let alias = cvt(syscall(DUP, file, 0, 0))?;
    close(file)?;
    // Repeated unread MODIFY records coalesce. The final close emits once.
    ensure!(available(fd)? == 128);
    close(alias)?;
    ensure!(available(fd)? == 160 && ep_ready(ep)? && !ep_ready(ep)?);
    let mut buf = [0u8; 512];
    ensure!(read(fd, &mut buf[..31]) == Err(EINVAL));
    ensure!(syscall(READ, fd, 0, 160) == EFAULT && available(fd)? == 160);
    let mut data = consume(fd, &mut buf[..33])?;
    event(&mut data, wd, CREATE, "first")?;
    ensure!(data.is_empty() && available(fd)? == 128);
    let mut data = consume(fd, &mut buf)?;
    for mask in [OPEN_EVENT, MODIFY, ACCESS_EVENT, CLOSE_WRITE] {
        event(&mut data, wd, mask, "first")?;
    }
    ensure!(data.is_empty() && read(fd, &mut buf) == Err(EAGAIN));
    close(open(FIRST, RDONLY)?)?;
    path_call(CHMOD, FIRST, 0o600)?;
    ensure!(ep_ready(ep)?);
    let mut data = consume(fd, &mut buf)?;
    for mask in [OPEN_EVENT, CLOSE_READ, ATTRIB] {
        event(&mut data, wd, mask, "first")?;
    }
    ensure!(data.is_empty());
    close(ep)
}

fn names(fd: usize, dir: i32) -> Result<()> {
    let mut buf = [0; 512];
    let file = add(fd, FIRST, MOVE_SELF | DELETE_SELF)?;
    pair(RENAME, FIRST, SECOND)?;
    let mut data = consume(fd, &mut buf)?;
    let cookie = event(&mut data, dir, FROM, "first")?;
    ensure!(cookie != 0 && cookie == event(&mut data, dir, TO, "second")?);
    ensure!(event(&mut data, file, MOVE_SELF, "")? == 0 && data.is_empty());
    pair(LINK, SECOND, ALIAS)?;
    ensure!(add(fd, ALIAS, DELETE_SELF)? == file);
    path_call(UNLINK, SECOND, 0)?;
    let held = open(ALIAS, RDWR)?;
    path_call(UNLINK, ALIAS, 0)?;
    write(held, b"unlinked")?;
    let mut data = consume(fd, &mut buf)?;
    for (mask, name) in [
        (CREATE, "link"),
        (DELETE, "second"),
        (OPEN_EVENT, "link"),
        (DELETE, "link"),
    ] {
        event(&mut data, dir, mask, name)?;
    }
    ensure!(data.is_empty() && available(fd)? == 0);
    close(held)?;
    let mut data = consume(fd, &mut buf)?;
    event(&mut data, file, DELETE_SELF, "")?;
    event(&mut data, file, IGNORED, "")?;
    ensure!(data.is_empty() && remove(fd, file) == Err(EINVAL));
    remove(fd, dir)?;
    let mut data = consume(fd, &mut buf)?;
    event(&mut data, dir, IGNORED, "")?;
    ensure!(data.is_empty());
    Ok(())
}

fn automatic(fd: usize) -> Result<()> {
    let wd = add(fd, BASE, ONLYDIR | CREATE | ONESHOT)?;
    path_call(MKDIR, FIRST, 0o700)?;
    path_call(RMDIR, FIRST, 0)?;
    let mut buf = [0; 128];
    let mut data = consume(fd, &mut buf)?;
    event(&mut data, wd, CREATE | ISDIR, "first")?;
    event(&mut data, wd, IGNORED, "")?;
    ensure!(data.is_empty() && remove(fd, wd) == Err(EINVAL));
    pair(SYMLINK, FIRST, ALIAS)?;
    ensure!(add(fd, ALIAS, DELETE_SELF) == Err(ENOENT));
    let link = add(fd, ALIAS, DONT_FOLLOW | DELETE_SELF)?;
    path_call(UNLINK, ALIAS, 0)?;
    let mut data = consume(fd, &mut buf)?;
    event(&mut data, link, DELETE_SELF, "")?;
    event(&mut data, link, IGNORED, "")?;
    ensure!(data.is_empty());
    Ok(())
}
fn lifetime(fd: usize) -> Result<()> {
    let file = open(FIRST, CREAT | EXCL | RDWR)?;
    write(file, b"x")?;
    let mark = add(fd, FIRST, DELETE_SELF)?;
    let map = cvt(syscall6(MMAP, [0, PAGE, 1, 1, file, 0]))?;
    path_call(UNLINK, FIRST, 0)?;
    close(file)?;
    ensure!(available(fd)? == 0);
    cvt(syscall(MUNMAP, map, PAGE, 0))?;
    let mut buf = [0; 128];
    let mut data = consume(fd, &mut buf)?;
    event(&mut data, mark, DELETE_SELF, "")?;
    event(&mut data, mark, IGNORED, "")?;
    ensure!(data.is_empty());

    // A watch is not a busy mount reference. Successful unmount removes it.
    let base = cstring(BASE)?;
    cvt(syscall5(
        MOUNT,
        c"/dev/ram".as_ptr() as usize,
        base.as_ptr() as usize,
        c"ext2".as_ptr() as usize,
        0,
        0,
    ))?;
    let mount = add(fd, BASE, CREATE | ONLYDIR)?;
    path_call(UMOUNT, BASE, 0)?;
    let mut data = consume(fd, &mut buf)?;
    event(&mut data, mount, UNMOUNT, "")?;
    event(&mut data, mount, IGNORED, "")?;
    ensure!(data.is_empty());
    Ok(())
}

fn overflow(fd: usize) -> Result<()> {
    close(open(FIRST, CREAT | EXCL | WRONLY)?)?;
    let wd = add(fd, BASE, OPEN_EVENT | CLOSE_READ)?;
    for _ in 0..140 {
        close(open(FIRST, RDONLY)?)?;
    }
    let mut left = available(fd)?;
    let mut dropped = 0;
    let mut buf = [0; 512];
    while left > 0 {
        let mut data = consume(fd, &mut buf)?;
        ensure!(!data.is_empty() && data.len() <= left);
        left -= data.len();
        while !data.is_empty() {
            let e = take(&mut data)?;
            if e.mask == OVERFLOW {
                ensure!(e.wd == -1 && e.cookie == 0 && e.name.is_empty());
                dropped += 1;
            } else {
                ensure!(
                    e.wd == wd && e.name == b"first" && matches!(e.mask, OPEN_EVENT | CLOSE_READ)
                );
            }
        }
    }
    ensure!(dropped == 1 && available(fd)? == 0);
    close(open(FIRST, RDONLY)?)?;
    ensure!(available(fd)? == 64);
    path_call(UNLINK, FIRST, 0)?;
    Ok(())
}
fn blocking() -> Result<()> {
    let monitor = cvt(syscall(INOTIFY_INIT, 0, 0, 0))?;
    let wd = add(monitor, BASE, CREATE)?;
    let fd = cvt(syscall(DUP, monitor, 0, 0))?;
    close(monitor)?;
    let child = fork()?;
    if child == 0 {
        let ok = close(fd)
            .and_then(|_| {
                cvt(syscall(SLEEP, 2, 0, 0))?;
                close(open(FIRST, CREAT | EXCL | RDWR)?)
            })
            .is_ok();
        exit(usize::from(!ok));
    }
    let mut buf = [0; 64];
    let mut data = consume(fd, &mut buf)?;
    event(&mut data, wd, CREATE, "first")?;
    ensure!(data.is_empty() && wait(child, 0)?.1 == 0);
    close(fd)?;
    path_call(UNLINK, FIRST, 0)?;
    Ok(())
}

pub fn run() -> Result<()> {
    path_call(MKDIR, BASE, 0o700)?;
    ensure!(syscall(INOTIFY_INIT1, 1, 0, 0) == EINVAL);
    let fd = cvt(syscall(INOTIFY_INIT1, CLOEXEC | NONBLOCK, 0, 0))?;
    ensure!(syscall(FCNTL, fd, 1, 0) == 1 && syscall(FCNTL, fd, 3, 0) as usize == NONBLOCK);
    ensure!(syscall(INOTIFY_ADD_WATCH, fd, 0, CREATE as usize) == EFAULT);
    ensure!(add(fd, BASE, ONLYDIR) == Err(EINVAL));
    ensure!(add(fd, BASE, MASK_CREATE | MASK_ADD | OPEN_EVENT) == Err(EINVAL));
    ensure!(write(fd, b"bad") == Err(EBADF) && read(fd, &mut [0; 16]) == Err(EAGAIN));
    let wd = add(fd, BASE, ONLYDIR | CREATE)?;
    ensure!(add(fd, BASE, CREATE | MASK_CREATE) == Err(EEXIST));
    let more = MASK_ADD
        | EXCL_UNLINK
        | OPEN_EVENT
        | ACCESS_EVENT
        | CLOSE_READ
        | CLOSE_WRITE
        | MODIFY
        | ATTRIB
        | DELETE
        | FROM
        | TO;
    ensure!(add(fd, BASE, more)? == wd);
    files(fd, wd)?;
    names(fd, wd)?;
    automatic(fd)?;
    lifetime(fd)?;
    overflow(fd)?;
    close(fd)?;
    blocking()?;
    path_call(RMDIR, BASE, 0)?;
    Ok(())
}
