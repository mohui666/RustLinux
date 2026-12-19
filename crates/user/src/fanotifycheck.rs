//! A privileged watcher cannot confer read access to a different reader.
use user::*;

fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(EIO) }
}

pub fn run() -> Result<()> {
    let path = "/tmp/fanotify";
    let file = open(path, CREAT | EXCL | RDWR)?;
    cvt(syscall(FCHMOD, file, 0o600, 0))?;
    check(syscall(FANOTIFY_INIT, 4, RDONLY, 0) == EOPNOTSUPP)?;
    let group = cvt(syscall(FANOTIFY_INIT, 3, RDONLY | CLOEXEC, 0))?;
    let mark = |flags, mask| syscall5(FANOTIFY_MARK, group, flags, mask, file, 0);
    check(mark(1 | 8, 1) == ENOTDIR && mark(1, 0x10000) == EOPNOTSUPP)?;
    check(mark(1, 0x2b) == 0 && syscall(FCNTL, group, 1, 0) == 1)?;
    let mut event = [0u8; 24];
    check(read(group, &mut event) == Err(EAGAIN))?;
    close(open(path, RDONLY)?)?;
    let child = fork()?;
    if child == 0 {
        let denied = syscall(SETUID, 42, 0, 0) == 0
            && syscall(FANOTIFY_INIT, 0, 0, 0) == EPERM
            && read(group, &mut event) == Err(EACCES);
        exit(usize::from(!denied));
    }
    check(wait(child, 0)?.1 == 0)?;
    close(file)?;
    let fd = open(path, RDWR)?;
    write(fd, b"xy")?;
    close(fd)?;
    path_call(UNLINK, path, 0)?;
    let mut poll = [group as u32, 1];
    let mut bytes = 0i32;
    check(syscall(POLL, poll.as_mut_ptr() as usize, 1, 0) == 1 && poll[1] >> 16 == 1)?;
    check(syscall(IOCTL, group, 0x541b, (&raw mut bytes) as usize) == 0 && bytes == 24)?;
    check(read(group, &mut event[..23]) == Err(EINVAL) && read(group, &mut event)? == 24)?;
    let data = event.as_chunks::<4>().0;
    let value = |n: usize| u32::from_le_bytes(data[n]) as usize;
    check(value(0) == 24 && value(1) == (24 << 16) | 3 && value(2) == 0x2a && value(3) == 0)?;
    let received = value(4);
    check(value(5) == cvt(syscall(GETPID, 0, 0, 0))? && syscall(FCNTL, received, 1, 0) == 1)?;
    let mut payload = [0; 2];
    check(read(received, &mut payload)? == 2 && payload == *b"xy")?;
    close(received)?;
    check(read(group, &mut event) == Err(EAGAIN) && mark(0x80, 0) == 0)?;
    close(group)
}
