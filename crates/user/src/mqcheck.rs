//! Native POSIX message queue tests. mq_open takes the component after
//! libc has stripped the leading slash of the public name.
use user::*;

const NAME: &core::ffi::CStr = c"rustlinux-test";
const EXPIRED: [u64; 2] = [0; 2];
const ATTR: [usize; 8] = [0, 3, 8, 0, 0, 0, 0, 0];
const TOKEN: u64 = 0xabcd_9876_1234_5678;

macro_rules! ensure {
    ($ok:expr) => {
        if !($ok) {
            user::error!("mqcheck failed on line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn queue(flags: usize, attr: Option<&[usize; 8]>) -> Result<usize> {
    cvt(syscall5(
        MQ_OPEN,
        NAME.as_ptr() as usize,
        flags,
        0o600,
        attr.map_or(0, |a| a.as_ptr() as usize),
        0,
    ))
}
fn unlink() -> Result<usize> {
    cvt(syscall(MQ_UNLINK, NAME.as_ptr() as usize, 0, 0))
}
fn attrs(fd: usize, flags: Option<usize>) -> Result<[usize; 8]> {
    let mut old = [usize::MAX; 8];
    let mut new = [0; 8];
    let ptr = if let Some(value) = flags {
        new[0] = value;
        new.as_ptr() as usize
    } else {
        0
    };
    cvt(syscall(MQ_GETSETATTR, fd, ptr, old.as_mut_ptr() as usize))?;
    Ok(old)
}
fn stat(fd: usize) -> Result<Stat> {
    let mut buf = Stat::default();
    cvt(syscall(FSTAT, fd, (&raw mut buf) as usize, 0))?;
    Ok(buf)
}
fn send(fd: usize, data: &[u8], priority: usize) -> Result<usize> {
    cvt(syscall5(
        MQ_TIMEDSEND,
        fd,
        data.as_ptr() as usize,
        data.len(),
        priority,
        0,
    ))
}
fn receive(fd: usize, data: &mut [u8], timeout: usize) -> Result<(usize, u32)> {
    let mut prio = u32::MAX;
    let n = cvt(syscall5(
        MQ_TIMEDRECEIVE,
        fd,
        data.as_mut_ptr() as usize,
        data.len(),
        (&raw mut prio) as usize,
        timeout,
    ))?;
    Ok((n, prio))
}
fn expect(fd: usize, text: &[u8], priority: u32) -> Result<()> {
    let mut buf = [0; 8];
    ensure!(receive(fd, &mut buf, EXPIRED.as_ptr() as usize)? == (text.len(), priority));
    ensure!(&buf[..text.len()] == text);
    Ok(())
}
fn ready(fd: usize) -> Result<usize> {
    let mut pollfd = fd | (5usize << 32);
    cvt(syscall(POLL, (&raw mut pollfd) as usize, 1, 0))?;
    Ok(pollfd >> 48)
}
fn epoll(ep: usize) -> Result<usize> {
    let mut record = [0u32; 3];
    let n = cvt(syscall5(
        EPOLL_WAIT,
        ep,
        record.as_mut_ptr() as usize,
        1,
        0,
        0,
    ))?;
    ensure!(n == 0 || record == [1, 0xab, 0]);
    Ok(n)
}

fn names() -> Result<()> {
    ensure!(queue(RDWR, None) == Err(ENOENT));
    ensure!(unlink() == Err(ENOENT));
    ensure!(syscall5(MQ_OPEN, 0, CREAT, 0, 0, 0) == EFAULT);
    ensure!(syscall5(MQ_OPEN, c"/bad".as_ptr() as usize, CREAT, 0, 0, 0) == EACCES);
    ensure!(syscall5(MQ_OPEN, NAME.as_ptr() as usize, CREAT, 0, 1, 0) == EFAULT);
    ensure!(queue(CREAT, Some(&[0; 8])) == Err(EINVAL));
    ensure!(queue(CREAT | RDWR | 0x8000_0000, None) == Err(EINVAL));
    let mut original = [0usize; 2];
    cvt(syscall(GETRLIMIT, 12, original.as_mut_ptr() as usize, 0))?;
    let small = [3 * (8 + 96) - 1, original[1]];
    cvt(syscall(SETRLIMIT, 12, small.as_ptr() as usize, 0))?;
    ensure!(queue(CREAT | RDWR, Some(&ATTR)) == Err(EMFILE));
    cvt(syscall(SETRLIMIT, 12, original.as_ptr() as usize, 0))?;
    ensure!(queue(RDWR, None) == Err(ENOENT));
    Ok(())
}

fn order(fd: usize) -> Result<()> {
    ensure!(queue(CREAT | EXCL, None) == Err(EEXIST));
    let reader = queue(RDONLY | NONBLOCK, None)?;
    let writer = queue(WRONLY | NONBLOCK, None)?;
    let alias = cvt(syscall(DUP, fd, 0, 0))?;
    ensure!(syscall(FCNTL, fd, 1, 0) == 1 && syscall(FCNTL, alias, 1, 0) == 0);
    ensure!(attrs(alias, Some(NONBLOCK))? == ATTR && attrs(fd, None)?[0] == NONBLOCK);
    ensure!(attrs(fd, Some(CLOEXEC)) == Err(EINVAL));
    ensure!(attrs(fd, Some(0))?[0] == NONBLOCK && attrs(reader, None)?[0] == NONBLOCK);
    let meta = stat(fd)?;
    ensure!(meta.ino == stat(reader)?.ino && meta.mode == 0o100600 && meta.size == 80);
    ensure!(send(reader, b"x", 0) == Err(EBADF));
    ensure!(receive(writer, &mut [0; 8], 0) == Err(EBADF));
    ensure!(receive(reader, &mut [0; 7], 0) == Err(EMSGSIZE));
    ensure!(receive(reader, &mut [0; 8], EXPIRED.as_ptr() as usize) == Err(EAGAIN));
    ensure!(receive(fd, &mut [0; 8], EXPIRED.as_ptr() as usize) == Err(ETIMEDOUT));
    let bad = [0u64, 1_000_000_000];
    ensure!(receive(fd, &mut [0; 8], bad.as_ptr() as usize) == Err(EINVAL));
    ensure!(send(writer, &[0; 9], 1) == Err(EMSGSIZE));
    ensure!(send(writer, b"x", 32768) == Err(EINVAL));
    ensure!(syscall5(MQ_TIMEDSEND, writer, 0, 1, 0, 0) == EFAULT);
    ensure!(ready(fd)? == 4);
    let ep = cvt(syscall(EPOLL_CREATE1, 0, 0, 0))?;
    let interest = [1u32 | (1 << 31), 0xab, 0];
    cvt(syscall5(
        EPOLL_CTL,
        ep,
        1,
        reader,
        interest.as_ptr() as usize,
        0,
    ))?;
    ensure!(epoll(ep)? == 0);
    send(writer, b"lo", 1)?;
    ensure!(epoll(ep)? == 1 && epoll(ep)? == 0 && ready(alias)? == 5);
    send(writer, b"hiA", 32767)?;
    send(fd, b"hiB", 32767)?;
    ensure!(ready(fd)? == 1 && attrs(alias, None)?[3] == 3);
    ensure!(send(writer, b"x", 0) == Err(EAGAIN));
    ensure!(syscall5(MQ_TIMEDSEND, fd, 0, 0, 0, EXPIRED.as_ptr() as usize) == ETIMEDOUT);
    let mut status = [0; 80];
    let n = read(reader, &mut status)?;
    ensure!(status[..n].starts_with(b"QSIZE:8 ") && read(reader, &mut status)? == 0);
    ensure!(syscall5(MQ_TIMEDRECEIVE, reader, 0, 8, 0, 0) == EFAULT);
    ensure!(
        syscall5(
            MQ_TIMEDRECEIVE,
            reader,
            status.as_mut_ptr() as usize,
            8,
            1,
            0
        ) == EFAULT
    );
    expect(reader, b"hiA", 32767)?;
    expect(alias, b"hiB", 32767)?;
    expect(fd, b"lo", 1)?;
    ensure!(ready(fd)? == 4 && epoll(ep)? == 0);
    send(writer, &[], 0)?;
    ensure!(epoll(ep)? == 1);
    expect(fd, &[], 0)?;
    close(ep)?;
    close(reader)?;
    close(writer)?;
    close(alias)
}

fn notify(fd: usize, method: u64) -> Result<usize> {
    let event = [TOKEN, 10 | (method << 32), 0, 0, 0, 0, 0, 0];
    cvt(syscall(MQ_NOTIFY, fd, event.as_ptr() as usize, 0))
}
fn notifications(fd: usize) -> Result<()> {
    let mask = 1u64 << 9;
    let ptr = (&raw const mask) as usize;
    let mut old = 0u64;
    cvt(syscall5(SIGPROCMASK, 0, ptr, (&raw mut old) as usize, 8, 0))?;
    let signal = cvt(syscall5(SIGNALFD4, usize::MAX, ptr, 8, NONBLOCK, 0))?;
    ensure!(notify(fd, 3) == Err(EINVAL) && notify(fd, 2) == Err(EOPNOTSUPP));
    ensure!(syscall(MQ_NOTIFY, fd, 1, 0) == EFAULT);
    notify(fd, 1)?;
    ensure!(notify(fd, 0) == Err(EBUSY));
    cvt(syscall(MQ_NOTIFY, fd, 0, 0))?;
    let alias = cvt(syscall(DUP, fd, 0, 0))?;
    notify(fd, 0)?;
    close(alias)?;
    notify(fd, 0)?;
    let sender = fork()?;
    if sender == 0 {
        exit(usize::from(send(fd, b"A", 2).is_err()));
    }
    ensure!(wait(sender, 0)?.1 == 0);
    let mut record = [0u32; 32];
    ensure!(syscall(READ, signal, record.as_mut_ptr() as usize, 128) == 128);
    ensure!(record[0] == 10 && record[2] as i32 == -3 && record[3] == sender as u32);
    ensure!(record[12] == TOKEN as u32 && record[13] == (TOKEN >> 32) as u32);
    expect(fd, b"A", 2)?;
    send(fd, b"B", 0)?;
    ensure!(read(signal, &mut [0; 128]) == Err(EAGAIN));
    expect(fd, b"B", 0)?;

    // A blocked receiver has priority over a notification. Use a
    // separate pipe as a barrier before giving it a scheduler tick.
    notify(fd, 0)?;
    let mut gate = [0i32; 2];
    cvt(syscall(PIPE, gate.as_mut_ptr() as usize, 0, 0))?;
    let [r, w] = gate.map(|f| f as usize);
    let receiver = fork()?;
    if receiver == 0 {
        let mut buf = [0; 8];
        let success = close(r).is_ok()
            && write(w, b"!").is_ok()
            && receive(fd, &mut buf, 0) == Ok((1, 0))
            && buf[0] == b'C';
        exit(usize::from(!success));
    }
    close(w)?;
    ensure!(read(r, &mut [0; 1])? == 1);
    close(r)?;
    cvt(syscall(SLEEP, 3, 0, 0))?;
    send(fd, b"C", 0)?;
    ensure!(wait(receiver, 0)?.1 == 0 && read(signal, &mut [0; 128]) == Err(EAGAIN));
    ensure!(notify(fd, 1) == Err(EBUSY));
    send(fd, b"D", 0)?;
    ensure!(read(signal, &mut [0; 128])? == 128);
    expect(fd, b"D", 0)?;
    close(signal)?;
    cvt(syscall5(SIGPROCMASK, 2, (&raw const old) as usize, 0, 8, 0))?;
    Ok(())
}

fn lifetime(fd: usize) -> Result<()> {
    let user = fork()?;
    if user == 0 {
        let success = syscall(SETUID, 70_001, 0, 0) == 0
            && queue(RDONLY, None) == Err(EACCES)
            && unlink() == Err(EPERM)
            && send(fd, b"held", 1).is_ok();
        exit(usize::from(!success));
    }
    ensure!(wait(user, 0)?.1 == 0);
    unlink()?;
    ensure!(stat(fd)?.nlink == 0 && queue(RDONLY, None) == Err(ENOENT));
    let new = queue(CREAT | EXCL | RDWR | NONBLOCK, None)?;
    ensure!(
        stat(new)?.ino != stat(fd)?.ino && attrs(new, None)? == [NONBLOCK, 10, 8192, 0, 0, 0, 0, 0]
    );
    expect(fd, b"held", 1)?;
    close(fd)?;
    // Named queues and their frame-backed payload survive the final
    // close and can be reopened without a live descriptor.
    let mut data = [1; 8192];
    data[PAGE..].fill(2);
    send(new, &data, 9)?;
    close(new)?;
    let reopened = queue(RDWR, None)?;
    let mut output = [0; 8192];
    ensure!(receive(reopened, &mut output, 0)? == (8192, 9) && data == output);
    send(reopened, &data, 10)?;
    close(reopened)?;
    unlink()?;
    ensure!(queue(RDWR, None) == Err(ENOENT));
    Ok(())
}

pub fn run() -> Result<()> {
    names()?;
    let fd = queue(CREAT | EXCL | RDWR, Some(&ATTR))?;
    order(fd)?;
    notifications(fd)?;
    lifetime(fd)
}
