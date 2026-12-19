//! Native preadv, pwritev, preadv2, and pwritev2 from ring 3.
use user::{net::*, *};

const CURRENT: usize = usize::MAX;
const RWF_DSYNC: usize = 2;
const RWF_SYNC: usize = 4;
const RWF_NOWAIT: usize = 8;
const RWF_APPEND: usize = 16;
const RWF_NOAPPEND: usize = 32;
const RWF_NOSIGNAL: usize = 0x100;
type Vector = [usize; 2];

macro_rules! ensure {
    ($condition:expr) => {
        if !($condition) {
            user::error!("vectorcheck failed on line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn input(s: &[u8]) -> Vector {
    [s.as_ptr() as usize, s.len()]
}
fn output(s: &mut [u8]) -> Vector {
    [s.as_mut_ptr() as usize, s.len()]
}
fn io(op: usize, fd: usize, vec: &[Vector], pos: usize, flags: usize) -> Result<usize> {
    // On x86-64 an arbitrary fifth argument cannot affect the offset.
    cvt(syscall6(
        op,
        [fd, vec.as_ptr() as usize, vec.len(), pos, 0x3456, flags],
    ))
}
fn position(fd: usize) -> Result<usize> {
    cvt(syscall(LSEEK, fd, 0, 1))
}

fn file_offsets(fd: usize) -> Result<()> {
    write(fd, b"0123456789")?;
    let alias = cvt(syscall(DUP, fd, 0, 0))?;
    cvt(syscall(LSEEK, fd, 2, 0))?;
    let mut a = [0; 1];
    let mut b = [0; 2];
    let parts = [output(&mut a), [0, 0], output(&mut b)];
    ensure!(io(PREADV, alias, &parts, 1, 0)? == 3 && a == *b"1" && b == *b"23");
    ensure!(io(PREADV, fd, &parts, 1 << 32, 0)? == 0 && position(alias)? == 2);
    let src = [input(b"A"), input(b"BC")];
    ensure!(io(PWRITEV, fd, &src, 4, 0)? == 3 && position(alias)? == 2);
    ensure!(io(PREADV2, alias, &parts, CURRENT, 0)? == 3 && a == *b"2" && b == *b"3A");
    ensure!(position(fd)? == 5);
    ensure!(io(PWRITEV2, alias, &src, CURRENT, 0)? == 3 && position(fd)? == 8);
    ensure!(io(PWRITEV2, fd, &src[..1], 0, RWF_APPEND | RWF_DSYNC)? == 1);
    ensure!(position(alias)? == 8);
    ensure!(io(PWRITEV2, fd, &src[1..], CURRENT, RWF_APPEND)? == 2);
    ensure!(position(alias)? == 13 && syscall(FCNTL, alias, 3, 0) as usize & APPEND == 0);
    cvt(syscall(FCNTL, fd, 4, APPEND))?;
    ensure!(io(PWRITEV, alias, &src, 0, 0)? == 3);
    ensure!(io(PWRITEV2, alias, &src, 0, RWF_NOAPPEND | RWF_SYNC)? == 3);
    ensure!(position(fd)? == 13 && syscall(FCNTL, fd, 3, 0) as usize & APPEND != 0);
    let mut buf = [0; 17];
    ensure!(io(PREADV2, fd, &[output(&mut buf)], 0, 0)? == 16);
    ensure!(&buf == b"ABC3AABC89ABCABC\0");
    ensure!(io(PWRITEV2, alias, &[[0, 1]], 1, RWF_NOAPPEND) == Err(EFAULT));
    ensure!(position(fd)? == 13 && syscall(FCNTL, fd, 3, 0) as usize & APPEND != 0);
    cvt(syscall(FCNTL, fd, 4, 0))?;
    close(alias)
}

fn limits(fd: usize) -> Result<()> {
    let src = [input(b"X")];
    let pos = position(fd)?;
    ensure!(io(PREADV, fd, &[], CURRENT, 0) == Err(EINVAL));
    ensure!(io(PWRITEV, fd, &src, CURRENT, 0) == Err(EINVAL));
    ensure!(io(PREADV2, fd, &[], CURRENT - 1, 0) == Err(EINVAL));
    ensure!(io(PWRITEV2, fd, &src, 0, RWF_APPEND | RWF_NOAPPEND) == Err(EINVAL));
    for unsupported in [RWF_NOWAIT, 0x40, 0x80, 0x8000] {
        ensure!(io(PWRITEV2, fd, &src, 0, unsupported) == Err(EOPNOTSUPP));
    }
    ensure!(syscall5(PREADV, fd, 0, 1, 0, 0) == EFAULT);
    ensure!(syscall5(PWRITEV, fd, 0, 1025, 0, 0) == EINVAL);
    ensure!(io(PREADV2, fd, &[[0, usize::MAX]], 0, 0) == Err(EINVAL));
    ensure!(io(PREADV, fd, &[], 3, 0)? == 0);
    let mut prefix = [0; 2];
    ensure!(io(PREADV, fd, &[output(&mut prefix), [0, 1]], 1, 0)? == 2);
    ensure!(prefix == *b"BC" && position(fd)? == pos);

    // One iovec may exceed the internal transfer buffer.
    let large = [0x5a; PAGE + 31];
    let mut copy = [0; PAGE + 31];
    ensure!(io(PWRITEV2, fd, &[input(&large)], 9, 0)? == large.len());
    ensure!(io(PREADV2, fd, &[output(&mut copy)], 9, 0)? == copy.len());
    ensure!(copy == large && position(fd)? == pos);
    Ok(())
}

fn pipes() -> Result<()> {
    let mut fds = [0i32; 2];
    cvt(syscall(PIPE, fds.as_mut_ptr() as usize, 0, 0))?;
    let [r, w] = fds.map(|x| x as usize);
    let mut data = [0; PAGE];
    let dest = [output(&mut data)];
    let src = [input(b"A"), input(b"BC")];
    ensure!(io(PREADV, r, &dest, 0, 0) == Err(ESPIPE));
    ensure!(io(PWRITEV2, w, &src, 0, 0) == Err(ESPIPE));
    ensure!(io(PREADV2, r, &dest, CURRENT, RWF_NOWAIT) == Err(EAGAIN));
    write(w, &[7; PAGE - 2])?;
    // The first vector fits but the complete write is atomic.
    ensure!(io(PWRITEV2, w, &src, CURRENT, RWF_NOWAIT) == Err(EAGAIN));
    ensure!(read(r, &mut data)? == PAGE - 2 && data[..PAGE - 2].iter().all(|&x| x == 7));
    ensure!(io(PWRITEV2, w, &[input(b"A"), [0, 1]], CURRENT, 0) == Err(EFAULT));
    ensure!(io(PREADV2, r, &dest, CURRENT, RWF_NOWAIT) == Err(EAGAIN));
    ensure!(io(PWRITEV2, w, &src, CURRENT, 0)? == 3);
    ensure!(io(PREADV2, r, &dest, CURRENT, 0)? == 3 && &data[..3] == b"ABC");
    for fd in [r, w] {
        ensure!(syscall(FCNTL, fd, 3, 0) as usize & NONBLOCK == 0);
    }
    close(r)?;
    let sigpipe = 1u64 << 12;
    let mut old = 0u64;
    cvt(syscall5(
        SIGPROCMASK,
        0,
        (&raw const sigpipe) as usize,
        (&raw mut old) as usize,
        8,
        0,
    ))?;
    ensure!(io(PWRITEV2, w, &src, CURRENT, RWF_NOSIGNAL) == Err(EPIPE));
    let mut pending = 0u64;
    cvt(syscall(SIGPENDING, (&raw mut pending) as usize, 8, 0))?;
    ensure!(pending & sigpipe == 0);
    cvt(syscall5(SIGPROCMASK, 2, (&raw const old) as usize, 0, 8, 0))?;
    close(w)
}

fn datagrams() -> Result<()> {
    let mut pair = [0i32; 2];
    call(SOCKETPAIR, &[AF_UNIX, DGRAM, 0, pair.as_mut_ptr() as usize])?;
    let [a, b] = pair.map(|x| x as usize);
    let src = [input(b"abc"), input(b"d")];
    let mut head = [0; 1];
    let mut rest = [0; 5];
    let dest = [output(&mut head), output(&mut rest)];
    ensure!(io(PREADV2, b, &dest, CURRENT, RWF_NOWAIT) == Err(EAGAIN));
    ensure!(io(PWRITEV2, a, &src, CURRENT, RWF_NOSIGNAL)? == 4);
    ensure!(io(PREADV2, b, &dest, CURRENT, RWF_NOWAIT)? == 4);
    ensure!(head == *b"a" && rest == *b"bcd\0\0");
    ensure!(syscall(FCNTL, b, 3, 0) as usize & NONBLOCK == 0);
    close(a)?;
    close(b)
}

pub fn run() -> Result<()> {
    let path = "/tmp/vectorcheck";
    let fd = open(path, CREAT | EXCL | RDWR)?;
    path_call(UNLINK, path, 0)?;
    file_offsets(fd)?;
    limits(fd)?;
    close(fd)?;
    pipes()?;
    datagrams()
}
