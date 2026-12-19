//! Exercise file offsets and pipe contents through the x86-64 ABI.
use user::{net::*, *};

const NOWAIT: usize = 2;
macro_rules! ensure {
    ($condition:expr) => {
        if !($condition) {
            user::error!("transfercheck failed on line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn temporary(path: &str) -> Result<usize> {
    let fd = open(path, RDWR | CREAT | EXCL)?;
    path_call(UNLINK, path, 0)?;
    Ok(fd)
}
fn pipe(flags: usize) -> Result<[usize; 2]> {
    let mut fds = [0i32; 2];
    cvt(syscall(PIPE2, fds.as_mut_ptr() as usize, flags, 0))?;
    Ok(fds.map(|n| n as usize))
}
fn position(fd: usize) -> Result<usize> {
    cvt(syscall(LSEEK, fd, 0, 1))
}
fn offset(n: &mut i64) -> usize {
    (n as *mut i64) as usize
}
fn files(src: usize, dst: usize) -> Result<()> {
    write(src, b"0123456789")?;
    cvt(syscall(LSEEK, src, 2, 0))?;
    let (mut a, mut b) = (3i64, 5i64);
    let copy = |args| syscall6(COPY_FILE_RANGE, args);
    ensure!(copy([src, offset(&mut a), dst, offset(&mut b), 4, 0]) == 4);
    ensure!(a == 7 && b == 9 && position(src)? == 2 && position(dst)? == 0);
    ensure!(copy([src, 0, dst, 0, 1, 1]) == EINVAL);
    ensure!(copy([src, 0, dst, 1, 1, 0]) == EFAULT);
    a = -1;
    ensure!(copy([src, offset(&mut a), dst, 0, 1, 0]) == EINVAL);
    a = 3;
    ensure!(copy([src, 0, src, offset(&mut a), 2, 0]) == EINVAL);
    ensure!(a == 3 && position(src)? == 2 && position(dst)? == 0);
    let alias = cvt(syscall(DUP, src, 0, 0))?;
    a = 1;
    ensure!(syscall5(SENDFILE, dst, alias, offset(&mut a), 3, 0) == 3);
    ensure!(a == 4 && position(src)? == 2 && position(dst)? == 3);
    ensure!(copy([alias, 0, dst, 0, 2, 0]) == 2 && position(src)? == 4 && position(dst)? == 5);
    let mut buf = [0u8; 9];
    ensure!(syscall5(PREAD64, dst, buf.as_mut_ptr() as usize, buf.len(), 0, 0) == 9);
    ensure!(&buf == b"123233456");
    a = 10;
    ensure!(syscall5(SENDFILE, dst, src, offset(&mut a), 1, 0) == 0 && position(dst)? == 5);
    cvt(syscall(FCNTL, dst, 4, APPEND))?;
    ensure!(
        syscall5(SENDFILE, dst, src, 0, 1, 0) == EINVAL && copy([src, 0, dst, 0, 1, 0]) == EBADF
    );
    cvt(syscall(FCNTL, dst, 4, 0))?;
    close(alias)
}

fn pipes(src: usize, dst: usize) -> Result<()> {
    let [r, w] = pipe(0)?;
    let [other, out] = pipe(0)?;
    let splice = |args| syscall6(SPLICE, args);
    ensure!(splice([r, 0, w, 0, 1, 0]) == EINVAL);
    ensure!(splice([src, 0, dst, 0, 1, 0]) == EINVAL);
    ensure!(splice([r, 1, out, 0, 1, 0]) == ESPIPE);
    ensure!(splice([r, 0, out, 0, 1, 16]) == EINVAL);
    ensure!(syscall5(TEE, r, w, 1, 0, 0) == EINVAL);
    ensure!(syscall5(TEE, r, out, 1, NOWAIT, 0) == EAGAIN);
    let tx = [[b"ab".as_ptr() as usize, 2], [b"cdef".as_ptr() as usize, 4]];
    let p = tx.as_ptr() as usize;
    ensure!(syscall5(VMSPLICE, src, p, 2, 0, 0) == EBADF);
    ensure!(syscall5(VMSPLICE, w, p, 2, 8, 0) == EOPNOTSUPP);
    ensure!(syscall5(VMSPLICE, w, p, 2, 0, 0) == 6);
    ensure!(syscall5(TEE, r, out, 3, 0, 0) == 3);
    ensure!(splice([r, 0, out, 0, 4, 0]) == 4);
    let mut buf = [0u8; 7];
    ensure!(read(other, &mut buf)? == 7 && &buf == b"abcabcd");
    let rx = [
        [buf.as_mut_ptr() as usize, 1],
        [buf[3..].as_mut_ptr() as usize, 1],
    ];
    ensure!(syscall5(VMSPLICE, r, rx.as_ptr() as usize, 2, 0, 0) == 2);
    ensure!(buf[0] == b'e' && buf[3] == b'f');
    ensure!(syscall5(VMSPLICE, r, rx.as_ptr() as usize, 2, NOWAIT, 0) == EAGAIN);
    ensure!(syscall(FCNTL, r, 3, 0) as usize & NONBLOCK == 0);
    let (mut a, mut b) = (0, 0);
    ensure!(splice([src, offset(&mut a), w, 0, 3, 0]) == 3 && a == 3);
    ensure!(splice([r, 0, dst, 1, 3, 0]) == EFAULT);
    ensure!(splice([r, 0, dst, offset(&mut b), 3, 0]) == 3 && b == 3);
    ensure!(position(src)? == 4 && position(dst)? == 5);
    ensure!(syscall5(PREAD64, dst, buf.as_mut_ptr() as usize, 3, 0, 0) == 3 && &buf[..3] == b"012");
    close(w)?;
    ensure!(splice([r, 0, out, 0, 4, 0]) == 0);
    close(r)?;
    close(other)?;
    close(out)
}

fn streams(src: usize) -> Result<()> {
    let mut pair = [0i32; 2];
    call(
        SOCKETPAIR,
        &[AF_UNIX, STREAM | NONBLOCK, 0, pair.as_mut_ptr() as usize],
    )?;
    let [a, b] = pair.map(|n| n as usize);
    let [r, w] = pipe(NONBLOCK)?;
    let mut pos = 4i64;
    ensure!(syscall5(SENDFILE, a, src, offset(&mut pos), 10, 0) == 6 && pos == 10);
    let mut padding = [7u8; 4094];
    write(w, &padding)?;
    // Only the accepted prefix may disappear from the socket.
    ensure!(syscall6(SPLICE, [b, 0, w, 0, 6, 0]) == 2);
    ensure!(syscall6(SPLICE, [b, 0, w, 0, 4, 0]) == EAGAIN);
    ensure!(read(r, &mut padding)? == 4094 && padding.iter().all(|&v| v == 7));
    let mut buf = [0u8; 6];
    ensure!(read(r, &mut buf)? == 2 && &buf[..2] == b"45");
    ensure!(syscall6(SPLICE, [b, 0, w, 0, 4, 0]) == 4);
    ensure!(syscall6(SPLICE, [r, 0, a, 0, 4, 0]) == 4);
    ensure!(read(b, &mut buf)? == 4 && &buf[..4] == b"6789");
    close(a)?;
    close(b)?;
    close(r)?;
    close(w)
}

fn shared_pages(src: usize, dst: usize) -> Result<()> {
    let from = cvt(syscall6(MMAP, [0, PAGE, 3, 1, src, 0]))?;
    let to = cvt(syscall6(MMAP, [0, PAGE, 1, 1, dst, 0]))?;
    // SAFETY: from is a fresh, writable shared mapping of the first page.
    unsafe {
        (from as *mut u8).write_volatile(b'X');
    }
    let (mut a, mut b) = (0, 0);
    ensure!(
        syscall6(
            COPY_FILE_RANGE,
            [src, offset(&mut a), dst, offset(&mut b), 1, 0]
        ) == 1
    );
    // SAFETY: to remains mapped for reading until munmap below.
    let first = unsafe { (to as *const u8).read_volatile() };
    ensure!(first == b'X');
    cvt(syscall(MUNMAP, from, PAGE, 0))?;
    cvt(syscall(MUNMAP, to, PAGE, 0))?;
    Ok(())
}

fn blocking(dst: usize) -> Result<()> {
    let [reader, writer] = pipe(0)?;
    let child = fork()?;
    if child == 0 {
        let result = close(reader).and_then(|_| {
            cvt(syscall(SLEEP, 2, 0, 0))?;
            write(writer, b"wake")
        });
        exit(usize::from(result.is_err()));
    }
    close(writer)?;
    let mut pos = 0;
    ensure!(syscall6(SPLICE, [reader, 0, dst, offset(&mut pos), 6, 0]) == 4);
    ensure!(pos == 4 && wait(child, 0)?.1 == 0);
    ensure!(syscall6(SPLICE, [reader, 0, dst, offset(&mut pos), 6, 0]) == 0);
    let mut buf = [0u8; 4];
    ensure!(syscall5(PREAD64, dst, buf.as_mut_ptr() as usize, 4, 0, 0) == 4 && &buf == b"wake");
    close(reader)
}

pub fn run() -> Result<()> {
    let src = temporary("/tmp/transfer-in")?;
    let dst = temporary("/tmp/transfer-out")?;
    files(src, dst)?;
    pipes(src, dst)?;
    streams(src)?;
    shared_pages(src, dst)?;
    blocking(dst)?;
    close(src)?;
    close(dst)
}
