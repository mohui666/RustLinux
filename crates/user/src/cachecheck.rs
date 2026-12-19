//! Check data writeback boundaries independently of file position or
//! the dirty inodes that metadata operations may also produce.
use user::*;

macro_rules! check {
    ($ok:expr) => {
        if !$ok {
            error!("cachecheck failed at line {}\n", line!());
            return Err(EIO);
        }
    };
}
fn stats(fd: usize, pos: usize, len: usize) -> Result<[u64; 5]> {
    let range = [pos, len];
    let mut counters = [u64::MAX; 5];
    cvt(syscall5(
        CACHESTAT,
        fd,
        range.as_ptr() as usize,
        counters.as_mut_ptr() as usize,
        0,
        0,
    ))?;
    Ok(counters)
}
fn sync(fd: usize, offset: usize, len: usize, flags: usize) -> Result<usize> {
    cvt(syscall5(SYNC_FILE_RANGE, fd, offset, len, flags, 0))
}
pub fn run() -> Result<()> {
    let path = "/tmp/.cached";
    let fd = open(path, RDWR | CREAT | EXCL)?;
    let alias = cvt(syscall(DUP, fd, 0, 0))?;
    write(fd, b"a")?;
    cvt(syscall(LSEEK, fd, 2 * PAGE, 0))?;
    write(fd, b"z")?;
    check!(stats(fd, 0, 0)? == [2, 2, 0, 0, 0]);
    check!(stats(fd, PAGE, PAGE)? == [0; 5]);
    check!(stats(fd, PAGE - 1, 2)? == [1, 1, 0, 0, 0]);
    check!(sync(fd, 0, PAGE, 8) == Err(EINVAL) && sync(fd, usize::MAX, 1, 2) == Err(EINVAL));
    sync(alias, 0, 1, 7)?;
    check!(stats(fd, 0, 0)? == [2, 1, 0, 0, 0] && stats(fd, 0, PAGE)? == [1, 0, 0, 0, 0]);
    cvt(syscall(SYNCFS, fd, 0, 0))?;
    check!(stats(fd, 0, 0)? == [2, 0, 0, 0, 0]);
    let addr = cvt(syscall6(MMAP, [0, 3 * PAGE, 3, 1, fd, 0]))?;
    // SAFETY: all three pages are mapped shared and writable, and the
    // modified bytes lie within the file, including its sparse middle.
    unsafe {
        ((addr + PAGE + 1) as *mut u8).write_volatile(52);
        ((addr + 2 * PAGE) as *mut u8).write_volatile(53);
    }
    check!(stats(fd, 0, 0)? == [3, 2, 0, 0, 0]);
    sync(alias, PAGE, 1, 2)?;
    check!(stats(fd, 0, 0)? == [3, 1, 0, 0, 0]);
    sync(fd, 2 * PAGE, 0, 7)?;
    check!(stats(fd, 0, 0)? == [3, 0, 0, 0, 0]);
    cvt(syscall(MUNMAP, addr, 3 * PAGE, 0))?;
    let mut byte = 0u8;
    check!(syscall5(PREAD64, fd, (&raw mut byte) as usize, 1, PAGE + 1, 0) == 1 && byte == 52);
    cvt(syscall(READAHEAD, fd, PAGE - 1, 2 * PAGE))?;
    for mode in [2, 1, 5, 3, 4, 0] {
        cvt(syscall5(FADVISE64, alias, 0, 0, mode, 0))?;
    }
    check!(cvt(syscall(LSEEK, fd, 0, 1))? == 2 * PAGE + 1);
    check!(syscall5(FADVISE64, fd, 0, 0, 9, 0) == EINVAL);
    check!(syscall(READAHEAD, fd, usize::MAX, 1) == EINVAL);
    check!(syscall5(CACHESTAT, fd, 0, 0, 0, 0) == EFAULT);
    check!(syscall5(CACHESTAT, fd, 0, 0, 1, 0) == EINVAL);
    close(fd)?;
    check!(syscall(SYNCFS, fd, 0, 0) == EBADF);
    close(alias)?;
    let output = open(path, WRONLY)?;
    check!(syscall(READAHEAD, output, 0, PAGE) == EBADF);
    close(output)?;
    path_call(UNLINK, path, 0)?;
    Ok(())
}
