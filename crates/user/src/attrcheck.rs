//! Exercise the native file_attr ABI alongside fsxattr and ext2 flags.
use crate::atcheck::{at, metadata, open_at, p};
use user::*;

const GETFLAGS: usize = 0x8008_6601;
const SETFLAGS: usize = 0x4008_6602;
const FSGETXATTR: usize = 0x801c_581f;
const FSSETXATTR: usize = 0x401c_5820;
const LOCK: u64 = 0x08;
const ONLY_APPEND: u64 = 0x10;
const NO_ATIME: u64 = 0x40;
const NO_DUMP: u64 = 0x80;

macro_rules! check {
    ($ok:expr) => {
        if !$ok {
            error!("attrcheck failed at line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn set(fd: usize, flags: u64) -> Result<usize> {
    let fields = [flags, 0, 0];
    cvt(syscall5(
        FILE_SETATTR,
        fd,
        0,
        fields.as_ptr() as usize,
        24,
        AT_EMPTY_PATH,
    ))
}
fn get(fd: usize) -> Result<u64> {
    let mut fields = [u64::MAX; 4];
    cvt(syscall5(
        FILE_GETATTR,
        fd,
        0,
        fields.as_mut_ptr() as usize,
        32,
        AT_EMPTY_PATH,
    ))?;
    check!(fields[1..] == [0; 3]);
    Ok(fields[0])
}
fn statx(fd: usize, flags: u64) -> Result<()> {
    let mut sx = [0u64; 32];
    at(
        STATX,
        fd,
        c"",
        AT_EMPTY_PATH,
        0x7ff,
        sx.as_mut_ptr() as usize,
    )?;
    check!(sx[7] & 0x70 == 0x70 && sx[1] & 0x70 == flags);
    Ok(())
}

fn formats(dir: usize, file: usize) -> Result<()> {
    let mut data = [0u64; 4];
    let addr = data.as_mut_ptr() as usize;
    check!(at(FILE_GETATTR, dir, c"data", addr, 23, 0) == Err(EINVAL));
    check!(at(FILE_GETATTR, dir, c"data", addr, PAGE + 1, 0) == Err(E2BIG));
    check!(at(FILE_GETATTR, dir, c"data", addr, 24, 1) == Err(EINVAL));
    check!(at(FILE_GETATTR, dir, c"data", 1, 24, 0) == Err(EFAULT));
    check!(at(FILE_GETATTR, dir, c"soft", addr, 24, AT_SYMLINK_NOFOLLOW) == Err(EOPNOTSUPP));
    check!(at(FILE_GETATTR, dir, c"/proc/self/status", addr, 24, 0) == Err(EOPNOTSUPP));
    data[3] = 1;
    check!(at(FILE_SETATTR, dir, c"data", data.as_ptr() as usize, 32, 0) == Err(E2BIG));
    check!(set(file, 1 << 45) == Err(EINVAL));
    check!(set(file, 0x20) == Err(EOPNOTSUPP));
    check!(get(file)? == 0);
    let times = [100u64, 0, 101, 0];
    at(UTIMENSAT, dir, c"data", times.as_ptr() as usize, 0, 0)?;
    let via_link = [NO_ATIME, 0, 0];
    at(
        FILE_SETATTR,
        dir,
        c"soft",
        via_link.as_ptr() as usize,
        24,
        0,
    )?;
    let path = open_at(dir, c"data", O_PATH)?;
    check!(get(path)? == NO_ATIME);
    check!(syscall(IOCTL, path, GETFLAGS, addr) == EBADF);
    close(path)?;

    let mut raw = [u32::MAX; 7];
    cvt(syscall(IOCTL, file, GETFLAGS, raw.as_mut_ptr() as usize))?;
    check!(raw[0] == 0x80 && raw[1] == u32::MAX);
    raw[0] = 0xc0;
    cvt(syscall(IOCTL, file, SETFLAGS, raw.as_ptr() as usize))?;
    check!(get(file)? == NO_ATIME | NO_DUMP);
    statx(file, 0x40)?;
    cvt(syscall(LSEEK, file, 0, 0))?;
    check!(read(file, &mut [0; 1])? == 1 && metadata(file, c"", AT_EMPTY_PATH)?.atime == 100);
    raw[0] = 0;
    cvt(syscall(IOCTL, file, FSGETXATTR, raw.as_mut_ptr() as usize))?;
    check!(raw == [0xc0, 0, 0, 0, 0, 0, 0]);
    raw[0] = NO_DUMP as u32;
    cvt(syscall(IOCTL, file, FSSETXATTR, raw.as_ptr() as usize))?;
    check!(get(file)? == NO_DUMP);
    cvt(syscall(IOCTL, file, GETFLAGS, raw.as_mut_ptr() as usize))?;
    check!(raw[0] == 0x40);
    set(file, 0)?;
    Ok(())
}

fn permission(file: usize) -> Result<()> {
    let mut header = [0x2008_0522u32, 0];
    let mut data = [0u32; 6];
    let hdr = header.as_mut_ptr() as usize;
    cvt(syscall(CAPGET, hdr, data.as_mut_ptr() as usize, 0))?;
    data[0] &= !(1 << 9);
    cvt(syscall(CAPSET, hdr, data.as_ptr() as usize, 0))?;
    check!(set(file, LOCK) == Err(EPERM) && set(file, ONLY_APPEND) == Err(EPERM));
    set(file, NO_DUMP)?;
    cvt(syscall(SETUID, 1234, 0, 0))?;
    check!(set(file, 0) == Err(EPERM));
    Ok(())
}

fn mappings(dir: usize, file: usize) -> Result<()> {
    let read_only = open_at(dir, c"data", RDONLY)?;
    let alias = cvt(syscall6(MMAP, [0, PAGE, 1, 1, read_only, 0]))?;
    let writer = cvt(syscall6(MMAP, [0, PAGE, 3, 1, file, 0]))?;
    check!(set(file, LOCK) == Err(EBUSY));
    cvt(syscall(MPROTECT, writer, PAGE, 0))?;
    check!(set(file, ONLY_APPEND) == Err(EBUSY));
    cvt(syscall(MUNMAP, writer, PAGE, 0))?;
    set(file, LOCK | NO_DUMP)?;
    statx(file, 0x50)?;
    check!(syscall(MPROTECT, alias, PAGE, 3) == EACCES);
    cvt(syscall(MUNMAP, alias, PAGE, 0))?;
    close(read_only)?;
    check!(syscall6(MMAP, [0, PAGE, 3, 1, file, 0]) == EPERM);
    let shared = cvt(syscall6(MMAP, [0, PAGE, 1, 1, file, 0]))?;
    check!(syscall(MPROTECT, shared, PAGE, 3) == EACCES);
    cvt(syscall(MUNMAP, shared, PAGE, 0))?;
    let private = cvt(syscall6(MMAP, [0, PAGE, 3, 2, file, 0]))?;
    // SAFETY: the first page of this private mapping is writable until munmap.
    unsafe { (private as *mut u8).write_volatile(0) };
    cvt(syscall(MUNMAP, private, PAGE, 0))?;
    Ok(())
}

fn blocked(dir: usize, file: usize) -> Result<()> {
    check!(write(file, b"!") == Err(EPERM));
    check!(syscall5(PWRITE64, file, p(c"!"), 1, 0, 0) == EPERM);
    check!(syscall(FTRUNCATE, file, 0, 0) == EPERM);
    check!(syscall5(FALLOCATE, file, 0, 0, PAGE, 0) == EPERM);
    check!(syscall(FCHMOD, file, 0o400, 0) == EPERM);
    check!(syscall(FCHOWN, file, 111, 111) == EPERM);
    check!(syscall5(FSETXATTR, file, p(c"user.probe"), p(c"x"), 1, 0) == EPERM);
    check!(at(UTIMENSAT, dir, c"data", 0, 0, 0) == Err(EPERM));
    check!(open_at(dir, c"data", WRONLY) == Err(EPERM));
    check!(open_at(dir, c"data", APPEND | TRUNC | WRONLY) == Err(EPERM));
    check!(at(LINKAT, dir, c"data", dir, p(c"hard"), 0) == Err(EPERM));
    check!(at(UNLINKAT, dir, c"data", 0, 0, 0) == Err(EPERM));
    check!(at(RENAMEAT, dir, c"data", dir, p(c"other"), 0) == Err(EPERM));
    check!(at(RENAMEAT, dir, c"soft", dir, p(c"data"), 0) == Err(EPERM));
    check!(at(RENAMEAT2, dir, c"soft", dir, p(c"data"), 2) == Err(EPERM));
    Ok(())
}

fn append(dir: usize, file: usize) -> Result<()> {
    check!(at(FACCESSAT2, dir, c"data", 2, 0, 0) == Err(EACCES));
    check!(open_at(dir, c"data", APPEND | WRONLY) == Err(EPERM));
    set(file, ONLY_APPEND)?;
    statx(file, 0x20)?;
    blocked(dir, file)?;
    let out = open_at(dir, c"data", WRONLY | APPEND)?;
    check!(syscall(FCNTL, out, 4, 0) == EPERM);
    let iov = [p(c"!"), 1usize];
    check!(syscall6(PWRITEV2, [out, iov.as_ptr() as usize, 1, 0, 0, 0x20]) == EPERM);
    write(out, b"!")?;
    close(out)?;
    let mut buf = [0u8; 5];
    cvt(syscall(LSEEK, file, 0, 0))?;
    check!(read(file, &mut buf)? == 5 && &buf == b"safe!");
    set(file, 0)?;
    cvt(syscall(FTRUNCATE, file, 0, 0))?;
    write(file, b"ok")?;
    Ok(())
}

fn directories(dir: usize) -> Result<()> {
    set(dir, LOCK)?;
    check!(open_at(dir, c"new", CREAT | RDWR) == Err(EPERM));
    check!(open_at(dir, c".", TMPFILE | RDWR) == Err(EPERM));
    set(dir, ONLY_APPEND | NO_DUMP | NO_ATIME)?;
    for (path, mode) in [(c"new", CREAT | EXCL), (c".", TMPFILE)] {
        let fd = open_at(dir, path, mode | RDWR)?;
        check!(get(fd)? == NO_DUMP | NO_ATIME);
        close(fd)?;
    }
    check!(at(UNLINKAT, dir, c"new", 0, 0, 0) == Err(EPERM));
    check!(at(RENAMEAT, dir, c"data", dir, p(c"next"), 0) == Err(EPERM));
    set(dir, 0)?;
    for path in [c"new", c"soft", c"data"] {
        at(UNLINKAT, dir, path, 0, 0, 0)?;
    }
    Ok(())
}

pub fn run() -> Result<()> {
    let point = c"/tmp/attr-probe";
    at(MKDIRAT, AT_FDCWD, point, 0o700, 0, 0)?;
    let dir = open_at(AT_FDCWD, point, DIRECTORY)?;
    let file = open_at(dir, c"data", CREAT | EXCL | RDWR)?;
    write(file, b"safe")?;
    cvt(syscall(SYMLINKAT, p(c"data"), dir, p(c"soft")))?;
    formats(dir, file)?;
    let pid = fork()?;
    if pid == 0 {
        exit(usize::from(permission(file).is_err()));
    }
    check!(wait(pid, 0)?.1 == 0 && get(file)? == NO_DUMP);
    mappings(dir, file)?;
    blocked(dir, file)?;
    append(dir, file)?;
    close(file)?;
    directories(dir)?;
    close(dir)?;
    cvt(syscall5(MOUNT, p(c"/dev/ram"), p(point), p(c"ext2"), 1, 0))?;
    let root = open_at(AT_FDCWD, point, DIRECTORY)?;
    check!(get(root)? == 0 && set(root, NO_ATIME) == Err(EROFS));
    close(root)?;
    cvt(syscall(UMOUNT, p(point), 0, 0))?;
    at(UNLINKAT, AT_FDCWD, point, AT_REMOVEDIR, 0, 0)?;
    Ok(())
}
