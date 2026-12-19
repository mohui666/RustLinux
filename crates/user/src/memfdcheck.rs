//! Memfd descriptors, anonymous mappings, file seals and ELF image lifetimes.
use crate::atcheck::{at, descriptor, metadata, open_at, p, target};
use core::ffi::CStr;
use user::*;

const ALLOW: usize = 2;
const NOEXEC: usize = 8;
const EXEC: usize = 16;
const SEAL: usize = 1;
const SHRINK: usize = 2;
const GROW: usize = 4;
const WRITES: usize = 8;
const FUTURE: usize = 16;
const MODE: usize = 32;

macro_rules! check {
    ($ok:expr) => {
        if !$ok {
            error!("memfdcheck failed at line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn create(label: &CStr, flags: usize) -> Result<usize> {
    cvt(syscall(MEMFD_CREATE, p(label), flags, 0))
}
fn add(fd: usize, seals: usize) -> Result<usize> {
    cvt(syscall(FCNTL, fd, 1033, seals))
}
fn get(fd: usize) -> Result<usize> {
    cvt(syscall(FCNTL, fd, 1034, 0))
}
fn statfs(fd: usize) -> Result<[u64; 2]> {
    let mut data = [0u64; 15];
    cvt(syscall(FSTATFS, fd, data.as_mut_ptr() as usize, 0))?;
    check!(data[0] == 0x0102_1994 && data[1] == PAGE as u64);
    Ok([data[3], data[6]])
}

fn labels(fds: usize) -> Result<()> {
    check!(syscall(MEMFD_CREATE, 1, 0, 0) == EFAULT);
    check!(create(c"bad", NOEXEC | EXEC) == Err(EINVAL));
    check!(create(c"bad", 1 << 26) == Err(EINVAL));
    check!(create(c"huge", 4) == Err(EOPNOTSUPP));
    let mut label = [b'x'; 251];
    label[250] = 0;
    check!(syscall(MEMFD_CREATE, label.as_ptr() as usize, 0, 0) == EINVAL);
    label[249] = 0;
    let max = cvt(syscall(MEMFD_CREATE, label.as_ptr() as usize, 0, 0))?;
    let mut name = [0; 3];
    let mut buf = [0; MAX_PATH];
    let full = target(fds, descriptor(max, &mut name)?, &mut buf)?;
    check!(full.len() == 266 && full.starts_with(b"/memfd:") && full.ends_with(b" (deleted)"));
    close(max)?;
    let raw = [b'a', b'/', 0xfe, 0];
    let fd = cvt(syscall(MEMFD_CREATE, raw.as_ptr() as usize, 1, 0))?;
    check!(target(fds, descriptor(fd, &mut name)?, &mut buf)? == b"/memfd:a/\xfe (deleted)");
    check!(syscall(FCNTL, fd, 1, 0) == 1 && syscall(FCNTL, fd, 3, 0) & 3 == RDWR as isize);
    let s = metadata(fd, c"", AT_EMPTY_PATH)?;
    check!(s.nlink == 0 && s.mode & 0o777 == 0o777 && s.size == 0);
    check!(get(fd)? == SEAL && add(fd, 0) == Err(EPERM));
    check!(
        at(
            LINKAT,
            fd,
            c"",
            AT_FDCWD,
            p(c"/tmp/memfd-link"),
            AT_EMPTY_PATH
        ) == Err(EXDEV)
    );
    close(fd)?;
    let empty = create(c"", ALLOW)?;
    check!(get(empty)? == 0 && metadata(empty, c"", AT_EMPTY_PATH)?.size == 0);
    check!(target(fds, descriptor(empty, &mut name)?, &mut buf)? == b"/memfd: (deleted)");
    close(empty)
}

fn limits(fds: usize) -> Result<()> {
    let file = create(c"shared", ALLOW)?;
    check!(add(file, 64) == Err(EINVAL) && get(file)? == 0);
    write(file, b"hello")?;
    let dup = cvt(syscall(DUP, file, 0, 0))?;
    let mut name = [0; 3];
    let path = descriptor(file, &mut name)?;
    let ro = open_at(fds, path, RDONLY)?;
    let rw = open_at(fds, path, RDWR)?;
    let only = open_at(fds, path, O_PATH)?;
    check!(get(only) == Err(EBADF) && add(ro, SEAL) == Err(EPERM));
    close(only)?;
    let child = fork()?;
    if child == 0 {
        exit(usize::from(add(dup, SHRINK).is_err()));
    }
    check!(wait(child, 0)?.1 == 0 && get(file)? == SHRINK && get(ro)? == SHRINK);
    check!(syscall(FTRUNCATE, file, 4, 0) == EPERM);
    check!(open_at(fds, path, WRONLY | TRUNC) == Err(EPERM));
    cvt(syscall(FTRUNCATE, rw, 8, 0))?;
    add(rw, GROW)?;
    check!(get(dup)? == GROW | SHRINK);
    check!(syscall(FTRUNCATE, file, 9, 0) == EPERM);
    check!(syscall5(PWRITE64, dup, p(c"xy"), 2, 7, 0) == EPERM);
    check!(syscall5(FALLOCATE, file, 0, 0, PAGE, 0) == EPERM);
    check!(syscall5(PWRITE64, dup, p(c"ok"), 2, 6, 0) == 2);
    add(file, SEAL)?;
    check!(add(rw, WRITES) == Err(EPERM));
    close(file)?;
    close(dup)?;
    close(rw)?;
    let mut data = [0; 8];
    check!(read(ro, &mut data)? == 8 && &data == b"hello\0ok");
    close(ro)
}

fn mapped() -> Result<()> {
    let fd = create(c"mapped", ALLOW)?;
    cvt(syscall(FTRUNCATE, fd, PAGE, 0))?;
    let map = cvt(syscall6(MMAP, [0, PAGE, 3, 1, fd, 0]))?;
    check!(add(fd, WRITES | GROW) == Err(EBUSY) && get(fd)? == 0);
    add(fd, FUTURE)?;
    check!(write(fd, b"denied") == Err(EPERM));
    check!(syscall5(FALLOCATE, fd, 3, 0, PAGE, 0) == EPERM);
    check!(syscall6(MMAP, [0, PAGE, 3, 1, fd, 0]) == EPERM);
    let ro = cvt(syscall6(MMAP, [0, PAGE, 1, 1, fd, 0]))?;
    check!(syscall(MPROTECT, ro, PAGE, 3) == EACCES);
    // SAFETY: the original shared view remains writable with FUTURE_WRITE.
    unsafe {
        (map as *mut u8).write_volatile(77);
    }
    let mut data = [0; 1];
    check!(read(fd, &mut data)? == 1 && data == [77]);
    check!(add(fd, WRITES) == Err(EBUSY));
    cvt(syscall(MUNMAP, map, PAGE, 0))?;
    add(fd, WRITES)?;
    check!(get(fd)? == FUTURE | WRITES);
    let copy = cvt(syscall6(MMAP, [0, PAGE, 3, 2, fd, 0]))?;
    // SAFETY: the private view may diverge. The independent read-only
    // mapping must remain live while it is the only reference to the inode.
    unsafe {
        (copy as *mut u8).write_volatile(92);
    }
    cvt(syscall(MUNMAP, copy, PAGE, 0))?;
    close(fd)?;
    // SAFETY: the mapping pins the frame until the following munmap.
    check!(unsafe { (ro as *const u8).read_volatile() } == 77);
    cvt(syscall(MUNMAP, ro, PAGE, 0))?;
    Ok(())
}

fn secret(fds: usize) -> Result<()> {
    check!(syscall(MEMFD_SECRET, 1, 0, 0) == EINVAL);
    let fd = cvt(syscall(MEMFD_SECRET, CLOEXEC, 0, 0))?;
    check!(syscall(FCNTL, fd, 1, 0) == 1);
    check!(
        target(fds, descriptor(fd, &mut [0; 3])?, &mut [0; MAX_PATH])? == b"/secretmem (deleted)"
    );
    cvt(syscall(FTRUNCATE, fd, PAGE * 2, 0))?;
    check!(
        syscall(FTRUNCATE, fd, PAGE, 0) == EINVAL
            && metadata(fd, c"", AT_EMPTY_PATH)?.size == (PAGE * 2) as i64
    );
    check!(read(fd, &mut [0]) == Err(EINVAL) && write(fd, b"x") == Err(EINVAL));
    check!(
        syscall6(MMAP, [0, PAGE, 3, 2, fd, 0]) == EINVAL
            && syscall6(MMAP, [0, PAGE, 5, 1, fd, 0]) == EPERM
    );
    let map = cvt(syscall6(MMAP, [0, PAGE * 3, 3, 1, fd, 0]))?;
    check!(syscall(MPROTECT, map, PAGE, 5) == EACCES);
    let alias = cvt(syscall6(MMAP, [0, PAGE, 3, 1, fd, 0]))?;
    close(fd)?;
    // SAFETY: the mapped first page remains live after descriptor close.
    unsafe { (map as *mut u8).write_volatile(19) };
    let mut out = [0u8];
    let local = [out.as_mut_ptr() as usize, 1];
    let remote = [map, 1];
    check!(
        syscall(GETTIMEOFDAY, map, 0, 0) == EFAULT
            && syscall6(
                PROCESS_VM_READV,
                [
                    syscall(GETPID, 0, 0, 0) as usize,
                    local.as_ptr() as usize,
                    1,
                    remote.as_ptr() as usize,
                    1,
                    0
                ]
            ) == EFAULT
    );
    for page in 1..=2 {
        let child = fork()?;
        if child == 0 {
            if page == 1 && syscall(SETRLIMIT, 8, [0u64; 2].as_ptr() as usize, 0) != 0 {
                exit(1);
            }
            // Only the second store should trigger SIGBUS on quota or EOF.
            // SAFETY: both addresses are within live writable mappings.
            unsafe {
                (alias as *mut u8).write_volatile(31);
                ((map + page * PAGE) as *mut u8).write_volatile(1);
            }
            exit(2);
        }
        check!(wait(child, 0)?.1 & 127 == 7);
    }
    cvt(syscall(MUNMAP, alias, PAGE, 0))?;
    cvt(syscall(MADVISE, map, PAGE, 4))?;
    // SAFETY: refault the first page, still held by the surviving mapping.
    check!(unsafe { (map as *const u8).read_volatile() } == 31);
    cvt(syscall(MUNMAP, map, PAGE * 3, 0))?;
    Ok(())
}

fn executable() -> Result<()> {
    let fd = create(c"non-exec", NOEXEC)?;
    check!(get(fd)? == MODE && metadata(fd, c"", AT_EMPTY_PATH)?.mode & 0o777 == 0o666);
    check!(syscall(FCHMOD, fd, 0o755, 0) == EPERM);
    cvt(syscall(FCHMOD, fd, 0o600, 0))?;
    write(fd, b"data")?;
    add(fd, SHRINK)?;
    close(fd)?;
    let file = create(c"image", EXEC | ALLOW | 1)?;
    crate::execatcheck::copy_image("/bin/box", file)?;
    let mut bytes = [0; MAX_PATH];
    add(file, MODE)?;
    check!(get(file)? == MODE | WRITES | FUTURE | GROW | SHRINK);
    check!(syscall(FCHMOD, file, 0o666, 0) == EPERM && write(file, b"x") == Err(EPERM));
    let len = crate::execatcheck::output(file, c"", AT_EMPTY_PATH, false, &mut bytes)?;
    check!(&bytes[..len] == b"/memfd:image (deleted)\n");
    close(file)
}

pub fn run() -> Result<()> {
    let fds = open("/proc/self/fd", DIRECTORY)?;
    let regular = open("/bin/sh", RDONLY)?;
    check!(get(regular) == Err(EINVAL));
    close(regular)?;
    let witness = create(c"accounting", ALLOW)?;
    let free = statfs(witness)?;
    labels(fds)?;
    limits(fds)?;
    mapped()?;
    secret(fds)?;
    executable()?;
    check!(statfs(witness)? == free);
    close(witness)?;
    close(fds)
}
