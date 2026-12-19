//! Exercise the security.capability xattr with a real executable and
//! re-check both the capability sets and the loader's AT_SECURE in it.
use super::*;

const IMAGE: &str = "/tmp/.file-caps";
fn key() -> usize {
    c"security.capability".as_ptr() as usize
}
const RECORD: [u32; 5] = [0x0200_0001, 0, RAW as u32, (LOG >> 32) as u32, 0];
const PERSIST: &str = "/tmp/fcap-persist";

fn set_attr(fd: usize, data: &[u32]) -> isize {
    syscall5(
        FSETXATTR,
        fd,
        key(),
        data.as_ptr() as usize,
        core::mem::size_of_val(data),
        0,
    )
}

fn attr(fd: usize) -> Result<[u32; 5]> {
    let mut out = [0u32; 5];
    check(
        cvt(syscall5(
            FGETXATTR,
            fd,
            key(),
            out.as_mut_ptr() as usize,
            20,
            0,
        ))? == 20,
    )?;
    Ok(out)
}

pub(crate) fn persist(verify: bool) -> Result<()> {
    let data = [0x0200_0001, RAW as u32, 0, (LOG >> 32) as u32, 0];
    if verify {
        let f = open(PERSIST, RDONLY)?;
        check(attr(f)? == data)?;
        close(f)?;
        path_call(UNLINK, PERSIST, 0)?;
        return Ok(());
    }
    let f = open(PERSIST, RDWR | CREAT | EXCL)?;
    cvt(syscall(FCHMOD, f, 0o644, 0))?;
    check(set_attr(f, &data) == 0)?;
    close(f)
}

pub fn after_exec() -> Result<()> {
    let limited = prctl(39, 0, 0)? != 0;
    let expected = if limited { 0 } else { RAW | LOG };
    check(get(0)? == [expected, expected, RAW | 1] && prctl(47, 1, 0)? == 0)?;
    check(syscall(PERSONALITY, usize::MAX, 0, 0) == 0)?;
    check(open(IMAGE, WRONLY) == Err(ETXTBSY) && path_call(TRUNCATE, IMAGE, 0) == Err(ETXTBSY))?;
    let fd = open("/proc/self/auxv", RDONLY)?;
    let mut buf = [0; 512];
    let n = read(fd, &mut buf)?;
    close(fd)?;
    check(buf[..n].as_chunks::<16>().0.iter().any(|entry| {
        let pair = entry.as_chunks::<8>().0;
        usize::from_le_bytes(pair[0]) == 23 && usize::from_le_bytes(pair[1]) == 1
    }))
}

fn launch(case: usize) -> Result<()> {
    set(FULL, FULL, RAW | 1)?;
    if case == 0 {
        prctl(8, 1, 0)?;
    } else if case == 1 {
        prctl(38, 1, 0)?;
    } else {
        prctl(24, 34, 0)?;
    }
    cvt(syscall(SETUID, 47, 0, 0))?;
    if case == 0 {
        set(0, 1, RAW | 1)?;
        prctl(47, 2, 0)?;
    }
    let fd = open(IMAGE, RDONLY)?;
    check(set_attr(fd, &RECORD) == EPERM && syscall(FREMOVEXATTR, fd, key(), 0) == EPERM)?;
    close(fd)?;
    cvt(syscall(PERSONALITY, 0x40000, 0, 0))?;
    let result = exec(IMAGE, &["kerneltest", "file-caps"]);
    check(case == 2 && result == Err(EPERM))
}

pub(super) fn run() -> Result<()> {
    let fd = open(IMAGE, RDWR | CREAT | EXCL)?;
    crate::execatcheck::copy_image("/bin/kerneltest", fd)?;
    cvt(syscall(FCHOWN, fd, 47, 0))?;
    cvt(syscall(FCHMOD, fd, 0o755, 0))?;
    check(set_attr(fd, &RECORD[..4]) == EINVAL && set_attr(fd, &RECORD) == 0)?;
    check(exec(IMAGE, &["kerneltest", "file-caps"]) == Err(ETXTBSY))?;
    close(fd)?;
    for case in 0..3 {
        let pid = fork()?;
        if pid == 0 {
            exit(usize::from(launch(case).is_err()));
        }
        check(wait(pid, 0)?.1 == 0)?;
    }
    let fd = open(IMAGE, RDWR)?;
    let mut namespaced = [0x0300_0001, 0, RAW as u32, (LOG >> 32) as u32, 0, 1];
    check(set_attr(fd, &namespaced) == EOPNOTSUPP)?;
    namespaced[5] = 0;
    check(set_attr(fd, &namespaced) == 0 && attr(fd)? == RECORD)?;
    let page = cvt(syscall6(MMAP, [0, PAGE, 3, 1, fd, 0]))?;
    // SAFETY: this process owns a live writable MAP_SHARED page.
    unsafe { (page as *mut u8).write_volatile(0) };
    check(attr(fd) == Err(ENODATA))?;
    cvt(syscall(MUNMAP, page, PAGE, 0))?;
    check(set_attr(fd, &RECORD) == 0)?;
    cvt(syscall(FCHOWN, fd, 0, 0))?;
    check(attr(fd) == Err(ENODATA))?;
    close(fd)?;
    path_call(UNLINK, IMAGE, 0)?;
    Ok(())
}
