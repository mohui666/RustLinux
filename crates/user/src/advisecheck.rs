//! Pause one child so that page residency changes only through its pidfd.
use crate::kernelcheck::check;
use user::*;

fn advise(fd: usize, ranges: &[[usize; 2]], hint: usize) -> isize {
    syscall5(
        PROCESS_MADVISE,
        fd,
        ranges.as_ptr() as usize,
        ranges.len(),
        hint,
        0,
    )
}
fn nodes(pid: usize, addr: usize) -> Result<[i32; 2]> {
    let pages = [addr, addr + PAGE];
    let mut result = [1i32; 2];
    let input = pages.as_ptr() as usize;
    let output = result.as_mut_ptr() as usize;
    cvt(syscall5(MOVE_PAGES, pid, 2, input, 0, output))?;
    Ok(result)
}
fn worker(parent: usize, addr: usize) -> Result<()> {
    // SAFETY: the child inherited this page-aligned writable mapping.
    unsafe {
        (addr as *mut u32).write_volatile(0xfeed_2026);
    }
    cvt(syscall(KILL, cvt(syscall(GETPID, 0, 0, 0))?, 19, 0))?;
    // SAFETY: PAGEOUT leaves the mapping intact and must preserve the data.
    check(unsafe { (addr as *const u32).read_volatile() } == 0xfeed_2026)?;
    cvt(syscall(SETUID, 50, 0, 0))?;
    check(advise(parent, &[[addr, 1]], 3) == EACCES)
}
fn remote(pid: usize, fd: usize, addr: usize) -> Result<()> {
    let first = [[addr, PAGE]];
    check(nodes(pid, addr)? == [0, ENOENT as i32])?;
    check(advise(fd, &first, 4) == EINVAL && advise(fd, &first, 25) == EOPNOTSUPP)?;
    // The first hint completes, the second is not page-aligned.
    check(advise(fd, &[[addr + PAGE, 17], [addr + 1, PAGE]], 3) == 17)?;
    check(nodes(pid, addr)? == [0, 0] && advise(fd, &first, 20) == PAGE as isize)?;
    check(advise(fd, &first, 21) == PAGE as isize && nodes(pid, addr)? == [ENOENT as i32, 0])
}
pub fn run() -> Result<()> {
    let addr = cvt(syscall6(MMAP, [0, 2 * PAGE, 3, 0x22, usize::MAX, 0]))?;
    let me = cvt(syscall(GETPID, 0, 0, 0))?;
    let parent = cvt(syscall(PIDFD_OPEN, me, 0, 0))?;
    let pid = fork()?;
    if pid == 0 {
        exit(usize::from(worker(parent, addr).is_err()));
    }
    check(wait(pid, 2)? == (pid, 19 << 8 | 0x7f))?;
    let fd = cvt(syscall(PIDFD_OPEN, pid, 0, 0))?;
    let result = remote(pid, fd, addr);
    cvt(syscall(KILL, pid, 18, 0))?;
    check(wait(pid, 0)? == (pid, 0))?;
    result?;
    check(advise(fd, &[[addr, PAGE]], 3) == ESRCH)?;
    check(syscall5(PROCESS_MADVISE, parent, 1, 1, 3, 0) == EFAULT)?;
    check(advise(parent, &[[addr, PAGE]], 23) == PAGE as isize && nodes(me, addr)?[0] == 0)?;
    close(fd)?;
    close(parent)?;
    cvt(syscall(MUNMAP, addr, 2 * PAGE, 0))?;
    Ok(())
}
