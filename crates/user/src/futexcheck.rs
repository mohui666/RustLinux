//! Cross-process futex waits use genuinely shared pages. Parent and child
//! rendezvous through the kernel wait queue, with bounded deadlines.
use core::sync::atomic::{AtomicU32, Ordering};
use user::*;

macro_rules! check {
    ($value:expr) => {
        if !$value {
            error!("futexcheck failed at line {}\n", line!());
            return Err(EIO);
        }
    };
}
fn until_ready(mut f: impl FnMut() -> Result<bool>) -> Result<()> {
    for _ in 0..1024 {
        if f()? {
            return Ok(());
        }
        cvt(syscall(SCHED_YIELD, 0, 0, 0))?;
    }
    Err(EAGAIN)
}
fn deadline() -> Result<[u64; 2]> {
    let mut out = [0u64; 2];
    cvt(syscall(CLOCK_GETTIME, 1, out.as_mut_ptr() as usize, 0))?;
    out[0] += 4;
    Ok(out)
}
fn waiters(base: usize) -> Result<()> {
    let a = base;
    let b = base + 4;
    let c = base + 8;
    let zero = [0u64; 2];
    let clock = zero.as_ptr() as usize;
    check!(syscall6(FUTEX, [a, 0, 1, 0, 0, 0]) == EAGAIN);
    check!(syscall6(FUTEX, [a, 0, 0, clock, 0, 0]) == ETIMEDOUT);
    check!(syscall6(FUTEX, [a + 1, 1, 1, 0, 0, 0]) == EINVAL);
    check!(syscall6(FUTEX_WAIT, [a, 0, 0, 2, clock, 1]) == EINVAL);
    check!(syscall6(FUTEX_WAIT, [a, 0, 1, 2, clock, 1]) == ETIMEDOUT);
    check!(syscall6(FUTEX_WAKE, [b, 1, 0, 2, 0, 0]) == 0);
    let end = deadline()?;
    let timeout = end.as_ptr() as usize;
    let pid = fork()?;
    if pid == 0 {
        exit(usize::from(
            syscall6(FUTEX_WAIT, [a, 0, 2, 2, timeout, 1]) != 0,
        ));
    }
    until_ready(|| {
        check!(syscall6(FUTEX_WAKE, [a, 1, 1, 2, 0, 0]) == 0);
        check!(syscall6(FUTEX_WAKE, [a, 2, 1, 130, 0, 0]) == 0);
        Ok(cvt(syscall6(FUTEX_WAKE, [a, 2, 1, 2, 0, 0]))? == 1)
    })?;
    check!(wait(pid, 0)? == (pid, 0));
    let vector = [[0usize, a, 2], [0, b, 2]];
    let v = vector.as_ptr() as usize;
    check!(syscall5(FUTEX_WAITV, v, 0, 0, 0, 1) == EINVAL);
    let pid = fork()?;
    if pid == 0 {
        exit(usize::from(syscall5(FUTEX_WAITV, v, 2, 0, timeout, 1) != 1))
    }
    let pair = [[0usize, b, 2], [0, c, 2]];
    let p = pair.as_ptr() as usize;
    until_ready(|| Ok(cvt(syscall5(FUTEX_REQUEUE, p, 0, 0, 1, 0))? == 1))?;
    check!(syscall(FUTEX, b, 1, 1) == 0);
    check!(syscall(FUTEX, c, 1, 1) == 1);
    check!(wait(pid, 0)? == (pid, 0));
    let rel = [4usize, 0];
    let child = fork()?;
    if child == 0 {
        exit(usize::from(
            syscall6(FUTEX, [a, 0, 0, rel.as_ptr() as usize, 0, 0]) != 0,
        ))
    }
    until_ready(|| Ok(cvt(syscall6(FUTEX, [a, 4, 0, 1, b, 0]))? == 1))?;
    check!(syscall6(FUTEX, [b, 5, 1, 0, c, 0x10001000]) == 1);
    check!(wait(child, 0)? == (child, 0));
    check!(syscall6(FUTEX, [c, 0, 0, 0, 0, 0]) == EAGAIN);
    Ok(())
}
fn robust(base: usize) -> Result<()> {
    // SAFETY: this fresh, aligned MAP_SHARED page stays mapped until the
    // child has exited. Only atomic accesses are made to the lock word.
    let owner = unsafe { &*(base as *const AtomicU32) };
    let pid = fork()?;
    if pid == 0 {
        let tid = syscall(GETTID, 0, 0, 0) as u32;
        owner.store(tid | 0x8000_0000, Ordering::Release);
        let node = base + 8;
        let head = [node, (-8isize) as usize, 0];
        let head_addr = head.as_ptr() as usize;
        // SAFETY: this separate aligned list link is only touched by the
        // child and its exit path. head lives until the exit syscall.
        unsafe {
            (node as *mut usize).write_volatile(head_addr);
        }
        let mut readback = [0usize; 2];
        let out = readback.as_mut_ptr() as usize;
        let ok = syscall(SET_ROBUST_LIST, head_addr, 23, 0) == EINVAL
            && syscall(SET_ROBUST_LIST, head_addr, 24, 0) == 0
            && syscall(GET_ROBUST_LIST, 0, out, out + 8) == 0
            && readback == [head_addr, 24];
        core::hint::black_box(&head);
        exit(usize::from(!ok))
    }
    check!(wait(pid, 0)? == (pid, 0));
    check!(owner.load(Ordering::Acquire) == 0xc000_0000);
    Ok(())
}
pub fn run() -> Result<()> {
    let base = cvt(syscall6(MMAP, [0, PAGE, 3, 0x21, usize::MAX, 0]))?;
    waiters(base)?;
    robust(base + 64)?;
    cvt(syscall(MUNMAP, base, PAGE, 0))?;
    Ok(())
}
