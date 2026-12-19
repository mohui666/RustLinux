//! Native realtime setters, timex queries and permission checks.
use user::*;
fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(EIO) }
}
fn now() -> Result<[usize; 2]> {
    let mut t = [0; 2];
    cvt(syscall(CLOCK_GETTIME, 0, t.as_mut_ptr() as usize, 0))?;
    Ok(t)
}
fn set(t: [usize; 2]) -> Result<usize> {
    cvt(syscall(CLOCK_SETTIME, 0, t.as_ptr() as usize, 0))
}
fn adjust(mode: usize, sec: usize, sub: usize) -> Result<[usize; 26]> {
    let mut tx = [0usize; 26];
    tx[0] = mode;
    tx[9] = sec;
    tx[10] = sub;
    cvt(syscall(CLOCK_ADJTIME, 0, tx.as_mut_ptr() as usize, 0))?;
    Ok(tx)
}
pub fn run() -> Result<()> {
    let old = now()?;
    check(syscall(CLOCK_SETTIME, 1, old.as_ptr() as usize, 0) == EINVAL)?;
    check(
        syscall(CLOCK_SETTIME, 0, 1, 0) == EFAULT && set([old[0], 1_000_000_000]) == Err(EINVAL),
    )?;
    check(set([usize::MAX, 0]) == Err(EINVAL) && set([0, 0]) == Err(EINVAL))?;
    check(
        syscall(CLOCK_ADJTIME, 1, 0, 0) == EOPNOTSUPP && syscall(CLOCK_ADJTIME, 0, 0, 0) == EFAULT,
    )?;
    check(adjust(0x100, 0, 1_000_000) == Err(EINVAL))?;
    set([old[0], 123_456_789])?;
    check(now()?[1] % 1000 == 789)?;
    let tx = adjust(0x2100, 0, 123)?;
    check(tx[5] & 0x2000 != 0 && tx[10] % 1000 == 912)?;
    let tx = adjust(0x1000, 0, 0)?;
    check(tx[5] & 0x2000 == 0 && tx[10] < 1_000_000)?;
    set(old)?;
    let child = fork()?;
    if child == 0 {
        let ok = syscall(SETUID, 41, 0, 0) == 0
            && set(old) == Err(EPERM)
            && adjust(0x8001, 0, 0) == Err(EPERM)
            && adjust(0xa001, 0, 0).is_ok();
        exit(usize::from(!ok));
    }
    check(wait(child, 0)? == (child, 0))
}
