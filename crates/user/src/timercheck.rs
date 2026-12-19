//! Kernel timer IDs are 32-bit even on x86-64. Check native itimerspec,
//! sigevent, SI_TIMER, and the distinction from the process interval timer.
use user::*;

fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(EIO) }
}

fn create(clock: usize, event: usize) -> Result<usize> {
    let mut id = usize::MAX;
    cvt(syscall(TIMER_CREATE, clock, event, (&raw mut id) as usize))?;
    check(id >> 32 == u32::MAX as usize)?;
    Ok(id & u32::MAX as usize)
}
fn remaining(id: usize) -> Result<[usize; 4]> {
    let mut value = [usize::MAX; 4];
    cvt(syscall(TIMER_GETTIME, id, value.as_mut_ptr() as usize, 0))?;
    Ok(value)
}

fn no_notification() -> Result<()> {
    let mut event = [0usize; 8];
    event[1] = 1usize << 32;
    for clock in [2, 3, 7] {
        let id = create(clock, event.as_ptr() as usize)?;
        let spec = [0usize, 0, 4, 0];
        cvt(syscall5(TIMER_SETTIME, id, 0, spec.as_ptr() as usize, 0, 0))?;
        let left = remaining(id)?;
        check(left[2] > 0 && left[2] <= 4)?;
        cvt(syscall(TIMER_DELETE, id, 0, 0))?;
    }
    let id = create(1, event.as_ptr() as usize)?;
    check(remaining(id)? == [0; 4] && syscall(TIMER_GETTIME, id, 1, 0) == EFAULT)?;
    let mut old = [usize::MAX; 4];
    let spec = [0usize, 50_000_000, 5, 0];
    let p = spec.as_ptr() as usize;
    check(syscall5(TIMER_SETTIME, id, 2, p, 0, 0) == EINVAL)?;
    check(syscall5(TIMER_SETTIME, id, 0, 1, 0, 0) == EFAULT)?;
    check(syscall5(TIMER_SETTIME, id, 0, p, 1, 0) == EFAULT && remaining(id)? == [0; 4])?;
    let bad = [0usize, 0, 1, 1_000_000_000];
    check(syscall5(TIMER_SETTIME, id, 0, bad.as_ptr() as usize, 0, 0) == EINVAL)?;
    cvt(syscall5(
        TIMER_SETTIME,
        id,
        0,
        p,
        old.as_mut_ptr() as usize,
        0,
    ))?;
    let left = remaining(id)?;
    check(
        old == [0; 4]
            && left[..2] == spec[..2]
            && left[2] > 0
            && left[2] <= 5
            && left[3] < 1_000_000_000,
    )?;
    let child = fork()?;
    if child == 0 {
        exit(usize::from(remaining(id) != Err(EINVAL)));
    }
    check(wait(child, 0)? == (child, 0))?;
    let disarm = [0usize; 4];
    cvt(syscall5(
        TIMER_SETTIME,
        id,
        0,
        disarm.as_ptr() as usize,
        old.as_mut_ptr() as usize,
        0,
    ))?;
    check(old[..2] == spec[..2] && remaining(id)? == disarm)?;
    cvt(syscall(TIMER_DELETE, id, 0, 0))?;
    check(
        syscall(TIMER_DELETE, id, 0, 0) == EINVAL && syscall(TIMER_GETOVERRUN, id, 0, 0) == EINVAL,
    )
}

fn receive(sig: usize, id: usize, value: usize, overrun: usize) -> Result<()> {
    let mut info = [0usize; 16];
    let mask = 1usize << (sig - 1);
    let timeout = [2usize, 0];
    let got = cvt(syscall5(
        SIGTIMEDWAIT,
        (&raw const mask) as usize,
        info.as_mut_ptr() as usize,
        timeout.as_ptr() as usize,
        8,
        0,
    ))?;
    check(
        got == sig
            && info[0] == sig
            && info[1] as i32 == -2
            && info[2] as u32 == id as u32
            && info[2] >> 32 == overrun
            && info[3] == value,
    )?;
    check(cvt(syscall(TIMER_GETOVERRUN, id, 0, 0))? == overrun)
}

fn notifications() -> Result<()> {
    let mask = (1usize << 13) | (1usize << 43);
    let mut old = 0usize;
    cvt(syscall5(
        SIGPROCMASK,
        0,
        (&raw const mask) as usize,
        (&raw mut old) as usize,
        8,
        0,
    ))?;
    let id = create(1, 0)?;
    let delay = [0usize, 0, 0, 10_000_000];
    cvt(syscall5(
        TIMER_SETTIME,
        id,
        0,
        delay.as_ptr() as usize,
        0,
        0,
    ))?;
    receive(14, id, id, 0)?;
    check(remaining(id)? == [0; 4])?;
    cvt(syscall(TIMER_DELETE, id, 0, 0))?;

    let mut event = [0usize; 8];
    event[0] = 0xaa55_1122_3344_5566;
    event[1] = 44 | (4usize << 32);
    event[2] = usize::MAX;
    check(create(0, event.as_ptr() as usize) == Err(EINVAL))?;
    event[2] = cvt(syscall(GETTID, 0, 0, 0))?;
    let id = create(0, event.as_ptr() as usize)?;
    // An absolute deadline of 1 ns after the Unix epoch is already in
    // the past. A 1 ns period must saturate, never wrap, si_overrun.
    let past = [0usize, 1, 0, 1];
    cvt(syscall5(TIMER_SETTIME, id, 1, past.as_ptr() as usize, 0, 0))?;
    receive(44, id, event[0], i32::MAX as usize)?;
    cvt(syscall(TIMER_DELETE, id, 0, 0))?;
    let mut pending = 0usize;
    cvt(syscall(SIGPENDING, (&raw mut pending) as usize, 8, 0))?;
    check(pending & mask == 0)?;
    cvt(syscall5(SIGPROCMASK, 2, (&raw const old) as usize, 0, 8, 0))?;
    Ok(())
}

pub fn run() -> Result<()> {
    check(create(255, 0) == Err(EINVAL) && create(1, 1) == Err(EFAULT))?;
    check(syscall(TIMER_CREATE, 1, 0, 0) == EFAULT)?;
    let mut limit = [0usize; 2];
    cvt(syscall(GETRLIMIT, 11, limit.as_mut_ptr() as usize, 0))?;
    let denied = [0usize, limit[1]];
    cvt(syscall(SETRLIMIT, 11, denied.as_ptr() as usize, 0))?;
    let blocked = create(1, 0);
    cvt(syscall(SETRLIMIT, 11, limit.as_ptr() as usize, 0))?;
    check(blocked == Err(EAGAIN))?;
    no_notification()?;
    notifications()
}
