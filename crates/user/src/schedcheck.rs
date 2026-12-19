//! Check policy changes, static priorities and actual dispatch order.
use user::*;
fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(EIO) }
}
fn scheduler(pid: usize, policy: usize, priority: u32) -> Result<usize> {
    cvt(syscall(
        SCHED_SETSCHEDULER,
        pid,
        policy,
        (&raw const priority) as usize,
    ))
}
fn policy(pid: usize) -> Result<usize> {
    cvt(syscall(SCHED_GETSCHEDULER, pid, 0, 0))
}
fn interval() -> Result<[usize; 2]> {
    let mut ts = [usize::MAX; 2];
    cvt(syscall(
        SCHED_RR_GET_INTERVAL,
        0,
        ts.as_mut_ptr() as usize,
        0,
    ))?;
    Ok(ts)
}

fn policies() -> Result<()> {
    for (class, min, max) in [(0, 0, 0), (1, 1, 99), (2, 1, 99), (3, 0, 0), (5, 0, 0)] {
        check(syscall(SCHED_GET_PRIORITY_MIN, class, 0, 0) == min)?;
        check(syscall(SCHED_GET_PRIORITY_MAX, class, 0, 0) == max)?;
    }
    check(
        syscall(SCHED_GET_PRIORITY_MIN, 9, 0, 0) == EINVAL
            && syscall(SCHED_GET_PRIORITY_MAX, 9, 0, 0) == EINVAL,
    )?;
    check(
        syscall(SCHED_GETPARAM, 0, 1, 0) == EFAULT && syscall(SCHED_SETPARAM, 0, 1, 0) == EFAULT,
    )?;
    check(policy(usize::MAX) == Err(EINVAL) && syscall(SCHED_RR_GET_INTERVAL, 0, 1, 0) == EFAULT)?;
    check(scheduler(0, 0, 1) == Err(EINVAL) && scheduler(0, 2, 100) == Err(EINVAL))?;
    scheduler(0, 1, 12)?;
    check(policy(0)? == 1 && interval()? == [0, 0])?;
    let new = 22u32;
    cvt(syscall(SCHED_SETPARAM, 0, (&raw const new) as usize, 0))?;
    let mut received = usize::MAX;
    cvt(syscall(SCHED_GETPARAM, 0, (&raw mut received) as usize, 0))?;
    check(received == 0xffff_ffff_0000_0016)?;
    scheduler(0, 0x4000_0002, 19)?;
    check(policy(0)? == 0x4000_0002 && interval()? == [0, 100_000_000])?;
    let child = fork()?;
    if child == 0 {
        exit(usize::from(
            policy(0) != Ok(0) || syscall(GETPRIORITY, 0, 0, 0) != 20,
        ));
    }
    check(wait(child, 0)? == (child, 0))?;
    scheduler(0, 3, 0)?;
    check(policy(0)? == 3)?;
    scheduler(0, 5, 0)?;
    check(policy(0)? == 5)?;
    scheduler(0, 0, 0)?;

    let mut attr = [0usize; 8];
    attr[0] = 64;
    attr[7] = 1;
    check(syscall(SCHED_SETATTR, 0, attr.as_mut_ptr() as usize, 0) == E2BIG && attr[0] == 56)?;
    attr[2] = 5;
    cvt(syscall(SCHED_SETATTR, 0, attr.as_ptr() as usize, 0))?;
    check(syscall(GETPRIORITY, 0, 0, 0) == 15)?;
    attr.fill(usize::MAX);
    check(syscall5(SCHED_GETATTR, 0, attr.as_mut_ptr() as usize, 32, 0, 0) == EINVAL)?;
    cvt(syscall5(
        SCHED_GETATTR,
        0,
        attr.as_mut_ptr() as usize,
        56,
        0,
        0,
    ))?;
    check(attr[0] == 56 && attr[1] == 0 && attr[2] == 5 && attr[7] == usize::MAX)?;
    cvt(syscall(SETUID, 47, 0, 0))?;
    check(scheduler(0, 1, 1) == Err(EPERM))
}

fn channel() -> Result<[usize; 2]> {
    let mut pair = [0i32; 2];
    cvt(syscall(PIPE, pair.as_mut_ptr() as usize, 0, 0))?;
    Ok(pair.map(|n| n as usize))
}

fn ordering() -> Result<()> {
    // The coordinator stays above every child until all have been
    // assigned their policies, so the initial ready set is deterministic.
    scheduler(0, 1, 90)?;
    let [gate, release] = channel()?;
    let [result, report] = channel()?;
    let classes = [(5, 0), (3, 0), (1, 10), (2, 20)];
    let mut children = [0usize; 4];
    for (index, slot) in children.iter_mut().enumerate() {
        *slot = fork()?;
        if *slot == 0 {
            if read(gate, &mut [0]) != Ok(1) || write(report, &[index as u8]).is_err() {
                exit(1);
            }
            exit(0);
        }
        let (class, priority) = classes[index];
        scheduler(*slot, class, priority)?;
    }
    close(gate)?;
    close(report)?;
    write(release, b"wake")?;
    close(release)?;
    let mut order = [0u8; 4];
    for byte in &mut order {
        check(read(result, core::slice::from_mut(byte))? == 1)?;
    }
    close(result)?;
    for child in children {
        check(wait(child, 0)? == (child, 0))?;
    }
    check(order == [3, 2, 1, 0])
}

fn cpu_test(resource: usize, hard: bool) -> Result<()> {
    // A short watchdog bounds the busy period even if enforcement fails.
    let timeout = [0usize, 0, 0, 300_000];
    cvt(syscall(SETITIMER, 0, timeout.as_ptr() as usize, 0))?;
    let mask = 1usize << 23;
    if !hard {
        cvt(syscall5(
            SIGPROCMASK,
            0,
            (&raw const mask) as usize,
            0,
            8,
            0,
        ))?;
    }
    if resource == 15 {
        scheduler(0, 1, 10)?;
    }
    let one = if resource == 15 { 1_000_000usize } else { 1 };
    let limit = [0, if hard { 0 } else { one * 2 }];
    cvt(syscall(SETRLIMIT, resource, limit.as_ptr() as usize, 0))?;
    if hard {
        loop {
            core::hint::spin_loop();
        }
    }
    let mut pending = 0usize;
    while pending & mask == 0 {
        cvt(syscall(SIGPENDING, (&raw mut pending) as usize, 8, 0))?;
    }
    let mut info = [0u32; 32];
    let now = [0usize; 2];
    let mut got = [0usize; 2];
    cvt(syscall(GETRLIMIT, resource, got.as_mut_ptr() as usize, 0))?;
    check(
        cvt(syscall5(
            SIGTIMEDWAIT,
            (&raw const mask) as usize,
            info.as_mut_ptr() as usize,
            now.as_ptr() as usize,
            8,
            0,
        ))? == 24,
    )?;
    check(got == [one, one * 2] && info[2] == 128)
}

fn runtime_reset() -> Result<()> {
    scheduler(0, 1, 10)?;
    let watchdog = [0usize, 0, 0, 500_000];
    cvt(syscall(SETITIMER, 0, watchdog.as_ptr() as usize, 0))?;
    let tick_us = 1_000_000 / HZ;
    let limit = [tick_us * 2; 2];
    cvt(syscall(SETRLIMIT, 15, limit.as_ptr() as usize, 0))?;
    // Each burst consumes one clock tick. Only the intervening sleeps
    // allow four bursts to complete under a two-tick realtime budget.
    let cpu = || {
        let mut now = [0usize; 2];
        cvt(syscall(CLOCK_GETTIME, 3, now.as_mut_ptr() as usize, 0))?;
        Ok::<_, isize>(now)
    };
    let sleep = [0usize, 1_000_000];
    for _ in 0..4 {
        let begin = cpu()?;
        while cpu()? == begin {
            core::hint::spin_loop();
        }
        cvt(syscall(NANOSLEEP, sleep.as_ptr() as usize, 0, 0))?;
    }
    Ok(())
}

fn limits() -> Result<()> {
    let child = fork()?;
    if child == 0 {
        exit(usize::from(runtime_reset().is_err()));
    }
    check(wait(child, 0)? == (child, 0))?;
    for resource in [0, 15] {
        for hard in [false, true] {
            let child = fork()?;
            if child == 0 {
                exit(usize::from(cpu_test(resource, hard).is_err()));
            }
            check(wait(child, 0)? == (child, if hard { 9 } else { 0 }))?;
        }
    }
    Ok(())
}

pub fn run() -> Result<()> {
    limits()?;
    let pid = fork()?;
    if pid == 0 {
        exit(usize::from(policies().is_err()));
    }
    check(wait(pid, 0)? == (pid, 0))?;
    let pid = fork()?;
    if pid == 0 {
        exit(usize::from(ordering().is_err()));
    }
    check(wait(pid, 0)? == (pid, 0))
}
