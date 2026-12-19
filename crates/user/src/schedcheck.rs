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

pub fn run() -> Result<()> {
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
