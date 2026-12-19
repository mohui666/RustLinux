//! Native prctl names, parent-death signals, no_new_privs and clear_child_tid.
use user::*;

fn check(value: bool) -> Result<()> {
    if value { Ok(()) } else { Err(EIO) }
}
fn control(op: usize, arg: usize) -> Result<usize> {
    cvt(syscall5(PRCTL, op, arg, 0, 0, 0))
}
fn parent_death() -> Result<usize> {
    let mut out = usize::MAX;
    control(2, (&raw mut out) as usize)?;
    check(out >> 32 == u32::MAX as usize)?;
    Ok(out & u32::MAX as usize)
}

fn names() -> Result<()> {
    let long = c"RustLinux-Thread-Longer";
    control(15, long.as_ptr() as usize)?;
    let mut name = [0xffu8; 17];
    control(16, name.as_mut_ptr() as usize)?;
    check(name[..15] == long.to_bytes()[..15] && name[15..] == [0, 0xff])?;
    let mut bytes = [0; 64];
    for path in ["/proc/self/comm", "/proc/thread-self/comm"] {
        let fd = open(path, RDONLY)?;
        let n = read(fd, &mut bytes)?;
        close(fd)?;
        check(n == 16 && bytes[..15] == name[..15] && bytes[15] == b'\n')?;
    }
    let short = c"网络";
    control(15, short.as_ptr() as usize)?;
    check(control(15, 1) == Err(EFAULT) && control(16, 1) == Err(EFAULT))?;
    control(16, name.as_mut_ptr() as usize)?;
    check(name[..6] == short.to_bytes()[..] && name[6..16] == [0; 10])
}

fn is_reaper() -> Result<bool> {
    let mut flag = usize::MAX;
    control(37, (&raw mut flag) as usize)?;
    check(flag >> 32 == u32::MAX as usize && flag as u32 <= 1)?;
    Ok(flag as u32 != 0)
}

fn channel() -> Result<[usize; 2]> {
    let mut pair = [0i32; 2];
    cvt(syscall(PIPE, pair.as_mut_ptr() as usize, 0, 0))?;
    Ok(pair.map(|fd| fd as usize))
}

fn orphan(gate: usize, creator: usize, adopter: usize) -> Result<()> {
    let mask = 1usize << 42;
    let ptr = (&raw const mask) as usize;
    cvt(syscall5(SIGPROCMASK, 0, ptr, 0, 8, 0))?;
    control(1, 43)?;
    write(gate, b"r")?;
    let mut info = [0u32; 32];
    let timeout = [2usize, 0];
    let signal = cvt(syscall5(
        SIGTIMEDWAIT,
        ptr,
        info.as_mut_ptr() as usize,
        timeout.as_ptr() as usize,
        8,
        0,
    ))?;
    check(signal == 43 && info[4] == creator as u32 && cvt(syscall(GETPPID, 0, 0, 0))? == adopter)
}

fn intermediate(report: usize, adopter: usize, already_exited: bool) -> Result<()> {
    check(!is_reaper()?)?;
    let creator = cvt(syscall(GETPID, 0, 0, 0))?;
    let [receive, ready] = channel()?;
    let child = fork()?;
    if child == 0 {
        if already_exited || orphan(ready, creator, adopter).is_ok() {
            exit(51)
        }
        exit(1)
    }
    close(ready)?;
    if already_exited {
        // Leave this child as an unreaped zombie for the new parent.
        cvt(syscall5(WAITID, 1, child, 0, 0x0100_0004, 0))?;
    } else {
        check(read(receive, &mut [0; 1])? == 1)?;
    }
    close(receive)?;
    write(report, &child.to_le_bytes())
}

fn adopt(already_exited: bool) -> Result<()> {
    let adopter = cvt(syscall(GETPID, 0, 0, 0))?;
    let [receive, report] = channel()?;
    let child = fork()?;
    if child == 0 {
        exit(usize::from(
            intermediate(report, adopter, already_exited).is_err(),
        ));
    }
    close(report)?;
    check(wait(child, 0)? == (child, 0))?;
    let mut raw = [0; 8];
    check(read(receive, &mut raw)? == 8)?;
    close(receive)?;
    let grandchild = usize::from_le_bytes(raw);
    check(
        wait(grandchild, 0x2000_0000)? == (grandchild, 51 << 8)
            && wait(grandchild, 0) == Err(ECHILD),
    )
}

fn adoption() -> Result<()> {
    check(control(37, 1) == Err(EFAULT) && !is_reaper()?)?;
    control(36, 2)?;
    check(is_reaper()?)?;
    let nearer = fork()?;
    if nearer == 0 {
        let ok = is_reaper() == Ok(false) && control(36, 1) == Ok(0) && adopt(false).is_ok();
        exit(usize::from(!ok));
    }
    check(wait(nearer, 0)? == (nearer, 0))?;
    adopt(true)?;
    control(36, 0)?;
    check(!is_reaper()?)
}

fn controls() -> Result<()> {
    adoption()?;
    names()?;
    check(control(usize::MAX, 0) == Err(EINVAL))?;
    check(control(1, 65) == Err(EINVAL) && control(2, 0) == Err(EFAULT))?;
    control(1, 12)?;
    check(parent_death()? == 12)?;
    let mut tid = 0u32;
    let addr = (&raw mut tid) as usize;
    cvt(syscall(SET_TID_ADDRESS, addr, 0, 0))?;
    let mut returned = 0usize;
    control(40, (&raw mut returned) as usize)?;
    check(returned == addr && control(40, 1) == Err(EFAULT))?;
    cvt(syscall(SET_TID_ADDRESS, 0, 0, 0))?;
    check(control(38, 0) == Err(EINVAL) && syscall5(PRCTL, 38, 1, 1, 0, 0) == EINVAL)?;
    check(control(39, 1) == Err(EINVAL))?;
    control(38, 1)?;
    check(control(38, 0) == Err(EINVAL) && control(39, 0)? == 1)?;
    let mut status = [0u8; 4096];
    let fd = open("/proc/self/status", RDONLY)?;
    let n = read(fd, &mut status)?;
    close(fd)?;
    let field = b"NoNewPrivs:\t1\n";
    check(status[..n].windows(field.len()).any(|w| w == field))?;
    let child = fork()?;
    if child == 0 {
        exit(usize::from(
            control(39, 0) != Ok(1) || parent_death() != Ok(0),
        ));
    }
    check(wait(child, 0)? == (child, 0) && parent_death()? == 12)?;
    cvt(syscall(SETGID, 17, 0, 0))?;
    check(parent_death()? == 0)
}

pub fn run() -> Result<()> {
    let prior = control(39, 0)?;
    let child = fork()?;
    if child == 0 {
        exit(usize::from(controls().is_err()));
    }
    check(wait(child, 0)? == (child, 0) && control(39, 0)? == prior)
}
