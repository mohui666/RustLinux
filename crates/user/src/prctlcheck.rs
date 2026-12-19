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

fn controls() -> Result<()> {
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
