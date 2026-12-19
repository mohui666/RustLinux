//! Native waitid/wait4 tests for exit, stop and continue notifications.
use user::*;

const NOHANG: usize = 1;
const STOPPED: usize = 2;
const EXITED: usize = 4;
const CONTINUED: usize = 8;
const NOWAIT: usize = 0x0100_0000;

fn check(value: bool) -> Result<()> {
    if value { Ok(()) } else { Err(EIO) }
}

fn observe(kind: usize, id: usize, flags: usize) -> Result<[u32; 32]> {
    let mut info = [u32::MAX; 32];
    let mut usage = [0xffu8; 144];
    let result = cvt(syscall5(
        WAITID,
        kind,
        id,
        info.as_mut_ptr() as usize,
        flags,
        usage.as_mut_ptr() as usize,
    ))?;
    check(result == 0)?;
    if info[4] == 0 {
        check(info[0] == 0 && usage == [0xff; 144])?;
    } else {
        check(
            info[0] == 17
                && info[1] == 0
                && info[5] == cvt(syscall(GETUID, 0, 0, 0))? as u32
                && usage[143] == 0,
        )?;
    }
    Ok(info)
}

fn event(info: [u32; 32], child: usize, code: u32, value: u32) -> Result<()> {
    check(info[4] == child as u32 && info[2] == code && info[6] == value)
}

fn job_control() -> Result<()> {
    // A gate keeps the child alive until both continuation records have
    // been checked, regardless of which side runs first after SIGCONT.
    let mut pipe = [0i32; 2];
    cvt(syscall(PIPE, pipe.as_mut_ptr() as usize, 0, 0))?;
    let [reader, writer] = pipe.map(|v| v as usize);
    let child = fork()?;
    if child == 0 {
        if close(writer).is_err()
            || syscall(SETPGID, 0, 0, 0) != 0
            || syscall(KILL, syscall(GETPID, 0, 0, 0) as usize, 19, 0) != 0
            || read(reader, &mut [0]) != Ok(1)
        {
            exit(88);
        }
        exit(23)
    }
    close(reader)?;
    event(observe(1, child, STOPPED | NOWAIT)?, child, 5, 19)?;
    event(observe(2, child, STOPPED | NOWAIT)?, child, 5, 19)?;
    let group = child.wrapping_neg();
    check(wait(group, STOPPED)? == (child, 0x137f))?;
    check(observe(1, child, STOPPED | NOHANG)?[4] == 0)?;
    cvt(syscall(KILL, child, 18, 0))?;
    event(
        observe(1, child, CONTINUED | NOWAIT | NOHANG)?,
        child,
        6,
        18,
    )?;
    check(wait(child, CONTINUED | NOHANG)? == (child, 0xffff))?;
    check(observe(2, child, CONTINUED | NOHANG)?[4] == 0)?;
    check(observe(0, 0, EXITED | NOHANG)?[4] == 0)?;
    check(observe(2, 0, EXITED | NOHANG) == Err(ECHILD))?;
    check(wait(child, NOHANG)? == (0, 0))?;
    write(writer, b"x")?;
    close(writer)?;
    event(observe(1, child, EXITED | NOWAIT)?, child, 1, 23)?;
    check(syscall5(WAITID, 1, child, 1, EXITED, 0) == EFAULT)?;
    check(syscall5(WAIT4, child, 0, 0, 1, 0) == EFAULT)?;
    event(observe(0, 0, EXITED | NOWAIT)?, child, 1, 23)?;
    check(wait(group, 0)? == (child, 23 << 8) && observe(1, child, EXITED) == Err(ECHILD))
}

fn timed_stops() -> Result<()> {
    check(syscall(RESTART_SYSCALL, 0, 0, 0) == EINTR)?;
    let page = cvt(syscall6(MMAP, [0, PAGE, 3, 0x21, usize::MAX, 0]))?;
    let ns = (page + 8) as *mut u64;
    // SAFETY: this shared, initially zeroed page holds a timespec and
    // an independent aligned futex word. It outlives every child below.
    unsafe { ns.write_volatile(120_000_000) };
    let mut pipe = [0i32; 2];
    cvt(syscall(PIPE, pipe.as_mut_ptr() as usize, 0, 0))?;
    let [reader, writer] = pipe.map(|v| v as usize);
    let mut children = [0; 3];
    for (pid, op) in children.iter_mut().zip([NANOSLEEP, POLL, FUTEX]) {
        *pid = fork()?;
        if *pid == 0 {
            if write(writer, b"x").is_err() {
                exit(1);
            }
            let ok = match op {
                NANOSLEEP => syscall(op, page, 0, 0) == 0,
                POLL => syscall(op, 0, 0, 120) == 0,
                _ => syscall6(op, [page + 16, 0, 0, page, 0, 0]) == ETIMEDOUT,
            };
            exit(usize::from(
                !ok || syscall(RESTART_SYSCALL, 0, 0, 0) != EINTR,
            ));
        }
        check(read(reader, &mut [0])? == 1)?;
        cvt(syscall(SCHED_YIELD, 0, 0, 0))?;
        cvt(syscall(KILL, *pid, 19, 0))?;
        check(wait(*pid, STOPPED)? == (*pid, 0x137f))?;
    }
    close(reader)?;
    close(writer)?;
    // Re-reading the relative timeout after SIGCONT would now fail.
    // SAFETY: the parent retains the shared writable mapping.
    unsafe { ns.write_volatile(1_000_000_000) };
    cvt(syscall(
        NANOSLEEP,
        [0u64, 140_000_000].as_ptr() as usize,
        0,
        0,
    ))?;
    for pid in children {
        cvt(syscall(KILL, pid, 18, 0))?;
        check(wait(pid, 0)? == (pid, 0))?;
    }
    cvt(syscall(MUNMAP, page, PAGE, 0))?;
    Ok(())
}

fn dead_children() -> Result<()> {
    let pid = fork()?;
    if pid == 0 {
        syscall(KILL, syscall(GETPID, 0, 0, 0) as usize, 9, 0);
        exit(89)
    }
    event(observe(2, 0, EXITED)?, pid, 2, 9)?;
    check(wait(pid, NOHANG) == Err(ECHILD))?;
    let pid = cvt(syscall(CLONE, 0, 0, 0))?;
    if pid == 0 {
        exit(7);
    }
    check(observe(1, pid, EXITED | NOHANG) == Err(ECHILD))?;
    event(observe(1, pid, EXITED | NOWAIT | 0x4000_0000)?, pid, 1, 7)?;
    check(wait(pid, 0x8000_0000)? == (pid, 7 << 8))
}

fn automatic_reaping() -> Result<()> {
    let mut old = [0usize; 4];
    let mask = 1usize << 16;
    let mut prior = 0usize;
    cvt(syscall5(
        SIGPROCMASK,
        0,
        (&raw const mask) as usize,
        (&raw mut prior) as usize,
        8,
        0,
    ))?;
    cvt(syscall5(SIGACTION, 17, 0, old.as_mut_ptr() as usize, 8, 0))?;
    for action in [[1usize, 0, 0, 0], [0, 2, 0, 0]] {
        cvt(syscall5(SIGACTION, 17, action.as_ptr() as usize, 0, 8, 0))?;
        let child = fork()?;
        if child == 0 {
            exit(11);
        }
        check(wait(child, 0) == Err(ECHILD))?;
        let timeout = [0usize; 2];
        let mut info = [0u32; 32];
        let received = syscall5(
            SIGTIMEDWAIT,
            (&raw const mask) as usize,
            info.as_mut_ptr() as usize,
            timeout.as_ptr() as usize,
            8,
            0,
        );
        if action[0] == 1 {
            check(received == EAGAIN)?;
        } else {
            check(received == 17)?;
            event(info, child, 1, 11)?;
        }
    }
    cvt(syscall5(SIGACTION, 17, old.as_ptr() as usize, 0, 8, 0))?;
    cvt(syscall5(
        SIGPROCMASK,
        2,
        (&raw const prior) as usize,
        0,
        8,
        0,
    ))?;
    Ok(())
}

pub fn run() -> Result<()> {
    check(observe(0, 0, NOHANG) == Err(EINVAL) && observe(1, 0, EXITED) == Err(EINVAL))?;
    check(observe(2, usize::MAX, EXITED) == Err(EINVAL) && observe(4, 0, EXITED) == Err(EINVAL))?;
    check(wait(usize::MAX, NOWAIT) == Err(EINVAL) && wait(i32::MIN as usize, 0) == Err(ESRCH))?;
    job_control()?;
    timed_stops()?;
    dead_children()?;
    automatic_reaping()
}
