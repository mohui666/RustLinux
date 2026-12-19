//! Test group scope and irreversible credential drops in a private child.
use crate::kernelcheck::check;
use user::*;

const RT: usize = 1 << 13;
const BE: usize = 2 << 13;
const IDLE: usize = 3 << 13;

fn exercise() -> Result<()> {
    let pid = cvt(syscall(GETPID, 0, 0, 0))?;
    let parent = cvt(syscall(GETPPID, 0, 0, 0))?;
    cvt(syscall(SETPGID, 0, 0, 0))?;
    let weight = cvt(syscall(GETPRIORITY, 0, 0, 0))?;
    let policy = cvt(syscall(SCHED_GETSCHEDULER, 0, 0, 0))?;
    let get = |scope, id| cvt(syscall(IOPRIO_GET, scope, id, 0));
    let set = |scope, id, value| syscall(IOPRIO_SET, scope, id, value);
    check(get(0, 0) == Err(EINVAL) && get(1, usize::MAX) == Err(ESRCH))?;
    check(set(1, 0, 3) == EINVAL && set(1, 0, 4 << 13) == EINVAL)?;
    check(set(2, 0, RT | 3) == 0 && get(1, pid)? == RT | 3)?;
    check(set(1, 0, 0) == 0 && get(1, 0)? == 0 && get(2, pid)? == BE | ((40 - weight) / 5))?;
    // Preserve device hints in the raw value without changing CPU policy.
    let hinted = BE | (2 << 3) | 7;
    check(set(1, 0, hinted) == 0 && get(1, 0)? == hinted)?;
    check(
        cvt(syscall(GETPRIORITY, 0, 0, 0))? == weight
            && cvt(syscall(SCHED_GETSCHEDULER, 0, 0, 0))? == policy,
    )?;
    cvt(syscall(SETUID, 73_005, 0, 0))?;
    check(set(1, parent, IDLE) == EPERM && set(1, 0, RT) == EPERM)?;
    check(set(3, 0, IDLE) == 0 && get(3, 73_005)? == IDLE && get(1, 0)? == IDLE)
}

pub fn run() -> Result<()> {
    let pid = fork()?;
    if pid == 0 {
        exit(usize::from(exercise().is_err()));
    }
    check(wait(pid, 0)? == (pid, 0))
}
