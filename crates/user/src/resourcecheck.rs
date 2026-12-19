//! Resource sharing and waits exercised from separate native processes.
use user::*;
const FS: usize = 0x200;
const FILES: usize = 0x400;
const SYSVSEM: usize = 0x40000;
const SIGCHLD: usize = 17;
const PRIVATE: usize = 2;
const ON_EXEC: usize = 4;
const LAST: usize = u32::MAX as usize;
macro_rules! require {
    ($ok:expr) => {
        if !$ok {
            error!("resourcecheck failed at line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn descriptors() -> Result<()> {
    let fd = open("/etc/motd", RDONLY)?;
    let alias = cvt(syscall(DUP, fd, 0, 0))?;
    require!(alias > fd);
    require!(syscall(CLOSE_RANGE, alias, fd, 0) == EINVAL);
    require!(syscall(CLOSE_RANGE, fd, LAST, 1) == EINVAL);
    require!(syscall(UNSHARE, usize::MAX, 0, 0) == EINVAL);
    let mut path = [0; MAX_PATH];
    let mut saved = [0; MAX_PATH];
    let original = getcwd(&mut saved)?;
    let child = cvt(syscall(CLONE, FS | FILES | SIGCHLD, 0, 0))?;
    if child == 0 {
        let ok = syscall(UNSHARE, FS | FILES, 0, 0) == 0
            && path_call(CHDIR, "/tmp", 0).is_ok()
            && getcwd(&mut path) == Ok("/tmp")
            && syscall(CLOSE_RANGE, fd, LAST, ON_EXEC) == 0
            && syscall(FCNTL, fd, 1, 0) == 1
            && syscall(FCNTL, alias, 1, 0) == 1
            && syscall(CLOSE_RANGE, alias, LAST, 0) == 0
            && syscall(FCNTL, alias, 1, 0) == EBADF
            && syscall(FCNTL, fd, 1, 0) == 1;
        exit(usize::from(!ok))
    }
    require!(wait(child, 0)? == (child, 0));
    require!(
        getcwd(&mut path)? == original
            && syscall(FCNTL, fd, 1, 0) == 0
            && syscall(FCNTL, alias, 1, 0) == 0
    );
    let child = cvt(syscall(CLONE, FILES | SIGCHLD, 0, 0))?;
    if child == 0 {
        let ok = syscall(CLOSE_RANGE, fd, LAST, PRIVATE) == 0 && syscall(FCNTL, fd, 1, 0) == EBADF;
        exit(usize::from(!ok))
    }
    require!(wait(child, 0)? == (child, 0));
    require!(syscall(FCNTL, fd, 1, 0) == 0 && syscall(FCNTL, alias, 1, 0) == 0);
    cvt(syscall(CLOSE_RANGE, fd, alias, 0))?;
    require!(syscall(FCNTL, fd, 1, 0) == EBADF && syscall(FCNTL, alias, 1, 0) == EBADF);
    Ok(())
}

fn time_ns() -> Result<u64> {
    let mut t = [0u64; 2];
    cvt(syscall(CLOCK_GETTIME, 1, t.as_mut_ptr() as usize, 0))?;
    Ok(t[0] * 1_000_000_000 + t[1])
}
fn timed_wait() -> Result<()> {
    let id = cvt(syscall(SEMGET, 0, 2, 0o600))?;
    let value = || syscall5(SEMCTL, id, 0, 12, 0, 0);
    let changes = [0i16, 1, 0, 1, -1, 0];
    let timed = |t: &[i64; 2]| {
        syscall5(
            SEMTIMEDOP,
            id,
            changes.as_ptr() as usize,
            2,
            t.as_ptr() as usize,
            0,
        )
    };
    require!(timed(&[-1, 0]) == EINVAL && timed(&[0, 1_000_000_000]) == EINVAL);
    require!(timed(&[0, 0]) == EAGAIN && value() == 0);
    let timeout = [0, 15_000_000];
    let then = time_ns()?;
    require!(timed(&timeout) == EAGAIN && time_ns()? >= then + 15_000_000);
    require!(value() == 0 && timeout == [0, 15_000_000]);
    let child = fork()?;
    if child == 0 {
        syscall(SLEEP, 2, 0, 0);
        let add = [1i16, 1, 0];
        exit(usize::from(
            syscall(SEMOP, id, add.as_ptr() as usize, 1) != 0,
        ))
    }
    require!(timed(&[1, 0]) == 0 && value() == 1);
    require!(wait(child, 0)? == (child, 0));
    let dec = [0i16, -1, 0o10000];
    let take = || syscall(SEMOP, id, dec.as_ptr() as usize, 1);
    let child = cvt(syscall(CLONE, SYSVSEM | SIGCHLD, 0, 0))?;
    if child == 0 {
        let ok = syscall(UNSHARE, SYSVSEM, 0, 0) == 0 && take() == 0 && value() == 0;
        exit(usize::from(!ok))
    }
    require!(wait(child, 0)? == (child, 0) && value() == 1);
    require!(take() == 0 && value() == 0 && syscall(UNSHARE, SYSVSEM, 0, 0) == 0 && value() == 1);
    cvt(syscall5(SEMCTL, id, 0, 0, 0, 0))?;
    Ok(())
}
pub fn run() -> Result<()> {
    descriptors()?;
    timed_wait()
}
