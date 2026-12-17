//! Ring-3 checks for the Linux 0.11 calling convention and process state.
use core::sync::atomic::{AtomicUsize, Ordering};
use user::*;
static RECEIVED: AtomicUsize = AtomicUsize::new(0);
extern "C" fn handler(sig: usize) {
    RECEIVED.store(sig, Ordering::SeqCst);
}
extern "C" fn restore() -> ! {
    syscall(SIGRETURN, 0, 0, 0);
    exit(98)
}
fn verify_signals() -> Result<()> {
    let catch = handler as *const () as usize;
    let restorer = restore as *const () as usize;
    let pid = cvt(syscall(GETPID, 0, 0, 0))?;
    cvt(syscall(SIGNAL, 10, catch, restorer))?;
    cvt(syscall(SSETMASK, 512, 0, 0))?;
    cvt(syscall(KILL, pid, 10, 0))?;
    if syscall(SGETMASK, 0, 0, 0) != 512 || RECEIVED.load(Ordering::SeqCst) != 0 {
        return Err(EINVAL);
    }
    cvt(syscall(SSETMASK, 0, 0, 0))?;
    if RECEIVED.load(Ordering::SeqCst) != 10 {
        return Err(EINTR);
    }
    let action = [catch, 0, restorer];
    cvt(syscall(SIGACTION, 14, action.as_ptr() as usize, 0))?;
    cvt(syscall(ALARM, 1, 0, 0))?;
    if syscall(PAUSE, 0, 0, 0) != EINTR || RECEIVED.load(Ordering::SeqCst) != 14 {
        return Err(EINTR);
    }
    print!("ok  signal return / mask / alarm / pause\n");
    Ok(())
}
fn identity() -> Result<()> {
    let pid = cvt(syscall(GETPID, 0, 0, 0))?;
    cvt(syscall(SETSID, 0, 0, 0))?;
    if cvt(syscall(GETPGRP, 0, 0, 0))? != pid {
        return Err(EPERM);
    }
    cvt(syscall(NICE, 2, 0, 0))?;
    cvt(syscall(SETREGID, 41, 42, 0))?;
    cvt(syscall(SETGID, 43, 0, 0))?;
    cvt(syscall(SETREUID, 44, 45, 0))?;
    if syscall(GETGID, 0, 0, 0) != 43
        || syscall(GETEGID, 0, 0, 0) != 43
        || syscall(GETUID, 0, 0, 0) != 44
        || syscall(GETEUID, 0, 0, 0) != 45
    {
        return Err(EPERM);
    }
    cvt(syscall(SETUID, 44, 0, 0))?;
    if syscall(SETUID, 0, 0, 0) != EPERM
        || path_call(ACCESS, "/dev/port", 4) != Err(EACCES)
        || path_call(CHROOT, "/tmp", 0) != Err(EPERM)
    {
        return Err(EACCES);
    }
    Ok(())
}
fn files() -> Result<()> {
    let p = c"/tmp/.probe011".as_ptr() as usize;
    let fd = cvt(syscall(OPEN, p, CREAT | EXCL | RDWR, 0o644))?;
    // The exclusive creation above reserves this pathname for the probe.
    close(cvt(syscall(SYS_CREAT, p, 0o600, 0))?)?;
    cvt(syscall(CHOWN, p, 0, 0))?;
    cvt(syscall(CHMOD, p, 0o640, 0))?;
    cvt(syscall(ACCESS, p, 6, 0))?;
    let times = [1234u32, 5678];
    cvt(syscall(UTIME, p, times.as_ptr() as usize, 0))?;
    let mut stat = [0u8; 32];
    cvt(syscall(FSTAT, fd, stat.as_mut_ptr() as usize, 0))?;
    if stat[20..24] != 1234u32.to_le_bytes() || stat[24..28] != 5678u32.to_le_bytes() {
        return Err(EIO);
    }
    cvt(syscall(UNLINK, p, 0, 0))?;
    let dup = cvt(syscall(FCNTL, fd, 0, 9))?;
    if dup < 9 {
        return Err(EBADF);
    }
    cvt(syscall(FCNTL, dup, 2, 1))?;
    if cvt(syscall(FCNTL, dup, 1, 0))? != 1 {
        return Err(EBADF);
    }
    let mut info = [0u8; 32];
    let pos = 530 * 1024 + 7;
    cvt(syscall(LSEEK, dup, pos, 0))?;
    write(fd, b"pass")?;
    cvt(syscall(FSTAT, fd, info.as_mut_ptr() as usize, 0))?;
    if info[16..20] != ((pos + 4) as u32).to_le_bytes() {
        return Err(EIO);
    }
    cvt(syscall(LSEEK, fd, pos, 0))?;
    let mut data = [0; 4];
    read(dup, &mut data)?;
    if &data != b"pass" {
        return Err(EIO);
    }
    close(dup)?;
    close(fd)?;
    let mut tty = [0u8; 36];
    cvt(syscall(IOCTL, 0, 0x5401, tty.as_mut_ptr() as usize))?;
    let mut timed = tty;
    timed[12] &= !2;
    timed[22] = 1;
    timed[23] = 0;
    cvt(syscall(IOCTL, 0, 0x5402, timed.as_ptr() as usize))?;
    let start = syscall(TICKS, 0, 0, 0);
    let count = read(0, &mut data);
    cvt(syscall(IOCTL, 0, 0x5402, tty.as_ptr() as usize))?;
    if count? != 0 || syscall(TICKS, 0, 0, 0) - start < (HZ / 10) as isize {
        return Err(EIO);
    }
    print!("ok  fcntl / fstat / double indirect / termios\n");
    Ok(())
}
pub fn verify011() -> Result<()> {
    let mut now = 0u32;
    cvt(syscall(TIME, (&raw mut now) as usize, 0, 0))?;
    cvt(syscall(STIME, (&raw const now) as usize, 0, 0))?;
    verify_signals()?;
    let pid = fork()?;
    if pid == 0 {
        exit(usize::from(identity().is_err()));
    }
    if wait(pid, 0)?.1 != 0 {
        return Err(EPERM);
    }
    let mut t = [0u32; 4];
    cvt(syscall(TIMES, t.as_mut_ptr() as usize, 0, 0))?;
    print!("ok  credentials / permissions / process group / times\n");
    files()?;
    for op in [
        BREAK, PTRACE, STTY, GTTY, FTIME, RENAME, PROF, ACCT, PHYS, LOCK, MPX, ULIMIT, USTAT,
    ] {
        if syscall(op, 0, 0, 0) != ENOSYS {
            return Err(EINVAL);
        }
    }
    print!("ok  13 historical ENOSYS entries\n");
    Ok(())
}
