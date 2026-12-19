//! Ring-3 checks for the Linux calling convention and process state.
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
    let p = c"/tmp/.abiprobe".as_ptr() as usize;
    let fd = cvt(syscall(OPEN, p, CREAT | EXCL | RDWR, 0o644))?;
    // The exclusive creation above reserves this pathname for the probe.
    close(cvt(syscall(SYS_CREAT, p, 0o600, 0))?)?;
    cvt(syscall(CHOWN, p, 0, 0))?;
    cvt(syscall(CHMOD, p, 0o640, 0))?;
    cvt(syscall(ACCESS, p, 6, 0))?;
    let times = [1234u32, 5678];
    cvt(syscall(UTIME, p, times.as_ptr() as usize, 0))?;
    let mut stat = [0u8; 32];
    cvt(syscall(OLDFSTAT, fd, stat.as_mut_ptr() as usize, 0))?;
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
    let pos = 112 * 1024 * 1024 + 7;
    cvt(syscall(LSEEK, dup, pos, 0))?;
    write(fd, b"pass")?;
    cvt(syscall(OLDFSTAT, fd, info.as_mut_ptr() as usize, 0))?;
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
pub fn process_and_files() -> Result<()> {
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
        BREAK, STTY, GTTY, FTIME, PROF, ACCT, PHYS, LOCK, MPX, ULIMIT, USTAT, PROFIL, QUOTACTL,
        BDFLUSH,
    ] {
        if syscall(op, 0, 0, 0) != ENOSYS {
            return Err(EINVAL);
        }
    }
    print!("ok  14 historical ENOSYS entries\n");
    Ok(())
}

fn channel() -> Result<(usize, usize)> {
    let mut pair = [0i32; 2];
    cvt(syscall(PIPE, pair.as_mut_ptr() as usize, 0, 0))?;
    Ok((pair[0] as usize, pair[1] as usize))
}
pub fn swaptest() -> Result<()> {
    // Three private heaps remain live until the parent has seen all three
    // ready bytes. 33 MiB is larger than the guest's frame pool.
    let (ready, notify) = channel()?;
    let (gate, release) = channel()?;
    let mut pids = [0; 3];
    for (index, pid) in pids.iter_mut().enumerate() {
        *pid = fork()?;
        if *pid != 0 {
            continue;
        }
        close(ready)?;
        close(release)?;
        let base = cvt(syscall(BRK, 0, 0, 0))?;
        let pages = 2816;
        cvt(syscall(BRK, base + pages * PAGE, 0, 0))?;
        for i in 0..pages {
            // SAFETY: brk reserved each aligned page in this process.
            unsafe {
                ((base + i * PAGE) as *mut usize).write_volatile((index + 1) * 4096 + i);
            }
        }
        write(notify, b"r")?;
        close(notify)?;
        if read(gate, &mut [0; 1])? != 1 {
            exit(3);
        }
        for i in 0..pages {
            // SAFETY: the heap remains allocated until exit.
            if unsafe { ((base + i * PAGE) as *const usize).read_volatile() }
                != (index + 1) * 4096 + i
            {
                exit(4);
            }
        }
        exit(0)
    }
    close(notify)?;
    close(gate)?;
    for _ in &pids {
        if read(ready, &mut [0; 1])? != 1 {
            return Err(EIO);
        }
    }
    write(release, b"go!")?;
    close(release)?;
    close(ready)?;
    for pid in pids {
        if wait(pid, 0)?.1 != 0 {
            return Err(EIO);
        }
    }
    print!("ok  8448 private pages verified\n");
    Ok(())
}
pub fn system_interfaces() -> Result<()> {
    let pid = cvt(syscall(GETPID, 0, 0, 0))?;
    cvt(syscall(
        SIGNAL,
        10,
        handler as *const () as usize,
        restore as *const () as usize,
    ))?;
    cvt(syscall(SSETMASK, 512, 0, 0))?;
    cvt(syscall(KILL, pid, 10, 0))?;
    let mut pending = 0u32;
    cvt(syscall(SIGPENDING, (&raw mut pending) as usize, 0, 0))?;
    if pending != 512
        || syscall(SIGSUSPEND, 0, 0, 0) != EINTR
        || RECEIVED.load(Ordering::SeqCst) != 10
        || syscall(SSETMASK, 0, 0, 0) != 512
    {
        return Err(EINTR);
    }
    let mut limits = [0x1234u32, 0x5678];
    cvt(syscall(SETRLIMIT, 1, limits.as_ptr() as usize, 0))?;
    limits.fill(0);
    cvt(syscall(GETRLIMIT, 1, limits.as_mut_ptr() as usize, 0))?;
    let mut usage = [0xffu8; 72];
    cvt(syscall(GETRUSAGE, 0, usage.as_mut_ptr() as usize, 0))?;
    let mut groups = [11u16, 36, 42];
    cvt(syscall(SETGROUPS, 3, groups.as_ptr() as usize, 0))?;
    groups.fill(0);
    if cvt(syscall(GETGROUPS, 3, groups.as_mut_ptr() as usize, 0))? != 3
        || groups != [11, 36, 42]
        || limits != [0x1234, 0x5678]
        || usage[16..] != [0; 56]
    {
        return Err(EINVAL);
    }
    let mut time = [0u32; 2];
    let mut zone = [0u32; 2];
    cvt(syscall(
        GETTIMEOFDAY,
        time.as_mut_ptr() as usize,
        zone.as_mut_ptr() as usize,
        0,
    ))?;
    cvt(syscall(
        SETTIMEOFDAY,
        time.as_ptr() as usize,
        zone.as_ptr() as usize,
        0,
    ))?;
    print!("ok  sigsuspend / groups / limits / rusage / timeval\n");
    let (r, w) = channel()?;
    let mut set = 1u32 << r;
    let mut timeout = [0u32, 50_000];
    let args = [
        r + 1,
        (&raw mut set) as usize,
        0,
        0,
        timeout.as_mut_ptr() as usize,
    ];
    let start = syscall(TICKS, 0, 0, 0);
    if syscall(SELECT, args.as_ptr() as usize, 0, 0) != 0
        || set != 0
        || timeout != [0, 0]
        || syscall(TICKS, 0, 0, 0) - start < 5
    {
        return Err(EIO);
    }
    write(w, b"x")?;
    set = 1 << r;
    if syscall(SELECT, args.as_ptr() as usize, 0, 0) != 1 || set != 1 << r {
        return Err(EIO);
    }
    close(r)?;
    close(w)?;
    let master = open("/dev/ptyp0", RDWR)?;
    let slave = open("/dev/ttyp0", RDWR)?;
    write(master, b"in\n")?;
    let mut buf = [0u8; 3];
    if read(slave, &mut buf)? != 3 || &buf != b"in\n" {
        return Err(EIO);
    }
    write(slave, b"out")?;
    if read(master, &mut buf)? != 3 || &buf != b"out" {
        return Err(EIO);
    }
    close(master)?;
    close(slave)?;
    print!("ok  select / pty\n");
    let path = c"/tmp/libtmp".as_ptr() as usize;
    let link = c"/tmp/symtmp".as_ptr() as usize;
    let fd = cvt(syscall(OPEN, path, CREAT | EXCL | RDWR, 0o600))?;
    cvt(syscall(LSEEK, fd, 1024, 0))?;
    write(fd, b"LIB")?;
    close(fd)?;
    cvt(syscall(SYMLINK, c"libtmp".as_ptr() as usize, link, 0))?;
    let mut stat = [0u8; 32];
    cvt(syscall(OLDLSTAT, link, stat.as_mut_ptr() as usize, 0))?;
    let mut name = [0u8; 6];
    let n = cvt(syscall(READLINK, link, name.as_mut_ptr() as usize, 6))?;
    if n != 6 || &name != b"libtmp" || stat[5] & 0xf0 != 0xa0 {
        return Err(EIO);
    }
    cvt(syscall(USELIB, link, 0, 0))?;
    cvt(syscall(UNLINK, link, 0, 0))?;
    cvt(syscall(UNLINK, path, 0, 0))?;
    let p = (USER_BASE + LIBRARY_OFFSET) as *const u8;
    // SAFETY: uselib reserved the library window until the unload below.
    if unsafe { p.read_volatile() } != b'L' {
        return Err(EIO);
    }
    cvt(syscall(USELIB, 0, 0, 0))?;
    if syscall(WRITE, 1, p as usize, 1) != EFAULT {
        return Err(EIO);
    }
    print!("ok  symlink / lstat / readlink / uselib\n");
    Ok(())
}
