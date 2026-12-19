//! Ring-3 checks for the Linux calling convention and process state.
use core::sync::atomic::{AtomicUsize, Ordering};
use user::*;
static RECEIVED: AtomicUsize = AtomicUsize::new(0);
extern "C" fn handler(sig: usize) {
    RECEIVED.store(sig, Ordering::SeqCst);
}
// SAFETY: this is entered by the handler's RET with the stack pointing
// exactly one machine word beyond the native signal frame.
#[unsafe(naked)]
extern "C" fn restore() -> ! {
    core::arch::naked_asm!("mov eax, {nr}", "syscall", "ud2", nr = const SIGRETURN);
}
fn catch(sig: usize) -> Result<usize> {
    let action = [
        handler as *const () as usize,
        0x0400_0000,
        restore as *const () as usize,
        0,
    ];
    cvt(syscall5(SIGACTION, sig, action.as_ptr() as usize, 0, 8, 0))
}
fn set_mask(mask: usize) -> Result<usize> {
    let mut old = 0usize;
    cvt(syscall5(
        SIGPROCMASK,
        2,
        (&raw const mask) as usize,
        (&raw mut old) as usize,
        8,
        0,
    ))?;
    Ok(old)
}
fn verify_signals() -> Result<()> {
    let pid = cvt(syscall(GETPID, 0, 0, 0))?;
    catch(10)?;
    set_mask(512)?;
    cvt(syscall(KILL, pid, 10, 0))?;
    if set_mask(512)? != 512 || RECEIVED.load(Ordering::SeqCst) != 0 {
        return Err(EINVAL);
    }
    set_mask(0)?;
    if RECEIVED.load(Ordering::SeqCst) != 10 {
        return Err(EINTR);
    }
    catch(14)?;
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
    let priority = cvt(syscall(GETPRIORITY, 0, 0, 0))?;
    cvt(syscall(
        SETPRIORITY,
        0,
        0,
        (22isize - priority as isize) as usize,
    ))?;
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
    let times = [1234u64, 5678];
    cvt(syscall(UTIME, p, times.as_ptr() as usize, 0))?;
    let mut stat = Stat::default();
    cvt(syscall(FSTAT, fd, (&raw mut stat) as usize, 0))?;
    if stat.atime != 1234 || stat.mtime != 5678 {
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
    let mut info = Stat::default();
    let pos = 112 * 1024 * 1024 + 7;
    cvt(syscall(LSEEK, dup, pos, 0))?;
    write(fd, b"pass")?;
    cvt(syscall(FSTAT, fd, (&raw mut info) as usize, 0))?;
    if info.size != (pos + 4) as i64 {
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
    let mut now = 0usize;
    cvt(syscall(TIME, (&raw mut now) as usize, 0, 0))?;
    let tv = [now, 0];
    cvt(syscall(SETTIMEOFDAY, tv.as_ptr() as usize, 0, 0))?;
    verify_signals()?;
    let pid = fork()?;
    if pid == 0 {
        exit(usize::from(identity().is_err()));
    }
    if wait(pid, 0)?.1 != 0 {
        return Err(EPERM);
    }
    let mut t = [0usize; 4];
    cvt(syscall(TIMES, t.as_mut_ptr() as usize, 0, 0))?;
    print!("ok  credentials / permissions / process group / times\n");
    files()?;
    for op in [usize::MAX, 0x4000_0000, 512] {
        if syscall(op, 0, 0, 0) != ENOSYS {
            return Err(EINVAL);
        }
    }
    print!("ok  unknown and non-native syscall rejection\n");
    Ok(())
}

fn channel() -> Result<(usize, usize)> {
    let mut pair = [0i32; 2];
    cvt(syscall(PIPE, pair.as_mut_ptr() as usize, 0, 0))?;
    Ok((pair[0] as usize, pair[1] as usize))
}
pub fn swaptest() -> Result<()> {
    // Keep each heap below the kernel's identity mapping. Fill slightly
    // more than the whole page pool and validate every word after swapping.
    let mut info = [0usize; 14];
    cvt(syscall(SYSINFO, info.as_mut_ptr() as usize, 0, 0))?;
    const WORKERS: usize = 8;
    let pages = (info[4] / PAGE + 256).div_ceil(WORKERS);
    if info[9] < 256 * PAGE || info[13] != 1 {
        return Err(ENOMEM);
    }
    let (ready, notify) = channel()?;
    let (gate, release) = channel()?;
    let mut pids = [0; WORKERS];
    for (index, pid) in pids.iter_mut().enumerate() {
        *pid = fork()?;
        if *pid != 0 {
            continue;
        }
        close(ready)?;
        close(release)?;
        let base = cvt(syscall(BRK, 0, 0, 0))?;
        let end = base + pages * PAGE;
        if cvt(syscall(BRK, end, 0, 0))? != end {
            exit(2);
        }
        for i in 0..pages {
            // SAFETY: brk reserved each aligned page in this process.
            unsafe {
                ((base + i * PAGE) as *mut usize).write_volatile((index + 1) * pages + i);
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
                != (index + 1) * pages + i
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
    write(release, &[b'g'; WORKERS])?;
    close(release)?;
    close(ready)?;
    for pid in pids {
        if wait(pid, 0)?.1 != 0 {
            return Err(EIO);
        }
    }
    print!("ok  {} private pages verified\n", pages * WORKERS);
    Ok(())
}
pub fn system_interfaces() -> Result<()> {
    let pid = cvt(syscall(GETPID, 0, 0, 0))?;
    catch(10)?;
    set_mask(512)?;
    cvt(syscall(KILL, pid, 10, 0))?;
    let mut pending = 0usize;
    let empty = 0usize;
    cvt(syscall(SIGPENDING, (&raw mut pending) as usize, 8, 0))?;
    if pending != 512
        || syscall(SIGSUSPEND, (&raw const empty) as usize, 8, 0) != EINTR
        || RECEIVED.load(Ordering::SeqCst) != 10
        || set_mask(0)? != 512
    {
        return Err(EINTR);
    }
    let mut limits = [0x1234u64, 0x5678];
    cvt(syscall(SETRLIMIT, 1, limits.as_ptr() as usize, 0))?;
    limits.fill(0);
    cvt(syscall(GETRLIMIT, 1, limits.as_mut_ptr() as usize, 0))?;
    let mut usage = [0xffu8; 144];
    cvt(syscall(GETRUSAGE, 0, usage.as_mut_ptr() as usize, 0))?;
    let mut groups = [11u32, 36, 0x1_002a];
    cvt(syscall(SETGROUPS, 3, groups.as_ptr() as usize, 0))?;
    groups.fill(0);
    if cvt(syscall(GETGROUPS, 3, groups.as_mut_ptr() as usize, 0))? != 3
        || groups != [11, 36, 0x1_002a]
        || limits != [0x1234, 0x5678]
        || usage[32..] != [0; 112]
    {
        return Err(EINVAL);
    }
    let mut time = [0u64; 2];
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
    let mut set = 1usize << r;
    let mut timeout = [0usize, 50_000];
    let args = [
        r + 1,
        (&raw mut set) as usize,
        0,
        0,
        timeout.as_mut_ptr() as usize,
    ];
    let start = syscall(TICKS, 0, 0, 0);
    if syscall5(SELECT, args[0], args[1], args[2], args[3], args[4]) != 0
        || set != 0
        || timeout != [0, 0]
        || syscall(TICKS, 0, 0, 0) - start < 5
    {
        return Err(EIO);
    }
    write(w, b"x")?;
    set = 1 << r;
    if syscall5(SELECT, args[0], args[1], args[2], args[3], args[4]) != 1 || set != 1 << r {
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
    let mut stat = Stat::default();
    cvt(syscall(LSTAT, link, (&raw mut stat) as usize, 0))?;
    let mut name = [0u8; 6];
    let n = cvt(syscall(READLINK, link, name.as_mut_ptr() as usize, 6))?;
    if n != 6 || &name != b"libtmp" || stat.mode & 0xf000 != 0xa000 {
        return Err(EIO);
    }
    cvt(syscall(USELIB, link, 0, 0))?;
    cvt(syscall(UNLINK, link, 0, 0))?;
    cvt(syscall(UNLINK, path, 0, 0))?;
    let p = LIBRARY_BASE as *const u8;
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
