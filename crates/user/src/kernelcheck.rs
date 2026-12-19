//! Exercise interfaces from real unprivileged processes under QEMU.
use core::sync::atomic::{AtomicUsize, Ordering};
use user::*;

fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(EIO) }
}
fn call(n: usize, a: usize, b: usize, c: usize) -> Result<usize> {
    cvt(syscall(n, a, b, c))
}
/// Dedicated, deterministic read-only test image supplied by the QEMU harness.
pub fn media() -> Result<()> {
    let path = "/dev/vdc";
    let fd = open(path, RDONLY)?;
    check(open(path, WRONLY) == Err(EROFS) && open(path, RDWR) == Err(EROFS))?;
    let bytes = call(LSEEK, fd, 0, 2)?;
    check(bytes == 17 * 512)?;
    let mut chunk = [0u8; 2048];
    check(read(fd, &mut chunk)? == 0)?;
    for offset in [1, 511, 4090, 4096, 8191, 8703, 0] {
        call(LSEEK, fd, offset, 0)?;
        let n = read(fd, &mut chunk)?;
        check(n == chunk.len().min(bytes - offset))?;
        check(
            chunk[..n]
                .iter()
                .enumerate()
                .all(|(i, &v)| v == ((i + offset) % 251) as u8),
        )?;
    }
    check(call(LSEEK, fd, (-9isize) as usize, 2)? == bytes - 9)?;
    check(read(fd, &mut chunk)? == 9)?;
    check(write(fd, b"readonly") == Err(EBADF))?;
    close(fd)?;
    print!("ok  read-only media / seek / boundaries / EOF\n");
    Ok(())
}
fn file_calls() -> Result<()> {
    let mut fs = [0u64; 15];
    let mut other = [0u64; 15];
    let p = fs.as_mut_ptr() as usize;
    let temp = open("/tmp", RDONLY)?;
    path_call(STATFS, "/tmp", p)?;
    call(FSTATFS, temp, other.as_mut_ptr() as usize, 0)?;
    check(
        fs == other
            && fs[0] == u64::from(shared::fs::MAGIC)
            && fs[8] == 255
            && fs[9] == fs[1]
            && fs[1] == 4096
            && fs[2] > 32000
            && fs[3] > 0
            && fs[6] > 0,
    )?;
    call(FCHDIR, temp, 0, 0)?;
    let mut dir = [0; MAX_PATH];
    check(getcwd(&mut dir)? == "/tmp")?;
    let fd = open("staged", CREAT | RDWR | EXCL)?;
    write(fd, b"persistent")?;
    call(FCHMOD, fd, 0o640, 0)?;
    call(FCHOWN, fd, 31, 42)?;
    call(FTRUNCATE, fd, 4, 0)?;
    call(FSYNC, fd, 0, 0)?;
    let mut stat = Stat::default();
    let ptr = (&raw mut stat) as usize;
    call(FSTAT, fd, ptr, 0)?;
    check(
        stat.mode & 0xffff == 0o100640
            && stat.uid == 31
            && stat.gid == 42
            && stat.size == 4
            && stat.blocks == (shared::fs::BLOCK / 512) as i64,
    )?;
    let old = open("final", CREAT | RDWR | EXCL)?;
    write(old, b"first")?;
    let name = cstring("final")?;
    path_call(RENAME, "staged", name.as_ptr() as usize)?;
    let mut info = Stat::default();
    path_call(STAT, "final", (&raw mut info) as usize)?;
    check(info.ino == stat.ino && info.size == 4)?;
    call(LSEEK, old, 0, 0)?;
    let mut data = [0; 8];
    check(read(old, &mut data)? == 5 && &data[..5] == b"first")?;
    close(old)?;
    path_call(TRUNCATE, "final", 8)?;
    call(LSEEK, fd, 0, 0)?;
    check(read(fd, &mut data)? == 8 && &data == b"pers\0\0\0\0")?;
    let link = cstring("sym")?;
    path_call(SYMLINK, "final", link.as_ptr() as usize)?;
    path_call(LSTAT, "sym", ptr)?;
    check(stat.mode & 0xf000 == 0o120000)?;
    let mut entries = Directory::default();
    let mut seen = false;
    while let Some(name) = entries.next_name(temp)? {
        seen |= name == "final";
    }
    check(seen)?;
    close(fd)?;
    close(temp)?;
    path_call(UNLINK, "sym", 0)?;
    path_call(UNLINK, "final", 0)?;
    let mut foreign = [0u8; 64];
    foreign[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    foreign[16..20].copy_from_slice(&[2, 0, 3, 0]);
    let f = open("wrong-arch", WRONLY | CREAT | EXCL)?;
    write(f, &foreign)?;
    call(FCHMOD, f, 0o755, 0)?;
    close(f)?;
    check(exec("wrong-arch", &["wrong-arch"]) == Err(ENOEXEC))?;
    path_call(UNLINK, "wrong-arch", 0)?;
    print!("ok  readdir / rename / truncate / metadata / statfs / fsync\n");
    Ok(())
}

fn machine() -> Result<()> {
    let mut uts = [0; 390];
    let name = b"example.test";
    call(SETDOMAINNAME, name.as_ptr() as usize, name.len(), 0)?;
    call(UNAME, uts.as_mut_ptr() as usize, 0, 0)?;
    check(
        &uts[..9] == b"RustLinux"
            && &uts[260..266] == b"x86_64"
            && &uts[325..325 + name.len()] == name
            && &uts[130..133] == ABI_RELEASE.as_bytes(),
    )?;
    call(SETDOMAINNAME, b"(none)".as_ptr() as usize, 6, 0)?;
    let mut sys = [0u64; 14];
    let p = sys.as_mut_ptr() as usize;
    call(SYSINFO, p, 0, 0)?;
    check(sys[4] >= sys[5] && sys[5] > 0 && sys[8] > 0 && sys[10] >= 2 && sys[13] == 1)?;
    path_call(SWAPOFF, "/dev/vdb", 0)?;
    call(SYSINFO, p, 0, 0)?;
    check(sys[8] == 0 && sys[9] == 0)?;
    path_call(SWAPON, "/dev/vdb", 0)?;
    check(path_call(SWAPON, "/dev/vdb", 0) == Err(EBUSY))?;
    let mut log = [0; 1024];
    let n = call(SYSLOG, 3, log.as_mut_ptr() as usize, log.len())?;
    check(log[..n].windows(12).any(|s| s == b"swap enabled"))?;
    let mut clock = [0u64; 26];
    call(ADJTIMEX, clock.as_mut_ptr() as usize, 0, 0)?;
    check(clock[11] == 1_000_000 / HZ as u64 && clock[10] < 1_000_000)?;
    check(call(REBOOT, 0, 0, 0) == Err(EINVAL))?;
    call(REBOOT, 0xfee1dead, 672274793, 0)?;
    call(REBOOT, 0xfee1dead, 672274793, 0x89abcdef)?;
    print!("ok  uname / domain / sysinfo / syslog / swap / clock / reboot policy\n");
    Ok(())
}
static SIG: AtomicUsize = AtomicUsize::new(0);
extern "C" fn receive(n: usize) {
    SIG.store(n, Ordering::SeqCst);
}
#[unsafe(naked)]
extern "C" fn restorer() -> ! {
    // SAFETY: the handler returned to the signal trampoline. Preserve RSP.
    core::arch::naked_asm!("mov eax, {nr}", "syscall", "ud2",nr=const SIGRETURN);
}
fn timers() -> Result<()> {
    let mut old = 0usize;
    let mask = (1usize << 8) | (1 << 18) | (1 << 13);
    let arg = (&raw const mask) as usize;
    cvt(syscall5(SIGPROCMASK, 0, arg, (&raw mut old) as usize, 8, 0))?;
    let mut current = 0usize;
    cvt(syscall5(
        SIGPROCMASK,
        0,
        0,
        (&raw mut current) as usize,
        8,
        0,
    ))?;
    check(current == 1 << 13)?;
    let action = [
        receive as *const () as usize,
        0x0400_0000,
        restorer as *const () as usize,
        0,
    ];
    cvt(syscall5(SIGACTION, 14, action.as_ptr() as usize, 0, 8, 0))?;
    let mut timer = [0usize, 50_000, 0, 40_000];
    let mut value = [0usize; 4];
    call(SETITIMER, 0, timer.as_ptr() as usize, 0)?;
    call(GETITIMER, 0, value.as_mut_ptr() as usize, 0)?;
    check(value[1] == 50_000 && value[3] <= 50_000)?;
    call(SLEEP, 8, 0, 0)?;
    check(SIG.load(Ordering::SeqCst) == 0)?;
    timer.fill(0);
    call(SETITIMER, 0, timer.as_ptr() as usize, 0)?;
    cvt(syscall5(SIGPROCMASK, 2, (&raw const old) as usize, 0, 8, 0))?;
    check(SIG.load(Ordering::SeqCst) == 14)?;
    print!("ok  interval timer / signal mask / delayed delivery\n");
    Ok(())
}
fn process_control() -> Result<()> {
    let pid = call(GETPID, 0, 0, 0)?;
    check(call(GETPGID, pid, 0, 0)? == call(GETPGRP, 0, 0, 0)?)?;
    call(SETPRIORITY, 0, 0, 3)?;
    check(call(GETPRIORITY, 0, pid, 0)? == 17)?;
    call(SCHED_YIELD, 0, 0, 0)?;
    let child = call(CLONE, 17, 0, 0)?;
    if child == 0 {
        if call(PTRACE, 0, 0, 0).is_err() {
            exit(89);
        }
        syscall(KILL, syscall(GETPID, 0, 0, 0) as usize, 19, 0);
        if call(SETSID, 0, 0, 0).is_err() || call(VHANGUP, 0, 0, 0).is_err() {
            exit(90);
        }
        exit(37)
    }
    let (id, status) = wait(child, 0)?;
    check(id == child && status == 0x137f)?;
    let mut rip = 0usize;
    cvt(syscall5(PTRACE, 3, child, 128, (&raw mut rip) as usize, 0))?;
    check((USER_BASE..USER_END).contains(&rip))?;
    cvt(syscall5(PTRACE, 7, child, 0, 0, 0))?;
    let mut usage = [0xffu8; 144];
    let mut status = 0i32;
    let id = cvt(syscall5(
        WAIT4,
        child,
        (&raw mut status) as usize,
        0,
        usage.as_mut_ptr() as usize,
        0,
    ))?;
    check(id == child && status == 37 << 8 && usage[143] == 0)?;
    print!("ok  priority / clone / ptrace / wait4 / vhangup / yield\n");
    Ok(())
}
fn cpu() -> Result<()> {
    call(IOPERM, 0x80, 1, 1)?;
    // SAFETY: guest port 0x80 is the QEMU diagnostic delay port. The
    // preceding syscall grants this process access to that one port.
    unsafe {
        core::arch::asm!("in al, 0x80",out("al") _,options(nostack));
    }
    call(IOPERM, 0x80, 1, 0)?;
    call(IOPL, 1, 0, 0)?;
    call(IOPL, 0, 0, 0)?;
    let mut desc = [1u32, USER_BASE as u32, 0xfff, 1];
    call(MODIFY_LDT, 1, desc.as_ptr() as usize, 16)?;
    let mut table = [0u64; 2];
    call(MODIFY_LDT, 0, table.as_mut_ptr() as usize, 16)?;
    check(table[1] & 0xffff == 0xfff && (table[1] >> 40) & 255 == 0xf2)?;
    desc[3] = 5;
    check(syscall(MODIFY_LDT, 1, desc.as_ptr() as usize, 16) == EINVAL)?;
    desc[1..].fill(0);
    call(MODIFY_LDT, 1, desc.as_ptr() as usize, 16)?;
    let child = fork()?;
    if child == 0 {
        syscall(SETUID, 13, 0, 0);
        let denied = syscall(IOPL, 1, 0, 0) == EPERM
            && syscall(IOPERM, 0x80, 1, 1) == EPERM
            && syscall(REBOOT, 0xfee1dead, 672274793, 0) == EPERM
            && syscall(SETDOMAINNAME, 0, 0, 0) == EPERM;
        exit(usize::from(!denied))
    }
    check(wait(child, 0)?.1 == 0)?;
    print!("ok  I/O bitmap / privilege / local descriptors\n");
    Ok(())
}
fn entropy() -> Result<()> {
    let mut a = [0u8; PAGE];
    let mut b = [0u8; PAGE];
    let addr = a.as_mut_ptr() as usize;
    check(call(GETRANDOM, 0, 0, 0)? == 0)?;
    check(call(GETRANDOM, 0, 1, 0) == Err(EFAULT))?;
    check(call(GETRANDOM, addr, 1, 6) == Err(EINVAL))?;
    check(call(GETRANDOM, addr, PAGE, 0)? == PAGE)?;
    check(a.iter().any(|&v| v != 0))?;
    for path in ["/dev/urandom", "/dev/random"] {
        let fd = open(path, RDONLY)?;
        check(read(fd, &mut b)? == PAGE && b != a)?;
        close(fd)?;
        a = b;
    }
    let fd = open("/dev/zero", RDWR)?;
    write(fd, &a)?;
    check(read(fd, &mut b)? == PAGE && b.iter().all(|&v| v == 0))?;
    close(fd)?;
    print!("ok  VirtIO entropy / getrandom / random devices / zero\n");
    Ok(())
}
pub fn run() -> Result<()> {
    entropy()?;
    file_calls()?;
    machine()?;
    timers()?;
    process_control()?;
    cpu()?;
    mapping()?;
    communication()?;
    modules()?;
    crate::atcheck::run()?;
    print!("ok  directory-relative operations / metadata / getdents64\n");
    crate::signalcheck::run()?;
    print!("ok  signal frames / masks / limits\n");
    crate::eventcheck::run()?;
    print!("ok  poll / eventfd / epoll / timerfd\n");
    crate::waitcheck::run()?;
    print!("ok  wait status / waitid / child signals\n");
    crate::threadsignal::run()?;
    print!("ok  clone / shared sighand / directed signals / clear_tid\n");
    crate::execatcheck::run()?;
    print!("ok  execveat / script interpreter / descriptor exec\n");
    crate::transfercheck::run()?;
    print!("ok  sendfile / splice / tee / vmsplice / copy_file_range\n");
    crate::prctlcheck::run()?;
    print!("ok  prctl / thread name / no_new_privs\n");
    crate::lockcheck::run()?;
    print!("ok  flock / POSIX record locks / OFD locks\n");
    crate::futexcheck::run()?;
    print!("ok  futex / waitv / bitsets / requeue / robust exit\n");
    crate::timercheck::run()?;
    print!("ok  POSIX timers / absolute time / overrun\n");
    crate::schedcheck::run()?;
    print!("ok  scheduling policies and preemption\n");
    crate::clockcheck::run()?;
    print!("ok  wall clock / nanosecond adjustment\n");
    crate::inotifycheck::run()?;
    print!("ok  inotify / poll / rename pairs / overflow\n");
    crate::vmcheck::run()?;
    print!("ok  lazy memory / remap / lock / seal / advice\n");
    crate::pathcheck::run()?;
    print!("ok  temporary inodes / timestamps / exchange\n");
    crate::mountcheck::run()?;
    print!("ok  mounts / mount IDs / read-only state\n");
    crate::signalfdcheck::run()?;
    print!("ok  signalfd / poll\n");
    crate::resourcecheck::run()?;
    print!("ok  unshare / close_range / timed System V wait\n");
    crate::vectorcheck::run()?;
    print!("ok  vectored positioned I/O\n");
    crate::capcheck::run()?;
    print!("ok  filesystem IDs / capabilities\n");
    crate::mqcheck::run()?;
    print!("ok  POSIX message queues\n");
    crate::sparsecheck::run()?;
    print!("ok  ext2 allocation / holes / zero ranges\n");
    crate::rseqcheck::run()?;
    print!("ok  rseq / memory barriers\n");
    crate::pidfdcheck::run()?;
    print!("ok  pidfd / poll / wait / signal\n");
    crate::handlecheck::run()?;
    print!("ok  ext2 file handles / generation\n");
    crate::cachecheck::run()?;
    print!("ok  file cache / range writeback / advice\n");
    crate::kcmpcheck::run()?;
    print!("ok  kernel resource comparison\n");
    crate::attrcheck::run()?;
    print!("ok  file attributes / immutable / append-only\n");
    crate::aio_check::run()?;
    print!("ok  native asynchronous I/O\n");
    crate::nativecheck::run()?;
    print!("ok  native TLS / clocks / vector IO / descriptor flags\n");
    Ok(())
}

fn mmap(args: [usize; 6]) -> Result<usize> {
    cvt(syscall6(MMAP, args))
}
fn mapping() -> Result<()> {
    let private = mmap([0, 2 * PAGE, 3, 0x22, usize::MAX, 0])?;
    let shared = mmap([0, PAGE, 3, 0x21, usize::MAX, 0])?;
    check(private > u32::MAX as usize && shared > u32::MAX as usize)?;
    let hint = 0x3000_0000_0000;
    let distant = mmap([hint, PAGE, 3, 0x32, usize::MAX, 0])?;
    check(distant == hint)?;
    check(mmap([32 << 20, PAGE, 3, 0x32, usize::MAX, 0]).is_err())?;
    check(call(WRITE, 1, 32 << 20, 1) == Err(EFAULT))?;
    check(call(MPROTECT, 32 << 20, PAGE, 3).is_err())?;
    check(call(MUNMAP, 32 << 20, PAGE, 0).is_err())?;
    check(call(BRK, usize::MAX, 0, 0)? == call(BRK, 0, 0, 0)?)?;
    // SAFETY: distant is a freshly allocated private mapping.
    unsafe {
        (distant as *mut u64).write_volatile(17);
    }

    let fd = open("/tmp/pages", CREAT | RDWR | EXCL)?;
    write(fd, b"before")?;
    let file = mmap([0, PAGE, 3, 1, fd, 0])?;
    let alias = mmap([0, PAGE, 1, 1, fd, 0])?;
    // SAFETY: mmap returned distinct, page-aligned regions with the requested
    // access. Values are copied, never exposed as aliased Rust references.
    unsafe {
        (private as *mut u32).write_volatile(1);
        (shared as *mut u32).write_volatile(2);
        (file as *mut u8).write_volatile(b'B');
        check((alias as *const u8).read_volatile() == b'B')?;
    }
    call(MPROTECT, private, PAGE, 1)?;
    let pid = fork()?;
    if pid == 0 {
        if call(MPROTECT, private, PAGE, 3).is_err() {
            exit(46);
        }
        // SAFETY: child owns a writable private mapping and a shared page.
        unsafe {
            (private as *mut u32).write_volatile(7);
            (distant as *mut u64).write_volatile(23);
            (shared as *mut u32).write_volatile(8);
        }
        exit(0)
    }
    check(wait(pid, 0)?.1 == 0)?;
    // SAFETY: both mappings remain readable in the parent.
    unsafe {
        check(
            (distant as *const u64).read_volatile() == 17
                && (private as *const u32).read_volatile() == 1
                && (shared as *const u32).read_volatile() == 8,
        )?;
    }
    call(LSEEK, fd, 0, 0)?;
    check(call(READ, fd, private, 1) == Err(EFAULT))?;
    let mut text = [0; 6];
    check(read(fd, &mut text)? == 6 && &text == b"Before")?;
    call(LSEEK, fd, 0, 0)?;
    write(fd, b"A")?;
    // SAFETY: alias has read permission until munmap below.
    unsafe {
        check((alias as *const u8).read_volatile() == b'A')?;
    }
    close(fd)?;
    path_call(UNLINK, "/tmp/pages", 0)?;
    call(MPROTECT, private, PAGE, 0)?;
    check(call(WRITE, 1, private, 1) == Err(EFAULT))?;
    for addr in [private, private + PAGE, shared, file, alias, distant] {
        call(MUNMAP, addr, PAGE, 0)?;
    }
    check(call(WRITE, 1, private, 1) == Err(EFAULT))?;
    print!("ok  mmap / shared file / COW / mprotect / munmap\n");
    Ok(())
}
fn communication() -> Result<()> {
    let sem = call(SEMGET, 0x1313, 2, 0o1600)?;
    check(call(SEMGET, 0x1313, 2, 0o3600) == Err(EEXIST))?;
    let semctl = |cmd, arg| cvt(syscall5(SEMCTL, sem, 0, cmd, arg, 0));
    semctl(16, 1)?;
    let mut sem_info = [0u64; 13];
    semctl(2, sem_info.as_mut_ptr() as usize)?;
    check(sem_info[10] == 2 && (sem_info[0] as u32) == 0x1313)?;
    let ops = [0i16, -1, 0, 1, -1, 0o4000];
    check(call(SEMOP, sem, ops.as_ptr() as usize, 2) == Err(EAGAIN) && semctl(12, 0)? == 1)?;
    let mq = call(MSGGET, 0, 0o600, 0)?;
    let seg = call(SHMGET, 0, PAGE + 4, 0o600)?;
    let address = call(SHMAT, seg, 0, 0)?;
    let mut record = [0u64; 14];
    call(SHMCTL, seg, 2, record.as_mut_ptr() as usize)?;
    check(record[6] == (PAGE + 4) as u64 && record[11] == 1)?;
    let page = address + PAGE;
    // SAFETY: the freshly attached segment includes the first word on page two.
    unsafe {
        (page as *mut u32).write_volatile(0xabab);
    }
    let mut input = [0usize; 2];
    let dest = input.as_mut_ptr() as usize;
    let kind = (1usize << 34) + 7;
    let recv = |size, flags| cvt(syscall5(MSGRCV, mq, dest, size, kind, flags));
    check(recv(8, 0o4000) == Err(ENOMSG))?;
    let child = fork()?;
    if child == 0 {
        let operations = [0i16, -1, 0o10000];
        if call(SEMOP, sem, operations.as_ptr() as usize, 1).is_err() {
            exit(7);
        }
        let secondary = match call(SHMAT, seg, 0, 0) {
            Ok(v) => v,
            Err(_) => exit(8),
        };
        // SAFETY: this second attachment covers the same two pages.
        unsafe {
            if ((secondary + PAGE) as *const u32).read_volatile() != 0xabab {
                exit(9);
            }
            ((secondary + PAGE) as *mut u32).write_volatile(0xcece);
        }
        let packet = [kind, 0xffee];
        if syscall5(MSGSND, mq, packet.as_ptr() as usize, 8, 0, 0) != 0 {
            exit(10);
        }
        exit(0);
    }
    check(recv(2, 0) == Err(E2BIG))?;
    let mut queue_info = [0u64; 15];
    call(MSGCTL, mq, 2, queue_info.as_mut_ptr() as usize)?;
    check(queue_info[9] == 8 && queue_info[10] == 1)?;
    check(syscall5(MSGRCV, mq, 0, 8, kind, 0) == EFAULT)?;
    check(recv(8, 0)? == 8 && input == [kind, 0xffee])?;
    check(wait(child, 0)?.1 == 0 && semctl(12, 0)? == 1)?;
    call(SHMCTL, seg, 0, 0)?;
    // SAFETY: IPC_RMID defers freeing the segment until this final detach.
    unsafe {
        check((page as *const u32).read_volatile() == 0xcece)?;
    }
    call(SHMDT, address, 0, 0)?;
    check(call(SHMAT, seg, 0, 0) == Err(EIDRM))?;
    semctl(0, 0)?;
    call(MSGCTL, mq, 0, 0)?;
    let new = call(MSGGET, 0, 0o600, 0)?;
    check(mq != new && call(MSGCTL, mq, 0, 0) == Err(EIDRM))?;
    call(MSGCTL, new, 0, 0)?;
    print!("ok  atomic semop / SEM_UNDO / message queue / shared memory\n");
    Ok(())
}

core::arch::global_asm!(include_str!("probe.S"));
unsafe extern "C" {
    static probe_begin: u8;
    static probe_init: u8;
    static probe_cleanup: u8;
    static probe_end: u8;
}
fn modules() -> Result<()> {
    let count = call(GET_KERNEL_SYMS, 0, 0, 0)?;
    let mut symbols = [0u8; 512];
    check(count <= symbols.len() / 64)?;
    call(GET_KERNEL_SYMS, symbols.as_mut_ptr() as usize, 0, 0)?;
    let entry = symbols
        .as_chunks::<64>()
        .0
        .iter()
        .find(|b| b[4..].starts_with(b"rustlinux_module_event\0"))
        .ok_or(ENOENT)?;
    let start = (&raw const probe_begin) as usize;
    let len = (&raw const probe_end) as usize - start;
    let mut image = [0u8; 128];
    check(len <= image.len())?;
    // SAFETY: the assembler labels enclose this contiguous read-only blob.
    image[..len].copy_from_slice(unsafe { core::slice::from_raw_parts(start as *const u8, len) });
    image[..4].copy_from_slice(&entry[..4]);
    let name = c"probe".as_ptr() as usize;
    let base = call(CREATE_MODULE, name, len + 4, 0)?;
    check(call(CREATE_MODULE, name, len + 4, 0) == Err(EEXIST))?;
    let routines = [
        base + 4 + ((&raw const probe_init) as usize - start),
        base + 4 + ((&raw const probe_cleanup) as usize - start),
    ];
    cvt(syscall5(
        INIT_MODULE,
        name,
        image.as_ptr() as usize,
        len,
        routines.as_ptr() as usize,
        0,
    ))?;
    call(DELETE_MODULE, name, 0, 0)?;
    check(call(DELETE_MODULE, name, 0, 0) == Err(ENOENT))?;
    let mut log = [0u8; 1024];
    let n = call(SYSLOG, 3, log.as_mut_ptr() as usize, log.len())?;
    let text = core::str::from_utf8(&log[..n]).map_err(|_| EIO)?;
    check(text.contains("probe initialized event=71") && text.contains("probe unloaded event=72"))?;
    print!("ok  module symbols / relocation / init / cleanup\n");
    Ok(())
}

/// Exercise bounds, input and ownership using a real foreground process.
pub fn display() -> Result<()> {
    use user::gui::{Event, Screen};
    let screen = Screen::acquire()?;
    check(matches!(Screen::acquire(), Err(EBUSY)))?;
    check(screen.glyph('云')?.iter().any(|&v| v != 0))?;
    check(screen.glyph('a') == Err(EINVAL))?;
    check(screen.blit(screen.width, 0, 1, 1, &[0]) == Err(EINVAL))?;
    check(
        syscall5(
            GRAPHICS,
            shared::gui::BLIT,
            0,
            shared::gui::pair(1, 1),
            usize::MAX,
            1,
        ) == EINVAL,
    )?;
    check(
        syscall5(
            GRAPHICS,
            shared::gui::BLIT,
            0,
            shared::gui::pair(1, 1),
            0,
            1,
        ) == EFAULT,
    )?;
    match fork()? {
        0 => exit(usize::from(
            syscall(GRAPHICS, shared::gui::RELEASE, 0, 0) != EPERM,
        )),
        child => check(wait(child, 0)?.1 == 0)?,
    }
    screen.blit(12, 20, 100, 25, &[0x16c5ab; 2500])?;
    print!("surface waiting for input\n");
    let mut clicked = false;
    let mut typed = false;
    let mut released = false;
    let end = call(TICKS, 0, 0, 0)? + 10 * HZ;
    while !clicked || !typed || !released {
        check(call(TICKS, 0, 0, 0)? < end)?;
        match screen.poll()? {
            Some(Event::Key {
                code: 30,
                down: true,
            }) => typed = true,
            Some(Event::Button {
                x: 35..=45,
                y: 25..=35,
                button: 0x110,
                down,
            }) => {
                if down {
                    clicked = true;
                } else {
                    released = true;
                }
            }
            None => {
                call(SLEEP, 1, 0, 0)?;
            }
            _ => {}
        }
    }
    screen.release()?;
    let _held = Screen::acquire()?;
    print!("pixels input and ownership ok\n");
    // Bypass Drop to test automatic cleanup on process death.
    exit(0)
}
