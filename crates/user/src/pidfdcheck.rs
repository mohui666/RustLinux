//! Process identity through clone, descriptor copying, exit and reaping.
use user::*;

const CLONE_PIDFD: usize = 0x1000;
const PARENT_SETTID: usize = 0x100000;
const PIDFD_THREAD: usize = EXCL;
const EXITED: usize = 4;
const NOHANG: usize = 1;
const NOWAIT: usize = 0x0100_0000;

macro_rules! ensure {
    ($ok:expr) => {
        if !($ok) {
            user::error!("pidfdcheck failed on line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn pipe() -> Result<[usize; 2]> {
    let mut fds = [0i32; 2];
    cvt(syscall(PIPE, fds.as_mut_ptr() as usize, 0, 0))?;
    Ok(fds.map(|n| n as usize))
}
fn open_pid(pid: usize, flags: usize) -> Result<usize> {
    cvt(syscall(PIDFD_OPEN, pid, flags, 0))
}
fn send(fd: usize, sig: usize, ptr: usize, flags: usize) -> Result<usize> {
    cvt(syscall5(PIDFD_SEND_SIGNAL, fd, sig, ptr, flags, 0))
}
fn wait_info(fd: usize, options: usize) -> Result<[u32; 32]> {
    let mut info = [0u32; 32];
    cvt(syscall5(
        WAITID,
        3,
        fd,
        info.as_mut_ptr() as usize,
        options,
        0,
    ))?;
    Ok(info)
}
fn ready(fd: usize, timeout: usize) -> Result<usize> {
    let mut event = fd | (1usize << 32);
    cvt(syscall(POLL, (&raw mut event) as usize, 1, timeout))?;
    Ok(event >> 48)
}
fn info(fd: usize, pid: i32) -> Result<()> {
    let mut buf = [0; 256];
    let text = crate::eventcheck::fdinfo(fd, &mut buf)?;
    for label in ["Pid:\t", "NSpid:\t"] {
        let value = text.lines().find_map(|s| s.strip_prefix(label));
        ensure!(value.and_then(|s| s.parse::<i32>().ok()) == Some(pid));
    }
    Ok(())
}
fn pid_info(fd: usize, size: usize, wanted: u32) -> Result<[u32; 24]> {
    let mut words = [u32::MAX; 24];
    words[0] = wanted;
    words[1] = 0;
    let request = 0xc000_ff0b | (size << 16);
    cvt(syscall(IOCTL, fd, request, words.as_mut_ptr() as usize))?;
    Ok(words)
}

fn robust_list(pid: usize) -> Result<usize> {
    let mut head = 0usize;
    let mut size = 0usize;
    cvt(syscall(
        GET_ROBUST_LIST,
        pid,
        (&raw mut head) as usize,
        (&raw mut size) as usize,
    ))?;
    Ok(size)
}

fn maps(pid: usize) -> Result<()> {
    let mut path = [0; 24];
    let mut start = 16;
    path[start..start + 5].copy_from_slice(b"/maps");
    let mut number = pid;
    while number != 0 {
        start -= 1;
        path[start] = b'0' + (number % 10) as u8;
        number /= 10;
    }
    path[start - 6..start].copy_from_slice(b"/proc/");
    let name = core::str::from_utf8(&path[start - 6..21]).map_err(|_| EIO)?;
    let fd = open(name, RDONLY)?;
    let got = read(fd, &mut [0; 32]);
    close(fd)?;
    ensure!(got? > 0);
    Ok(())
}
fn counter(fd: usize) -> Result<u64> {
    let mut bytes = [0; 8];
    ensure!(read(fd, &mut bytes)? == 8);
    Ok(u64::from_le_bytes(bytes))
}
fn epoll(ep: usize) -> Result<u32> {
    let mut event = [0u32; 3];
    let count = cvt(syscall5(
        EPOLL_WAIT,
        ep,
        event.as_mut_ptr() as usize,
        1,
        0,
        0,
    ))?;
    ensure!(count == 1 && event[1..] == [17, 19]);
    Ok(event[0])
}

fn self_signals() -> Result<()> {
    let pid = cvt(syscall(GETPID, 0, 0, 0))?;
    ensure!(open_pid(0, 0) == Err(EINVAL));
    ensure!(open_pid(pid, CLOEXEC) == Err(EINVAL));
    ensure!(open_pid(i32::MAX as usize, 0) == Err(ESRCH));
    let fd = open_pid(pid, PIDFD_THREAD)?;
    info(fd, pid as i32)?;
    ensure!(syscall(IOCTL, fd, 0xc048_ff0b, 0) == EINVAL);
    ensure!(syscall(IOCTL, fd, 0xc048_ff0b, 1) == EFAULT);
    ensure!(pid_info(fd, 63, 0) == Err(ENOTTY));
    let short = pid_info(fd, 64, u32::MAX)?;
    ensure!(short[0] == 3 && short[4..6] == [pid as u32; 2] && short[16] == u32::MAX);
    let full = pid_info(fd, 96, u32::MAX)?;
    ensure!(full[0] == 19 && full[6] == syscall(GETPPID, 0, 0, 0) as u32);
    ensure!(full[7] == syscall(GETUID, 0, 0, 0) as u32 && full[18..] == [0; 6]);
    ensure!(syscall(FCNTL, fd, 3, 0) as usize == RDWR | PIDFD_THREAD);
    ensure!(send(fd, 0, 0, 0)? == 0 && send(fd, 0, 0, 2)? == 0);
    ensure!(send((-10000i32) as usize, 0, 0, 0)? == 0);
    ensure!(send((-10001i32) as usize, 0, 0, 0)? == 0);
    ensure!(send(fd, 65, 0, 0) == Err(EINVAL));
    ensure!(send(fd, 0, 0, 3) == Err(EINVAL));
    ensure!(send(fd, 0, 0, 8) == Err(EINVAL));
    ensure!(send(fd, 0, 1, 0) == Err(EFAULT));
    ensure!(wait_info(fd, EXITED) == Err(ECHILD));
    let mask = 1usize << 40;
    let ptr = (&raw const mask) as usize;
    let mut old = 0usize;
    cvt(syscall5(SIGPROCMASK, 0, ptr, (&raw mut old) as usize, 8, 0))?;
    let signal = cvt(syscall5(SIGNALFD4, usize::MAX, ptr, 8, NONBLOCK, 0))?;
    let mut payload = [0usize; 16];
    payload[0] = 41;
    payload[1] = u32::MAX as usize;
    payload[2] = pid | (cvt(syscall(GETUID, 0, 0, 0))? << 32);
    payload[3] = 0xabcd_1234_5678_9988;
    ensure!(send(fd, 40, payload.as_ptr() as usize, 0) == Err(EINVAL));
    send(fd, 41, payload.as_ptr() as usize, 1)?;
    let mut record = [0u32; 32];
    ensure!(syscall(READ, signal, record.as_mut_ptr() as usize, 128) == 128);
    ensure!(record[0] == 41 && record[2] as i32 == -1 && record[3] == pid as u32);
    ensure!(record[12..14] == [0x5678_9988, 0xabcd_1234]);
    cvt(syscall5(SIGPROCMASK, 2, (&raw const old) as usize, 0, 8, 0))?;
    close(signal)?;
    close(fd)
}

fn child(gate: usize, report: usize) -> Result<()> {
    let local = cvt(syscall(EVENTFD2, 11, NONBLOCK, 0))?;
    write(report, &(local as u32).to_le_bytes())?;
    ensure!(read(gate, &mut [0; 1])? == 1);
    ensure!(counter(local)? == 17);
    Ok(())
}

fn process() -> Result<()> {
    let [gate, release] = pipe()?;
    let [notice, report] = pipe()?;
    let mut handle = -1i32;
    let mut tid = -1i32;
    let args = [
        CLONE_PIDFD | PARENT_SETTID,
        (&raw mut handle) as usize,
        0,
        (&raw mut tid) as usize,
        17,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    let pid = cvt(syscall(CLONE3, args.as_ptr() as usize, 88, 0))?;
    if pid == 0 {
        let success = handle == -1 && tid == -1 && child(gate, report).is_ok();
        exit(if success { 23 } else { 51 });
    }
    ensure!(handle >= 0 && pid == tid as usize);
    let fd = handle as usize;
    ensure!(syscall(FCNTL, fd, 1, 0) == 1 && ready(fd, 0)? == 0);
    info(fd, tid)?;
    close(report)?;
    let mut bytes = [0; 4];
    ensure!(read(notice, &mut bytes)? == 4);
    let remote = u32::from_le_bytes(bytes) as usize;
    // The child inherited the prior descriptor table, not its own pidfd.
    ensure!(remote == fd);
    ensure!(syscall(PIDFD_GETFD, fd, usize::MAX, 0) == EBADF);
    ensure!(syscall(PIDFD_GETFD, fd, remote, 1) == EINVAL);
    let copy = cvt(syscall(PIDFD_GETFD, fd, remote, 0))?;
    ensure!(syscall(FCNTL, copy, 1, 0) == 1 && counter(copy)? == 11);
    write(copy, &17u64.to_le_bytes())?;
    ensure!(send(copy, 0, 0, 0) == Err(EBADF));
    ensure!(wait_info(copy, EXITED) == Err(EBADF));
    ensure!(syscall(PIDFD_GETFD, copy, 0, 0) == EBADF);
    close(copy)?;
    let other = open_pid(pid, NONBLOCK)?;
    ensure!(wait_info(other, EXITED) == Err(EAGAIN));
    ensure!(wait_info(other, EXITED | NOHANG)?[0] == 0);
    ensure!(send(fd, 0, 0, 0)? == 0);
    let ep = cvt(syscall(EPOLL_CREATE1, 0, 0, 0))?;
    let mask = [1u32 | (1 << 31), 17, 19];
    cvt(syscall5(EPOLL_CTL, ep, 1, fd, mask.as_ptr() as usize, 0))?;
    write(release, b"!")?;
    ensure!(ready(fd, 1500)? == 1 && epoll(ep)? == 1);
    let status = wait_info(other, EXITED | NOWAIT)?;
    ensure!(status[0] == 17 && status[2] == 1 && status[4] == pid as u32 && status[6] == 23);
    ensure!(syscall(PIDFD_GETFD, fd, remote, 0) == ESRCH);
    let zombie = open_pid(pid, 0)?;
    ensure!(wait_info(fd, EXITED)? == status);
    ensure!(ready(other, 0)? == 17 && epoll(ep)? == 17);
    ensure!(wait_info(other, EXITED) == Err(ECHILD));
    ensure!(open_pid(pid, 0) == Err(ESRCH));
    info(zombie, -1)?;
    ensure!(pid_info(zombie, 72, 0) == Err(ESRCH));
    for held in [zombie, other, fd] {
        let data = pid_info(held, 72, 8)?;
        ensure!(data[0] == 8 && data[4] == 0 && data[15] == 23 << 8);
    }
    for f in [ep, fd, zombie, gate, release, notice] {
        close(f)?;
    }
    // Reuse both the task slot and the old fd number. Neither may
    // redirect a still-open process handle to the new child.
    let reused = cvt(syscall(EVENTFD, 2, 0, 0))?;
    if reused != fd {
        cvt(syscall(DUP2, reused, fd, 0))?;
        close(reused)?;
    }
    ensure!(send(fd, 0, 0, 0) == Err(EBADF));
    let mut fresh = -1i32;
    let second = cvt(syscall5(
        CLONE,
        CLONE_PIDFD | 17,
        0,
        (&raw mut fresh) as usize,
        0,
        0,
    ))?;
    if second == 0 {
        syscall(SLEEP, 200, 0, 0);
        exit(42);
    }
    ensure!(send(other, 0, 0, 0) == Err(ESRCH));
    ensure!(syscall(PIDFD_GETFD, other, fd, 0) == ESRCH);
    ensure!(ready(other, 0)? == 17 && ready(fresh as usize, 0)? == 0);
    send(fresh as usize, 9, 0, 0)?;
    ensure!(wait(second, 0)?.1 == 9);
    ensure!(pid_info(fresh as usize, 64, 8)?[15] == 9);
    ensure!(pid_info(other, 64, 8)?[15] == 23 << 8);
    close(fresh as usize)?;
    close(other)?;
    close(fd)
}

#[unsafe(naked)]
extern "C" fn start_thread(_stack: usize, _handle: usize, _gate: usize) -> isize {
    // SAFETY: the child has one private writable stack page. It only
    // waits on the pipe and calls exit; it never returns to Rust.
    core::arch::naked_asm!(
        "mov r9,rdx","mov rdx,rsi","mov rsi,rdi","mov edi,{flags}",
        "xor r10d,r10d","xor r8d,r8d","mov eax,{clone}","syscall",
        "test rax,rax","jnz 2f","mov edi,r9d","lea rsi,[rsp-16]",
        "mov edx,1","mov eax,{read}","syscall",
        "xor edi,edi","mov eax,{exit}","syscall","ud2","2:","ret",
        flags = const (0x100 | 0x800 | 0x10000 | CLONE_PIDFD),
        clone = const CLONE, read = const READ, exit = const EXIT
    )
}

fn thread() -> Result<()> {
    let [r, w] = pipe()?;
    let stack = cvt(syscall6(MMAP, [0, PAGE, 3, 0x22, usize::MAX, 0]))?;
    let mut handle = -1i32;
    let tid = cvt(start_thread(stack + PAGE, (&raw mut handle) as usize, r))?;
    let fd = handle as usize;
    ensure!(syscall(FCNTL, fd, 3, 0) as usize == RDWR | PIDFD_THREAD);
    ensure!(open_pid(tid, 0) == Err(ENOENT));
    let copy = open_pid(tid, PIDFD_THREAD)?;
    ensure!(ready(copy, 0)? == 0 && send(fd, 0, 0, 0)? == 0);
    ensure!(send(copy, 0, 0, 2)? == 0);
    info(fd, tid as i32)?;
    let details = pid_info(copy, 72, 0)?;
    ensure!(details[4] == tid as u32 && details[5] == syscall(GETPID, 0, 0, 0) as u32);
    write(w, b"x")?;
    ensure!(ready(fd, 1500)? == 17 && ready(copy, 0)? == 17);
    ensure!(send(fd, 0, 0, 0) == Err(ESRCH));
    info(copy, -1)?;
    let details = pid_info(copy, 72, 8)?;
    ensure!(details[0] == 8 && details[15] == 0);
    cvt(syscall(MUNMAP, stack, PAGE, 0))?;
    for f in [r, w, fd, copy] {
        close(f)?;
    }
    Ok(())
}

fn unprivileged() -> Result<()> {
    cvt(syscall(SETUID, 70_101, 0, 0))?;
    ensure!(syscall(PRCTL, 3, 0, 0) == 0);
    ensure!(syscall(PRCTL, 4, 2, 0) == EINVAL);
    let parent = open_pid(cvt(syscall(GETPPID, 0, 0, 0))?, 0)?;
    ensure!(syscall(PIDFD_GETFD, parent, 0, 0) == EPERM);
    ensure!(send(parent, 0, 0, 0) == Err(EPERM));
    close(parent)?;
    let [r, w] = pipe()?;
    let [notice, report] = pipe()?;
    let shared = cvt(syscall(EVENTFD2, 99, NONBLOCK, 0))?;
    let child = fork()?;
    if child == 0 {
        let success = syscall(PRCTL, 3, 0, 0) == 0
            && read(r, &mut [0]) == Ok(1)
            && syscall(PRCTL, 4, 1, 0) == 0
            && syscall(PRCTL, 3, 0, 0) == 1
            && write(report, b"1").is_ok()
            && read(r, &mut [0]) == Ok(1);
        exit(usize::from(!success));
    }
    close(report)?;
    let fd = open_pid(child, 0)?;
    ensure!(syscall(PIDFD_GETFD, fd, shared, 0) == EPERM);
    ensure!(robust_list(child) == Err(EPERM) && maps(child) == Err(EACCES));
    let details = pid_info(fd, 72, 16)?;
    ensure!(details[7] == 70_101 && details[9] == 70_101 && details[16] == 2);
    write(w, b"1")?;
    ensure!(read(notice, &mut [0])? == 1);
    ensure!(robust_list(child)? == 24 && pid_info(fd, 72, 16)?[16] == 4);
    maps(child)?;
    let copy = cvt(syscall(PIDFD_GETFD, fd, shared, 0))?;
    ensure!(counter(copy)? == 99 && counter(shared) == Err(EAGAIN));
    write(w, b"2")?;
    ensure!(wait(child, 0)?.1 == 0);
    Ok(())
}

pub fn run() -> Result<()> {
    let mut result = -1i32;
    let ptr = (&raw mut result) as usize;
    ensure!(syscall5(CLONE, CLONE_PIDFD | 17, 0, 0, 0, 0) == EFAULT);
    ensure!(syscall5(CLONE, CLONE_PIDFD | PARENT_SETTID | 17, 0, ptr, 0, 0) == EINVAL);
    ensure!(syscall5(CLONE, CLONE_PIDFD | 0x400000 | 17, 0, ptr, 0, 0) == EINVAL);
    let mut original = [0usize; 2];
    cvt(syscall(GETRLIMIT, 7, original.as_mut_ptr() as usize, 0))?;
    let none = [0, original[1]];
    cvt(syscall(SETRLIMIT, 7, none.as_ptr() as usize, 0))?;
    ensure!(syscall5(CLONE, CLONE_PIDFD | 17, 0, ptr, 0, 0) == EMFILE && result == -1);
    cvt(syscall(SETRLIMIT, 7, original.as_ptr() as usize, 0))?;
    self_signals()?;
    process()?;
    thread()?;
    let child = fork()?;
    if child == 0 {
        exit(usize::from(unprivileged().is_err()));
    }
    ensure!(wait(child, 0)?.1 == 0);
    Ok(())
}
