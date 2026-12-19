//! Native register ABI, TLS restoration and descriptor lifetime tests.
use user::*;
fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(EIO) }
}

fn tls() -> Result<()> {
    let parent = cvt(syscall(GETPID, 0, 0, 0))?;
    check(cvt(syscall(GETTID, 0, 0, 0))? == parent)?;
    check(cvt(syscall(SET_TID_ADDRESS, 0, 0, 0))? == parent)?;
    let mut saved = 0usize;
    cvt(syscall(ARCH_PRCTL, 0x1003, (&raw mut saved) as usize, 0))?;
    check(syscall(ARCH_PRCTL, 0x1002, usize::MAX, 0) == EPERM)?;
    let word = 0x1234567887654321u64;
    cvt(syscall(ARCH_PRCTL, 0x1002, (&raw const word) as usize, 0))?;
    let read_tls = || {
        let v: u64;
        // SAFETY: FS points to the live word in this task's stack.
        unsafe {
            core::arch::asm!("mov {},fs:[0]",out(reg) v,options(nostack,readonly,preserves_flags));
        }
        v
    };
    let pid = fork()?;
    if pid == 0 {
        let own = word + 1;
        let ok = read_tls() == word
            && syscall(ARCH_PRCTL, 0x1002, (&raw const own) as usize, 0) == 0
            && read_tls() == own;
        syscall(EXIT_GROUP, usize::from(!ok), 0, 0);
        exit(1)
    }
    check(wait(pid, 0)?.1 == 0 && read_tls() == word)?;
    cvt(syscall(ARCH_PRCTL, 0x1002, saved, 0))?;
    Ok(())
}

fn clocks() -> Result<()> {
    let mut value = [0u64; 2];
    let ptr = value.as_mut_ptr() as usize;
    cvt(syscall(CLOCK_GETRES, 1, ptr, 0))?;
    check(value[1] > 0 && value[1] < 1_000_000_000)?;
    check(syscall(CLOCK_GETTIME, 100, ptr, 0) == EINVAL)?;
    check(syscall(CLOCK_GETTIME, 1, 0, 0) == EFAULT)?;
    cvt(syscall(CLOCK_GETTIME, 1, ptr, 0))?;
    let start = value;
    let interval = [0u64, 1_000_000];
    cvt(syscall(NANOSLEEP, interval.as_ptr() as usize, 0, 0))?;
    cvt(syscall5(CLOCK_NANOSLEEP, 1, 1, ptr, 0, 0))?;
    cvt(syscall(CLOCK_GETTIME, 1, ptr, 0))?;
    check(value > start)?;
    let bad = [0u64, 1_000_000_000];
    check(syscall(NANOSLEEP, bad.as_ptr() as usize, 0, 0) == EINVAL)
}

#[unsafe(naked)]
extern "C" fn vfork_exit(word: *mut u32) -> isize {
    // SAFETY: both return paths stay inside the asm block. The child
    // only stores to the supplied shared word and exits without a stack.
    core::arch::naked_asm!(
        "mov eax,{vf}", "syscall", "test rax,rax", "jnz 2f",
        "mov dword ptr [rdi],42","mov eax,{exit}","mov edi,19","syscall","ud2",
        "2:","ret", vf=const VFORK,exit=const EXIT
    )
}
fn process_creation() -> Result<()> {
    let mut value = 0u32;
    let pid = cvt(vfork_exit(&raw mut value))?;
    check(value == 42 && wait(pid, 0)? == (pid, 19 << 8))?;
    check(syscall(CLONE, 0x10000, 0, 0) == EINVAL && syscall(CLONE, 0x800, 0, 0) == EINVAL)?;
    let mut args = [0usize; 12];
    let ptr = args.as_mut_ptr() as usize;
    let mut tid = 0u32;
    args[0] = 0x100000 | 0x1000000;
    args[2] = (&raw mut tid) as usize;
    args[3] = args[2];
    args[4] = 17;
    args[11] = 1;
    core::hint::black_box(&args);
    check(syscall(CLONE3, ptr, 96, 0) == E2BIG && syscall(CLONE3, ptr, 63, 0) == EINVAL)?;
    let child = cvt(syscall(CLONE3, ptr, 88, 0))?;
    if child == 0 {
        let my_tid = syscall(GETTID, 0, 0, 0);
        exit(usize::from(tid as isize != my_tid || value != 42))
    }
    check(tid as usize == child && wait(child, 0)? == (child, 0))
}
pub fn run() -> Result<()> {
    process_creation()?;

    tls()?;
    clocks()?;
    let mut pair = [0i32; 2];
    cvt(syscall(
        PIPE2,
        pair.as_mut_ptr() as usize,
        NONBLOCK | CLOEXEC,
        0,
    ))?;
    let [r, w] = pair.map(|v| v as usize);
    check(syscall(FCNTL, r, 1, 0) == 1 && read(r, &mut [0]) == Err(EAGAIN))?;
    check(syscall(DUP3, r, r, 0) == EINVAL)?;
    let alias = cvt(syscall(DUP3, w, 15, CLOEXEC))?;
    close(w)?;
    let vectors = [[b"ab".as_ptr() as usize, 2], [b"cd".as_ptr() as usize, 2]];
    check(syscall(WRITEV, alias, vectors.as_ptr() as usize, 2) == 4)?;
    let mut a = [0u8; 1];
    let mut b = [0u8; 4];
    let input = [[a.as_mut_ptr() as usize, 1], [b.as_mut_ptr() as usize, 4]];
    check(syscall(READV, r, input.as_ptr() as usize, 2) == 4 && a == *b"a" && b == *b"bcd\0")?;
    check(syscall(READV, r, 0, 1025) == EINVAL)?;
    check(syscall5(PREAD64, r, 0, 1, 0, 0) == ESPIPE)?;
    close(alias)?;
    close(r)?;
    let path = "/tmp/.offset";
    let fd = open(path, CREAT | EXCL | RDWR | CLOEXEC)?;
    path_call(UNLINK, path, 0)?;
    check(syscall(FCNTL, fd, 1, 0) == 1)?;
    write(fd, b"abcd")?;
    check(syscall5(PWRITE64, fd, b"XY".as_ptr() as usize, 2, 1, 0) == 2)?;
    cvt(syscall(FDATASYNC, fd, 0, 0))?;
    check(syscall5(PREAD64, fd, b.as_mut_ptr() as usize, 4, 0, 0) == 4 && b == *b"aXYd")?;
    check(syscall(LSEEK, fd, 0, 1) == 4)?;
    close(fd)
}
