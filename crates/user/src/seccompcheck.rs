//! Exercise irreversible policy changes in disposable processes. All
//! checks use native syscall instructions, including the denied calls.
use core::sync::atomic::{AtomicU32, Ordering};
use user::*;

const ALLOW: u32 = 0x7fff_0000;
const ERRNO: u32 = 0x0005_0000;
const TRAP: u32 = 0x0003_0000;
const ARCH: u32 = 0xc000_003e;
const SIGSYS: usize = 31;

fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(EIO) }
}
fn prctl(op: usize, a: usize, b: usize) -> Result<usize> {
    cvt(syscall5(PRCTL, op, a, b, 0, 0))
}
const fn ins(op: u16, yes: u8, no: u8, k: u32) -> u64 {
    op as u64 | (yes as u64) << 16 | (no as u64) << 24 | (k as u64) << 32
}
const fn ret(action: u32) -> u64 {
    ins(6, 0, 0, action)
}
fn deny(nr: usize, action: u32) -> [u64; 4] {
    [
        ins(0x20, 0, 0, 0),
        ins(0x15, 0, 1, nr as u32),
        ret(action),
        ret(ALLOW),
    ]
}
fn load(code: &[u64], flags: usize) -> Result<usize> {
    let header = [code.len(), code.as_ptr() as usize];
    cvt(syscall(SECCOMP, 1, flags, header.as_ptr() as usize))
}
fn availability(action: u32) -> isize {
    syscall(SECCOMP, 2, 0, (&raw const action) as usize)
}
fn invalid() -> Result<()> {
    check(prctl(21, 0, 0)? == 0 && prctl(22, 0, 0) == Err(EINVAL))?;
    check(syscall(SECCOMP, 0, 0, 1) == EINVAL && syscall(SECCOMP, 0, 1, 0) == EINVAL)?;
    check(syscall(SECCOMP, 1, 0, 1) == EFAULT && syscall(SECCOMP, 2, 0, 1) == EFAULT)?;
    check(syscall(SECCOMP, 2, 1, 0) == EINVAL && syscall(SECCOMP, 7, 0, 0) == EINVAL)?;
    check(availability(ALLOW) == 0 && availability(0x1234_0000) == EOPNOTSUPP)?;
    let bad = [1usize, 1];
    let long = [4097usize, 1];
    check(syscall(SECCOMP, 1, 0, bad.as_ptr() as usize) == EFAULT)?;
    check(syscall(SECCOMP, 1, 0, long.as_ptr() as usize) == EINVAL)?;
    let ok = ret(ALLOW);
    check(load(&[ok], 8) == Err(EINVAL) && load(&[], 0) == Err(EINVAL))?;
    check(load(&[ins(0, 0, 0, 0)], 0) == Err(EINVAL))?;
    for (op, k) in [
        (0xffff, 0),
        (0x20, 2),
        (0x20, 64),
        (0x60, 1),
        (0x03, 16),
        (0x05, u32::MAX),
        (0x34, 0),
        (0x64, 32),
        (0x94, 3),
    ] {
        check(load(&[ins(op, 0, 0, k), ok], 0) == Err(EINVAL))?;
    }
    check(load(&[ins(0x15, 0, 1, 0), ok], 0) == Err(EINVAL))?;
    // One branch skips the store. The verifier must intersect both paths.
    let join = [ins(0x15, 1, 0, 0), ins(2, 0, 0, 0), ins(0x60, 0, 0, 0), ok];
    check(load(&join, 0) == Err(EINVAL) && prctl(21, 0, 0)? == 0)
}

fn after_exec() -> Result<()> {
    let mut pipe = [0i32; 2];
    cvt(syscall(PIPE, pipe.as_mut_ptr() as usize, 0, 0))?;
    let [input, output] = pipe.map(|fd| fd as usize);
    let pid = fork()?;
    if pid == 0 {
        if syscall(GETPPID, 0, 0, 0) == ENOENT
            && close(input).is_ok()
            && syscall(DUP2, output, 1, 0) == 1
            && close(output).is_ok()
        {
            let _ = exec("/bin/cat", &["cat", "/proc/self/status"]);
        }
        exit(1)
    }
    close(output)?;
    let mut bytes = [0; 4096];
    let mut n = 0;
    while n < bytes.len() {
        let got = read(input, &mut bytes[n..])?;
        if got == 0 {
            break;
        }
        n += got;
    }
    close(input)?;
    check(wait(pid, 0)? == (pid, 0))?;
    let fields = core::str::from_utf8(&bytes[..n]).map_err(|_| EIO)?;
    check(
        fields.lines().any(|s| s == "Seccomp:\t2")
            && fields.lines().any(|s| s == "Seccomp_filters:\t3")
            && fields.lines().any(|s| s == "NoNewPrivs:\t1"),
    )
}
fn sandbox() -> Result<()> {
    cvt(syscall(SETUID, 50, 0, 0))?;
    let mut code = deny(GETPPID, ERRNO | 1);
    check(load(&code, 0) == Err(EACCES))?;
    prctl(38, 1, 0)?;
    check(load(&code, 0)? == 0)?;
    code.fill(ret(ALLOW));
    core::hint::black_box(&code);
    check(prctl(21, 0, 0)? == 2 && syscall(GETPPID, 0, 0, 0) == EPERM)?;
    check(syscall(SECCOMP, 0, 0, 0) == EINVAL && syscall(GETPID, 0, 0, 0) > 0)?;
    // Same precedence takes the newest errno. A later ALLOW cannot
    // override either restriction.
    let second = deny(GETPPID, ERRNO | 2);
    let header = [second.len(), second.as_ptr() as usize];
    prctl(22, 2, header.as_ptr() as usize)?;
    let third = [
        ins(0x20, 0, 0, 4),
        ins(0x15, 1, 0, ARCH),
        ret(0x8000_0000),
        ins(0x20, 0, 0, 0),
        ins(0x15, 0, 8, GETTID as u32),
        ins(0x20, 0, 0, 60),
        ins(0x02, 0, 0, 1),
        ins(0x81, 0, 0, 0),
        ins(0x60, 0, 0, 1),
        ins(0x0c, 0, 0, 0),
        ins(0x15, 0, 2, 77),
        ins(0, 0, 0, ERRNO | 7),
        ins(0x16, 0, 0, 0),
        ret(ALLOW),
    ];
    check(load(&third, 0)? == 0 && syscall(GETPPID, 0, 0, 0) == ENOENT)?;
    check(syscall6(GETTID, [0, 0, 0, 0, 0, 13 << 32]) == E2BIG && syscall(GETTID, 0, 0, 0) > 0)?;
    after_exec()
}

#[unsafe(naked)]
extern "C" fn restorer() -> ! {
    core::arch::naked_asm!("mov eax,{nr}","syscall","ud2",nr=const SIGRETURN);
}
extern "C" fn trap(sig: usize, info: *const u32, uc: *mut usize) {
    if sig != SIGSYS || info.is_null() || uc.is_null() {
        return;
    }
    // SAFETY: SA_SIGINFO supplies a native siginfo_t and a ucontext_t.
    // si_call_addr points to the instruction immediately after syscall.
    unsafe {
        if info.read() == SIGSYS as u32
            && info.add(1).read() == 42
            && info.add(2).read() == 1
            && info.add(4).cast::<usize>().read_unaligned() == uc.add(21).read()
            && info.add(6).read() == GETPPID as u32
            && info.add(7).read() == ARCH
            && uc.add(18).read() == GETPPID
        {
            uc.add(18).write(77);
        }
    }
}
fn trapped() -> Result<()> {
    let action = [
        trap as *const () as usize,
        0x0400_0004,
        restorer as *const () as usize,
        0,
    ];
    cvt(syscall5(
        SIGACTION,
        SIGSYS,
        action.as_ptr() as usize,
        0,
        8,
        0,
    ))?;
    load(&deny(GETPPID, TRAP | 42), 0)?;
    load(&deny(GETPPID, ERRNO | 1), 0)?;
    check(syscall(GETPPID, 0, 0, 0) == 77)?;
    load(&deny(GETTID, ERRNO | 0xffff), 0)?;
    check(syscall(GETTID, 0, 0, 0) == -4095)?;
    load(&deny(GETPID, 0x7fc0_0000), 0)?;
    check(syscall(GETPID, 0, 0, 0) == ENOSYS)
}
fn strict() -> Result<()> {
    prctl(22, 1, 0)?;
    check(syscall(READ, usize::MAX, 0, 0) == EBADF && syscall(WRITE, usize::MAX, 0, 0) == EBADF)
}
fn strict_violation() -> Result<()> {
    cvt(syscall(SECCOMP, 0, 0, 0))?;
    syscall(GETPID, 0, 0, 0);
    Err(EIO)
}
fn unknown_action() -> Result<()> {
    load(&deny(GETPID, 0xffff_0000), 0)?;
    syscall(GETPID, 0, 0, 0);
    Err(EIO)
}
fn zero_divisor() -> Result<()> {
    load(&[ins(0x01, 0, 0, 0), ins(0x3c, 0, 0, 0), ret(ALLOW)], 0)?;
    syscall(GETPID, 0, 0, 0);
    Err(EIO)
}
fn full_pool() -> Result<()> {
    let mut code = [0u64; 4096];
    code[4095] = ret(ALLOW);
    load(&code, 0)?;
    check(load(&[ret(ALLOW)], 0) == Err(ENOMEM) && syscall(GETPID, 0, 0, 0) > 0)
}

static PHASE: AtomicU32 = AtomicU32::new(0);
static CHILD_TID: AtomicU32 = AtomicU32::new(u32::MAX);
fn until(done: impl Fn() -> bool) -> Result<()> {
    for _ in 0..512 {
        if done() {
            return Ok(());
        }
        cvt(syscall(SCHED_YIELD, 0, 0, 0))?;
    }
    Err(EAGAIN)
}
fn sibling() -> Result<()> {
    until(|| PHASE.load(Ordering::Acquire) == 1)?;
    check(prctl(39, 0, 0)? == 1 && syscall(GETPPID, 0, 0, 0) == EPERM)?;
    // Diverge from the leader. It must no longer be able to replace our
    // chain via TSYNC, even with a nominally permissive filter.
    load(&[ret(ALLOW)], 0)?;
    PHASE.store(2, Ordering::Release);
    until(|| PHASE.load(Ordering::Acquire) == 3)
}
extern "C" fn worker() -> ! {
    if sibling().is_err() {
        PHASE.store(4, Ordering::Release);
    }
    exit(0)
}
#[unsafe(naked)]
extern "C" fn start(_flags: usize, _stack: usize, _parent_tid: usize, _child_tid: usize) -> isize {
    // SAFETY: child enters on a fresh page-aligned stack and never returns.
    core::arch::naked_asm!(
        "mov r10,rcx", "xor r8d,r8d", "mov eax,{nr}", "syscall",
        "test rax,rax", "jnz 2f", "xor ebp,ebp", "call {worker}", "ud2", "2:", "ret",
        nr=const CLONE,worker=sym worker);
}
fn thread_sync() -> Result<()> {
    let base = cvt(syscall6(MMAP, [0, 8 * PAGE, 3, 0x22, usize::MAX, 0]))?;
    let flags = 0x100 | 0x800 | 0x10000 | 0x200000 | 0x1000000;
    let tid = cvt(start(
        flags,
        base + 8 * PAGE,
        0,
        CHILD_TID.as_ptr() as usize,
    ))?;
    prctl(38, 1, 0)?;
    check(load(&deny(GETPPID, ERRNO | 1), 1)? == 0)?;
    PHASE.store(1, Ordering::Release);
    until(|| PHASE.load(Ordering::Acquire) >= 2)?;
    check(PHASE.load(Ordering::Acquire) == 2)?;
    let extra = deny(GETPID, ERRNO | 1);
    check(load(&extra, 1)? == tid && load(&extra, 17) == Err(ESRCH))?;
    check(syscall(GETPID, 0, 0, 0) > 0)?;
    PHASE.store(3, Ordering::Release);
    until(|| CHILD_TID.load(Ordering::Acquire) == 0)?;
    check(PHASE.load(Ordering::Acquire) == 3)
}
fn child(test: fn() -> Result<()>, status: i32) -> Result<()> {
    let pid = fork()?;
    if pid == 0 {
        exit(usize::from(test().is_err()));
    }
    check(wait(pid, 0)? == (pid, status))
}
pub fn run() -> Result<()> {
    child(invalid, 0)?;
    child(sandbox, 0)?;
    child(trapped, 0)?;
    child(strict, 0)?;
    child(strict_violation, 9)?;
    child(unknown_action, 31)?;
    child(zero_divisor, 31)?;
    child(full_pool, 0)?;
    child(thread_sync, 0)?;
    check(prctl(21, 0, 0)? == 0)
}
