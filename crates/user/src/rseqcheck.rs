//! Real restartable sequences. The two critical regions below execute
//! entirely in user mode. A switch or a signal must return via abort_ip.
use core::sync::atomic::{AtomicUsize, Ordering};
use user::*;

const SIGNATURE: usize = 0x5305_3053;
const PRIVATE: usize = 16;
const REG_RSEQ: usize = 256;
const REGISTRATIONS: usize = 512;
static START: AtomicUsize = AtomicUsize::new(0);
static STOP: AtomicUsize = AtomicUsize::new(0);

#[repr(C, align(32))]
struct Record([u32; 8]);
impl Record {
    fn addr(&mut self) -> usize {
        self.0.as_mut_ptr() as usize
    }
}

fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(EIO) }
}
fn register(addr: usize, len: usize, flags: usize, signature: usize) -> isize {
    syscall5(RSEQ, addr, len, flags, signature, 0)
}
fn barrier(cmd: usize) -> Result<usize> {
    cvt(syscall(MEMBARRIER, cmd, 0, 0))
}
fn auxiliary() -> Result<()> {
    let fd = open("/proc/self/auxv", RDONLY)?;
    let mut data = [0; 512];
    let size = read(fd, &mut data)?;
    close(fd)?;
    let mut found = 0;
    for pair in data[..size].as_chunks::<16>().0 {
        let words = pair.as_chunks::<8>().0;
        let key = usize::from_le_bytes(words[0]);
        let value = usize::from_le_bytes(words[1]);
        match (key, value) {
            (27, 28) => found |= 1,
            (28, 32) => found |= 2,
            _ => {}
        }
    }
    check(found == 3)
}

fn registration(area: &mut Record) -> Result<()> {
    let p = area.addr();
    check(register(p + 1, 32, 0, SIGNATURE) == EINVAL && register(p, 28, 0, SIGNATURE) == EINVAL)?;
    check(register(0, 32, 0, SIGNATURE) == EFAULT && register(p, 32, 2, SIGNATURE) == EINVAL)?;
    check(register(p, 32, 1, SIGNATURE) == EINVAL)?;
    area.0 = [u32::MAX; 8];
    area.0[4] = 0;
    cvt(register(area.addr(), 32, 0, SIGNATURE))?;
    check(area.0 == [0, 0, 0, 0, 0, 0, 0, u32::MAX])?;
    check(register(p, 32, 0, SIGNATURE) == EBUSY && register(p, 32, 0, 0) == EPERM)?;
    check(register(p, 64, 1, SIGNATURE) == EINVAL && register(p, 32, 1, 0) == EPERM)?;
    let child = fork()?;
    if child == 0 {
        let pid = syscall(GETPID, 0, 0, 0) as usize;
        let ok = syscall5(PTRACE, 0, 0, 0, 0, 0) == 0
            && syscall(KILL, pid, 19, 0) == 0
            && register(p, 32, 0, SIGNATURE) == EBUSY
            && register(p, 32, 1, SIGNATURE) == 0
            && area.0[1] == u32::MAX;
        exit(usize::from(!ok))
    }
    check(wait(child, 2)? == (child, 0x137f))?;
    let configuration = |size, out| syscall5(PTRACE, 0x420f, child, size, out, 0);
    let mut words = [usize::MAX; 4];
    check(configuration(0, 0) == 24 && configuration(1, 1) == EFAULT)?;
    check(
        configuration(8, words.as_mut_ptr() as usize) == 24
            && words[0] == p
            && words[1] == usize::MAX,
    )?;
    check(
        configuration(32, words.as_mut_ptr() as usize) == 24
            && words == [p, 32 | (SIGNATURE << 32), 0, usize::MAX],
    )?;
    cvt(syscall5(PTRACE, 7, child, 0, 0, 0))?;
    check(wait(child, 0)? == (child, 0) && area.0[1] == 0)?;
    cvt(register(p, 32, 1, SIGNATURE))?;
    check(area.0 == [0, u32::MAX, 0, 0, 0, 0, 0, u32::MAX])?;
    cvt(register(p, 32, 0, SIGNATURE))?;
    Ok(())
}

fn barriers() -> Result<()> {
    check(barrier(0)? == 1023 && barrier(REGISTRATIONS)? == 0)?;
    check(barrier(3) == Err(EINVAL) && barrier(1024) == Err(EINVAL))?;
    check(syscall(MEMBARRIER, 1, 1, 0) == EINVAL && syscall(MEMBARRIER, 128, 2, 0) == EINVAL)?;
    for op in [8, 32, 128] {
        check(barrier(op) == Err(EPERM))?;
    }
    for op in [1, 2, 4, PRIVATE, 8, 64, 32] {
        check(barrier(op)? == 0)?;
    }
    check(barrier(REGISTRATIONS)? == 4 | PRIVATE | 64)
}

#[unsafe(naked)]
extern "C" fn critical(_area: usize, _desc: usize, _start: *mut usize, _stop: *mut usize) -> usize {
    // SAFETY: the first two inputs point to writable, aligned 32-byte
    // records. Only caller-saved registers are modified. The signature is
    // data immediately before the abort label and is never executed.
    core::arch::naked_asm!(
        "mov qword ptr [rsi], 0",
        "lea rax, [rip+2f]", "mov [rsi+8], rax",
        "lea r8, [rip+4f]", "sub r8, rax", "mov [rsi+16], r8",
        "lea rax, [rip+5f]", "mov [rsi+24], rax",
        "mov [rdi+8], rsi",
        "2:", "mov qword ptr [rdx], 1",
        "3:", "pause", "cmp qword ptr [rcx], 0", "je 3b",
        "4:", "xor eax, eax", "mov qword ptr [rdi+8], 0", "ret",
        ".long {signature}", "5:", "mov eax, 1", "ret",
        signature=const SIGNATURE);
}

fn enter(area: &mut Record) -> Result<()> {
    let mut desc = Record([0; 8]);
    let result = critical(area.addr(), desc.addr(), START.as_ptr(), STOP.as_ptr());
    START.store(1, Ordering::Release);
    check(result == 1 && area.0[2..4] == [0; 2])
}

#[unsafe(naked)]
extern "C" fn clone_vm(_flags: usize, _top: usize) -> isize {
    // SAFETY: only the parent returns. The VM-sharing child starts with a
    // page-aligned private stack and does not use the parent's TLS.
    core::arch::naked_asm!(
        "xor edx,edx","xor r10d,r10d","xor r8d,r8d","mov eax,{nr}","syscall",
        "test rax,rax","jnz 2f","xor ebp,ebp","call {peer}","ud2","2:","ret",
        nr=const CLONE,peer=sym peer);
}

extern "C" fn peer() -> ! {
    let mut private = Record([0; 8]);
    let ok = register(private.addr(), 32, 0, SIGNATURE) == 0
        && barrier(REGISTRATIONS) == Ok(4 | PRIVATE | 64)
        && barrier(REG_RSEQ) == Ok(0);
    for _ in 0..1024 {
        if START.load(Ordering::Acquire) != 0 {
            break;
        }
        syscall(SCHED_YIELD, 0, 0, 0);
    }
    STOP.store(1, Ordering::Release);
    exit(usize::from(!ok))
}

fn switched(area: &mut Record) -> Result<()> {
    let base = cvt(syscall6(MMAP, [0, 4 * PAGE, 3, 0x22, usize::MAX, 0]))?;
    let child = cvt(clone_vm(0x100 | 17, base + 4 * PAGE))?;
    let result = enter(area);
    check(wait(child, 0)? == (child, 0))?;
    cvt(syscall(MUNMAP, base, 4 * PAGE, 0))?;
    result?;
    check(barrier(REGISTRATIONS)? == 4 | PRIVATE | 64 | REG_RSEQ)?;
    check(
        barrier(128)? == 0
            && syscall(MEMBARRIER, 128, 1, 0) == 0
            && syscall(MEMBARRIER, 128, 1, 1) == 0,
    )
}

extern "C" fn handled(_signal: usize) {
    STOP.store(1, Ordering::Release);
}
#[unsafe(naked)]
extern "C" fn restorer() -> ! {
    // SAFETY: Linux's return trampoline receives RSP at the ucontext.
    core::arch::naked_asm!("mov eax,{nr}","syscall","ud2",nr=const SIGRETURN);
}
fn interrupted(area: &mut Record) -> Result<()> {
    STOP.store(0, Ordering::Release);
    let action = [
        handled as *const () as usize,
        0x0400_0000,
        restorer as *const () as usize,
        0,
    ];
    cvt(syscall5(SIGACTION, 26, action.as_ptr() as usize, 0, 8, 0))?;
    let timer = [0usize, 0, 0, 30_000];
    cvt(syscall(SETITIMER, 1, timer.as_ptr() as usize, 0))?;
    // An unrelated runnable task may cause a switch before the timer.
    // Re-enter after that valid early abort and still require SIGVTALRM.
    for _ in 0..128 {
        enter(area)?;
        if STOP.load(Ordering::Acquire) == 1 {
            return Ok(());
        }
    }
    Err(EAGAIN)
}
fn exercise() -> Result<()> {
    auxiliary()?;
    let mut area = Record([0; 8]);
    registration(&mut area)?;
    barriers()?;
    switched(&mut area)?;
    interrupted(&mut area)?;
    cvt(register(area.addr(), 32, 1, SIGNATURE))?;
    check(barrier(REGISTRATIONS)? == 4 | PRIVATE | 64 | REG_RSEQ)?;
    let child = fork()?;
    if child == 0 {
        // The abort target must have the signature passed at registration.
        // A mismatch must never redirect RIP to unvalidated memory.
        if register(area.addr(), 32, 0, SIGNATURE ^ 1) == 0 {
            let _ = interrupted(&mut area);
        }
        exit(1)
    }
    check(wait(child, 0)? == (child, 11))
}

pub fn run() -> Result<()> {
    let child = fork()?;
    if child == 0 {
        exit(usize::from(exercise().is_err()));
    }
    check(wait(child, 0)? == (child, 0))
}
