//! Ring-3 ABI tests for native signal frames, real-time queues and prlimit.
use core::sync::atomic::{AtomicUsize, Ordering};
use user::*;

mod xstate;
const SIG: usize = 12;
const EXTRA: usize = 1 << 50;
static HANDLED: AtomicUsize = AtomicUsize::new(0);

fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(EIO) }
}

#[unsafe(naked)]
extern "C" fn restorer() -> ! {
    // SAFETY: RET popped our address. SIGRETURN requires this exact RSP.
    core::arch::naked_asm!("mov eax, {nr}", "syscall","ud2",nr=const SIGRETURN);
}

extern "C" fn handler(sig: usize, info: *const u8, uc: *mut usize) {
    let mut stack = [0usize; 3];
    let mut mask = 0usize;
    if syscall(SIGALTSTACK, 0, stack.as_mut_ptr() as usize, 0) != 0
        || stack[1] != 1
        || syscall5(SIGPROCMASK, 0, 0, (&raw mut mask) as usize, 8, 0) != 0
        || mask != (EXTRA | (1 << (sig - 1)))
        || !(stack[0]..stack[0] + stack[2]).contains(&(stack.as_ptr() as usize))
        || sig != SIG
        || uc.is_null()
        || info.is_null()
    {
        return;
    }
    let disabled = [0usize, 2, 0];
    if syscall(SIGALTSTACK, disabled.as_ptr() as usize, 0, 0) != EPERM {
        return;
    }
    // SAFETY: SA_SIGINFO provides a native siginfo_t and ucontext_t. The
    // saved mask is at +296, RAX at +40 + 13*8 in the general-register area.
    unsafe {
        if info.cast::<u32>().read_unaligned() != sig as u32 || uc.add(37).read() != 0 {
            return;
        }
        uc.add(18).write(77);
    }
    HANDLED.fetch_add(1, Ordering::SeqCst);
}

/// Returning from a handler must preserve the interrupted SysV red zone
/// and floating-point context, even if no alternate stack was selected.
#[unsafe(naked)]
extern "C" fn context_probe(_pid: usize, _sig: usize, _sentinel: usize) -> usize {
    // SAFETY: leaf function, RSP is never adjusted. The two scratch words
    // are entirely in the caller-provided red zone. YMM7 is caller-saved.
    core::arch::naked_asm!(
        "mov [rsp-8],rdx","mov [rsp-128],rdx","vmovq xmm7,rdx","vpbroadcastq ymm7,xmm7",
        "mov eax,{call}","syscall",
        "cmp [rsp-8],rdx","jne 2f","cmp [rsp-128],rdx","jne 2f",
        "vmovq rcx,xmm7","cmp rcx,rdx","jne 2f",
        "vextracti128 xmm6,ymm7,1","vpextrq rcx,xmm6,1","cmp rcx,rdx","jne 2f",
        "vzeroupper","ret","2:","vzeroupper","mov eax,1","ret",call=const TKILL);
}

extern "C" fn probe_handler(_sig: usize) {
    let mut stack = [0usize; 3];
    if syscall(SIGALTSTACK, 0, stack.as_mut_ptr() as usize, 0) == 0 && stack[1] == 2 {
        HANDLED.fetch_add(1, Ordering::SeqCst);
    }
}

fn stack_probes(pid: usize, base: usize) -> Result<()> {
    let mut action = [
        probe_handler as *const () as usize,
        0x8c00_0000,
        restorer as *const () as usize,
        0,
    ];
    let auto = [base, 1usize << 31, 4 * PAGE];
    cvt(syscall(SIGALTSTACK, auto.as_ptr() as usize, 0, 0))?;
    cvt(syscall5(SIGACTION, SIG, action.as_ptr() as usize, 0, 8, 0))?;
    cvt(syscall(TKILL, pid, SIG, 0))?;
    let mut readback = [0usize; 4];
    cvt(syscall5(
        SIGACTION,
        SIG,
        0,
        readback.as_mut_ptr() as usize,
        8,
        0,
    ))?;
    check(readback[0] == 0 && HANDLED.load(Ordering::SeqCst) == 3)?;
    let disabled = [0usize, 2, 0];
    let mut old = [0usize; 3];
    cvt(syscall(
        SIGALTSTACK,
        disabled.as_ptr() as usize,
        old.as_mut_ptr() as usize,
        0,
    ))?;
    check(old == auto)?;
    action[1] = 0x0400_0000;
    cvt(syscall5(SIGACTION, SIG, action.as_ptr() as usize, 0, 8, 0))?;
    check(context_probe(pid, SIG, SENTINEL) == 0 && HANDLED.load(Ordering::SeqCst) == 4)
}

fn alternate_stack(pid: usize) -> Result<()> {
    let base = cvt(syscall6(MMAP, [0, 4 * PAGE, 3, 0x22, usize::MAX, 0]))?;
    let mut old = [0usize; 3];
    let mut stack = [base, 0, 1024];
    let p = stack.as_ptr() as usize;
    check(syscall(SIGALTSTACK, p, 0, 0) == ENOMEM)?;
    stack[2] = 4 * PAGE;
    cvt(syscall(
        SIGALTSTACK,
        stack.as_ptr() as usize,
        old.as_mut_ptr() as usize,
        0,
    ))?;
    check(old[1] == 2)?;
    let action = [
        handler as *const () as usize,
        0x0c00_0004,
        restorer as *const () as usize,
        EXTRA,
    ];
    let mut prior = [0usize; 4];
    let input = action.as_ptr() as usize;
    check(syscall5(SIGACTION, SIG, input, 0, 4, 0) == EINVAL)?;
    check(syscall5(SIGACTION, 9, input, 0, 8, 0) == EINVAL)?;
    cvt(syscall5(
        SIGACTION,
        SIG,
        input,
        prior.as_mut_ptr() as usize,
        8,
        0,
    ))?;
    let mut readback = [0usize; 4];
    cvt(syscall5(
        SIGACTION,
        SIG,
        0,
        readback.as_mut_ptr() as usize,
        8,
        0,
    ))?;
    check(readback == action)?;
    // A handler edits the saved RAX. Both directed calls must resume with it.
    check(syscall(TKILL, pid, SIG, 0) == 77)?;
    check(syscall(TGKILL, pid + 1, pid, SIG) == ESRCH)?;
    check(syscall(TGKILL, pid, pid, SIG) == 77 && HANDLED.load(Ordering::SeqCst) == 2)?;
    check(syscall(TKILL, 0, 0, 0) == EINVAL)?;
    cvt(syscall(
        SIGALTSTACK,
        old.as_ptr() as usize,
        stack.as_mut_ptr() as usize,
        0,
    ))?;
    check(stack == [base, 0, 4 * PAGE])?;
    stack_probes(pid, base)?;
    cvt(syscall5(SIGACTION, SIG, prior.as_ptr() as usize, 0, 8, 0))?;
    cvt(syscall(MUNMAP, base, 4 * PAGE, 0))?;
    Ok(())
}

fn queue(pid: usize) -> Result<()> {
    let mask = (1usize << 39) | (1usize << 63);
    let set = (&raw const mask) as usize;
    let mut old = 0usize;
    check(syscall5(SIGPROCMASK, 2, set, 0, 4, 0) == EINVAL)?;
    cvt(syscall5(SIGPROCMASK, 2, set, (&raw mut old) as usize, 8, 0))?;
    check(old == 0)?;
    let mut info = [0usize; 16];
    info[1] = u32::MAX as usize;
    for (sig, value) in [(64, 3), (40, 1), (40, 2)] {
        info[0] = sig;
        info[3] = EXTRA + value;
        let p = info.as_ptr() as usize;
        if sig == 64 {
            check(syscall5(TGSIGQUEUEINFO, pid + 1, pid, sig, p, 0) == ESRCH)?;
            cvt(syscall5(TGSIGQUEUEINFO, pid, pid, sig, p, 0))?;
        } else {
            cvt(syscall(SIGQUEUEINFO, pid, sig, p))?;
        }
    }
    check(syscall(SIGQUEUEINFO, pid, 40, 0) == EFAULT)?;
    let mut pending = 0usize;
    check(syscall(SIGPENDING, (&raw mut pending) as usize, 16, 0) == EINVAL)?;
    cvt(syscall(SIGPENDING, (&raw mut pending) as usize, 8, 0))?;
    check(pending == mask)?;
    let timeout = [0usize; 2];
    let zero = timeout.as_ptr() as usize;
    check(syscall5(SIGTIMEDWAIT, set, 0, zero, 4, 0) == EINVAL)?;
    // Thread-specific pending signals are dequeued before process-wide ones.
    for (sig, value) in [(64, 3), (40, 1), (40, 2)] {
        info.fill(0);
        let n = cvt(syscall5(
            SIGTIMEDWAIT,
            set,
            info.as_mut_ptr() as usize,
            zero,
            8,
            0,
        ))?;
        check(
            n == sig
                && info[0] == n
                && info[1] as i32 == -1
                && info[2] as u32 == pid as u32
                && info[3] == EXTRA + value,
        )?;
    }
    check(syscall5(SIGTIMEDWAIT, set, 0, zero, 8, 0) == EAGAIN)?;
    let child = fork()?;
    if child == 0 {
        syscall(SLEEP, 2, 0, 0);
        exit(usize::from(syscall(KILL, pid, 40, 0) != 0));
    }
    let wait_time = [2usize, 0];
    let result = syscall5(SIGTIMEDWAIT, set, 0, wait_time.as_ptr() as usize, 8, 0);
    check(wait(child, 0)?.1 == 0 && result == 40)?;
    cvt(syscall5(SIGPROCMASK, 2, (&raw const old) as usize, 0, 8, 0))?;
    Ok(())
}

fn child_notifications() -> Result<()> {
    let mask = 1usize << 16;
    let set = (&raw const mask) as usize;
    let mut old = 0usize;
    cvt(syscall5(SIGPROCMASK, 0, set, (&raw mut old) as usize, 8, 0))?;
    for (code, value, status) in [(1, 35, 35 << 8), (2, 9, 9)] {
        let pid = fork()?;
        if pid == 0 {
            if code == 2 {
                syscall(KILL, syscall(GETPID, 0, 0, 0) as usize, 9, 0);
            }
            exit(35);
        }
        let timeout = [2usize, 0];
        let mut info = [0u32; 32];
        let result = syscall5(
            SIGTIMEDWAIT,
            set,
            info.as_mut_ptr() as usize,
            timeout.as_ptr() as usize,
            8,
            0,
        );
        check(wait(pid, 0)? == (pid, status))?;
        check(
            result == 17
                && info[0] == 17
                && info[2] == code
                && info[4] == pid as u32
                && info[6] == value,
        )?;
    }
    cvt(syscall5(SIGPROCMASK, 2, (&raw const old) as usize, 0, 8, 0))?;
    Ok(())
}

fn read_ids(op: usize) -> Result<[u32; 3]> {
    let mut ids = [0u32; 3];
    let p = ids.as_mut_ptr() as usize;
    cvt(syscall(op, p, p + 4, p + 8))?;
    Ok(ids)
}

fn drop_ids() -> Result<()> {
    let uids = [0xfedc_0044u32, 0x1_0045, 0x1_0046];
    let gids = [0x1_0041u32, 0x8100_0042, 0x1_0043];
    let [a, b, c] = gids.map(|i| i as usize);
    cvt(syscall(SETRESGID, a, b, c))?;
    let [a, b, c] = uids.map(|i| i as usize);
    cvt(syscall(SETRESUID, a, b, c))?;
    check(read_ids(GETRESGID)? == gids && read_ids(GETRESUID)? == uids)?;
    let keep = usize::MAX;
    cvt(syscall(SETRESGID, keep, gids[2] as usize, keep))?;
    cvt(syscall(SETRESUID, keep, uids[2] as usize, keep))?;
    check(
        syscall(SETRESUID, 0, keep, keep) == EPERM && syscall(SETRESGID, keep, 0, keep) == EPERM,
    )?;
    check(
        read_ids(GETRESGID)? == [gids[0], gids[2], gids[2]]
            && read_ids(GETRESUID)? == [uids[0], uids[2], uids[2]],
    )
}

fn identity(pid: usize) -> Result<()> {
    check(cvt(syscall(GETSID, 0, 0, 0))? == cvt(syscall(GETSID, pid, 0, 0))?)?;
    check(syscall(GETSID, usize::MAX, 0, 0) == ESRCH)?;
    check(syscall(GETRESUID, 0, 0, 0) == EFAULT && syscall(GETRESGID, 0, 0, 0) == EFAULT)?;
    check(
        syscall(SETUID, usize::MAX, 0, 0) == EINVAL && syscall(SETGID, usize::MAX, 0, 0) == EINVAL,
    )?;
    let before = [read_ids(GETRESUID)?, read_ids(GETRESGID)?];
    let child = fork()?;
    if child == 0 {
        exit(usize::from(drop_ids().is_err()));
    }
    check(wait(child, 0)?.1 == 0 && before == [read_ids(GETRESUID)?, read_ids(GETRESGID)?])
}

fn limits(pid: usize) -> Result<()> {
    let mut old = [0usize; 2];
    let mut got = [0usize; 2];
    let wanted = [1usize << 34, 1usize << 35];
    let bad = [100usize, 99];
    let limit = |target, resource, new, prev| syscall5(PRLIMIT64, target, resource, new, prev, 0);
    check(limit(0, 16, 0, 0) == EINVAL && limit(0, 1, bad.as_ptr() as usize, 0) == EINVAL)?;
    check(limit(0, 1, 0, 1) == EFAULT)?;
    let too_high = [0usize, usize::MAX];
    for resource in [3, 7] {
        check(limit(0, resource, too_high.as_ptr() as usize, 0) == EPERM)?;
    }
    cvt(limit(
        pid,
        1,
        wanted.as_ptr() as usize,
        old.as_mut_ptr() as usize,
    ))?;
    cvt(syscall(GETRLIMIT, 1, got.as_mut_ptr() as usize, 0))?;
    check(got == wanted)?;
    cvt(limit(0, 1, old.as_ptr() as usize, 0))?;
    check(syscall(GETRLIMIT, 1, 0, 0) == EFAULT)?;
    let bad_timer = [0usize, 0, 0, 1_000_000];
    check(syscall(SETITIMER, 0, bad_timer.as_ptr() as usize, 0) == EINVAL)?;
    let invalid = [0usize, 1_000_000];
    check(syscall(SETTIMEOFDAY, invalid.as_ptr() as usize, 0, 0) == EINVAL)?;
    let mut usage = [usize::MAX; 18];
    cvt(syscall(GETRUSAGE, 1, usage.as_mut_ptr() as usize, 0))?;
    check(usage[1] < 1_000_000 && usage[3] < 1_000_000 && usage[17] == 0)
}

const SENTINEL: usize = 0x1234_5678_abcd_0123;
const NEW_WORD: usize = 0xfedc_ba98_7654_3210;
static DEBUG_WORD: AtomicUsize = AtomicUsize::new(SENTINEL);

fn trace_regs(child: usize) -> Result<()> {
    let trace = |request, addr, data| syscall5(PTRACE, request, child, addr, data, 0);
    let mut word = 0usize;
    let p = (&raw mut word) as usize;
    let addr = DEBUG_WORD.as_ptr() as usize;
    cvt(trace(2, addr, p))?;
    check(word == SENTINEL)?;
    cvt(trace(5, addr, NEW_WORD))?;
    cvt(trace(2, addr, p))?;
    check(word == NEW_WORD && DEBUG_WORD.load(Ordering::SeqCst) == SENTINEL)?;
    check(trace(3, 4, p) == EIO && trace(3, 128, 0) == EFAULT)?;
    let mut regs = [0usize; 27];
    cvt(trace(12, 0, regs.as_mut_ptr() as usize))?;
    let original = regs;
    cvt(trace(3, 128, p))?;
    check(
        word == regs[16]
            && (USER_BASE..USER_END).contains(&word)
            && regs[17] == 0x23
            && regs[20] == 0x1b,
    )?;
    for (index, value) in [
        (16, usize::MAX),
        (19, 0),
        (17, 8),
        (20, 16),
        (18, regs[18] ^ 0x3000),
        (21, 1usize << 47),
        (22, usize::MAX),
    ] {
        regs[0] = SENTINEL;
        regs[index] = value;
        check(trace(13, 0, regs.as_mut_ptr() as usize) == EIO)?;
        cvt(trace(12, 0, regs.as_mut_ptr() as usize))?;
        check(regs == original)?;
    }
    cvt(trace(6, 0, SENTINEL))?;
    check(trace(6, 16 * 8, usize::MAX) == EIO)?;
    let mut short = [0usize; 2];
    let mut vec = [short.as_mut_ptr() as usize, 8];
    cvt(trace(0x4204, 1, vec.as_mut_ptr() as usize))?;
    check(short == [SENTINEL, 0] && vec[1] == 8)?;
    let replacement = [NEW_WORD];
    vec[0] = replacement.as_ptr() as usize;
    cvt(trace(0x4205, 1, vec.as_mut_ptr() as usize))?;
    cvt(trace(3, 0, p))?;
    check(word == NEW_WORD)?;
    vec[1] = 7;
    check(trace(0x4204, 1, vec.as_mut_ptr() as usize) == EINVAL)?;
    vec = [regs.as_mut_ptr() as usize, 512];
    cvt(trace(0x4204, 1, vec.as_mut_ptr() as usize))?;
    check(vec[1] == 216 && regs[0] == NEW_WORD && regs[1..] == original[1..])?;
    cvt(trace(13, 0, original.as_ptr() as usize))?;
    let mut fp = [0usize; 64];
    vec = [fp.as_mut_ptr() as usize, 512];
    cvt(trace(0x4204, 2, vec.as_mut_ptr() as usize))?;
    check(vec[1] == 512)?;
    cvt(trace(0x4205, 2, vec.as_mut_ptr() as usize))?;
    fp[3] |= 1usize << 31;
    check(trace(15, 0, fp.as_ptr() as usize) == EINVAL)?;
    let mut state = [0u64; 512];
    let p = state.as_mut_ptr() as usize;
    let mut vector = [p, 4096];
    let v = vector.as_mut_ptr() as usize;
    cvt(trace(0x4204, 0x202, v))?;
    let bytes = vector[1];
    check(
        bytes == core::arch::x86_64::__cpuid_count(0xd, 0).ebx as usize
            && state[58] & 0x207 == 0x207
            && state[64] & !state[58] == 0,
    )?;
    state[64] |= 4;
    state[72] = SENTINEL as u64;
    cvt(trace(0x4205, 0x202, v))?;
    state[72] = 0;
    cvt(trace(0x4204, 0x202, v))?;
    check(state[72] == SENTINEL as u64)?;
    for (slot, bit) in [(64, 1 << 63), (65, 1 << 63), (71, 1), (3, 1 << 31)] {
        state[slot] ^= bit;
        check(trace(0x4205, 0x202, v) == EINVAL)?;
        state[slot] ^= bit;
    }
    vector[1] = bytes - 8;
    check(trace(0x4205, 0x202, vector.as_mut_ptr() as usize) == EFAULT)?;
    Ok(())
}
fn tracing() -> Result<()> {
    let pid = fork()?;
    if pid == 0 {
        if syscall(PTRACE, 0, 0, 0) != 0 {
            exit(79);
        }
        syscall(KILL, syscall(GETPID, 0, 0, 0) as usize, 19, 0);
        exit(usize::from(DEBUG_WORD.load(Ordering::SeqCst) != NEW_WORD));
    }
    check(wait(pid, 0)? == (pid, 0x137f))?;
    let result = trace_regs(pid);
    cvt(syscall5(PTRACE, 17, pid, 0, 0, 0))?;
    check(wait(pid, 0)? == (pid, 0))?;
    result
}

fn scheduling(pid: usize) -> Result<()> {
    let mut cpu = usize::MAX;
    let mut node = usize::MAX;
    let core = (&raw mut cpu) as usize;
    let numa = (&raw mut node) as usize;
    cvt(syscall(GETCPU, core, numa, 0))?;
    check(cpu == 0xffff_ffff_0000_0000 && node == cpu && syscall(GETCPU, 1, 0, 0) == EFAULT)?;
    let mut mask = [0usize, SENTINEL];
    let p = mask.as_mut_ptr() as usize;
    check(syscall(SCHED_GETAFFINITY, 0, 16, p) == 8 && mask == [1, SENTINEL])?;
    check(syscall(SCHED_GETAFFINITY, pid, 4, p) == EINVAL)?;
    check(syscall(SCHED_GETAFFINITY, usize::MAX, 8, p) == ESRCH)?;
    cvt(syscall(SCHED_SETAFFINITY, pid, 8, p))?;
    let other = 2usize;
    check(syscall(SCHED_SETAFFINITY, 0, 8, (&raw const other) as usize) == EINVAL)?;
    check(syscall(SCHED_SETAFFINITY, pid, 8, 1) == EFAULT)?;
    let old = cvt(syscall(GETPRIORITY, 0, pid, 0))?;
    for (nice, encoded) in [(-24, 40), (0, 20), (26, 1)] {
        cvt(syscall(SETPRIORITY, 0, 0, nice as usize))?;
        check(cvt(syscall(GETPRIORITY, 0, pid, 0))? == encoded)?;
    }
    cvt(syscall(
        SETPRIORITY,
        0,
        0,
        (20isize - old as isize) as usize,
    ))?;
    check(
        syscall(GETPRIORITY, 3, 0, 0) == EINVAL && syscall(SETPRIORITY, 0, usize::MAX, 0) == ESRCH,
    )
}

pub fn run() -> Result<()> {
    let pid = cvt(syscall(GETPID, 0, 0, 0))?;
    alternate_stack(pid)?;
    xstate::run()?;
    queue(pid)?;
    child_notifications()?;
    identity(pid)?;
    scheduling(pid)?;
    tracing()?;
    limits(pid)
}
