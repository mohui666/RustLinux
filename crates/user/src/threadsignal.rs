//! Native CLONE_THREAD tests. The extra thread has its own signal mask,
//! pending set, alternate-stack setting and TID, but shares the process
//! signal queue, dispositions and memory.
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use user::*;

const MASK: usize = (1 << 39) | (1 << 40) | (1 << 41);
const SIG: usize = 12;
const FLAGS: usize = 0x100 | 0x800 | 0x10000 | 0x100000 | 0x200000 | 0x1000000;
static TIMER_ID: AtomicU32 = AtomicU32::new(u32::MAX);
static GROUP: AtomicUsize = AtomicUsize::new(0);
static CHILD_TID: AtomicU32 = AtomicU32::new(u32::MAX);
static HANDLED: AtomicUsize = AtomicUsize::new(0);
static READY: AtomicBool = AtomicBool::new(false);
static GO: AtomicBool = AtomicBool::new(false);
static ARMED: AtomicBool = AtomicBool::new(false);
static CHILD_PROCESS: AtomicUsize = AtomicUsize::new(0);
static CHILD_STACK: AtomicUsize = AtomicUsize::new(0);
static DONE: AtomicBool = AtomicBool::new(false);

fn check(value: bool) -> Result<()> {
    if value { Ok(()) } else { Err(EIO) }
}

// The child enters with a fresh stack. It cannot return through a Rust
// call frame belonging to the parent.
#[unsafe(naked)]
extern "C" fn start(_flags: usize, _top: usize, _parent_tid: usize, _child_tid: usize) -> isize {
    // SAFETY: CLONE arguments use the native Linux x86-64 register order.
    // The child RSP is page-aligned and worker never returns.
    core::arch::naked_asm!(
        "mov r10,rcx","xor r8d,r8d","mov eax,{nr}","syscall",
        "test rax,rax","jnz 2f","xor ebp,ebp","test edi,0x10000","jz 3f",
        "call {worker}","ud2","3:","call {dependent}","ud2","2:","ret",
        nr=const CLONE,worker=sym worker,dependent=sym dependent);
}

#[unsafe(naked)]
extern "C" fn restorer() -> ! {
    // SAFETY: the handler returned to this address with RSP at ucontext.
    core::arch::naked_asm!("mov eax,{nr}","syscall","ud2",nr=const SIGRETURN);
}

extern "C" fn handler(_sig: usize) {
    HANDLED.store(syscall(GETTID, 0, 0, 0) as usize, Ordering::Release);
}
fn pending() -> Result<usize> {
    let mut bits = 0usize;
    cvt(syscall(SIGPENDING, (&raw mut bits) as usize, 8, 0))?;
    Ok(bits & MASK)
}
fn take() -> Result<usize> {
    let timeout = [0usize; 2];
    let mask = MASK;
    cvt(syscall5(
        SIGTIMEDWAIT,
        (&raw const mask) as usize,
        0,
        timeout.as_ptr() as usize,
        8,
        0,
    ))
}
fn until(ready: impl Fn() -> bool) -> Result<()> {
    for _ in 0..512 {
        if ready() {
            return Ok(());
        }
        cvt(syscall(SCHED_YIELD, 0, 0, 0))?;
    }
    Err(EAGAIN)
}

fn dependent_tests() -> Result<()> {
    // The creator is a thread. Its process remains alive to reap this
    // child after PR_SET_PDEATHSIG fires on the creating thread's exit.
    check(cvt(syscall(GETPPID, 0, 0, 0))? == GROUP.load(Ordering::Acquire))?;
    cvt(syscall5(PRCTL, 1, 43, 0, 0, 0))?;
    let ignored = [1usize, 0, 0, 0];
    cvt(syscall5(SIGACTION, 10, ignored.as_ptr() as usize, 0, 8, 0))?;
    let mask = 1usize << 42;
    let timeout = [2usize, 0];
    ARMED.store(true, Ordering::Release);
    check(
        syscall5(
            SIGTIMEDWAIT,
            (&raw const mask) as usize,
            0,
            timeout.as_ptr() as usize,
            8,
            0,
        ) == 43,
    )
}
extern "C" fn dependent() -> ! {
    exit(usize::from(dependent_tests().is_err()))
}

fn virtual_timer() -> Result<[usize; 4]> {
    let mut value = [0usize; 4];
    cvt(syscall(GETITIMER, 1, value.as_mut_ptr() as usize, 0))?;
    Ok(value)
}

fn timer_to_thread(tid: usize) -> Result<()> {
    let mut event = [0usize; 8];
    event[0] = tid;
    event[1] = 43 | (4usize << 32);
    event[2] = tid;
    let mut id = 0u32;
    cvt(syscall(
        TIMER_CREATE,
        0,
        event.as_ptr() as usize,
        (&raw mut id) as usize,
    ))?;
    let past = [0usize, 0, 0, 1];
    cvt(syscall5(
        TIMER_SETTIME,
        id as usize,
        1,
        past.as_ptr() as usize,
        0,
        0,
    ))?;
    TIMER_ID.store(id, Ordering::Release);
    Ok(())
}

fn receive_timer(tid: usize) -> Result<()> {
    let id = TIMER_ID.load(Ordering::Acquire);
    let timeout = [0usize; 2];
    let mut info = [0usize; 16];
    let set = 1usize << 42;
    let sig = cvt(syscall5(
        SIGTIMEDWAIT,
        (&raw const set) as usize,
        info.as_mut_ptr() as usize,
        timeout.as_ptr() as usize,
        8,
        0,
    ))?;
    check(sig == 43 && info[1] as i32 == -2 && info[2] as u32 == id && info[3] == tid)?;
    // Timers belong to the process. A sibling may delete the creator's ID.
    cvt(syscall(TIMER_DELETE, id as usize, 0, 0))?;
    Ok(())
}

fn worker_tests() -> Result<()> {
    let pid = cvt(syscall(GETPID, 0, 0, 0))?;
    let tid = cvt(syscall(GETTID, 0, 0, 0))?;
    check(
        pid == GROUP.load(Ordering::Acquire)
            && pid != tid
            && CHILD_TID.load(Ordering::Acquire) as usize == tid,
    )?;
    let mut alt = [0usize; 3];
    cvt(syscall(SIGALTSTACK, 0, alt.as_mut_ptr() as usize, 0))?;
    check(alt[1] == 2 && pending()? == 1 << 39)?;
    let mask = MASK | (1 << 42);
    let mut inherited = 0usize;
    cvt(syscall5(
        SIGPROCMASK,
        2,
        (&raw const mask) as usize,
        (&raw mut inherited) as usize,
        8,
        0,
    ))?;
    check(inherited == MASK)?;
    let action = [
        handler as *const () as usize,
        0x0400_0000,
        restorer as *const () as usize,
        0,
    ];
    cvt(syscall5(SIGACTION, SIG, action.as_ptr() as usize, 0, 8, 0))?;
    let timer = [0usize, 0, 5, 0];
    cvt(syscall(SETITIMER, 1, timer.as_ptr() as usize, 0))?;
    READY.store(true, Ordering::Release);
    until(|| GO.load(Ordering::Acquire))?;
    check(HANDLED.load(Ordering::Acquire) == tid)?;
    check(pending()? == (1 << 39) | (1 << 40))?;
    check(take()? == 41 && take()? == 40 && take() == Err(EAGAIN))?;
    check(virtual_timer()? == [0; 4])?;
    receive_timer(tid)?;
    let child = cvt(start(
        0x100 | 0x800 | 17,
        CHILD_STACK.load(Ordering::Acquire),
        0,
        0,
    ))?;
    CHILD_PROCESS.store(child, Ordering::Release);
    until(|| ARMED.load(Ordering::Acquire))?;
    DONE.store(true, Ordering::Release);
    Ok(())
}
extern "C" fn worker() -> ! {
    exit(usize::from(worker_tests().is_err()))
}
fn process_tests() -> Result<()> {
    let pid = cvt(syscall(GETPID, 0, 0, 0))?;
    GROUP.store(pid, Ordering::Release);
    let base = cvt(syscall6(MMAP, [0, 20 * PAGE, 3, 0x22, usize::MAX, 0]))?;
    // Reserve four pages for the parent's signal stack followed by two
    // independent eight-page stacks for the worker and its child.
    CHILD_STACK.store(base + 20 * PAGE, Ordering::Release);
    let alt = [base, 0, 4 * PAGE];
    cvt(syscall(SIGALTSTACK, alt.as_ptr() as usize, 0, 0))?;
    let mask = MASK;
    cvt(syscall5(
        SIGPROCMASK,
        2,
        (&raw const mask) as usize,
        0,
        8,
        0,
    ))?;
    cvt(syscall(KILL, pid, 40, 0))?;
    let mut ptid = 0u32;
    let tid = cvt(start(
        FLAGS,
        base + 12 * PAGE,
        (&raw mut ptid) as usize,
        CHILD_TID.as_ptr() as usize,
    ))?;
    check(ptid as usize == tid && tid != pid)?;
    until(|| READY.load(Ordering::Acquire) || CHILD_TID.load(Ordering::Acquire) == 0)?;
    check(READY.load(Ordering::Acquire))?;
    let mut my_mask = 0usize;
    cvt(syscall5(
        SIGPROCMASK,
        0,
        0,
        (&raw mut my_mask) as usize,
        8,
        0,
    ))?;
    check(my_mask == MASK)?;
    let timer = virtual_timer()?;
    check(timer[2] > 0 && timer[2] <= 5)?;
    let disabled = [0usize; 4];
    cvt(syscall(SETITIMER, 1, disabled.as_ptr() as usize, 0))?;
    let mut action = [0usize; 4];
    cvt(syscall5(
        SIGACTION,
        SIG,
        0,
        action.as_mut_ptr() as usize,
        8,
        0,
    ))?;
    check(action[0] == handler as *const () as usize)?;
    cvt(syscall(TGKILL, pid, tid, 41))?;
    cvt(syscall(TGKILL, pid, pid, 42))?;
    check(pending()? == (1 << 39) | (1 << 41))?;
    timer_to_thread(tid)?;
    cvt(syscall(TGKILL, pid, tid, SIG))?;
    GO.store(true, Ordering::Release);
    until(|| CHILD_TID.load(Ordering::Acquire) == 0)?;
    check(DONE.load(Ordering::Acquire) && pending()? == 1 << 41)?;
    check(take()? == 42 && take() == Err(EAGAIN))?;
    check(syscall(TGKILL, pid, tid, 0) == ESRCH)?;
    check(
        syscall(
            TIMER_GETOVERRUN,
            TIMER_ID.load(Ordering::Acquire) as usize,
            0,
            0,
        ) == EINVAL,
    )?;
    let dependent = CHILD_PROCESS.load(Ordering::Acquire);
    check(dependent != 0 && wait(dependent, 0)? == (dependent, 0))?;
    let mut ignored = [0usize; 4];
    cvt(syscall5(
        SIGACTION,
        10,
        0,
        ignored.as_mut_ptr() as usize,
        8,
        0,
    ))?;
    check(ignored[0] == 1)?;
    cvt(syscall(MUNMAP, base + 4 * PAGE, 16 * PAGE, 0))?;
    Ok(())
}

pub fn run() -> Result<()> {
    // The subprocess isolates the signal actions and private test mapping,
    // and EXIT_GROUP also reaps a failing worker that has not finished.
    let pid = fork()?;
    if pid == 0 {
        let result = usize::from(process_tests().is_err());
        syscall(EXIT_GROUP, result, 0, 0);
        exit(2)
    }
    check(wait(pid, 0)? == (pid, 0))
}
