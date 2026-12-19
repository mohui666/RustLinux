//! Inspect and amend the interrupted thread's extended register image.
use super::*;

static ADDRESS: AtomicUsize = AtomicUsize::new(0);
static KEY: AtomicUsize = AtomicUsize::new(0);

extern "C" fn fault(sig: usize, info: *const u32, uc: *const usize) {
    let key = KEY.swap(0, Ordering::SeqCst);
    if sig != 11 || key == 0 || uc.is_null() || info.is_null() {
        exit(71);
    }
    let addr = ADDRESS.load(Ordering::SeqCst);
    let pkru = core::arch::x86_64::__cpuid_count(0xd, 9).ebx as usize;
    // SAFETY: the kernel supplies the siginfo_t, ucontext_t and aligned
    // x86-64 XSAVE area. The only changed word is the saved PKRU field.
    unsafe {
        if info.add(2).read() != 4
            || info.add(8).read() != key as u32
            || info.add(4).cast::<usize>().read_unaligned() != addr
            || uc.read() & 7 != 7
            || uc.add(27).read() != addr
            || uc.add(24).read() & 32 == 0
        {
            exit(72);
        }
        let fp = uc.add(28).read() as *mut u8;
        if fp.is_null() || !fp.addr().is_multiple_of(64) {
            exit(73);
        }
        let word = |at| fp.add(at).cast::<u32>();
        let len = word(480).read() as usize;
        if word(464).read() != 0x4650_5853
            || word(468).read() as usize != len + 4
            || len != core::arch::x86_64::__cpuid_count(0xd, 0).ebx as usize
            || len < pkru + 8
            || word(len).read() != 0x4650_5845
            || word(472).read() & 0x207 != 0x207
            || word(512).read() & 512 == 0
        {
            exit(74);
        }
        let saved = word(pkru).read();
        let mask = 3 << (2 * key);
        if saved & mask != 1 << (2 * key) {
            exit(75);
        }
        word(pkru).write(saved & !mask);
    }
}

fn probe() -> Result<()> {
    let mut bases = [0usize; 2];
    // SAFETY: isolated freestanding child does not use TLS. Both bases
    // reference this live buffer throughout the test.
    unsafe {
        core::arch::asm!("wrfsbase {}", "wrgsbase {}", in(reg) bases.as_ptr(),
             in(reg) bases.as_ptr().add(1), options(nostack));
    }
    let first = bases.as_mut_ptr() as usize;
    for i in 0..2 {
        cvt(syscall(ARCH_PRCTL, 0x1003 + i, first + 8 * i, 0))?;
    }
    check(bases == [first, first + 8])?;
    cvt(syscall(ARCH_PRCTL, 0x1001, 0, 0))?;
    cvt(syscall(ARCH_PRCTL, 0x1002, 0, 0))?;
    let (fs, gs): (usize, usize);
    // SAFETY: both reads are available in ring 3 with FSGSBASE enabled.
    unsafe {
        core::arch::asm!("rdfsbase {}", "rdgsbase {}",out(reg)fs,out(reg)gs,options(nostack));
    }
    check((fs, gs) == (0, 0))?;
    let addr = cvt(syscall6(MMAP, [0, PAGE, 3, 0x22, usize::MAX, 0]))?;
    let key = cvt(syscall(PKEY_ALLOC, 0, 1, 0))?;
    let action = [
        fault as *const () as usize,
        0x0400_0004,
        restorer as *const () as usize,
        0,
    ];
    cvt(syscall5(SIGACTION, 11, action.as_ptr() as usize, 0, 8, 0))?;
    KEY.store(key, Ordering::SeqCst);
    ADDRESS.store(addr, Ordering::SeqCst);
    // SAFETY: a live writable mapping owned by this child.
    unsafe {
        (addr as *mut usize).write_volatile(SENTINEL);
    }
    cvt(syscall5(PKEY_MPROTECT, addr, PAGE, 3, key, 0))?;
    // SAFETY: the handler enables this still-mapped page before retrying.
    let value = unsafe { (addr as *const usize).read_volatile() };
    check(value == SENTINEL && KEY.load(Ordering::SeqCst) == 0)
}

pub(super) fn run() -> Result<()> {
    let mut mask = 0usize;
    let addr = (&raw mut mask) as usize;
    for cmd in [0x1021, 0x1022] {
        cvt(syscall(ARCH_PRCTL, cmd, addr, 0))?;
        check(mask & 0x207 == 0x207)?;
    }
    let child = fork()?;
    if child == 0 {
        exit(usize::from(probe().is_err()));
    }
    let (_, status) = wait(child, 0)?;
    if status != 0 {
        error!("PKU signal status {status:#x}\n");
    }
    check(status == 0)
}
