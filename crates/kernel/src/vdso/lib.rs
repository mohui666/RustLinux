//! Read-only ELF64 shared object installed by exec. Only the coarse
//! monotonic clock is published here. HPET stays supervisor-only.
#![no_std]

#[allow(
    dead_code,
    reason = "Share syscall numbers and timer frequency with the kernel"
)]
#[path = "../../../shared/src/abi.rs"]
mod abi;
mod clock;
use clock::Clock;
use core::{
    arch::{asm, global_asm},
    ptr,
    sync::atomic::Ordering::Relaxed,
};

const SECOND: u64 = 1_000_000_000;

// Weak unprefixed names are part of the native x86-64 vDSO ABI.
global_asm!(
    ".hidden __vvar",
    ".weak clock_gettime, clock_getres, gettimeofday, time, getcpu",
    ".set clock_gettime, __vdso_clock_gettime",
    ".set clock_getres, __vdso_clock_getres",
    ".set gettimeofday, __vdso_gettimeofday",
    ".set time, __vdso_time",
    ".set getcpu, __vdso_getcpu",
);

fn clocks() -> &'static Clock {
    let page: *const Clock;
    // SAFETY: the kernel maps the clock frame at the linker's page-relative
    // offset for the lifetime of this image. All fields are aligned atomics.
    unsafe {
        asm!("lea {}, [rip + __vvar]", out(reg) page, options(nostack, nomem, preserves_flags));
        &*page
    }
}

fn syscall(nr: usize, a: usize, b: usize) -> i32 {
    let result: isize;
    // SAFETY: one native syscall with two word arguments and the standard
    // x86-64 clobbers. The kernel validates user addresses on this path.
    unsafe {
        asm!("syscall", inlateout("rax") nr => result, in("rdi") a, in("rsi") b,
             lateout("rcx") _, lateout("r11") _, options(nostack));
    }
    result as i32
}

fn store(out: *mut [u64; 2], ns: u64, divisor: u64) {
    // SAFETY: callers supply a writable timespec or timeval. As in the
    // Linux vDSO, invalid pointers on the fast path fault in user mode.
    unsafe {
        ptr::write_unaligned(out, [ns / SECOND, ns % SECOND / divisor]);
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn __vdso_clock_gettime(id: i32, out: *mut [u64; 2]) -> i32 {
    let ns = match id {
        0 | 5 => clocks().realtime.load(Relaxed),
        6 => clocks().coarse.load(Relaxed),
        _ => return syscall(abi::CLOCK_GETTIME, id as usize, out as usize),
    };
    store(out, ns, 1);
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn __vdso_clock_getres(id: i32, out: *mut [u64; 2]) -> i32 {
    let ns = match id {
        0 | 5 | 6 => SECOND / abi::HZ as u64,
        1 | 4 | 7 => clocks().resolution.load(Relaxed),
        _ => return syscall(abi::CLOCK_GETRES, id as usize, out as usize),
    };
    if !out.is_null() {
        store(out, ns, 1);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn __vdso_gettimeofday(out: *mut [u64; 2], zone: *mut u32) -> i32 {
    if !zone.is_null() {
        return syscall(abi::GETTIMEOFDAY, out as usize, zone as usize);
    }
    if !out.is_null() {
        store(out, clocks().realtime.load(Relaxed), 1000);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn __vdso_time(out: *mut u64) -> u64 {
    let secs = clocks().realtime.load(Relaxed) / SECOND;
    if !out.is_null() {
        // SAFETY: non-null tloc designates one writable native time_t.
        unsafe {
            out.write_unaligned(secs);
        }
    }
    secs
}

#[unsafe(no_mangle)]
pub extern "C" fn __vdso_getcpu(cpu: *mut u32, node: *mut u32, _cache: usize) -> i32 {
    for p in [cpu, node] {
        if !p.is_null() {
            // SAFETY: each optional output points to one writable C uint.
            unsafe {
                p.write_unaligned(0);
            }
        }
    }
    0
}
