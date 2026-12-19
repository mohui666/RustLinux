//! Periodic xAPIC timer. Calibrate against the Q35 HPET at boot.
use crate::arch::device_window;
use core::sync::atomic::{AtomicU64, Ordering};
use shared::abi::HZ;
static TICKS_PER_SECOND: AtomicU64 = AtomicU64::new(0);

static EPOCH: AtomicU64 = AtomicU64::new(0);
pub fn resolution_ns() -> u64 {
    1_000_000_000u64.div_ceil(TICKS_PER_SECOND.load(Ordering::Relaxed))
}
pub fn monotonic_ns() -> u64 {
    let delta = counter().wrapping_sub(EPOCH.load(Ordering::Relaxed));
    let hz = TICKS_PER_SECOND.load(Ordering::Relaxed);
    (delta / hz)
        .saturating_mul(1_000_000_000)
        .saturating_add(((delta % hz) as u128 * 1_000_000_000 / hz as u128) as u64)
}
const LAPIC: usize = 0xbf00_0000;
const HPET: usize = 0xbef0_0000;
const LVT_TIMER: usize = 0x320;
const INITIAL: usize = 0x380;
const CURRENT: usize = 0x390;
const MASK: u32 = 1 << 16;
const PERIODIC: u32 = 1 << 17;
const VECTOR: u32 = 32;
fn read(reg: usize) -> u32 {
    // SAFETY: every caller uses an aligned xAPIC register in its MMIO page.
    unsafe { ((LAPIC + reg) as *const u32).read_volatile() }
}
fn write(reg: usize, value: u32) {
    // SAFETY: the single CPU owns the Q35 xAPIC mapping.
    unsafe { ((LAPIC + reg) as *mut u32).write_volatile(value) }
}
pub fn counter() -> u64 {
    // SAFETY: Q35 supplies a 64-bit HPET main counter at offset 0xf0.
    unsafe { ((HPET + 0xf0) as *const u64).read_volatile() }
}
pub fn init() {
    assert_eq!(device_window(504, 0xfee0_0000), LAPIC);
    assert_eq!(device_window(503, 0xfed0_0000), HPET);
    write(0xf0, 0x1ff);
    write(0x80, 0);
    // Only the local timer is unmasked. Do not route external interrupts.
    for reg in [0x350, 0x360, 0x370] {
        write(reg, MASK);
    }
    // SAFETY: HPET capabilities and general configuration are mapped
    // supervisor-only. No other driver or firmware owns them after exit.
    let period = unsafe {
        let period = ((HPET + 4) as *const u32).read_volatile();
        ((HPET + 0x10) as *mut u64).write_volatile(1);
        period
    };
    assert!((1..=100_000_000).contains(&period));
    let frequency = 1_000_000_000_000_000u64 / u64::from(period);
    TICKS_PER_SECOND.store(frequency, Ordering::Relaxed);
    EPOCH.store(counter(), Ordering::Relaxed);
    let ticks = frequency / HZ as u64;
    write(0x3e0, 3); // divide by 16
    write(LVT_TIMER, MASK | VECTOR);
    write(INITIAL, u32::MAX);
    let start = counter();
    let before = read(CURRENT);
    while counter().wrapping_sub(start) < ticks {
        core::hint::spin_loop();
    }
    let elapsed = u64::from(before.wrapping_sub(read(CURRENT)));
    let reference = counter().wrapping_sub(start);
    let reload = elapsed * ticks / reference;
    assert!((1..=u32::MAX as u64).contains(&reload));
    write(LVT_TIMER, PERIODIC | VECTOR);
    write(INITIAL, reload as u32);
}
pub fn elapsed_seconds(start: u64, seconds: u32) -> bool {
    counter().wrapping_sub(start) >= u64::from(seconds) * TICKS_PER_SECOND.load(Ordering::Relaxed)
}
pub fn pending() -> bool {
    read(0x210) & 1 != 0
}
pub fn ack() {
    write(0xb0, 0);
}
