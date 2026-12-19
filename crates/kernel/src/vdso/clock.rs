//! The entire value of each clock fits in one aligned x86-64 load.
use core::sync::atomic::AtomicU64;

#[repr(C)]
pub struct Clock {
    pub realtime: AtomicU64,
    pub coarse: AtomicU64,
    pub resolution: AtomicU64,
}
