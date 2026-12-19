#![no_std]

#[cfg(not(target_pointer_width = "64"))]
compile_error!("RustLinux supports 64-bit targets only.");

pub mod abi;
pub mod fs;
pub mod gui;
pub mod sched;
pub mod shell;
pub mod socket;
