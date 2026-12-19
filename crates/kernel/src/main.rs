#![no_std]
#![no_main]

mod arch;
mod console;
mod debug;
mod disk;
mod display;
mod elf;
mod entropy;
#[path = "../boot/handoff.rs"]
mod handoff;

mod futex;
mod hvc;
mod info;
mod input;
mod io;
mod ipc;
mod memory;
mod modules;
mod net;
mod nic;
mod process;
mod procfs;
mod signal;
mod swap;
mod syscall;
mod system;
mod time;
mod timer;
mod tty;
mod vfs;
mod virtio;

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    arch::log(format_args!("KERNEL PANIC {info}\n"));
    arch::poweroff()
}

#[unsafe(no_mangle)]
extern "C" fn kernel_main() -> ! {
    if hvc::init().is_err() {
        arch::poweroff();
    }
    arch::init();
    display::init();
    if let Err(e) = process::boot() {
        arch::log(format_args!("boot error {e}\n"));
    }
    arch::poweroff()
}
