#![no_std]
#![no_main]

mod arch;
mod console;
mod disk;
mod elf;
mod floppy;
mod io;
mod memory;
mod process;
mod signal;
mod swap;
mod syscall;
mod system;
mod tty;
mod vfs;

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    arch::log(format_args!("KERNEL PANIC {info}\n"));
    arch::poweroff()
}

#[unsafe(no_mangle)]
extern "C" fn kernel_main() -> ! {
    arch::serial_init();
    arch::init();
    if let Err(e) = process::boot() {
        arch::log(format_args!("boot error {e}\n"));
    }
    arch::poweroff()
}
