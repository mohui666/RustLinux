#![no_std]
#![no_main]

mod arch;
mod disk;
mod elf;
mod io;
mod memory;
mod process;
mod syscall;
mod tty;

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    arch::log(format_args!("KERNEL PANIC {info}\n"));
    arch::poweroff()
}

#[unsafe(no_mangle)]
extern "C" fn kernel_main() -> ! {
    arch::serial_init();
    arch::serial_write(b"RustLinux | x86_64 | 64 MiB | 100 Hz\n");
    arch::init();
    if let Err(e) = process::boot() {
        arch::log(format_args!("boot error {e}\n"));
    }
    arch::poweroff()
}
