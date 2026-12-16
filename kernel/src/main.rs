#![no_std]
#![no_main]

mod arch;
mod disk;
mod elf;
mod memory;

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    arch::log(format_args!("KERNEL PANIC {info}\n"));
    arch::poweroff()
}

#[unsafe(no_mangle)]
extern "C" fn kernel_main() -> ! {
    arch::serial_init();
    arch::serial_write(b"RustLinux | x86_64 | Linux 0.11 project\n");
    arch::init();
    if let Err(e) = first() {
        arch::log(format_args!("init error {e}\n"));
    }
    arch::poweroff()
}
fn first() -> shared::abi::Result<()> {
    let fs = disk::load()?;
    let mut mem = memory::Memory::new();
    let (space, mut frame) =
        elf::image(&fs, fs.lookup(1, "/bin/sh")?, &mut mem, &elf::Args::shell())?;
    loop {
        arch::run(&mut frame, space.root());
        match frame.vector {
            32 => arch::out8(0x20, 0x20),
            128 if frame.rax == 4 => {
                let mut bytes = [0u8; 128];
                let data = &mut bytes[..frame.rdx];
                space.read(frame.rsi, data)?;
                arch::log(format_args!("cs={:#x} ", frame.cs));
                arch::serial_write(data);
                frame.rax = data.len();
            }
            _ => {
                arch::log(format_args!(
                    "trap {} ip={:#x} call={}\n",
                    frame.vector, frame.rip, frame.rax
                ));
                break;
            }
        }
    }
    Ok(())
}
