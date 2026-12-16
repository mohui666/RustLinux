#![no_std]
#![no_main]

use user::*;

#[unsafe(no_mangle)]
extern "C" fn _start() -> ! {
    print!("Hello from ring 3\n");
    exit(0)
}
