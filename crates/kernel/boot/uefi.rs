//! Native x86-64 UEFI entry. The payload is embedded in BOOTX64.EFI.
#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]
mod handoff;
use core::{arch::asm, ptr};
use handoff::*;

const KERNEL: &[u8] = include_bytes!(env!("RUSTLINUX_KERNEL_BIN"));
const GLYPHS: &[u8; CJK_LEN] = include_bytes!(env!("RUSTLINUX_GLYPHS"));
const MAP_SIZE: usize = 128 * 1024;
#[repr(align(8))]
struct Map([u8; MAP_SIZE]);
static mut MAP: Map = Map([0; MAP_SIZE]);
const _: () = assert!(ENTRY + KERNEL.len() <= TRAP_TOP - 65536);
const INVALID_PARAMETER: usize = (1usize << 63) | 2;
const GOP: [u32; 4] = [0x9042a9de, 0x4a3823dc, 0xde7afb96, 0x6a5180d0];

#[repr(C)]
struct System {
    prefix: [usize; 11],
    runtime: *const Runtime,
    boot: *const Services,
}
#[repr(C)]
struct Runtime {
    header: [usize; 3],
    time: unsafe extern "efiapi" fn(*mut Time, usize) -> usize,
}
#[repr(C)]
#[derive(Default)]
struct Time {
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    pad: u8,
    nano: u32,
    timezone: i16,
    daylight: u8,
    reserved: u8,
}
#[repr(C)]
struct Services {
    header: [usize; 5],
    allocate: unsafe extern "efiapi" fn(u32, u32, usize, *mut usize) -> usize,
    free: usize,
    map: unsafe extern "efiapi" fn(*mut usize, *mut u8, *mut usize, *mut usize, *mut u32) -> usize,
    unused: [usize; 21],
    exit: unsafe extern "efiapi" fn(usize, usize) -> usize,
    more: [usize; 10],
    locate: unsafe extern "efiapi" fn(*const u32, usize, *mut *const Graphics) -> usize,
}
const _: () = assert!(
    core::mem::offset_of!(Services, exit) == 232 && core::mem::offset_of!(Services, locate) == 320
);
#[repr(C)]
struct Graphics {
    methods: [usize; 3],
    mode: *const Mode,
}
#[repr(C)]
struct Mode {
    max: u32,
    current: u32,
    info: *const Info,
    size: usize,
    frame: usize,
    len: usize,
}
#[repr(C)]
struct Info {
    version: u32,
    width: u32,
    height: u32,
    format: u32,
    bits: [u32; 4],
    stride: u32,
}

fn display(boot: &Services) -> Screen {
    let mut graphics = ptr::null();
    // SAFETY: LocateProtocol returns the firmware-owned GOP until ExitBootServices.
    unsafe {
        if (boot.locate)(GOP.as_ptr(), 0, &mut graphics) != 0
            || graphics.is_null()
            || (*graphics).mode.is_null()
        {
            return Screen::default();
        }
        let mode = &*(*graphics).mode;
        if mode.info.is_null() || mode.size < core::mem::size_of::<Info>() {
            return Screen::default();
        }
        let info = &*mode.info;
        Screen {
            base: mode.frame,
            len: mode.len,
            width: info.width,
            height: info.height,
            stride: info.stride,
            format: info.format,
        }
    }
}
#[unsafe(no_mangle)]
unsafe extern "efiapi" fn efi_main(handle: usize, table: *const System) -> usize {
    // SAFETY: the UEFI x64 entry contract supplies a valid system table.
    let system = unsafe { &*table };
    // SAFETY: both services are valid until the final successful exit.
    let boot = unsafe { &*system.boot };
    let mut base = BASE;
    // SAFETY: AllocateAddress, EfiLoaderCode, a page-aligned fixed region.
    let status = unsafe { (boot.allocate)(2, 1, (ARENA_END - BASE) / 4096, &mut base) };
    if status != 0 {
        return status;
    }
    let mut time = Time::default();
    // SAFETY: the capabilities argument is optional, and Time has the EFI layout.
    let status = unsafe { ((*system.runtime).time)(&mut time, 0) };
    if status != 0 {
        return status;
    }
    let data = Boot {
        screen: display(boot),
        year: time.year,
        month: time.month,
        day: time.day,
        hour: time.hour,
        minute: time.minute,
        second: time.second,
    };
    // SAFETY: all addresses are disjoint inside the allocation above.
    unsafe {
        (HANDOFF as *mut Boot).write(data);
        ptr::copy_nonoverlapping(GLYPHS.as_ptr(), CJK as *mut u8, CJK_LEN);
        ptr::copy_nonoverlapping(KERNEL.as_ptr(), ENTRY as *mut u8, KERNEL.len());
        ptr::write_bytes(PML4 as *mut u8, 0, 4 * 4096);
        (PML4 as *mut usize).write(PDPT | 3);
        (PDPT as *mut usize).write(LOW | 3);
        (PDPT as *mut usize).add(2).write(DEVICES | 3);
        for i in 0..512 {
            (LOW as *mut usize).add(i).write((i << 21) | 0x83);
        }
    }
    loop {
        let (mut bytes, mut key, mut stride, mut version) = (MAP_SIZE, 0, 0, 0);
        // SAFETY: static aligned scratch storage, exclusively used in this entry.
        let status = unsafe {
            (boot.map)(
                &mut bytes,
                ptr::addr_of_mut!(MAP.0).cast(),
                &mut key,
                &mut stride,
                &mut version,
            )
        };
        if status != 0 {
            return status;
        }
        // SAFETY: the key is current. Only retry GetMemoryMap when it expired.
        let status = unsafe { (boot.exit)(handle, key) };
        if status == 0 {
            break;
        }
        if status != INVALID_PARAMETER {
            return status;
        }
    }
    // SAFETY: boot services have exited. Both the loader, running in
    // long mode below 1 GiB, and the entry point stay identity mapped.
    unsafe {
        asm!(
            "cli","cld","mov ecx,0xc0000080","rdmsr","or eax,0x800","wrmsr",
            "mov rax,cr0","or rax,0x10000","mov cr0,rax",
            "mov cr3,rsi","mov rsp,rdi","jmp r8",
            in("rsi")PML4,in("rdi")STACK_TOP,in("r8")ENTRY,options(noreturn)
        )
    }
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop()
    }
}
