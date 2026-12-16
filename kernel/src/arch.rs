use core::arch::{asm, global_asm};
use core::fmt::{self, Write};
use core::ptr::addr_of_mut;

global_asm!(include_str!("entry.S"));

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Frame {
    pub r15: usize,
    pub r14: usize,
    pub r13: usize,
    pub r12: usize,
    pub r11: usize,
    pub r10: usize,
    pub r9: usize,
    pub r8: usize,
    pub rbp: usize,
    pub rdi: usize,
    pub rsi: usize,
    pub rdx: usize,
    pub rcx: usize,
    pub rbx: usize,
    pub rax: usize,
    pub vector: usize,
    pub error: usize,
    pub rip: usize,
    pub cs: usize,
    pub flags: usize,
    pub rsp: usize,
    pub ss: usize,
}
const _: () = assert!(size_of::<Frame>() == 22 * 8);

#[repr(C, packed)]
struct Descriptor {
    limit: u16,
    base: u64,
}

unsafe extern "C" {
    fn load_gdt(ptr: *const Descriptor);
    fn enter(frame: *mut Frame);
    static vectors: [u64; 34];
}

static mut GDT: [u64; 7] = [0; 7];
static mut IDT: [u128; 256] = [0; 256];
static mut TSS: [u8; 104] = [0; 104];

pub fn init() {
    let tss = addr_of_mut!(TSS) as u64;
    // SAFETY: single CPU, interrupts disabled. These tables stay resident and
    // supervisor-only. The hardware trap stack ends below the VGA/BIOS region.
    unsafe {
        TSS[4..12].copy_from_slice(&0x90000u64.to_le_bytes());
        TSS[102..104].copy_from_slice(&104u16.to_le_bytes());
        GDT = [
            0,
            0x00af9a000000ffff,
            0x00cf92000000ffff,
            0x00cff2000000ffff,
            0x00affa000000ffff,
            103 | ((tss & 0xffffff) << 16) | (0x89 << 40) | ((tss >> 24 & 255) << 56),
            tss >> 32,
        ];
        load_gdt(&Descriptor {
            limit: 55,
            base: addr_of_mut!(GDT) as u64,
        });
        for (i, &addr) in vectors.iter().enumerate() {
            let (slot, flags) = if i == 33 { (128, 0xeeu128) } else { (i, 0x8e) };
            IDT[slot] = u128::from(addr & 0xffff)
                | (8 << 16)
                | (flags << 40)
                | (u128::from(addr >> 16) << 48);
        }
        let idtr = Descriptor {
            limit: 4095,
            base: addr_of_mut!(IDT) as u64,
        };
        asm!("lidt [{}]", in(reg) &idtr, options(readonly, nostack));
    }
    // Remap both 8259 PICs and expose only PIT channel zero.
    for (port, byte) in [
        (0x20, 0x11),
        (0xa0, 0x11),
        (0x21, 32),
        (0xa1, 40),
        (0x21, 4),
        (0xa1, 2),
        (0x21, 1),
        (0xa1, 1),
        (0x21, 0xfe),
        (0xa1, 0xff),
    ] {
        out8(port, byte);
    }
    let div = 1_193_182 / shared::abi::HZ;
    out8(0x43, 0x36);
    out8(0x40, div as u8);
    out8(0x40, (div >> 8) as u8);
}

pub fn run(ctx: &mut Frame, root: usize) {
    // SAFETY: root belongs to this live task and maps the kernel identically.
    // The trap stub disables IRQs, restores kernel RSP and fills this frame.
    unsafe {
        asm!("mov cr3, {}", in(reg) root, options(nostack));
        enter(ctx);
        asm!("mov cr3, {}", in(reg) 0x1000usize, options(nostack));
    }
}
pub fn fault_address() -> usize {
    let address: usize;
    // SAFETY: ring 0, before the next user dispatch.
    unsafe {
        asm!("mov {}, cr2", out(reg) address, options(nostack, nomem));
    }
    address
}
pub fn idle() {
    // SAFETY: only the timer can interrupt the single idle CPU.
    unsafe {
        asm!("sti; hlt; cli", options(nostack));
    }
}
pub fn out8(port: u16, byte: u8) {
    // SAFETY: used by kernel device drivers on the emulated PC.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") byte, options(nostack));
    }
}
pub fn in8(port: u16) -> u8 {
    let byte: u8;
    // SAFETY: used by kernel device drivers on the emulated PC.
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") byte, options(nostack));
    }
    byte
}
pub fn out16(port: u16, word: u16) {
    // SAFETY: PIO data or QEMU power control port, used only in ring 0.
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") word, options(nostack));
    }
}
pub fn in16(port: u16) -> u16 {
    let word: u16;
    // SAFETY: invoked by the ATA driver during a PIO read.
    unsafe {
        asm!("in ax, dx", in("dx") port, out("ax") word, options(nostack));
    }
    word
}
pub fn serial_init() {
    for (reg, value) in [(1, 0), (3, 0x80), (0, 1), (1, 0), (3, 3), (2, 7), (4, 3)] {
        out8(0x3f8 + reg, value);
    }
}
pub fn receive() -> Option<u8> {
    (in8(0x3fd) & 1 != 0).then(|| in8(0x3f8))
}
fn send(byte: u8) {
    while in8(0x3fd) & 0x20 == 0 {
        core::hint::spin_loop();
    }
    out8(0x3f8, byte);
}
pub fn serial_write(buf: &[u8]) {
    for &b in buf {
        if b == b'\n' {
            send(b'\r');
        }
        send(b);
    }
}
pub struct Console;
impl Write for Console {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        serial_write(text.as_bytes());
        Ok(())
    }
}
pub fn log(args: fmt::Arguments<'_>) {
    if Console.write_fmt(args).is_err() {
        serial_write(b"format error\n");
    }
}
pub fn poweroff() -> ! {
    out16(0x604, 0x2000);
    loop {
        // SAFETY: terminal state, interrupts disabled by entry.
        unsafe {
            asm!("cli; hlt", options(nomem, nostack));
        }
    }
}
#[unsafe(no_mangle)]
extern "C" fn fatal_trap(vector: usize, code: usize, ip: usize) -> ! {
    log(format_args!(
        "KERNEL TRAP {vector} err={code:#x} rip={ip:#x} cr2={:#x}\n",
        fault_address()
    ));
    poweroff()
}
