use core::arch::{asm, global_asm};
use core::fmt::{self, Write};
use core::ptr::addr_of_mut;

pub const SYSCALL_VECTOR: usize = 256;
global_asm!(
    include_str!("entry.S"),
    trap_top = const crate::handoff::TRAP_TOP,
    syscall_vector = const SYSCALL_VECTOR,
);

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
    fn syscall_entry();
    static vectors: [u64; 34];
}

static mut GDT: [u64; 9] = [0; 9];
static mut IDT: [u128; 256] = [0; 256];
static mut TSS: [u8; 233] = [0; 233];
static mut LDT: [u64; 32] = [0; 32];
/// The task's I/O permission map and LDT are installed before every iret.
pub fn activate(cpu: &crate::debug::Cpu) {
    // SAFETY: interrupts are masked on this single CPU, both destinations
    // are kernel-owned arrays of the stated lengths. Byte 232 stays 0xff.
    unsafe {
        core::ptr::copy_nonoverlapping(
            cpu.deny.as_ptr(),
            addr_of_mut!(TSS).cast::<u8>().add(104),
            128,
        );
        addr_of_mut!(LDT).write(cpu.ldt);
    }
    set_msr(0xc000_0100, cpu.fs_base as u64);
    set_msr(0xc000_0101, cpu.gs_base as u64);
}

fn set_msr(index: u32, value: u64) {
    // SAFETY: private to the CPU setup and task switch paths. The selected
    // long-mode MSRs are writable in ring 0 with interrupts disabled.
    unsafe {
        asm!("wrmsr", in("ecx") index, in("eax") value as u32,
            in("edx") (value >> 32) as u32, options(nostack));
    }
}

pub fn init() {
    // SAFETY: the QEMU x86_64 CPU supports FXSAVE and OSFXSR.
    unsafe {
        // Page-table bits 59..62 hold software metadata on this target.
        // Disable both user and supervisor protection keys before using them.
        const PROTECTION_KEYS: u64 = (1 << 22) | (1 << 24);
        asm!("mov rax,cr4", "and rax,{mask}", "or rax,0x600", "mov cr4,rax", "fninit",
            mask = in(reg) !PROTECTION_KEYS, out("rax") _);
    }
    let tss = addr_of_mut!(TSS) as u64;
    // SAFETY: single CPU, interrupts disabled. These tables stay resident and
    // supervisor-only. A reserved interrupt stack precedes the kernel BSS.
    unsafe {
        TSS[232] = 0xff;
        let ldt = addr_of_mut!(LDT) as u64;
        TSS[4..12].copy_from_slice(&crate::handoff::TRAP_TOP.to_le_bytes());
        TSS[102..104].copy_from_slice(&104u16.to_le_bytes());
        GDT = [
            0,
            0x00af9a000000ffff,
            0x00cf92000000ffff,
            0x00cff2000000ffff,
            0x00affa000000ffff,
            232 | ((tss & 0xffffff) << 16) | (0x89 << 40) | ((tss >> 24 & 255) << 56),
            tss >> 32,
            255 | ((ldt & 0xffffff) << 16) | (0x82 << 40) | ((ldt >> 24 & 255) << 56),
            ldt >> 32,
        ];
        load_gdt(&Descriptor {
            limit: 71,
            base: addr_of_mut!(GDT) as u64,
        });
        for (i, &addr) in vectors.iter().enumerate() {
            let (slot, flags) = if i == 33 {
                (255, 0x8eu128)
            } else if i == 3 {
                (3, 0xee)
            } else {
                (i, 0x8e)
            };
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
    // STAR selects kernel CS/SS 8/16 and user SS/CS 0x1b/0x23.
    // Clear TF, IF, DF, IOPL, NT and AC on entry, including when the
    // caller entered the kernel with the direction flag set.
    set_msr(0xc000_0081, (0x13 << 48) | (8 << 32));
    set_msr(0xc000_0082, syscall_entry as *const () as u64);
    set_msr(0xc000_0084, 0x47700);
    // SAFETY: enable EFER.SCE, preserving long mode, NX and firmware bits.
    unsafe {
        asm!("rdmsr", "or eax, 1", "wrmsr", in("ecx") 0xc000_0080u32,
            out("eax") _, out("edx") _, options(nostack));
    }
    crate::timer::init();
}

/// Reserve a supervisor-only uncached 2 MiB slot for a device BAR.
pub fn device_window(slot: usize, phys: usize) -> usize {
    assert!(slot < 512);
    let mask = (1 << 21) - 1;
    let va = 0x8000_0000 + (slot << 21) + (phys & mask);
    // SAFETY: the UEFI entry set aside a dedicated, zeroed page directory.
    // Each device has fixed, disjoint slots, managed by the boot CPU.
    unsafe {
        (crate::handoff::DEVICES as *mut usize)
            .add(slot)
            .write_volatile((phys & !mask) | 0x9b);
        asm!("invlpg [{}]",in(reg)va,options(nostack));
    }
    va
}
pub fn run(ctx: &mut Frame, root: usize) {
    // SAFETY: root belongs to this live task and maps the kernel identically.
    // The trap stub disables IRQs, restores kernel RSP and fills this frame.
    unsafe {
        asm!("mov cr3, {}", in(reg) root, options(nostack));
        enter(ctx);
        asm!("mov cr3, {}", in(reg) crate::handoff::PML4, options(nostack));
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
    crate::timer::ack();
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
pub fn out32(port: u16, word: u32) {
    // SAFETY: used for PCI configuration cycles by the kernel.
    unsafe {
        asm!("out dx,eax",in("dx")port,in("eax")word,options(nostack));
    }
}
pub fn in32(port: u16) -> u32 {
    let value: u32;
    // SAFETY: only the kernel performs PCI configuration reads.
    unsafe {
        asm!("in eax,dx",in("dx")port,out("eax")value,options(nostack));
    }
    value
}
pub fn serial_write(mut buf: &[u8]) {
    while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
        crate::hvc::write(0, &buf[..pos]);
        crate::hvc::write(0, b"\r\n");
        buf = &buf[pos + 1..];
    }
    crate::hvc::write(0, buf);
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

#[repr(align(16))]
#[derive(Clone, Copy)]
pub struct Fpu(pub(crate) [u8; 512]);
impl Default for Fpu {
    fn default() -> Self {
        let mut state = Self([0; 512]);
        state.0[..2].copy_from_slice(&0x37fu16.to_le_bytes());
        state.0[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
        state
    }
}
impl Fpu {
    pub fn run(&mut self, frame: &mut Frame, root: usize) {
        // SAFETY: 16-byte aligned private FXSAVE area. Native kernel code
        // uses the soft-float ABI and does not touch user floating registers.
        unsafe {
            asm!("fxrstor64 [{}]",in(reg) self.0.as_ptr(),options(nostack));
        }
        run(frame, root);
        // SAFETY: the same task still owns this 512-byte, aligned buffer.
        unsafe {
            asm!("fxsave64 [{}]",in(reg) self.0.as_mut_ptr(),options(nostack));
        }
    }
}
