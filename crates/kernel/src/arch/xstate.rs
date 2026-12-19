//! Per-thread standard-format XSAVE. XCR0 never enables state components
//! without space in a task, signal frame and NT_X86_XSTATE register set.
use core::{
    arch::{
        asm,
        x86_64::{__cpuid, __cpuid_count},
    },
    sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed},
};
use shared::abi::{EINVAL, Result};

const X87_SSE: u64 = 3;
const AVX: u64 = 4;
const PKRU: u64 = 1 << 9;
const INIT_PKRU: u32 = 0x5555_5554;
const MAX: usize = 4096;
pub const HEADER: usize = 512;
const YMM: usize = 576;
const END_YMM: usize = YMM + 256;

static PKRU_OFFSET: AtomicUsize = AtomicUsize::new(0);
static SIZE: AtomicUsize = AtomicUsize::new(0);
static MXCSR_MASK: AtomicU32 = AtomicU32::new(0);

pub fn pku_enabled() -> bool {
    PKRU_OFFSET.load(Relaxed) != 0
}
pub fn features() -> u64 {
    X87_SSE | AVX | if pku_enabled() { PKRU } else { 0 }
}
pub fn size() -> usize {
    SIZE.load(Relaxed)
}

pub(super) fn init() {
    const FSGSBASE: u64 = 1 << 16;
    const OSXSAVE: u64 = 1 << 18;
    const PKE: u64 = 1 << 22;
    const PKS: u64 = 1 << 24;
    let cpu = __cpuid(1).ecx;
    assert!(
        cpu & (1 << 26) != 0 && cpu & (1 << 28) != 0,
        "XSAVE and AVX required"
    );
    let supported = u64::from(__cpuid_count(0xd, 0).eax);
    assert_eq!(supported & 7, 7);
    let ymm = __cpuid_count(0xd, 2);
    assert_eq!((ymm.ebx, ymm.eax), (YMM as u32, 256));
    if supported & PKRU != 0 && __cpuid_count(7, 0).ecx & 8 != 0 {
        let reg = __cpuid_count(0xd, 9);
        let offset = reg.ebx as usize;
        assert!(reg.eax == 8 && (END_YMM..=MAX - 8).contains(&offset));
        PKRU_OFFSET.store(offset, Relaxed);
    }
    let enabled = features() as u32;
    assert!(__cpuid_count(7, 0).ebx & 1 != 0, "FSGSBASE required");
    let flags = 0x600 | FSGSBASE | OSXSAVE | if pku_enabled() { PKE } else { 0 };
    // SAFETY: called on the sole CPU before creating tasks. All selected
    // components are available to userspace and satisfy XCR0 dependencies.
    unsafe {
        asm!("mov rax, cr4", "and rax, {mask}", "or rax, {flags}", "mov cr4, rax",
             mask = in(reg) !(PKE | PKS), flags = in(reg) flags, out("rax") _, options(nostack));
        asm!("xsetbv", "fninit", in("ecx") 0, in("eax") enabled, in("edx") 0, options(nostack));
    }
    let bytes = __cpuid_count(0xd, 0).ebx as usize;
    assert!((END_YMM..=MAX).contains(&bytes) && bytes >= PKRU_OFFSET.load(Relaxed) + 8);
    SIZE.store(bytes, Relaxed);
    let mut probe = Fpu([0; MAX]);
    probe.save();
    let mask = probe.word(28) & 0xffff;
    MXCSR_MASK.store(if mask == 0 { 0xffbf } else { mask }, Relaxed);
}

#[repr(C, align(64))]
#[derive(Clone, Copy)]
pub struct Fpu(pub(crate) [u8; MAX]);

impl Default for Fpu {
    fn default() -> Self {
        let mut state = Self([0; MAX]);
        state.0[..2].copy_from_slice(&0x37fu16.to_le_bytes());
        state.0[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
        state.0[28..32].copy_from_slice(&MXCSR_MASK.load(Relaxed).to_le_bytes());
        state.bits(X87_SSE);
        state.set_pkru(INIT_PKRU);
        state
    }
}

impl Fpu {
    pub fn word(&self, offset: usize) -> u32 {
        u32::from_le_bytes(core::array::from_fn(|i| self.0[offset + i]))
    }
    pub fn used(&self) -> u64 {
        u64::from_le_bytes(self.0[HEADER..].as_chunks::<8>().0[0])
    }
    pub fn bits(&mut self, value: u64) {
        self.0[HEADER..HEADER + 8].copy_from_slice(&value.to_le_bytes());
    }
    pub fn pkru(&self) -> u32 {
        if self.used() & PKRU == 0 {
            0
        } else {
            self.word(PKRU_OFFSET.load(Relaxed))
        }
    }
    pub fn set_pkru(&mut self, value: u32) {
        let offset = PKRU_OFFSET.load(Relaxed);
        if offset != 0 {
            self.bits(self.used() | PKRU);
            self.0[offset..offset + 8].copy_from_slice(&u64::from(value).to_le_bytes());
        }
    }
    // Only a validated, standard-format image can reach XRSTOR. The mask
    // comes from the local CPU, never the user-controlled register set.
    pub fn validate(&mut self) -> Result<()> {
        let used = self.used();
        let allowed = MXCSR_MASK.load(Relaxed);
        if used & !features() != 0
            || self.0[HEADER + 8..YMM].iter().any(|b| *b != 0)
            || self.word(24) & !allowed != 0
        {
            return Err(EINVAL);
        }
        self.0[28..32].copy_from_slice(&allowed.to_le_bytes());
        self.0[416..HEADER].fill(0);
        let offset = PKRU_OFFSET.load(Relaxed);
        if offset != 0 {
            self.0[END_YMM..offset].fill(0);
            self.0[offset + 4..].fill(0);
        }
        Ok(())
    }
    pub fn regset(&self) -> Self {
        let mut image = *self;
        image.0[464..472].copy_from_slice(&features().to_le_bytes());
        image
    }
    fn save(&mut self) {
        // SAFETY: 64-byte aligned private buffer of at least CPUID.0xd:0.EBX
        // bytes. Kernel code is soft-float and never borrows user registers.
        unsafe {
            asm!("xsave64 [{}]", in(reg) self.0.as_mut_ptr(),
                 in("eax") features() as u32, in("edx") 0, options(nostack));
            if pku_enabled() {
                asm!("wrpkru", in("eax") 0, in("ecx") 0, in("edx") 0, options(nostack));
            }
        }
    }
    pub fn run(&mut self, frame: &mut super::Frame, root: usize) -> super::Bases {
        // SAFETY: the task owns this aligned buffer. User-provided changes
        // are validated before commit. The selected mask is exactly XCR0.
        unsafe {
            asm!("xrstor64 [{}]", in(reg) self.0.as_ptr(),
                 in("eax") features() as u32, in("edx") 0, options(nostack));
        }
        let bases = super::run(frame, root);
        self.save();
        bases
    }
}
