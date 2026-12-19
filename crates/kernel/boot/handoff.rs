//! The loader reserves the entire arena before leaving UEFI.
pub const BASE: usize = 32 << 20;
pub const LIMIT: usize = STACK_TOP + (128 << 20);
pub const ROOT_END: usize = LIMIT + (128 << 20);
pub const ARENA_END: usize = ROOT_END + (32 << 20);
pub const PML4: usize = BASE;
pub const PDPT: usize = BASE + 0x1000;
pub const LOW: usize = BASE + 0x2000;
pub const DEVICES: usize = BASE + 0x3000;
pub const HANDOFF: usize = BASE + 0x4000;
pub const ENTRY: usize = BASE + 0x10000;
pub const TRAP_TOP: usize = BASE + 0x100000;
pub const CJK: usize = TRAP_TOP;
pub const CJK_LEN: usize = 0x7100 * 32;
const _: () = assert!(CJK + CJK_LEN <= BASE + 0x200000);
pub const STACK_TOP: usize = BASE + (16 << 20);
const _: () =
    assert!(ENTRY < TRAP_TOP && STACK_TOP < LIMIT && LOW == PDPT + 4096 && DEVICES == LOW + 4096);

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Screen {
    pub base: usize,
    pub len: usize,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: u32,
}
#[repr(C)]
#[derive(Default)]
pub struct Boot {
    pub screen: Screen,
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}
