//! Early Linux create / relocate / init / delete protocol. The kernel
//! executes at CPL 0 in long mode, so the module ABI is native x86-64.
use crate::process::Kernel;
use core::{
    fmt::Write,
    sync::atomic::{AtomicU32, Ordering},
};
use shared::abi::*;

const SLOTS: usize = 4;
const CAPACITY: usize = PAGE * 4;
#[repr(C, align(4096))]
struct Area([[u8; CAPACITY]; SLOTS]);
static mut ARENA: Area = Area([[0; CAPACITY]; SLOTS]);
static EVENT: AtomicU32 = AtomicU32::new(0);

extern "C" fn frequency() -> u32 {
    HZ as u32
}
extern "C" fn event(value: u32) {
    EVENT.store(value, Ordering::Relaxed);
}
fn exports() -> [(&'static str, usize); 2] {
    [
        ("rustlinux_hz", frequency as *const () as usize),
        ("rustlinux_module_event", event as *const () as usize),
    ]
}
#[derive(Clone, Copy)]
struct Module {
    name: [u8; 64],
    size: usize,
    cleanup: usize,
}
impl Module {
    const EMPTY: Self = Self {
        name: [0; 64],
        size: 0,
        cleanup: 0,
    };
    fn label(&self) -> &str {
        core::str::from_utf8(&self.name)
            .unwrap_or("?")
            .trim_end_matches('\0')
    }
}
pub struct Modules([Module; SLOTS]);
impl Modules {
    pub const fn new() -> Self {
        Self([Module::EMPTY; SLOTS])
    }
    pub fn list(&self, out: &mut impl Write) -> core::fmt::Result {
        for m in self.0.iter().filter(|m| m.size != 0) {
            writeln!(
                out,
                "{} {} {}",
                m.label(),
                m.size,
                if m.cleanup == 0 {
                    "reserved"
                } else {
                    "running"
                }
            )?;
        }
        Ok(())
    }
}
fn storage(slot: usize) -> *mut u8 {
    core::ptr::addr_of_mut!(ARENA)
        .cast::<u8>()
        .wrapping_add(slot * CAPACITY)
}
impl Kernel<'_> {
    pub fn module(&mut self, op: usize, a: usize, b: usize, c: usize, d: usize) -> Result<usize> {
        let t = &mut self.tasks[self.current];
        if op == GET_KERNEL_SYMS {
            let symbols = exports();
            if a != 0 {
                t.space.check_write(&mut self.mem, a, 64 * symbols.len())?;
                for (i, (label, p)) in symbols.iter().enumerate() {
                    let mut data = [0; 64];
                    data[..4].copy_from_slice(&(*p as u32).to_le_bytes());
                    data[4..4 + label.len()].copy_from_slice(label.as_bytes());
                    t.space.write(&mut self.mem, a + i * 64, &data)?;
                }
            }
            return Ok(symbols.len());
        }
        t.id.require(crate::system::caps::SYS_MODULE)?;
        if op == DELETE_MODULE && a == 0 {
            return Ok(0);
        }
        let mut name = [0u8; 64];
        let label = t.space.cstr(a, &mut name)?;
        if label.is_empty() || label.contains('/') {
            return Err(EINVAL);
        }
        let slots = &mut self.modules.0;
        let found = slots.iter().position(|m| m.size != 0 && m.label() == label);
        if op == CREATE_MODULE {
            if found.is_some() {
                return Err(EEXIST);
            }
            if b == 0 || b > CAPACITY {
                return Err(EINVAL);
            }
            let i = slots.iter().position(|m| m.size == 0).ok_or(ENOSPC)?;
            slots[i] = Module {
                name,
                size: b.next_multiple_of(PAGE),
                cleanup: 0,
            };
            return Ok(storage(i) as usize);
        }
        let index = found.ok_or(ENOENT)?;
        let m = &mut slots[index];
        let base = storage(index);
        if op == DELETE_MODULE {
            if m.cleanup != 0 {
                // SAFETY: the slot is aligned, exclusively owned and retained
                // until after the registered cleanup function has returned.
                if unsafe { base.cast::<u32>().read_volatile() } != 0 {
                    return Err(EBUSY);
                }
                // SAFETY: successful native module initialization installed
                // this in-slot C ABI cleanup routine under guest root authority.
                unsafe {
                    core::arch::asm!("call {}", in(reg) m.cleanup, clobber_abi("C"));
                }
                let _ = writeln!(
                    self.machine,
                    "<6>module {label} unloaded event={}",
                    EVENT.load(Ordering::Relaxed)
                );
            }
            // SAFETY: this slot is no longer running or referenced.
            unsafe {
                base.write_bytes(0, CAPACITY);
            }
            *m = Module::EMPTY;
            return Ok(0);
        }
        if m.cleanup != 0 {
            return Err(EBUSY);
        }
        if c == 0 || c > m.size - 4 {
            return Err(EINVAL);
        }
        let mut routines = [0; 16];
        t.space.read(d, &mut routines)?;
        let [init, cleanup] =
            core::array::from_fn(|i| usize::from_le_bytes(routines.as_chunks::<8>().0[i]));
        let start = base as usize + 4;
        if !(start..start + c).contains(&init) || !(start..start + c).contains(&cleanup) {
            return Err(EINVAL);
        }
        // SAFETY: the bounded slot is reserved but inactive on this single
        // CPU. Its first four bytes hold the live reference count.
        let code = unsafe { core::slice::from_raw_parts_mut(base, m.size) };
        code.fill(0);
        t.space.read(b, &mut code[4..4 + c])?;
        EVENT.store(0, Ordering::Relaxed);
        let result: i32;
        // SAFETY: guest root has supplied trusted native code in the reserved
        // slot. Both entries are in range. The C ABI returns an i32 in EAX.
        unsafe {
            core::arch::asm!("call {}", in(reg) init, lateout("eax") result, clobber_abi("C"));
        }
        if result != 0 {
            return Err(EBUSY);
        }
        m.cleanup = cleanup;
        let _ = writeln!(
            self.machine,
            "<6>module {label} initialized event={}",
            EVENT.load(Ordering::Relaxed)
        );
        Ok(0)
    }
}
