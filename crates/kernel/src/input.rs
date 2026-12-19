//! VirtIO input devices use the same queue layout and Linux event codes.
use crate::virtio::{QUEUE, Queue, Ring, Transport};
use shared::abi::{ENODEV, Result};

static mut INPUT: [Ring; 2] = [const { Ring::EMPTY }; 2];
static mut STATUS: [Ring; 2] = [const { Ring::EMPTY }; 2];
static mut EVENTS: [[u64; QUEUE]; 2] = [[0; QUEUE]; 2];

pub struct Input {
    rx: Queue,
    base: usize,
}
impl Input {
    fn open(idx: usize, slot: u8) -> Result<Self> {
        let mut dev = Transport::open(slot, 18, 0)?;
        // SAFETY: each driver owns both pages for its distinct PCI function.
        let (input, status) = unsafe {
            (
                core::ptr::addr_of_mut!(INPUT[idx]),
                core::ptr::addr_of_mut!(STATUS[idx]),
            )
        };
        let mut rx = dev.queue(0, input)?;
        dev.queue(1, status)?;
        let base = core::ptr::addr_of_mut!(EVENTS) as usize + 8 * idx * QUEUE;
        for id in 0..QUEUE {
            rx.descriptor(id, base + 8 * id, 8, true, None);
            rx.submit(id);
        }
        dev.ready();
        rx.kick();
        Ok(Self { rx, base })
    }
    pub fn keyboard() -> Result<Self> {
        Self::open(0, 8)
    }
    pub fn pointer() -> Result<Option<Self>> {
        match Self::open(1, 12) {
            Ok(input) => Ok(Some(input)),
            Err(ENODEV) => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn pop(&mut self) -> Option<(u16, u16, u32)> {
        while let Some((id, len)) = self.rx.pop() {
            // SAFETY: pop acquired the DMA writes and checked the descriptor ID.
            let event = unsafe { ((self.base + 8 * id) as *const u64).read_volatile() };
            self.rx.submit(id);
            self.rx.kick();
            if len == 8 {
                return Some((event as u16, (event >> 16) as u16, (event >> 32) as u32));
            }
        }
        None
    }
    pub fn event(&mut self) -> Option<(u16, bool)> {
        while let Some((kind, code, value)) = self.pop() {
            if kind == 1 {
                return Some((code, value != 0));
            }
        }
        None
    }
    pub fn pointer_event(&mut self) -> Option<crate::display::Action> {
        while let Some((kind, code, value)) = self.pop() {
            if let Some(action) = crate::display::pointer(kind, code, value) {
                return Some(action);
            }
        }
        None
    }
}
