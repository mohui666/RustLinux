//! VirtIO network device. No receive coalescing or checksum offload.
//! RustNet sees complete Ethernet frames without the VirtIO header.
use crate::virtio::{self, QUEUE, Queue, Ring, Transport};
use rustnet::{Config, Device, Ip};
use shared::abi::*;

const HEADER: usize = 12;
const SLOT: usize = 2048;
const MAC: u32 = 1 << 5;
static mut RX_RING: Ring = Ring::EMPTY;
static mut TX_RING: Ring = Ring::EMPTY;
static mut RX: [[u8; SLOT]; QUEUE] = [[0; SLOT]; QUEUE];
static mut TX: [[u8; SLOT]; QUEUE] = [[0; SLOT]; QUEUE];

struct Adapter {
    rx: Queue,
    tx: Queue,
    free: u32,
}
pub struct Board(Option<Adapter>);
impl Board {
    pub fn probe() -> Result<(Self, Config)> {
        let mut dev = match Transport::open(virtio::NET, 1, MAC) {
            Ok(dev) => dev,
            Err(ENODEV) => return Ok((Self(None), Config::OFFLINE)),
            Err(e) => return Err(e),
        };
        if dev.features & MAC == 0 {
            return Err(ENODEV);
        }
        let mut rx = dev.queue(0, core::ptr::addr_of_mut!(RX_RING))?;
        let tx = dev.queue(1, core::ptr::addr_of_mut!(TX_RING))?;
        let cfg = Config {
            mac: dev.mac(),
            address: Ip::new(10, 0, 2, 15),
            prefix: 24,
            gateway: Ip::new(10, 0, 2, 2),
        };
        for id in 0..QUEUE {
            rx.descriptor(
                id,
                core::ptr::addr_of_mut!(RX) as usize + id * SLOT,
                SLOT,
                true,
                None,
            );
            rx.submit(id);
        }
        dev.ready();
        rx.kick();
        Ok((
            Self(Some(Adapter {
                rx,
                tx,
                free: u32::MAX,
            })),
            cfg,
        ))
    }
}
impl Device for Board {
    fn receive(&mut self, buffer: &mut [u8]) -> Option<usize> {
        let board = self.0.as_mut()?;
        let (id, n) = board.rx.pop()?;
        let copied = if (HEADER + 14..=SLOT.min(buffer.len() + HEADER)).contains(&n) {
            // SAFETY: the used descriptor has a valid ID, the DMA length
            // was checked against both buffers, and this slot is ours.
            unsafe {
                let start = core::ptr::addr_of!(RX).cast::<u8>().add(id * SLOT + HEADER);
                core::ptr::copy_nonoverlapping(start, buffer.as_mut_ptr(), n - HEADER);
            }
            Some(n - HEADER)
        } else {
            None
        };
        board.rx.submit(id);
        board.rx.kick();
        copied
    }
    fn transmit(&mut self, frame: &[u8]) -> bool {
        let Some(board) = &mut self.0 else {
            return false;
        };
        while let Some((id, _)) = board.tx.pop() {
            board.free |= 1 << id;
        }
        if board.free == 0 || frame.len() > SLOT - HEADER {
            return false;
        }
        let id = board.free.trailing_zeros() as usize;
        board.free &= !(1 << id);
        // SAFETY: the free mask selects one unowned, pinned descriptor.
        // The device cannot see its contents until submit publishes it.
        let p = unsafe {
            let p = core::ptr::addr_of_mut!(TX).cast::<u8>().add(id * SLOT);
            p.write_bytes(0, HEADER);
            core::ptr::copy_nonoverlapping(frame.as_ptr(), p.add(HEADER), frame.len());
            p
        };
        board
            .tx
            .descriptor(id, p as usize, frame.len() + HEADER, false, None);
        board.tx.submit(id);
        board.tx.kick();
        true
    }
}
