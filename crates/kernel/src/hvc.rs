//! VirtIO consoles. The first channel mirrors VT1 over QEMU stdio.
//! Two independent channels are available as /dev/hvc1 and /dev/hvc2.
use crate::virtio::{QUEUE, Queue, Ring, Transport};
use core::ptr;
use shared::abi::*;

const CHANNELS: usize = 3;
const BUFFER: usize = 256;
static mut INPUT: [Ring; CHANNELS] = [const { Ring::EMPTY }; CHANNELS];
static mut OUTPUT: [Ring; CHANNELS] = [const { Ring::EMPTY }; CHANNELS];
static mut RX: [[[u8; BUFFER]; QUEUE]; CHANNELS] = [[[0; BUFFER]; QUEUE]; CHANNELS];
static mut TX: [[u8; BUFFER]; CHANNELS] = [[0; BUFFER]; CHANNELS];
static mut PORTS: [Option<Port>; CHANNELS] = [const { None }; CHANNELS];

struct Port {
    rx: Queue,
    tx: Queue,
    incoming: usize,
    outgoing: usize,
    ready: usize,
    next: usize,
    end: usize,
}
pub fn init() -> Result<()> {
    for i in 0..CHANNELS {
        let mut dev = Transport::open(9 + i as u8, 3, 0)?;
        // SAFETY: one DMA page for each direction of each PCI device.
        let mut rx = dev.queue(0, unsafe { ptr::addr_of_mut!(INPUT[i]) })?;
        // SAFETY: separate from the RX page and only registered once.
        let tx = dev.queue(1, unsafe { ptr::addr_of_mut!(OUTPUT[i]) })?;
        let incoming = ptr::addr_of_mut!(RX) as usize + QUEUE * BUFFER * i;
        let outgoing = ptr::addr_of_mut!(TX) as usize + BUFFER * i;
        for id in 0..QUEUE {
            rx.descriptor(id, incoming + id * BUFFER, BUFFER, true, None);
            rx.submit(id);
        }
        dev.ready();
        rx.kick();
        let port = Port {
            rx,
            tx,
            incoming,
            outgoing,
            ready: 0,
            next: 0,
            end: 0,
        };
        // SAFETY: bootstrap exclusively initializes each slot.
        unsafe {
            ptr::addr_of_mut!(PORTS[i]).write(Some(port));
        }
    }
    Ok(())
}
fn with<T>(i: usize, f: impl FnOnce(&mut Port) -> T) -> Option<T> {
    // SAFETY: the uniprocessor runs drivers with interrupts masked. Removing
    // the port during the callback also prevents reentrancy during a panic.
    let slot = unsafe { ptr::addr_of_mut!(PORTS[i]) };
    // SAFETY: every slot contains a valid Option, even before bootstrap.
    let mut port = unsafe { slot.replace(None) }?;
    let result = f(&mut port);
    // SAFETY: unique ownership is returned after the callback.
    unsafe {
        slot.write(Some(port));
    }
    Some(result)
}
pub fn receive(index: usize) -> Option<u8> {
    with(index, |p| {
        while p.next == p.end {
            let (id, size) = p.rx.pop()?;
            if size > BUFFER || size == 0 {
                p.rx.submit(id);
                p.rx.kick();
                continue;
            }
            p.ready = id;
            p.next = 0;
            p.end = size;
        }
        let address = p.incoming + p.ready * BUFFER + p.next;
        // SAFETY: completion and validated bounds keep this byte in RX.
        let b = unsafe { (address as *const u8).read_volatile() };
        p.next += 1;
        if p.next == p.end {
            p.rx.submit(p.ready);
            p.rx.kick();
        }
        Some(b)
    })?
}
pub fn write(index: usize, data: &[u8]) {
    with(index, |p| {
        for part in data.chunks(BUFFER) {
            // SAFETY: this device's sole TX descriptor was reclaimed below
            // before its buffer is ever used again.
            unsafe {
                ptr::copy_nonoverlapping(part.as_ptr(), p.outgoing as *mut u8, part.len());
            }
            p.tx.descriptor(0, p.outgoing, part.len(), false, None);
            p.tx.submit(0);
            p.tx.kick();
            while p.tx.pop().is_none() {
                core::hint::spin_loop();
            }
        }
    });
}
