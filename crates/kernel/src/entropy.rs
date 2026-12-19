//! VirtIO entropy source. One writable descriptor points to a private,
//! pinned page. Refill it only after every returned byte has been consumed.
use crate::{
    process::Kernel,
    timer,
    virtio::{Queue, RNG, Ring, Transport},
};
use core::ptr;
use shared::abi::*;

static mut RING: Ring = Ring::EMPTY;
static mut BUFFER: [u8; PAGE] = [0; PAGE];

pub struct Source {
    queue: Queue,
    next: usize,
    end: usize,
}

impl Source {
    pub fn open() -> Result<Self> {
        let mut dev = Transport::open(RNG, 4, 0)?;
        let mut queue = dev.sized_queue(0, ptr::addr_of_mut!(RING), 8)?;
        queue.descriptor(0, ptr::addr_of_mut!(BUFFER) as usize, PAGE, true, None);
        queue.submit(0);
        dev.ready();
        queue.kick();
        Ok(Self {
            queue,
            next: 0,
            end: 0,
        })
    }
    pub fn seed(&mut self) -> Result<[u8; 16]> {
        let mut seed = [0; 16];
        if self.read(&mut seed, false)? != seed.len() {
            return Err(EIO);
        }
        Ok(seed)
    }
    pub fn read(&mut self, out: &mut [u8], nonblock: bool) -> Result<usize> {
        let mut written = 0;
        let start = timer::counter();
        while written < out.len() {
            if self.next == self.end {
                let Some((id, len)) = self.queue.pop() else {
                    if nonblock || timer::elapsed_seconds(start, 2) {
                        if written != 0 {
                            break;
                        }
                        return Err(if nonblock { EAGAIN } else { ETIMEDOUT });
                    }
                    core::hint::spin_loop();
                    continue;
                };
                if id != 0 || !(1..=PAGE).contains(&len) {
                    return Err(EIO);
                }
                self.next = 0;
                self.end = len;
            }
            let n = (self.end - self.next).min(out.len() - written);
            // SAFETY: pop synchronized with the completed DMA. The buffer
            // is not queued again until its entire valid prefix is consumed.
            unsafe {
                let src = ptr::addr_of_mut!(BUFFER).cast::<u8>().add(self.next);
                ptr::copy_nonoverlapping(src, out[written..].as_mut_ptr(), n);
                ptr::write_bytes(src, 0, n);
            }
            written += n;
            self.next += n;
            if self.next == self.end {
                self.queue.submit(0);
                self.queue.kick();
            }
        }
        Ok(written)
    }
}
impl Kernel<'_> {
    pub fn getrandom(&mut self, addr: usize, size: usize, flags: usize) -> Result<usize> {
        if flags & !7 != 0 || flags & 6 == 6 {
            return Err(EINVAL);
        }
        let len = size.min(PAGE);
        let space = &mut self.tasks[self.current].space;
        space.check_write(&mut self.mem, addr, len)?;
        let mut buf = [0; PAGE];
        let n = self.entropy.read(&mut buf[..len], flags & 1 != 0)?;
        space.write(&mut self.mem, addr, &buf[..n])?;
        Ok(n)
    }
}
