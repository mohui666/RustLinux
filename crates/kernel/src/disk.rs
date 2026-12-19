//! Modern VirtIO block requests use a descriptor chain for the header,
//! data (if any), and the completion status. DMA never uses task pointers.
use crate::virtio::{self, Queue, Ring, Transport};
use shared::{
    abi::*,
    fs::{BLOCK, Fs, SIZE},
};

#[repr(C, align(4096))]
struct Buffers {
    ring: Ring,
    data: [u8; PAGE],
    header: [u64; 2],
    status: u8,
}
impl Buffers {
    const EMPTY: Self = Self {
        ring: Ring::EMPTY,
        data: [0; PAGE],
        header: [0; 2],
        status: 0,
    };
}
static mut BUFFERS: [Buffers; 3] = [const { Buffers::EMPTY }; 3];
static mut IMAGE: [u8; SIZE] = [0; SIZE];
const FLUSH: u32 = 1 << 9;

pub struct Disk {
    queue: Queue,
    sectors: usize,
    ptr: *mut Buffers,
    failed: bool,
}
impl Disk {
    pub fn open(slot: u8) -> Result<Self> {
        let index = match slot {
            virtio::ROOT => 0,
            virtio::SWAP => 1,
            _ => return Err(ENODEV),
        };
        let mut transport = Transport::open(slot, 2, FLUSH)?;
        if transport.features & FLUSH == 0 {
            return Err(EOPNOTSUPP);
        }
        let sectors = transport.sectors();
        // SAFETY: each block device is opened once during bootstrap and
        // uses a distinct, pinned set of buffers for its lifetime.
        let (ptr, ring) = unsafe {
            let p = core::ptr::addr_of_mut!(BUFFERS)
                .cast::<Buffers>()
                .add(index);
            (p, core::ptr::addr_of_mut!((*p).ring))
        };
        let queue = transport.queue(0, ring)?;
        transport.ready();
        Ok(Self {
            queue,
            sectors,
            ptr,
            failed: false,
        })
    }
    fn request(&mut self, op: u32, lba: usize, len: usize) -> Result<()> {
        if self.failed || len > PAGE || !len.is_multiple_of(512) || lba + len / 512 > self.sectors {
            return Err(EIO);
        }
        // SAFETY: static transport buffers belong to this disk. There is
        // one request at a time, and the prior one completed successfully.
        let (header, data, status) = unsafe {
            let b = self.ptr;
            let h = core::ptr::addr_of_mut!((*b).header);
            h.write_volatile([op as u64, lba as u64]);
            let status = core::ptr::addr_of_mut!((*b).status);
            status.write_volatile(0xff);
            (
                h as usize,
                core::ptr::addr_of_mut!((*b).data) as usize,
                status,
            )
        };
        self.queue
            .descriptor(0, header, 16, false, Some(if len == 0 { 2 } else { 1 }));
        if len != 0 {
            self.queue.descriptor(1, data, len, op == 0, Some(2));
        }
        self.queue.descriptor(2, status as usize, 1, true, None);
        self.queue.submit(0);
        self.queue.kick();
        for _ in 0..2_000_000 {
            if let Some((id, n)) = self.queue.pop() {
                // SAFETY: the used ring has returned ownership to the CPU.
                let ok = unsafe { status.read_volatile() == 0 };
                return if id == 0 && ok && n == if op == 0 { len + 1 } else { 1 } {
                    Ok(())
                } else {
                    Err(EIO)
                };
            }
            core::hint::spin_loop();
        }
        self.failed = true;
        Err(ETIMEDOUT)
    }
    pub fn read(&mut self, lba: usize, buf: &mut [u8]) -> Result<()> {
        self.request(0, lba, buf.len())?;
        // SAFETY: the completed request filled this bounded private buffer.
        unsafe {
            core::ptr::copy_nonoverlapping(
                core::ptr::addr_of!((*self.ptr).data).cast(),
                buf.as_mut_ptr(),
                buf.len(),
            );
        }
        Ok(())
    }
    pub fn write(&mut self, lba: usize, buf: &[u8]) -> Result<()> {
        if self.failed || buf.len() > PAGE {
            return Err(EIO);
        }
        // SAFETY: no current request, and the bounce buffer is at least buf.len().
        unsafe {
            core::ptr::copy_nonoverlapping(
                buf.as_ptr(),
                core::ptr::addr_of_mut!((*self.ptr).data).cast(),
                buf.len(),
            );
        }
        self.request(1, lba, buf.len())
    }
    pub fn load(&mut self, bytes: &mut [u8]) -> Result<()> {
        if self.sectors != bytes.len() / 512 {
            return Err(EINVAL);
        }
        for (i, chunk) in bytes.chunks_mut(PAGE).enumerate() {
            self.read(i * (PAGE / 512), chunk)?;
        }
        Ok(())
    }
    pub fn sync(&mut self, fs: &mut Fs<'_>) -> Result<()> {
        fs.flush(|block, bytes| self.write(block * (BLOCK / 512), bytes))?;
        self.request(4, 0, 0)
    }
}
pub fn load() -> Result<(Fs<'static>, Disk)> {
    let mut disk = Disk::open(virtio::ROOT)?;
    // SAFETY: boot obtains exclusive ownership once, then transfers it to Fs.
    let bytes = unsafe { &mut *core::ptr::addr_of_mut!(IMAGE) };
    disk.load(bytes)?;
    Ok((Fs::mount(bytes)?, disk))
}
