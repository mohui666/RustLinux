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
const _: () = assert!(crate::handoff::ROOT_END - crate::handoff::LIMIT == SIZE);
const FLUSH: u32 = 1 << 9;
const READ_ONLY: u32 = 1 << 5;

pub struct Disk {
    queue: Queue,
    sectors: usize,
    ptr: *mut Buffers,
    failed: bool,
    read_only: bool,
    cached_page: Option<usize>,
}
impl Disk {
    pub fn open(slot: u8) -> Result<Self> {
        let index = match slot {
            virtio::ROOT => 0,
            virtio::SWAP => 1,
            virtio::MEDIA => 2,
            _ => return Err(ENODEV),
        };
        let mut transport = Transport::open(slot, 2, FLUSH | READ_ONLY)?;
        let read_only = transport.features & READ_ONLY != 0;
        if read_only != (slot == virtio::MEDIA) || (!read_only && transport.features & FLUSH == 0) {
            return Err(EOPNOTSUPP);
        }
        let sectors = transport.sectors();
        if sectors == 0 || sectors > isize::MAX as usize / 512 {
            return Err(EINVAL);
        }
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
            read_only,
            cached_page: None,
        })
    }
    fn request(&mut self, op: u32, lba: usize, len: usize) -> Result<()> {
        if self.read_only && op != 0 {
            return Err(EROFS);
        }
        self.cached_page = None;
        if self.failed
            || len > PAGE
            || !len.is_multiple_of(512)
            || lba > self.sectors.saturating_sub(len / 512)
            || len / 512 > self.sectors
        {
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
        // A host flush can be delayed by I/O scheduling. Monitor elapsed
        // HPET time even while CPU interrupts are masked for this request.
        let start = crate::timer::counter();
        let mut polls = 0u8;
        loop {
            if let Some((id, n)) = self.queue.pop() {
                // SAFETY: the used ring has returned ownership to the CPU.
                let ok = unsafe { status.read_volatile() == 0 };
                return if id == 0 && ok && n == if op == 0 { len + 1 } else { 1 } {
                    Ok(())
                } else {
                    Err(EIO)
                };
            }
            polls = polls.wrapping_add(1);
            if polls == 0 && crate::timer::elapsed_seconds(start, 5) {
                break;
            }
            core::hint::spin_loop();
        }
        self.failed = true;
        Err(ETIMEDOUT)
    }
    pub fn capacity(&self) -> usize {
        self.sectors * 512
    }
    /// Byte-addressable reads, including cross-page ranges and short reads at EOF.
    /// Only immutable media may retain the last DMA page between requests.
    pub fn read_at(&mut self, pos: usize, out: &mut [u8]) -> Result<usize> {
        if !self.read_only {
            return Err(EINVAL);
        }
        let len = out.len().min(self.capacity().saturating_sub(pos));
        let mut copied = 0;
        while copied < len {
            let addr = pos + copied;
            let page = addr & !(PAGE - 1);
            let start = addr - page;
            let n = (PAGE - start).min(len - copied);
            if self.cached_page != Some(page) {
                self.request(0, page / 512, PAGE.min(self.capacity() - page))?;
                self.cached_page = Some(page);
            }
            // SAFETY: a completed read-only DMA request owns the entire requested
            // slice. Both offsets are bounded by capacity and this page's end.
            unsafe {
                let src = core::ptr::addr_of!((*self.ptr).data)
                    .cast::<u8>()
                    .add(start);
                core::ptr::copy_nonoverlapping(src, out[copied..].as_mut_ptr(), n);
            }
            copied += n;
        }
        Ok(copied)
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
    pub fn sync(&mut self, fs: &mut Fs<'_>) -> Result<()> {
        fs.flush(|block, bytes| self.write(block * (BLOCK / 512), bytes))?;
        self.request(4, 0, 0)
    }
}
pub fn load() -> Result<(Fs<'static>, Disk)> {
    let mut disk = Disk::open(virtio::ROOT)?;
    if disk.capacity() != SIZE {
        return Err(EINVAL);
    }
    // SAFETY: the UEFI entry reserves this range after the frame pool. It is
    // identity mapped, initially cleared and exclusively owned by the VFS.
    let bytes = unsafe {
        let ptr = crate::handoff::LIMIT as *mut u8;
        core::ptr::write_bytes(ptr, 0, SIZE);
        core::slice::from_raw_parts_mut(ptr, SIZE)
    };
    let fs = Fs::load_root(bytes, |i, b| disk.read(i * (BLOCK / 512), b))?;
    Ok((fs, disk))
}
