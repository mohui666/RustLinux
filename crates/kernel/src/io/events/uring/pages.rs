//! The shared SQ/CQ and separate SQEs are arrays of pinned frames. The
//! kernel owns one reference per frame, and mmap takes independent refs.
use super::*;
use crate::memory::Memory;
use core::sync::atomic::{Ordering, compiler_fence};

const SQ_RING: usize = 0;
const CQ_RING: usize = 0x0800_0000;
const SQES: usize = 0x1000_0000;
const MAX: usize = 1024;
const PAGES: usize = (MAX * 64).div_ceil(PAGE);
const HEADER: usize = 64;
const CQE: usize = 16;
const SQE: usize = 64;
const _: () = assert!(PAGE.is_multiple_of(SQE) && HEADER + MAX * (2 * CQE + 4) <= PAGES * PAGE);

const SQ_HEAD: usize = 0;
const SQ_TAIL: usize = 4;
const SQ_MASK: usize = 8;
const SQ_ENTRIES: usize = 12;
const SQ_FLAGS: usize = 16;
const SQ_DROPPED: usize = 20;
const CQ_HEAD: usize = 24;
const CQ_TAIL: usize = 28;
const CQ_MASK: usize = 32;
const CQ_ENTRIES: usize = 36;
const CQ_OVERFLOW: usize = 40;
const CQ_FLAGS: usize = 44;

const SINGLE_MMAP: u32 = 1;
const SUBMIT_STABLE: u32 = 1 << 2;
const RW_CUR_POS: u32 = 1 << 3;
const POLL_32BITS: u32 = 1 << 6;
const EXT_ARG: u32 = 1 << 8;

const CQSIZE: u32 = 1 << 3;
const CLAMP: u32 = 1 << 4;
const NO_SQARRAY: u32 = 1 << 16;

pub(super) struct Pages {
    shared: [usize; PAGES],
    sqes: [usize; PAGES],
    array: usize,
    pub sq: u32,
    pub cq: u32,
    pub flags: u32,
    pub head: u32,
    pub tail: u32,
    consumer: u32,
    dropped: u32,
}

fn entries(n: u32, max: u32, flags: u32) -> Result<u32> {
    if n == 0 || (n > max && flags & CLAMP == 0) {
        return Err(EINVAL);
    }
    Ok(n.min(max).next_power_of_two())
}

impl Pages {
    pub const EMPTY: Self = Self {
        shared: [0; PAGES],
        sqes: [0; PAGES],
        array: 0,
        sq: 0,
        cq: 0,
        flags: 0,
        head: 0,
        tail: 0,
        consumer: 0,
        dropped: 0,
    };

    fn ring_pages(&self) -> usize {
        (HEADER
            + self.cq as usize * CQE
            + if self.array == 0 {
                0
            } else {
                self.sq as usize * 4
            })
        .div_ceil(PAGE)
    }
    fn sqe_pages(&self) -> usize {
        (self.sq as usize * SQE).div_ceil(PAGE)
    }

    pub fn create(mem: &mut Memory, n: u32, params: &mut [u32; 30]) -> Result<Self> {
        let flags = params[2];
        if flags & !(CQSIZE | CLAMP | SUBMIT_ALL | SINGLE_ISSUER | NO_SQARRAY) != 0
            || params[7..10] != [0; 3]
        {
            return Err(EINVAL);
        }
        let sq = entries(n, MAX as u32, flags)?;
        let cq = if flags & CQSIZE == 0 {
            sq * 2
        } else {
            entries(params[1], (MAX * 2) as u32, flags)?
        };
        if cq < sq {
            return Err(EINVAL);
        }
        let array = if flags & NO_SQARRAY != 0 {
            0
        } else {
            HEADER + cq as usize * CQE
        };
        let mut pages = Self {
            sq,
            cq,
            flags,
            array,
            ..Self::EMPTY
        };
        let (shared, sqes) = (pages.ring_pages(), pages.sqe_pages());
        mem.create_segment(&mut pages.shared[..shared])?;
        if let Err(e) = mem.create_segment(&mut pages.sqes[..sqes]) {
            mem.release_segment(&pages.shared[..shared]);
            return Err(e);
        }
        pages.store(SQ_MASK, sq - 1);
        pages.store(SQ_ENTRIES, sq);
        pages.store(CQ_MASK, cq - 1);
        pages.store(CQ_ENTRIES, cq);
        *params = [0; 30];
        params[..3].copy_from_slice(&[sq, cq, flags]);
        params[5] = SINGLE_MMAP | SUBMIT_STABLE | RW_CUR_POS | POLL_32BITS | EXT_ARG;
        params[10..17].copy_from_slice(
            &[
                SQ_HEAD, SQ_TAIL, SQ_MASK, SQ_ENTRIES, SQ_FLAGS, SQ_DROPPED, array,
            ]
            .map(|v| v as u32),
        );
        params[20..27].copy_from_slice(
            &[
                CQ_HEAD,
                CQ_TAIL,
                CQ_MASK,
                CQ_ENTRIES,
                CQ_OVERFLOW,
                HEADER,
                CQ_FLAGS,
            ]
            .map(|v| v as u32),
        );
        Ok(pages)
    }

    pub fn destroy(self, mem: &mut Memory) {
        mem.release_segment(&self.shared[..self.ring_pages()]);
        mem.release_segment(&self.sqes[..self.sqe_pages()]);
    }

    fn mapping(&self, offset: usize, len: usize, shared: bool) -> Result<[usize; PAGES]> {
        if !shared {
            return Err(EINVAL);
        }
        let count = len.div_ceil(PAGE);
        match offset {
            SQ_RING | CQ_RING if count <= self.ring_pages() => Ok(self.shared),
            SQES if count <= self.sqe_pages() => Ok(self.sqes),
            _ => Err(EINVAL),
        }
    }

    fn ptr(&self, off: usize) -> *mut u32 {
        (self.shared[off / PAGE] + off % PAGE) as *mut u32
    }
    fn load(&self, off: usize) -> u32 {
        // SAFETY: all header/array offsets are word-aligned and derived
        // from the kernel's layout, including the masked submission index.
        unsafe { core::ptr::read_volatile(self.ptr(off)) }
    }
    fn store(&self, off: usize, value: u32) {
        // SAFETY: header fields are aligned inside a pinned frame.
        unsafe { core::ptr::write_volatile(self.ptr(off), value) }
    }
    pub fn available(&self) -> u32 {
        self.tail.wrapping_sub(self.consumer)
    }
    pub fn submitted(&self) -> u32 {
        self.load(SQ_TAIL).wrapping_sub(self.head)
    }
    pub fn user_head(&self) -> u32 {
        self.load(CQ_HEAD)
    }
    pub fn readable(&self) -> bool {
        self.tail.wrapping_sub(self.load(CQ_HEAD)) != 0
    }
    pub fn notify(&self) -> bool {
        self.load(CQ_FLAGS) & 1 == 0
    }
    pub fn sync(&mut self) -> Result<()> {
        let head = self.load(CQ_HEAD);
        if head.wrapping_sub(self.consumer) > self.available() || self.submitted() > self.sq {
            return Err(EINVAL);
        }
        self.consumer = head;
        compiler_fence(Ordering::Acquire);
        Ok(())
    }
    pub fn peek(&self, offset: u32) -> Option<[usize; 8]> {
        let i = (self.head.wrapping_add(offset) & (self.sq - 1)) as usize;
        let index = if self.array == 0 {
            i
        } else {
            self.load(self.array + 4 * i) as usize
        };
        if index < self.sq as usize {
            let offset = index * SQE;
            let ptr = self.sqes[offset / PAGE] + offset % PAGE;
            // SAFETY: one aligned 64-byte slot never crosses a page, and
            // the untrusted SQ array index was checked against kernel size.
            Some(unsafe { core::ptr::read_volatile(ptr as *const [usize; 8]) })
        } else {
            None
        }
    }
    pub fn consume(&mut self, entries: u32, dropped: bool) {
        self.head = self.head.wrapping_add(entries);
        if dropped {
            self.dropped = self.dropped.wrapping_add(1);
            self.store(SQ_DROPPED, self.dropped);
        }
        compiler_fence(Ordering::Release);
        self.store(SQ_HEAD, self.head);
    }
    pub fn complete(&mut self, data: usize, result: isize) {
        let index = (self.tail & (self.cq - 1)) as usize;
        let ptr = self.ptr(HEADER + index * CQE).cast::<[usize; 2]>();
        // SAFETY: the masked tail selects a pinned 16-byte slot. The
        // caller reserved a credit before issuing the request.
        unsafe { core::ptr::write_volatile(ptr, [data, result as i32 as u32 as usize]) };
        self.tail = self.tail.wrapping_add(1);
        compiler_fence(Ordering::Release);
        self.store(CQ_TAIL, self.tail);
    }
}

impl Kernel<'_> {
    pub fn uring_pages(
        &self,
        fd: usize,
        offset: usize,
        len: usize,
        shared: bool,
    ) -> Result<Option<[usize; PAGES]>> {
        let index = self.file(fd)?;
        if let Some(Event::Uring(slot)) = self.files.events.objects[index] {
            let pages = &self.files.events.uring.rings[slot].pages;
            return pages.mapping(offset, len, shared).map(Some);
        }
        Ok(None)
    }
}
