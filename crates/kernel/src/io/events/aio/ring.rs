//! Linux AIO contexts are mapped completion rings. The kernel and
//! libaio can both consume records. Only user updates to head are trusted,
//! and only if they advance within the previously published interval.
use super::*;
use crate::memory::{Memory, Space};
use core::sync::atomic::{Ordering, compiler_fence};

const MAGIC: u32 = 0xa10a_10a1;
const MAX_REQUESTS: usize = 4096;
pub(super) const RECORD: usize = 32;
const HEADER: usize = 32;
const PAGES: usize = (HEADER + (2 * MAX_REQUESTS + 2) * RECORD).div_ceil(PAGE);
const _: () = assert!(HEADER == RECORD && PAGE.is_multiple_of(RECORD));

pub(super) struct Ring {
    pub root: usize,
    pub base: usize,
    pub pending: usize,
    frames: [usize; PAGES],
    pages: usize,
    head: usize,
    tail: usize,
}

impl Ring {
    pub const EMPTY: Self = Self {
        root: 0,
        base: 0,
        pending: 0,
        frames: [0; PAGES],
        pages: 0,
        head: 0,
        tail: 0,
    };

    pub fn create(
        space: &mut Space,
        mem: &mut Memory,
        slot: usize,
        nr: usize,
        ptr: usize,
    ) -> Result<Self> {
        let mut supplied = [0; 8];
        space.read(ptr, &mut supplied)?;
        if supplied != [0; 8] || nr == 0 {
            return Err(EINVAL);
        }
        if nr > MAX_REQUESTS {
            return Err(EAGAIN);
        }
        space.check_write(mem, ptr, 8)?;
        let mut ring = Self::EMPTY;
        ring.root = space.root();
        ring.pages = (HEADER + (2 * nr + 2) * RECORD).div_ceil(PAGE);
        let frames = &mut ring.frames[..ring.pages];
        mem.create_segment(frames)?;
        ring.base = match space.attach(mem, 0, frames, false) {
            Ok(base) => base,
            Err(e) => {
                mem.release_segment(frames);
                return Err(e);
            }
        };
        if let Err(e) = space.write(mem, ptr, &ring.base.to_le_bytes()) {
            ring.destroy(space, mem)?;
            return Err(e);
        }
        let header = [
            slot as u32,
            ring.capacity() as u32,
            0,
            0,
            MAGIC,
            1,
            0,
            HEADER as u32,
        ];
        for (n, value) in header.into_iter().enumerate() {
            ring.put(n, value);
        }
        Ok(ring)
    }

    pub fn destroy(self, space: &mut Space, mem: &mut Memory) -> Result<()> {
        let frames = &self.frames[..self.pages];
        let result = space.detach(mem, self.base, frames);
        mem.release_segment(frames);
        result
    }

    fn get(&self, word: usize) -> u32 {
        // SAFETY: this kernel retains a reference to the first aligned
        // frame until teardown. No userspace code runs during dispatch.
        unsafe { core::ptr::read_volatile((self.frames[0] as *const u32).add(word)) }
    }
    fn put(&mut self, word: usize, value: u32) {
        // SAFETY: only indices within the 32-byte header are used. A user
        // mapping cannot release the kernel's reference to this frame.
        unsafe { core::ptr::write_volatile((self.frames[0] as *mut u32).add(word), value) }
    }
    fn record(&self, index: usize) -> *mut [u8; RECORD] {
        let offset = HEADER + RECORD * index;
        (self.frames[offset / PAGE] + offset % PAGE) as *mut [u8; RECORD]
    }
    pub fn capacity(&self) -> usize {
        (self.pages * PAGE - HEADER) / RECORD
    }
    pub fn available(&self) -> usize {
        (self.tail + self.capacity() - self.head) % self.capacity()
    }
    pub fn full(&self) -> bool {
        self.available() + self.pending >= self.capacity() - 1
    }
    pub fn sync(&mut self, slot: usize) -> Result<()> {
        let head = self.get(2) as usize;
        let n = self.capacity();
        if self.get(0) as usize != slot
            || head >= n
            || (head + n - self.head) % n > self.available()
        {
            return Err(EINVAL);
        }
        compiler_fence(Ordering::Acquire);
        self.head = head;
        Ok(())
    }
    pub fn push(&mut self, event: Completion, result: isize) {
        let mut record = [0; RECORD];
        record[..8].copy_from_slice(&event.data.to_le_bytes());
        record[8..16].copy_from_slice(&event.object.to_le_bytes());
        record[16..24].copy_from_slice(&result.to_le_bytes());
        // SAFETY: the kernel tail lies within capacity and each record is
        // wholly inside a retained frame. A pending poll reserves a slot.
        unsafe { core::ptr::write_volatile(self.record(self.tail), record) };
        compiler_fence(Ordering::Release);
        self.tail = (self.tail + 1) % self.capacity();
        self.put(3, self.tail as u32);
    }
    pub fn drain(
        &mut self,
        space: &mut Space,
        mem: &mut Memory,
        ptr: usize,
        count: usize,
    ) -> Result<usize> {
        let n = self.available().min(count);
        space.check_write(mem, ptr, n * RECORD)?;
        for i in 0..n {
            let idx = (self.head + i) % self.capacity();
            // SAFETY: every published record has been initialized and the
            // frame is pinned. Copy via a local in case dst aliases the ring.
            let data = unsafe { core::ptr::read_volatile(self.record(idx)) };
            space.write(mem, ptr + i * RECORD, &data)?;
        }
        self.head = (self.head + n) % self.capacity();
        self.put(2, self.head as u32);
        Ok(n)
    }
}
