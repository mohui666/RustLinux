//! Store complete wire records in FIFO order. Reserve space for one
//! IN_Q_OVERFLOW marker so even a full queue can report dropped events.
use super::*;

const CAPACITY: usize = 8192;
const HEADER: usize = 16;
const RECORD: usize = HEADER + (NAME + 1).next_multiple_of(HEADER);

pub(super) struct Queue {
    data: [u8; CAPACITY],
    used: usize,
    last: usize,
    overflow: Option<usize>,
}

impl Queue {
    pub(super) const fn new() -> Self {
        Self {
            data: [0; CAPACITY],
            used: 0,
            last: 0,
            overflow: None,
        }
    }
    pub(super) fn len(&self) -> usize {
        self.used
    }
    pub(super) fn clear(&mut self) {
        self.used = 0;
        self.last = 0;
        self.overflow = None;
    }
    pub(super) fn push(&mut self, wd: i32, mask: u32, cookie: u32, name: &str) -> bool {
        let padded = if name.is_empty() {
            0
        } else {
            (name.len() + 1).next_multiple_of(HEADER)
        };
        let mut bytes = [0; RECORD];
        let mut size = HEADER + padded;
        if size > RECORD || self.used + size > CAPACITY - HEADER {
            if self.overflow.is_some() {
                return false;
            }
            self.overflow = Some(self.used);
            bytes[..4].copy_from_slice(&(-1i32).to_le_bytes());
            bytes[4..8].copy_from_slice(&IN_Q_OVERFLOW.to_le_bytes());
            size = HEADER;
        } else {
            bytes[..4].copy_from_slice(&wd.to_le_bytes());
            bytes[4..8].copy_from_slice(&mask.to_le_bytes());
            bytes[8..12].copy_from_slice(&cookie.to_le_bytes());
            bytes[12..16].copy_from_slice(&(padded as u32).to_le_bytes());
            bytes[HEADER..HEADER + name.len()].copy_from_slice(name.as_bytes());
            if self.data[self.last..self.used] == bytes[..size] {
                return false;
            }
        }
        self.last = self.used;
        self.data[self.used..self.used + size].copy_from_slice(&bytes[..size]);
        self.used += size;
        true
    }
    pub(super) fn peek(&self, limit: usize) -> Result<&[u8]> {
        let mut pos = 0;
        while pos < self.used {
            let word = self.data[pos + 12..pos + 16]
                .first_chunk::<4>()
                .ok_or(EIO)?;
            let next = pos + HEADER + u32::from_le_bytes(*word) as usize;
            if next > limit {
                break;
            }
            pos = next;
        }
        if pos == 0 && self.used != 0 {
            return Err(EINVAL);
        }
        Ok(&self.data[..pos])
    }
    pub(super) fn consume(&mut self, count: usize) {
        self.data.copy_within(count..self.used, 0);
        self.used -= count;
        self.last = self.last.saturating_sub(count);
        self.overflow = self.overflow.and_then(|pos| pos.checked_sub(count));
    }
}
