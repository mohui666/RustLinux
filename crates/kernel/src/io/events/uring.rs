//! Linux io_uring. SQEs execute on the submitting task, with kernel-owned
//! cursors and references. Polls and timeouts remain pending between calls.
mod enter;
mod pages;
mod pipe;
mod register;
mod submit;

use super::*;
use pages::Pages;

const RINGS: usize = 8;
const FIXED_FILES: usize = 64;
const IN_FLIGHT: usize = 128;
const SUBMIT_ALL: u32 = 1 << 7;
const SINGLE_ISSUER: u32 = 1 << 12;
const TIME_EXPIRED: isize = -62;
const CANCELLED: isize = -125;

struct Ring {
    id: usize,
    index: usize,
    issuer: usize,
    pages: Pages,
    fixed: [Option<usize>; FIXED_FILES],
    count: usize,
    notifier: Option<usize>,
    pending: u32,
}

impl Ring {
    const EMPTY: Self = Self {
        id: 0,
        index: 0,
        issuer: 0,
        pages: Pages::EMPTY,
        fixed: [None; FIXED_FILES],
        count: 0,
        notifier: None,
        pending: 0,
    };

    fn full(&self) -> bool {
        self.pending + self.pages.available() >= self.pages.cq
    }
}

#[derive(Clone, Copy)]
enum Await {
    Poll {
        target: usize,
        mask: u32,
    },
    Pipe(pipe::PipeIo),
    Timer {
        deadline: u64,
        start: u32,
        count: u32,
        success: bool,
    },
}

impl Await {
    fn target(self) -> Option<usize> {
        match self {
            Await::Poll { target, .. } => Some(target),
            Await::Pipe(io) => Some(io.target),
            Await::Timer { .. } => None,
        }
    }
}

#[derive(Clone, Copy)]
struct Pending {
    owner: usize,
    slot: usize,
    data: usize,
    wait: Await,
}

pub(super) struct Rings {
    rings: [Ring; RINGS],
    waits: [Option<Pending>; IN_FLIGHT],
    active: usize,
    serial: usize,
}

impl Rings {
    pub(super) const fn new() -> Self {
        Self {
            rings: [const { Ring::EMPTY }; RINGS],
            waits: [None; IN_FLIGHT],
            active: 0,
            serial: 0,
        }
    }

    /// Only deferred pipe operations compete for dispatch. Keep them
    /// ordered across all rings and preserve FIFO for ties, even after a
    /// cancellation leaves a hole before an older request.
    fn queue(&mut self, pending: Pending) -> bool {
        let Some(gap) = self.waits.iter().position(Option::is_none) else {
            return false;
        };
        let mut pos = gap;
        if let Await::Pipe(io) = pending.wait {
            for (index, existing) in self.waits.iter().enumerate() {
                if let Some(Pending {
                    wait: Await::Pipe(older),
                    ..
                }) = existing
                {
                    if older.priority > io.priority {
                        pos = index;
                        break;
                    }
                    pos = index + 1;
                }
            }
            if pos > gap {
                self.waits.copy_within(gap + 1..pos, gap);
                pos -= 1;
            } else if pos < gap {
                self.waits.copy_within(pos..gap, pos + 1);
            }
        }
        self.waits[pos] = Some(pending);
        self.active += 1;
        self.rings[pending.slot].pending += 1;
        true
    }

    pub(super) fn ready(&self, slot: usize) -> u32 {
        let pages = &self.rings[slot].pages;
        (u32::from(pages.readable()) * (IN | ready::RDNORM))
            | (u32::from(pages.submitted() < pages.sq) * (OUT | ready::WRNORM))
    }

    pub(super) fn info(&self, slot: usize, out: &mut impl core::fmt::Write) -> core::fmt::Result {
        let ring = &self.rings[slot];
        let p = &ring.pages;
        writeln!(out, "SqMask:\t0x{:x}\nCqMask:\t0x{:x}", p.sq - 1, p.cq - 1)?;
        writeln!(
            out,
            "SqHead:\t{}\nSqTail:\t{}",
            p.head,
            p.head.wrapping_add(p.submitted())
        )?;
        writeln!(out, "CqHead:\t{}\nCqTail:\t{}", p.user_head(), p.tail)?;
        writeln!(out, "UserFiles:\t{}\nUserBufs:\t0", ring.count)
    }
}

impl Kernel<'_> {
    pub fn uring_call(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        let [fd, b, c, d, ..] = args;
        if op == IO_URING_SETUP {
            return self.setup_uring(fd as u32, b);
        }
        let slot =
            self.file(fd as u32 as usize)
                .and_then(|idx| match self.files.events.objects[idx] {
                    Some(Event::Uring(slot)) => Ok(slot),
                    _ => Err(EOPNOTSUPP),
                });
        let result = match op {
            IO_URING_REGISTER => self.register_uring(slot?, b as u32, c, d as u32 as usize),
            IO_URING_ENTER => slot.and_then(|s| self.enter_uring(s, args)),
            _ => Err(ENOSYS),
        };
        let task = &mut self.tasks[self.current];
        if op == IO_URING_ENTER && task.state != State::Io {
            task.select_until = None;
            task.end_signal_wait();
            if let Some((_, n)) = task.uring_wait.take()
                && n != 0
            {
                return Ok(n);
            }
        }
        result
    }

    fn setup_uring(&mut self, entries: u32, ptr: usize) -> Result<usize> {
        let space = &mut self.tasks[self.current].space;
        let mut raw = [[0; 4]; 30];
        space.read(ptr, raw.as_flattened_mut())?;
        space.check_write(&mut self.mem, ptr, 120)?;
        let mut params = raw.map(u32::from_le_bytes);
        let slot = self
            .files
            .events
            .uring
            .rings
            .iter()
            .position(|r| r.id == 0)
            .ok_or(EMFILE)?;
        let fd = self.free_fd()?;
        let index = self.files.available()?;
        let pages = Pages::create(&mut self.mem, entries, &mut params)?;
        if let Err(e) = self.tasks[self.current].space.write(
            &mut self.mem,
            ptr,
            params.map(u32::to_le_bytes).as_flattened(),
        ) {
            pages.destroy(&mut self.mem);
            return Err(e);
        }
        let uring = &mut self.files.events.uring;
        uring.serial = uring.serial.wrapping_add(1).max(1);
        uring.rings[slot] = Ring {
            id: uring.serial,
            index,
            issuer: self.tasks[self.current].pid,
            pages,
            ..Ring::EMPTY
        };
        self.install_event_at(fd, index, Event::Uring(slot), CLOEXEC);
        Ok(fd)
    }

    // An outstanding user buffer belongs to the submitter's address
    // space. Cancel before exec or exit can replace that address space.
    pub(crate) fn cancel_uring_task(&mut self, owner: usize) {
        if self.files.events.uring.active == 0 {
            return;
        }
        for i in 0..IN_FLIGHT {
            if self.files.events.uring.waits[i].is_some_and(|p| p.owner == owner) {
                self.finish_uring(i, CANCELLED);
            }
        }
    }

    pub(in crate::io) fn release_uring(&mut self, index: usize) {
        let Some(Event::Uring(slot)) = self.files.events.objects[index] else {
            return;
        };
        for i in 0..IN_FLIGHT {
            if self.files.events.uring.waits[i].is_some_and(|wait| wait.slot == slot) {
                self.finish_uring(i, CANCELLED);
            }
        }
        let ring = core::mem::replace(&mut self.files.events.uring.rings[slot], Ring::EMPTY);
        ring.pages.destroy(&mut self.mem);
        for idx in ring.fixed.into_iter().flatten().chain(ring.notifier) {
            let _ = self.put_file(idx, None);
        }
    }

    fn complete_uring(&mut self, slot: usize, data: usize, result: isize) {
        let ring = &mut self.files.events.uring.rings[slot];
        ring.pages.complete(data, result);
        let event = ring.notifier.filter(|_| ring.pages.notify());
        self.files
            .events
            .interests
            .notify(ring.index, IN | ready::RDNORM);
        if let Some(idx) = event {
            self.notify_counter(idx);
        }
    }

    fn finish_uring(&mut self, pos: usize, result: isize) {
        let uring = &mut self.files.events.uring;
        let Some(p) = uring.waits[pos].take() else {
            return;
        };
        uring.active -= 1;
        uring.rings[p.slot].pending -= 1;
        self.complete_uring(p.slot, p.data, result);
        if let Await::Pipe(io) = p.wait {
            io.release(&mut self.mem);
        }
        if let Some(target) = p.wait.target() {
            let _ = self.put_file(target, None);
        }
    }

    pub fn poll_uring(&mut self) {
        while self.files.events.uring.active != 0 {
            let before = self.files.events.uring.active;
            for pos in 0..IN_FLIGHT {
                let Some(p) = self.files.events.uring.waits[pos] else {
                    continue;
                };
                let result = match p.wait {
                    Await::Pipe(io) => match io.retry(self, p.owner) {
                        Ok(n) => n as isize,
                        Err(EAGAIN) => continue,
                        Err(e) => e,
                    },
                    Await::Poll { target, mask } => {
                        let bits = self.async_ready(target, self.tasks[p.owner].pid) & mask;
                        if bits == 0 {
                            continue;
                        }
                        bits as isize
                    }
                    Await::Timer {
                        deadline,
                        start,
                        count,
                        success,
                    } => {
                        let tail = self.files.events.uring.rings[p.slot].pages.tail;
                        if count != 0 && tail.wrapping_sub(start) >= count {
                            0
                        } else if self.clock_ns(1).is_ok_and(|t| t >= deadline) {
                            if success { 0 } else { TIME_EXPIRED }
                        } else {
                            continue;
                        }
                    }
                };
                self.finish_uring(pos, result);
            }
            if self.files.events.uring.active == before {
                break;
            }
        }
    }
}
