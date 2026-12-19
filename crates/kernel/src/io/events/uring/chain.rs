//! Pending requests are moved when pipe priority changes. A predecessor
//! is a stable internal sequence number, never an array position or a
//! user_data value. Only a chain's head can execute or start a timer.
use super::*;

const ABS: usize = 1;
const BOOTTIME: usize = 4;
const REALTIME: usize = 8;
const ETIME_SUCCESS: usize = 32;

#[derive(Clone, Copy)]
pub(super) struct Deadline {
    ns: u64,
    absolute: bool,
    realtime: bool,
    success: bool,
}

impl Deadline {
    pub fn load(kernel: &Kernel<'_>, addr: usize, flags: usize) -> Result<Self> {
        if flags & !(ABS | BOOTTIME | REALTIME | ETIME_SUCCESS) != 0
            || flags & (BOOTTIME | REALTIME) == BOOTTIME | REALTIME
        {
            return Err(EINVAL);
        }
        let mut raw = [0; 16];
        kernel.tasks[kernel.current].space.read(addr, &mut raw)?;
        Ok(Self {
            ns: crate::time::decode(raw)?,
            absolute: flags & ABS != 0,
            realtime: flags & REALTIME != 0,
            success: flags & ETIME_SUCCESS != 0,
        })
    }

    fn arm(&mut self) {
        if !self.absolute {
            // Relative deadlines cannot be shifted by clock_settime.
            self.ns = crate::timer::monotonic_ns().saturating_add(self.ns);
        }
    }

    pub fn replace(&mut self, updated: Deadline) {
        self.ns = updated.ns;
        self.absolute = updated.absolute;
        self.arm();
    }

    fn expired(self, kernel: &Kernel<'_>) -> bool {
        let now = if self.absolute && self.realtime {
            kernel.realtime_ns()
        } else {
            crate::timer::monotonic_ns()
        };
        now >= self.ns
    }
}

#[derive(Clone, Copy)]
pub(super) struct Guard {
    pub data: usize,
    pub deadline: Deadline,
}

#[derive(Clone, Copy)]
pub(super) enum Await {
    Immediate(isize),
    Poll {
        target: usize,
        mask: u32,
    },
    Pipe(pipe::PipeIo),
    Socket(network::SocketIo),
    Timer {
        deadline: Deadline,
        start: u32,
        count: u32,
    },
}

impl Await {
    pub fn target(self) -> Option<usize> {
        match self {
            Await::Poll { target, .. } => Some(target),
            Await::Pipe(io) => Some(io.target),
            Await::Socket(io) => Some(io.target),
            _ => None,
        }
    }

    pub fn release(self, kernel: &mut Kernel<'_>) {
        if let Await::Pipe(io) = self {
            io.release(&mut kernel.mem);
        }
        if let Some(target) = self.target() {
            let _ = kernel.put_file(target, None);
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Pending {
    pub owner: usize,
    pub pkru: u32,
    pub slot: usize,
    pub data: usize,
    pub op: usize,
    pub key: u64,
    pub after: u64,
    pub hard: bool,
    pub wait: Await,
    pub guard: Option<Guard>,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum End {
    Normal,
    Expired,
    Teardown,
}

impl Pending {
    pub fn activate(&mut self, sequence: u32) {
        self.after = 0;
        if let Some(guard) = &mut self.guard {
            guard.deadline.arm();
        }
        if let Await::Timer {
            deadline, start, ..
        } = &mut self.wait
        {
            deadline.arm();
            *start = sequence;
        }
    }

    pub fn poll(&mut self, kernel: &mut Kernel<'_>) -> Option<isize> {
        let _rights = kernel.tasks[self.owner].space.scoped_pkru(self.pkru);
        Some(match self.wait {
            Await::Immediate(n) => n,
            Await::Socket(ref mut io) => return io.retry(kernel, self.owner, self.slot),
            Await::Pipe(io) => match io.retry(kernel, self.owner) {
                Ok(n) => n as isize,
                Err(EAGAIN) if !io.nowait => return None,
                Err(e) => e,
            },
            Await::Poll { target, mask } => {
                let bits = kernel.async_ready(target, kernel.tasks[self.owner].pid) & mask;
                if bits == 0 {
                    return None;
                }
                bits as isize
            }
            Await::Timer {
                deadline,
                start,
                count,
            } => {
                let seq = kernel.files.events.uring.rings[self.slot].sequence;
                if count != 0 && seq.wrapping_sub(start) >= count {
                    0
                } else if deadline.expired(kernel) {
                    TIME_EXPIRED
                } else {
                    return None;
                }
            }
        })
    }

    pub fn complete(self, kernel: &mut Kernel<'_>, result: isize, why: End) -> bool {
        let failed = match self.wait {
            Await::Pipe(io) => result < 0 || result as usize != io.bytes,
            // ETIME_SUCCESS preserves the -ETIME CQE, but keeps the link.
            Await::Timer { deadline, .. } if result == TIME_EXPIRED => !deadline.success,
            _ => result < 0,
        };
        kernel.complete_uring(
            self.slot,
            self.data,
            result,
            matches!(self.wait, Await::Timer { .. }),
        );
        if let Some(guard) = self.guard {
            let res = if why == End::Expired {
                TIME_EXPIRED
            } else {
                CANCELLED
            };
            kernel.complete_uring(self.slot, guard.data, res, true);
        }
        self.wait.release(kernel);
        why == End::Teardown || (failed && !self.hard)
    }
}

impl Kernel<'_> {
    // Iterative cancellation keeps the stack bounded. A failed soft link
    // cancels the entire suffix, including any hard links in that suffix.
    pub(super) fn finish_uring(&mut self, mut pos: usize, mut result: isize, mut why: End) {
        loop {
            let uring = &mut self.files.events.uring;
            let Some(p) = uring.waits[pos].take() else {
                return;
            };
            uring.active -= 1;
            uring.rings[p.slot].pending -= 1 + u32::from(p.guard.is_some());
            let cancel = p.complete(self, result, why);
            let uring = &mut self.files.events.uring;
            let Some(next) = uring
                .waits
                .iter()
                .position(|w| w.is_some_and(|w| w.after == p.key))
            else {
                return;
            };
            if !cancel {
                if let Some(child) = &mut uring.waits[next] {
                    child.activate(uring.rings[p.slot].sequence);
                }
                return;
            }
            pos = next;
            result = CANCELLED;
            why = End::Teardown;
        }
    }

    pub fn poll_uring(&mut self) {
        while self.files.events.uring.active != 0 {
            let before = self.files.events.uring.active;
            for pos in 0..IN_FLIGHT {
                let Some(mut p) = self.files.events.uring.waits[pos] else {
                    continue;
                };
                if p.after != 0 {
                    continue;
                }
                if p.guard.is_some_and(|g| g.deadline.expired(self)) {
                    self.finish_uring(pos, CANCELLED, End::Expired);
                } else if let Some(n) = p.poll(self) {
                    self.finish_uring(pos, n, End::Normal);
                } else if matches!(p.wait, Await::Socket(_)) {
                    self.files.events.uring.waits[pos] = Some(p);
                }
            }
            if self.files.events.uring.active == before {
                break;
            }
        }
    }
}
