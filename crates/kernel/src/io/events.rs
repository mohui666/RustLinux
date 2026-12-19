//! Native event descriptors. All persistent state is indexed by open file
//! description, not by a process's fd. dup and fork therefore share counters,
//! timer expirations, and epoll interests until the last reference is closed.
mod aio;
mod epoll;
mod fanotify;
mod fdinfo;
pub(crate) mod inotify;
mod mqueue;
mod perf;
mod pidfd;
mod ready;
mod uffd;
mod uring;
use super::*;
use epoll::Interests;
pub(crate) use perf::Stats as PerfStats;
use ready::{IN, OUT};
pub(crate) use uffd::PendingFault;

const NANOS_PER_SECOND: u64 = 1_000_000_000;
const EFD_SEMAPHORE: usize = 1;
const TFD_TIMER_ABSTIME: usize = 1;

#[derive(Clone, Copy)]
enum Event {
    Counter { value: u64, semaphore: bool },
    Timer(Timer),
    Fanotify(usize),
    Inotify(usize),
    Userfault(uffd::Context),
    Uring(usize),
    Queue(usize),
    Perf(usize),
    Pid(usize, Option<i32>),
    Signal { mask: u64 },
    Epoll { cursor: usize },
}

pub(super) struct Events {
    aio: aio::Aio,
    uring: uring::Rings,
    objects: [Option<Event>; FILES],
    interests: Interests,
    fans: fanotify::Fans,
    monitors: inotify::Monitors,
    queues: mqueue::Queues,
    perf: perf::Counters,
    uffd: uffd::Registry,
    fault_order: u64,
}

impl Events {
    pub(super) fn new() -> Self {
        Self {
            aio: aio::Aio::new(),
            uring: uring::Rings::new(),
            objects: [None; FILES],
            interests: Interests::new(),
            fans: fanotify::Fans::new(),
            monitors: inotify::Monitors::new(),
            queues: mqueue::Queues::new(),
            perf: perf::Counters::new(),
            uffd: uffd::Registry::new(),
            fault_order: 0,
        }
    }
    fn proc_name(&self, index: usize) -> Option<&'static str> {
        Some(match self.objects.get(index)?.as_ref()? {
            Event::Counter { .. } => "[eventfd]",
            Event::Timer(_) => "[timerfd]",
            Event::Fanotify(_) => "[fanotify]",
            Event::Inotify(_) => "inotify",
            Event::Userfault(_) => "[userfaultfd]",
            Event::Uring(_) => "[io_uring]",
            Event::Queue(_) => return None,
            Event::Perf(_) => "[perf_event]",
            Event::Pid(..) => "[pidfd]",
            Event::Signal { .. } => "[signalfd]",
            Event::Epoll { .. } => "[eventpoll]",
        })
    }
    pub(super) fn is_ring(&self, index: usize) -> bool {
        matches!(self.objects[index], Some(Event::Uring(_)))
    }

    pub(super) fn close(&mut self, index: usize) {
        if let Some(Event::Inotify(slot)) = self.objects[index] {
            self.monitors.close(slot);
        }
        self.objects[index] = None;
        self.interests.close(index);
    }
}

// Expirations are calculated from the original deadline. An interval that
// fires during a delayed reader's time slice is neither lost nor rescheduled
// relative to the read.
#[derive(Clone, Copy)]
struct Timer {
    clock: usize,
    absolute: bool,
    deadline: Option<u64>,
    period: u64,
}

fn put_time(data: &mut [u8], ns: u64, unit: u64) {
    data[..8].copy_from_slice(&(ns / NANOS_PER_SECOND).to_le_bytes());
    data[8..16].copy_from_slice(&((ns % NANOS_PER_SECOND) / unit).to_le_bytes());
}

impl Timer {
    fn now(self, kernel: &Kernel<'_>) -> Result<u64> {
        // Relative realtime timers are insensitive to wall clock changes.
        kernel.clock_ns(if self.clock == 0 && !self.absolute {
            1
        } else {
            self.clock
        })
    }
    fn pending(self, now: u64) -> u64 {
        let Some(elapsed) = self.deadline.and_then(|at| now.checked_sub(at)) else {
            return 0;
        };
        elapsed
            .checked_div(self.period)
            .unwrap_or(0)
            .saturating_add(1)
    }
    fn next(self, now: u64) -> Option<u64> {
        let at = self.deadline?;
        if at > now {
            return Some(at);
        }
        if self.period == 0 {
            return None;
        }
        now.checked_add(self.period - (now - at) % self.period)
    }
    fn remaining(self, now: u64) -> [u8; 32] {
        let mut data = [0; 32];
        put_time(&mut data[..16], self.period, 1);
        put_time(&mut data[16..], self.next(now).unwrap_or(now) - now, 1);
        data
    }
}

impl Kernel<'_> {
    pub fn event_call(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        let [a, b, c, d, ..] = args;
        match op {
            USERFAULTFD => self.uffd_open(a),
            PERF_EVENT_OPEN => self.perf_open(args),
            PIDFD_OPEN | PIDFD_GETFD | PIDFD_SEND_SIGNAL => self.pidfd_call(op, args),
            MQ_OPEN | MQ_UNLINK | MQ_TIMEDSEND | MQ_TIMEDRECEIVE | MQ_NOTIFY | MQ_GETSETATTR => {
                self.mq_call(op, args)
            }
            FANOTIFY_INIT | FANOTIFY_MARK => self.fanotify_call(op, args),
            INOTIFY_INIT | INOTIFY_INIT1 | INOTIFY_ADD_WATCH | INOTIFY_RM_WATCH => {
                self.inotify_call(op, args)
            }
            POLL | PPOLL | PSELECT6 | EPOLL_WAIT | EPOLL_PWAIT | EPOLL_PWAIT2 => {
                self.event_wait(op, args)
            }
            EPOLL_CREATE | EPOLL_CREATE1 => {
                if op == EPOLL_CREATE && a as i32 <= 0 {
                    return Err(EINVAL);
                }
                let flags = if op == EPOLL_CREATE1 { a } else { 0 };
                if flags & !CLOEXEC != 0 {
                    return Err(EINVAL);
                }
                self.install_event(Event::Epoll { cursor: 0 }, flags)
            }
            EPOLL_CTL => self.epoll_ctl(a, b, c, d),
            SIGNALFD | SIGNALFD4 => {
                self.signal_fd(a as i32, b, c, if op == SIGNALFD4 { d } else { 0 })
            }
            EVENTFD | EVENTFD2 => {
                let flags = if op == EVENTFD2 { b } else { 0 };
                if flags & !(EFD_SEMAPHORE | NONBLOCK | CLOEXEC) != 0 {
                    return Err(EINVAL);
                }
                self.install_event(
                    Event::Counter {
                        value: u64::from(a as u32),
                        semaphore: flags & EFD_SEMAPHORE != 0,
                    },
                    flags,
                )
            }
            TIMERFD_CREATE => {
                if !matches!(a, 0 | 1 | 7) || b & !(NONBLOCK | CLOEXEC) != 0 {
                    return Err(EINVAL);
                }
                self.install_event(
                    Event::Timer(Timer {
                        clock: a,
                        absolute: false,
                        deadline: None,
                        period: 0,
                    }),
                    b,
                )
            }
            TIMERFD_GETTIME | TIMERFD_SETTIME => self.timer_control(op, a, b, c, d),
            _ => Err(ENOSYS),
        }
    }

    fn install_event(&mut self, event: Event, flags: usize) -> Result<usize> {
        let fd = self.free_fd()?;
        let index = self.files.available()?;
        self.install_event_at(fd, index, event, flags);
        Ok(fd)
    }

    fn install_event_at(&mut self, fd: usize, index: usize, event: Event, flags: usize) {
        self.files.events.objects[index] = Some(event);
        self.files.table[index] = File {
            kind: Kind::Event,
            flags: RDWR | (flags & NONBLOCK),
            refs: 1,
            ..File::default()
        };
        let task = &mut self.tasks[self.current];
        self.files.views[task.files_id].fds[fd] = Some(index);
        if flags & CLOEXEC != 0 {
            self.files.views[task.files_id].cloexec |= 1 << fd;
        }
    }

    fn signal_fd(&mut self, fd: i32, ptr: usize, size: usize, flags: usize) -> Result<usize> {
        if size != size_of::<u64>() {
            return Err(EINVAL);
        }
        let mut raw = [0; 8];
        self.tasks[self.current].space.read(ptr, &mut raw)?;
        if flags & !(NONBLOCK | CLOEXEC) != 0 {
            return Err(EINVAL);
        }
        let mask = u64::from_le_bytes(raw) & !crate::signal::UNBLOCKABLE;
        if fd == -1 {
            return self.install_event(Event::Signal { mask }, flags);
        }
        // Only the mask can be changed. Duplicates reference the same
        // signalfd, with per-descriptor close-on-exec state left intact.
        let index = self.file(fd as usize)?;
        let Some(Event::Signal { mask: saved }) = &mut self.files.events.objects[index] else {
            return Err(EINVAL);
        };
        *saved = mask;
        self.files
            .events
            .interests
            .notify(index, IN | ready::RDNORM);
        Ok(fd as usize)
    }

    fn timer_control(
        &mut self,
        op: usize,
        fd: usize,
        b: usize,
        c: usize,
        d: usize,
    ) -> Result<usize> {
        let index = self.file(fd)?;
        let Some(Event::Timer(mut timer)) = self.files.events.objects[index] else {
            return Err(EINVAL);
        };
        let old = timer.remaining(timer.now(self)?);
        if op == TIMERFD_GETTIME {
            self.tasks[self.current]
                .space
                .write(&mut self.mem, b, &old)?;
            return Ok(0);
        }
        if b & !TFD_TIMER_ABSTIME != 0 {
            return Err(EINVAL);
        }
        let mut raw = [0; 32];
        self.tasks[self.current].space.read(c, &mut raw)?;
        let times = raw.as_chunks::<16>().0;
        timer.period = crate::time::decode(times[0])?;
        let ns = crate::time::decode(times[1])?;
        timer.absolute = b & TFD_TIMER_ABSTIME != 0;
        timer.deadline = if ns == 0 {
            None
        } else if timer.absolute {
            Some(ns)
        } else {
            Some(timer.now(self)?.saturating_add(ns))
        };
        if d != 0 {
            self.tasks[self.current]
                .space
                .write(&mut self.mem, d, &old)?;
        }
        self.files.events.objects[index] = Some(Event::Timer(timer));
        self.files.events.interests.notify(index, IN);
        Ok(0)
    }

    fn block_event_io(&mut self, index: usize) -> Result<usize> {
        if self.files.table[index].flags & NONBLOCK != 0 {
            return Err(EAGAIN);
        }
        let task = &mut self.tasks[self.current];
        if task.pending_signal() {
            return Err(EINTR);
        }
        task.state = State::Io;
        Ok(0)
    }

    pub(super) fn event_io(
        &mut self,
        index: usize,
        addr: usize,
        count: usize,
        op: usize,
    ) -> Result<usize> {
        if let Some(Event::Userfault(ctx)) = self.files.events.objects[index] {
            return self.uffd_read(index, ctx, addr, count, op);
        }
        if let Some(Event::Perf(slot)) = self.files.events.objects[index] {
            return self.perf_read(slot, addr, count, op);
        }
        if let Some(Event::Queue(slot)) = self.files.events.objects[index] {
            return self.mq_status(slot, index, addr, count, op);
        }
        if let Some(Event::Fanotify(slot)) = self.files.events.objects[index] {
            return self.fanotify_io(slot, index, addr, count, op);
        }
        if let Some(Event::Inotify(slot)) = self.files.events.objects[index] {
            return self.inotify_io(slot, index, addr, count, op);
        }
        if op == READ
            && let Some(Event::Signal { mask }) = self.files.events.objects[index]
        {
            return self.read_signalfd(
                mask,
                addr,
                count,
                self.files.table[index].flags & NONBLOCK != 0,
            );
        }
        if count < 8 {
            return Err(EINVAL);
        }
        let mut event = self.files.events.objects[index].ok_or(EBADF)?;
        let output = match &mut event {
            Event::Counter { value, semaphore } if op == READ => {
                if *value == 0 {
                    return self.block_event_io(index);
                }
                let n = if *semaphore { 1 } else { *value };
                *value -= n;
                Some(n)
            }
            Event::Counter { value, .. } => {
                if count != 8 {
                    return Err(EINVAL);
                }
                let mut buf = [0; 8];
                self.tasks[self.current].space.read(addr, &mut buf)?;
                let n = u64::from_le_bytes(buf);
                if n == u64::MAX {
                    return Err(EINVAL);
                }
                if n >= u64::MAX - *value {
                    return self.block_event_io(index);
                }
                *value += n;
                None
            }
            Event::Timer(timer) if op == READ => {
                let now = timer.now(self)?;
                let n = timer.pending(now);
                if n == 0 {
                    return self.block_event_io(index);
                }
                timer.deadline = timer.next(now);
                Some(n)
            }
            _ => return Err(EINVAL),
        };
        if let Some(n) = output {
            self.tasks[self.current]
                .space
                .write(&mut self.mem, addr, &n.to_le_bytes())?;
        }
        self.files.events.objects[index] = Some(event);
        let wake = match event {
            Event::Counter { .. } if op == READ => OUT,
            _ => IN,
        };
        self.files.events.interests.notify(index, wake);
        Ok(8)
    }

    fn notify_counter(&mut self, index: usize) {
        let events = &mut self.files.events;
        if let Some(Event::Counter { value, .. }) = &mut events.objects[index] {
            *value = value.saturating_add(1);
            events.interests.notify(index, IN);
        }
    }

    fn async_ready(&self, target: usize, submitter: usize) -> u32 {
        match self.files.events.objects[target] {
            Some(Event::Signal { mask }) => self
                .tasks
                .iter()
                .find(|t| t.pid == submitter && t.alive())
                .map_or(ready::HUP, |t| {
                    u32::from(t.signalfd_ready(mask)) * (IN | ready::RDNORM)
                }),
            _ => self.readiness(target).unwrap_or(ready::ERR),
        }
    }

    fn event_ready(&self, index: usize) -> Result<u32> {
        match self.files.events.objects[index].ok_or(EBADF)? {
            Event::Counter { value, .. } => Ok((u32::from(value != 0) * IN)
                | (u32::from(value < u64::MAX - 1) * OUT)
                | (u32::from(value == u64::MAX) * ready::ERR)),
            Event::Timer(timer) => Ok(u32::from(timer.pending(timer.now(self)?) != 0) * IN),
            Event::Epoll { .. } => self.epoll_ready(index),
            Event::Signal { mask } => {
                Ok(u32::from(self.tasks[self.current].signalfd_ready(mask)) * (IN | ready::RDNORM))
            }
            Event::Fanotify(slot) => Ok(self.files.events.fans.ready(slot)),
            Event::Inotify(slot) => Ok(self.files.events.monitors.ready(slot)),
            Event::Uring(slot) => Ok(self.files.events.uring.ready(slot)),
            Event::Queue(slot) => Ok(self.files.events.queues.ready(slot)),
            Event::Userfault(ctx) => Ok(self.uffd_ready(index, ctx)),
            Event::Perf(slot) => Ok(self.files.events.perf.ready(slot)),
            Event::Pid(pid, _) => Ok(self.pidfd_ready(pid)),
        }
    }
}
