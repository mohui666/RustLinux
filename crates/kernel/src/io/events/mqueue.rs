//! POSIX queues have a lifetime independent of open descriptions. Unlink
//! drops the name immediately, while existing descriptions can still
//! exchange messages and keep their individual O_NONBLOCK settings.
mod payload;
use super::*;
use crate::{memory::Memory, system::caps};
use core::fmt::{self, Write};
use payload::Message;
use ready::{RDNORM, WRNORM};

const QUEUES: usize = 16;
const DEFAULT_COUNT: usize = 10;
const DEFAULT_SIZE: usize = 8192;
const MAX_COUNT: usize = 32;
const MAX_SIZE: usize = 16 * 1024;
const PRIORITIES: u32 = 32768;
const RLIMIT_MSGQUEUE: usize = 12;
const SIGEV_SIGNAL: u32 = 0;
const SIGEV_NONE: u32 = 1;
const SIGEV_THREAD: u32 = 2;
const STATUS_SIZE: i64 = 80;
const ATTR_SIZE: usize = 64;
const ACCMODE: usize = 3;

#[derive(Clone, Copy, Default)]
struct Notification {
    tgid: usize,
    method: u32,
    signal: u32,
    value: u64,
}

struct Queue {
    name: [u8; NAME],
    name_len: usize,
    meta: Meta,
    ino: u64,
    owner_uid: u32,
    opens: usize,
    notify: Option<Notification>,
    max: usize,
    size: usize,
    count: usize,
    messages: [Message; MAX_COUNT],
}

impl Queue {
    fn empty() -> Self {
        Self {
            name: [0; NAME],
            name_len: 0,
            meta: Meta::default(),
            ino: 0,
            owner_uid: 0,
            opens: 0,
            notify: None,
            max: 0,
            size: 0,
            count: 0,
            messages: [const { Message::EMPTY }; MAX_COUNT],
        }
    }

    fn linked(&self) -> bool {
        self.meta.links != 0
    }

    fn reclaim(&mut self, mem: &mut Memory) {
        if self.linked() || self.opens != 0 {
            return;
        }
        for message in &mut self.messages[..self.count] {
            core::mem::replace(message, Message::EMPTY).release(mem);
        }
        self.count = 0;
        self.max = 0;
        self.notify = None;
    }

    fn name(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or_default()
    }

    fn charge(max: usize, size: usize) -> u64 {
        // Linux reserves worst-case payload plus one msg_msg and one
        // priority tree node per message on LP64, even in an empty queue.
        (max * (size + 48 + 48)) as u64
    }

    fn attrs(&self, flags: usize) -> [u8; ATTR_SIZE] {
        let mut out = [0; ATTR_SIZE];
        for (dst, word) in out.as_chunks_mut::<8>().0.iter_mut().zip([
            flags & NONBLOCK,
            self.max,
            self.size,
            self.count,
        ]) {
            *dst = word.to_le_bytes();
        }
        out
    }

    fn push(&mut self, message: Message) {
        // Sort by increasing priority, newest first within equal priority.
        // Popping the last entry gives strict priority and FIFO tie breaks.
        let at = self.messages[..self.count].partition_point(|m| m.priority < message.priority);
        self.messages[at..=self.count].rotate_right(1);
        self.messages[at] = message;
        self.count += 1;
    }

    fn pop(&mut self, mem: &mut Memory) -> usize {
        self.count -= 1;
        let message = core::mem::replace(&mut self.messages[self.count], Message::EMPTY);
        let n = message.len;
        message.release(mem);
        n
    }
}

pub(super) struct Queues {
    slots: [Queue; QUEUES],
    next_ino: u64,
}
impl Queues {
    pub(super) fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| Queue::empty()),
            next_ino: 1,
        }
    }
    fn find(&self, name: &str) -> Option<usize> {
        self.slots
            .iter()
            .position(|q| q.linked() && q.name() == name)
    }
    pub(super) fn ready(&self, slot: usize) -> u32 {
        let q = &self.slots[slot];
        let read = if q.count != 0 { IN | RDNORM } else { 0 };
        let write = if q.count < q.max { OUT | WRNORM } else { 0 };
        read | write
    }
}

impl Events {
    fn queue(&self, index: usize) -> Result<usize> {
        let Some(Event::Queue(slot)) = self.objects[index] else {
            return Err(EBADF);
        };
        Ok(slot)
    }

    pub(in crate::io) fn proc_event_link(
        &self,
        index: usize,
        out: &mut impl fmt::Write,
    ) -> fmt::Result {
        if let Some(Event::Queue(slot)) = self.objects[index] {
            let q = &self.queues.slots[slot];
            let suffix = if q.linked() { "" } else { " (deleted)" };
            write!(out, "/{}{suffix}", q.name())
        } else {
            write!(
                out,
                "anon_inode:{}",
                self.proc_name(index).ok_or(fmt::Error)?
            )
        }
    }

    pub(in crate::io) fn queue_stat(&self, index: usize) -> Option<Stat> {
        let q = &self.queues.slots[self.queue(index).ok()?];
        Some(Stat {
            dev: 0xfe,
            ino: q.ino,
            nlink: q.meta.links.into(),
            uid: q.meta.uid,
            gid: q.meta.gid,
            mode: q.meta.mode.into(),
            size: STATUS_SIZE,
            blksize: PAGE as i64,
            atime: q.meta.accessed.into(),
            mtime: q.meta.time.into(),
            ctime: q.meta.changed.into(),
            ..Stat::default()
        })
    }

    pub(in crate::io) fn close_queue(
        &mut self,
        index: usize,
        tgid: usize,
        last: bool,
        mem: &mut Memory,
    ) {
        let Ok(slot) = self.queue(index) else { return };
        let q = &mut self.queues.slots[slot];
        // Linux mqueue_flush_file removes a process's registration on
        // closing any descriptor for this queue, including a dup.
        if q.notify.is_some_and(|n| n.tgid == tgid) {
            q.notify = None;
        }
        if last {
            q.opens -= 1;
            q.reclaim(mem);
        }
    }

    fn queue_wake(&mut self, slot: usize, mask: u32) {
        for (index, event) in self.objects.iter().enumerate() {
            if matches!(event, Some(Event::Queue(id)) if *id == slot) {
                self.interests.notify(index, mask);
            }
        }
    }
}

impl Kernel<'_> {
    pub(super) fn mq_call(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        let [fd, b, c, d, e, _] = args;
        if op == MQ_OPEN || op == MQ_UNLINK {
            return self.mq_name(op, fd, b, c, d);
        }
        self.tasks[self.current].mq_receiver = None;
        let deadline = if matches!(op, MQ_TIMEDSEND | MQ_TIMEDRECEIVE) && e != 0 {
            let mut raw = [0; 16];
            self.tasks[self.current].space.read(e, &mut raw)?;
            Some(crate::time::decode(raw)?)
        } else {
            None
        };
        if op == MQ_TIMEDSEND && d as u32 >= PRIORITIES {
            return Err(EINVAL);
        }
        let index = self.file(fd as u32 as usize)?;
        let slot = self.files.events.queue(index)?;
        let flags = self.files.table[index].flags;
        let q = &self.files.events.queues.slots[slot];
        match op {
            MQ_GETSETATTR => self.mq_attrs(slot, index, b, c),
            MQ_NOTIFY => self.mq_notify(slot, b),
            MQ_TIMEDSEND => {
                if flags & ACCMODE == RDONLY {
                    return Err(EBADF);
                }
                if c > q.size {
                    return Err(EMSGSIZE);
                }
                if q.count == q.max {
                    return self.mq_wait(None, flags, deadline);
                }
                self.mq_send(slot, b, c, d as u32)
            }
            MQ_TIMEDRECEIVE => {
                if flags & ACCMODE == WRONLY {
                    return Err(EBADF);
                }
                if c < q.size {
                    return Err(EMSGSIZE);
                }
                if q.count == 0 {
                    return self.mq_wait(Some(slot), flags, deadline);
                }
                self.mq_receive(slot, b, d)
            }
            _ => Err(ENOSYS),
        }
    }

    fn mq_name(
        &mut self,
        op: usize,
        ptr: usize,
        flags: usize,
        mode: usize,
        attr: usize,
    ) -> Result<usize> {
        let task = &self.tasks[self.current];
        let (max, size) = if op == MQ_OPEN && attr != 0 {
            let mut raw = [0; ATTR_SIZE];
            task.space.read(attr, &mut raw)?;
            let fields = raw.as_chunks::<8>().0;
            (
                usize::from_le_bytes(fields[1]),
                usize::from_le_bytes(fields[2]),
            )
        } else {
            (DEFAULT_COUNT, DEFAULT_SIZE)
        };
        let mut raw_name = [0; NAME + 1];
        let name = task.space.cstr(ptr, &mut raw_name)?;
        if name.is_empty() {
            return Err(ENOENT);
        }
        // libc strips the leading slash. The kernel accepts one component.
        if name.contains('/') || matches!(name, "." | "..") {
            return Err(EACCES);
        }
        let flags = flags as u32 as usize;
        let id = task.id;
        let queues = &mut self.files.events.queues;
        let existing = queues.find(name);
        if op == MQ_UNLINK {
            let q = &mut queues.slots[existing.ok_or(ENOENT)?];
            id.owner(q.meta)?;
            q.meta.links = 0;
            q.reclaim(&mut self.mem);
            return Ok(0);
        }
        let access = flags & ACCMODE;
        if access == ACCMODE || flags & !(ACCMODE | CREAT | EXCL | NONBLOCK | CLOEXEC) != 0 {
            return Err(EINVAL);
        }
        let slot = if let Some(slot) = existing {
            if flags & (CREAT | EXCL) == CREAT | EXCL {
                return Err(EEXIST);
            }
            id.permit(queues.slots[slot].meta, [4, 2, 6][access])?;
            slot
        } else {
            if flags & CREAT == 0 {
                return Err(ENOENT);
            }
            if max == 0
                || max > MAX_COUNT
                || size == 0
                || size > MAX_SIZE
                || (!id.has(caps::SYS_RESOURCE) && (max > DEFAULT_COUNT || size > DEFAULT_SIZE))
            {
                return Err(EINVAL);
            }
            let usage: u64 = queues
                .slots
                .iter()
                .filter(|q| q.owner_uid == id.uid)
                .map(|q| Queue::charge(q.max, q.size))
                .sum();
            if usage + Queue::charge(max, size) > task.limits[RLIMIT_MSGQUEUE][0] {
                return Err(EMFILE);
            }
            queues.slots.iter().position(|q| q.max == 0).ok_or(ENOSPC)?
        };
        // Reserve both a descriptor and its open description before
        // publishing a new name. EMFILE must not leak a queue or its charge.
        let fd = self.install_event(Event::Queue(slot), flags | CLOEXEC)?;
        let index = self.file(fd)?;
        self.files.table[index].flags = access | (flags & NONBLOCK);
        let now = self.now() as u32;
        let queues = &mut self.files.events.queues;
        let q = &mut queues.slots[slot];
        if existing.is_none() {
            q.name[..name.len()].copy_from_slice(name.as_bytes());
            q.name_len = name.len();
            q.max = max;
            q.size = size;
            q.owner_uid = id.uid;
            q.meta = Meta {
                flags: 0,
                uid: id.fsuid,
                gid: id.fsgid,
                mode: FILE | (mode as u16 & 0o777 & !id.mask),
                links: 1,
                time: now,
                accessed: now,
                changed: now,
                device: 0,
            };
            q.ino = queues.next_ino;
            queues.next_ino = queues.next_ino.wrapping_add(1);
        }
        q.opens += 1;
        Ok(fd)
    }

    fn mq_attrs(&mut self, slot: usize, index: usize, new: usize, old: usize) -> Result<usize> {
        let space = &mut self.tasks[self.current].space;
        let file = &mut self.files.table[index];
        let next = if new == 0 {
            None
        } else {
            let mut raw = [0; ATTR_SIZE];
            space.read(new, &mut raw)?;
            let flags = usize::from_le_bytes(raw.as_chunks::<8>().0[0]);
            if flags & !NONBLOCK != 0 {
                return Err(EINVAL);
            }
            Some(flags)
        };
        if old != 0 {
            let out = self.files.events.queues.slots[slot].attrs(file.flags);
            space.write(&mut self.mem, old, &out)?;
        }
        if let Some(flags) = next {
            file.flags = (file.flags & !NONBLOCK) | flags;
        }
        Ok(0)
    }

    fn mq_notify(&mut self, slot: usize, addr: usize) -> Result<usize> {
        let t = &self.tasks[self.current];
        let registration = &mut self.files.events.queues.slots[slot].notify;
        if addr == 0 {
            if registration.is_some_and(|n| n.tgid == t.tgid) {
                *registration = None;
            }
            return Ok(0);
        }
        let mut raw = [0; 64];
        t.space.read(addr, &mut raw)?;
        let words = raw.as_chunks::<4>().0;
        let method = u32::from_le_bytes(words[3]);
        let signal = match method {
            SIGEV_NONE => 0,
            SIGEV_SIGNAL => {
                let sig = u32::from_le_bytes(words[2]);
                if sig > 64 {
                    return Err(EINVAL);
                }
                sig
            }
            // Linux SIGEV_THREAD requires a Netlink notification socket.
            SIGEV_THREAD => return Err(EOPNOTSUPP),
            _ => return Err(EINVAL),
        };
        if registration.is_some() {
            return Err(EBUSY);
        }
        *registration = Some(Notification {
            signal,
            method,
            tgid: t.tgid,
            value: u64::from_le_bytes(raw.as_chunks::<8>().0[0]),
        });
        Ok(0)
    }

    fn mq_wait(
        &mut self,
        receiver: Option<usize>,
        flags: usize,
        deadline: Option<u64>,
    ) -> Result<usize> {
        if flags & NONBLOCK != 0 {
            return Err(EAGAIN);
        }
        if let Some(end) = deadline
            && self.clock_ns(0)? >= end
        {
            return Err(ETIMEDOUT);
        }
        let t = &mut self.tasks[self.current];
        if t.pending_signal() {
            return Err(EINTR);
        }
        // The queue inode remains unique across unlink and slot reuse.
        t.mq_receiver = receiver.map(|slot| self.files.events.queues.slots[slot].ino as usize);
        t.state = State::Io;
        Ok(0)
    }

    fn mq_send(&mut self, slot: usize, addr: usize, len: usize, priority: u32) -> Result<usize> {
        let message = Message::load(
            &self.tasks[self.current].space,
            &mut self.mem,
            addr,
            len,
            priority,
        )?;
        let now = self.now() as u32;
        let q = &mut self.files.events.queues.slots[slot];
        q.push(message);
        q.meta.time = now;
        q.meta.changed = now;
        // Only the first transition to nonempty fires a registration.
        // A waiting receiver takes precedence and leaves it armed.
        if q.count == 1
            && q.notify.is_some()
            && !self.tasks.iter().any(|t| {
                t.mq_receiver == Some(q.ino as usize) && matches!(t.state, State::Ready | State::Io)
            })
            && let Some(n) = q.notify.take()
            && n.signal != 0
        {
            self.notify_mqueue(n.tgid, n.signal as usize, n.value);
        }
        self.files.events.queue_wake(slot, IN | RDNORM);
        Ok(0)
    }

    fn mq_receive(&mut self, slot: usize, addr: usize, priority: usize) -> Result<usize> {
        let now = self.now() as u32;
        let q = &mut self.files.events.queues.slots[slot];
        q.messages[q.count - 1].copy_out(
            &mut self.tasks[self.current].space,
            &mut self.mem,
            addr,
            priority,
        )?;
        let len = q.pop(&mut self.mem);
        q.meta.accessed = now;
        q.meta.time = now;
        q.meta.changed = now;
        self.files.events.queue_wake(slot, OUT | WRNORM);
        Ok(len)
    }

    // read(2) on a Linux queue descriptor returns its status line. Actual
    // payloads are available only through mq_timedreceive.
    pub(super) fn mq_status(
        &mut self,
        slot: usize,
        index: usize,
        addr: usize,
        count: usize,
        op: usize,
    ) -> Result<usize> {
        let file = &mut self.files.table[index];
        if op == WRITE {
            return Err(if file.flags & ACCMODE == RDONLY {
                EBADF
            } else {
                EINVAL
            });
        }
        if file.flags & ACCMODE == WRONLY {
            return Err(EBADF);
        }
        let q = &self.files.events.queues.slots[slot];
        let size: usize = q.messages[..q.count].iter().map(|m| m.len).sum();
        let n = q.notify.unwrap_or_default();
        let mut out = crate::syscall::Text::new();
        writeln!(
            out,
            "QSIZE:{size:<10} NOTIFY:{:<5} SIGNO:{:<5} NOTIFY_PID:{:<6}",
            n.method, n.signal, n.tgid
        )
        .map_err(|_| EIO)?;
        let remaining = out.as_bytes().get(file.pos..).unwrap_or_default();
        let len = count.min(remaining.len());
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, &remaining[..len])?;
        file.pos += len;
        Ok(len)
    }
}
