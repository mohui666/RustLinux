//! Inode-based watches and ordered Linux inotify records. A monitor belongs
//! to an open description and is retained across dup and fork. Its marks
//! do not keep the watched inode or its last directory link alive.
mod queue;
use super::*;
use queue::Queue;
use ready::RDNORM;

pub(crate) const IN_ACCESS: u32 = 0x1;
pub(crate) const IN_MODIFY: u32 = 0x2;
pub(crate) const IN_ATTRIB: u32 = 0x4;
pub(crate) const IN_CLOSE_WRITE: u32 = 0x8;
pub(crate) const IN_CLOSE_NOWRITE: u32 = 0x10;
pub(crate) const IN_OPEN: u32 = 0x20;
const IN_MOVED_FROM: u32 = 0x40;
const IN_MOVED_TO: u32 = 0x80;
pub(crate) const IN_CREATE: u32 = 0x100;
pub(crate) const IN_DELETE: u32 = 0x200;
const IN_DELETE_SELF: u32 = 0x400;
const IN_MOVE_SELF: u32 = 0x800;
const IN_ALL_EVENTS: u32 = 0xfff;
const IN_UNMOUNT: u32 = 0x2000;
const IN_Q_OVERFLOW: u32 = 0x4000;
const IN_IGNORED: u32 = 0x8000;
const IN_ONLYDIR: u32 = 0x0100_0000;
const IN_DONT_FOLLOW: u32 = 0x0200_0000;
const IN_EXCL_UNLINK: u32 = 0x0400_0000;
const IN_MASK_CREATE: u32 = 0x1000_0000;
const IN_MASK_ADD: u32 = 0x2000_0000;
const IN_ISDIR: u32 = 0x4000_0000;
const IN_ONESHOT: u32 = 0x8000_0000;
const OPTIONS: u32 =
    IN_ONLYDIR | IN_DONT_FOLLOW | IN_MASK_CREATE | IN_MASK_ADD | IN_EXCL_UNLINK | IN_ONESHOT;
const REPORTS: u32 = IN_UNMOUNT | IN_Q_OVERFLOW | IN_IGNORED | IN_ISDIR;
const INSTANCES: usize = 8;
const MARKS: usize = 32;

#[derive(Clone, Copy)]
struct Watch {
    node: u16,
    wd: i32,
    mask: u32,
}

struct Monitor {
    index: Option<usize>,
    next: i32,
    marks: [Option<Watch>; MARKS],
    queue: Queue,
}
impl Monitor {
    const fn new() -> Self {
        Self {
            index: None,
            next: 1,
            marks: [None; MARKS],
            queue: Queue::new(),
        }
    }
    fn add(&mut self, node: u16, mask: u32) -> Result<usize> {
        let saved = mask & (IN_ALL_EVENTS | IN_EXCL_UNLINK | IN_ONESHOT);
        if let Some(watch) = self.marks.iter_mut().flatten().find(|w| w.node == node) {
            if mask & IN_MASK_CREATE != 0 {
                return Err(EEXIST);
            }
            watch.mask = if mask & IN_MASK_ADD != 0 {
                watch.mask | saved
            } else {
                saved
            };
            return Ok(watch.wd as usize);
        }
        let pos = self.marks.iter().position(Option::is_none).ok_or(ENOSPC)?;
        let wd = loop {
            let id = self.next;
            self.next = id.checked_add(1).unwrap_or(1);
            if !self.marks.iter().flatten().any(|w| w.wd == id) {
                break id;
            }
        };
        self.marks[pos] = Some(Watch {
            node,
            wd,
            mask: saved,
        });
        Ok(wd as usize)
    }

    fn forget(&mut self, slot: usize) -> bool {
        if let Some(removed) = self.marks[slot].take() {
            self.queue.push(removed.wd, IN_IGNORED, 0, "")
        } else {
            false
        }
    }

    fn send(&mut self, event: &Notice<'_>) -> bool {
        let Some(slot) = self
            .marks
            .iter()
            .position(|m| m.is_some_and(|w| w.node == event.node))
        else {
            return false;
        };
        let Some(watch) = self.marks[slot] else {
            return false;
        };
        if event.deleted && watch.mask & IN_EXCL_UNLINK != 0 {
            return false;
        }
        let mut added = false;
        let matched = event.mask & (watch.mask & IN_ALL_EVENTS | IN_UNMOUNT);
        if matched != 0 {
            added = self.queue.push(
                watch.wd,
                matched | (event.mask & IN_ISDIR),
                event.cookie,
                event.name,
            );
        }
        if event.mask & (IN_DELETE_SELF | IN_UNMOUNT) != 0
            || matched != 0 && watch.mask & IN_ONESHOT != 0
        {
            added |= self.forget(slot);
        }
        added
    }
}

struct Notice<'a> {
    node: u16,
    name: &'a str,
    mask: u32,
    cookie: u32,
    deleted: bool,
}

pub(super) struct Monitors {
    slots: [Monitor; INSTANCES],
    active: usize,
    cookie: u32,
}
impl Monitors {
    pub(super) const fn new() -> Self {
        Self {
            slots: [const { Monitor::new() }; INSTANCES],
            active: 0,
            cookie: 0,
        }
    }
    pub(super) fn close(&mut self, slot: usize) {
        let m = &mut self.slots[slot];
        m.index = None;
        m.next = 1;
        m.marks.fill(None);
        m.queue.clear();
        self.active -= 1;
    }
    pub(super) fn ready(&self, slot: usize) -> u32 {
        if self.slots[slot].queue.len() == 0 {
            0
        } else {
            IN | RDNORM
        }
    }
}

impl Events {
    fn notice(&mut self, event: Notice<'_>) {
        for monitor in &mut self.monitors.slots {
            if let Some(index) = monitor.index
                && monitor.send(&event)
            {
                self.interests.notify(index, IN | RDNORM);
            }
        }
    }
}

impl Kernel<'_> {
    pub(super) fn proc_inotify(
        &self,
        slot: usize,
        out: &mut impl core::fmt::Write,
    ) -> core::fmt::Result {
        for w in self.files.events.monitors.slots[slot]
            .marks
            .iter()
            .flatten()
        {
            let (ino, dev) = self.fdinfo_node(w.node);
            writeln!(
                out,
                "inotify wd:{:x} ino:{ino:x} sdev:{dev:x} mask:{:x} ignored_mask:0",
                w.wd, w.mask
            )?;
        }
        Ok(())
    }

    pub(super) fn inotify_call(&mut self, op: usize, [a, b, c, ..]: [usize; 6]) -> Result<usize> {
        if op == INOTIFY_INIT || op == INOTIFY_INIT1 {
            let flags = if op == INOTIFY_INIT1 { a } else { 0 };
            if flags & !(NONBLOCK | CLOEXEC) != 0 {
                return Err(EINVAL);
            }
            let slot = self
                .files
                .events
                .monitors
                .slots
                .iter()
                .position(|m| m.index.is_none())
                .ok_or(EMFILE)?;
            let fd = self.install_event(Event::Inotify(slot), flags)?;
            let index = self.file(fd)?;
            self.files.table[index].flags = RDONLY | (flags & NONBLOCK);
            let monitors = &mut self.files.events.monitors;
            monitors.slots[slot].index = Some(index);
            monitors.active += 1;
            return Ok(fd);
        }
        let index = self.file(a)?;
        let Some(Event::Inotify(slot)) = self.files.events.objects[index] else {
            return Err(EINVAL);
        };
        if op == INOTIFY_RM_WATCH {
            let events = &mut self.files.events;
            let monitor = &mut events.monitors.slots[slot];
            let pos = monitor
                .marks
                .iter()
                .position(|w| w.is_some_and(|w| w.wd == b as i32))
                .ok_or(EINVAL)?;
            if monitor.forget(pos) {
                events.interests.notify(index, IN | RDNORM);
            }
            return Ok(0);
        }
        let mask = c as u32;
        if mask & IN_ALL_EVENTS == 0
            || mask & !(IN_ALL_EVENTS | OPTIONS | REPORTS) != 0
            || mask & (IN_MASK_ADD | IN_MASK_CREATE) == (IN_MASK_ADD | IN_MASK_CREATE)
        {
            return Err(EINVAL);
        }
        let task = &self.tasks[self.current];
        let mut bytes = [0; MAX_PATH];
        let path = task.space.cstr(b, &mut bytes)?;
        let node = if mask & IN_DONT_FOLLOW != 0 {
            self.nofollow(path)?
        } else {
            self.resolve(path)?
        };
        let meta = self.fs.meta(node)?;
        if mask & IN_ONLYDIR != 0 && meta.mode & 0xf000 != DIR {
            return Err(ENOTDIR);
        }
        self.fs.permit(node, &task.id, 4)?;
        self.files.events.monitors.slots[slot].add(node, mask)
    }

    pub(super) fn inotify_io(
        &mut self,
        slot: usize,
        index: usize,
        addr: usize,
        count: usize,
        op: usize,
    ) -> Result<usize> {
        if op != READ {
            return Err(EBADF);
        }
        let queue = &mut self.files.events.monitors.slots[slot].queue;
        let bytes = queue.peek(count)?;
        if bytes.is_empty() {
            return self.block_event_io(index);
        }
        let n = bytes.len();
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, bytes)?;
        queue.consume(n);
        Ok(n)
    }

    pub(super) fn notification_ioctl(
        &mut self,
        index: usize,
        req: usize,
        ptr: usize,
    ) -> Result<usize> {
        if req != 0x541b {
            return Err(ENOTTY);
        }
        let events = &self.files.events;
        let bytes = match events.objects[index] {
            Some(Event::Inotify(slot)) => events.monitors.slots[slot].queue.len(),
            Some(Event::Fanotify(slot)) => events.fans.bytes(slot),
            _ => return Err(ENOTTY),
        } as i32;
        self.tasks[self.current]
            .space
            .write(&mut self.mem, ptr, &bytes.to_le_bytes())?;
        Ok(0)
    }

    fn dir_flag(&self, node: u16) -> u32 {
        if self.fs.is_dir(node).unwrap_or(false) {
            IN_ISDIR
        } else {
            0
        }
    }

    pub(crate) fn notify_node(&mut self, node: u16, mask: u32) {
        if self.files.events.monitors.active == 0 {
            return;
        }
        let dir = if mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_UNMOUNT) != 0 {
            0
        } else {
            self.dir_flag(node)
        };
        self.files.events.notice(Notice {
            node,
            name: "",
            mask: mask | dir,
            cookie: 0,
            deleted: false,
        });
    }

    pub(crate) fn notify_entry(&mut self, parent: u16, node: u16, name: &str, mask: u32) {
        if self.files.events.monitors.active == 0 {
            if mask == IN_DELETE && self.files.events.fans.active != 0 {
                self.notify_unlinked(node);
            }
            return;
        }
        let dir = self.dir_flag(node);
        if parent != 0 && !name.is_empty() {
            self.files.events.notice(Notice {
                node: parent,
                name,
                mask: mask | dir,
                cookie: 0,
                deleted: false,
            });
        }
        match mask {
            IN_DELETE => {
                self.notify_node(node, IN_ATTRIB);
                self.notify_unlinked(node);
            }
            IN_CREATE => {}
            _ => self.notify_node(node, mask),
        }
    }

    pub(crate) fn notify_move(
        &mut self,
        from: (u16, &str),
        to: (u16, &str),
        node: u16,
        replaced: Option<u16>,
    ) {
        if self.files.events.monitors.active == 0 {
            if let Some(old) = replaced
                && self.files.events.fans.active != 0
            {
                self.notify_unlinked(old);
            }
            return;
        }
        let dir = self.dir_flag(node);
        let events = &mut self.files.events;
        let cookie = events.monitors.cookie.wrapping_add(1).max(1);
        events.monitors.cookie = cookie;
        for ((parent, name), mask) in [(from, IN_MOVED_FROM), (to, IN_MOVED_TO)] {
            events.notice(Notice {
                node: parent,
                name,
                mask: mask | dir,
                cookie,
                deleted: false,
            });
        }
        if let Some(old) = replaced {
            self.notify_node(old, IN_ATTRIB);
            self.notify_unlinked(old);
        }
        self.notify_node(node, IN_MOVE_SELF);
    }

    pub(crate) fn notify_unlinked(&mut self, node: u16) {
        if (self.files.events.monitors.active != 0 || self.files.events.fans.active != 0)
            && self.fs.meta(node).is_ok_and(|m| m.links == 0)
            && self.unused(node)
        {
            self.files.events.fans.forget(|n| n == node);
            self.notify_node(node, IN_DELETE_SELF);
        }
    }

    pub(crate) fn notify_file(&mut self, index: usize, mask: u32) {
        let events = &self.files.events;
        if events.fans.silent[index] || (events.monitors.active == 0 && events.fans.active == 0) {
            return;
        }
        let file = self.files.table[index];
        let (Kind::Disk(node) | Kind::Terminal(node, _) | Kind::Device(node, _)) = file.kind else {
            return;
        };
        if file.flags & O_PATH != 0 {
            return;
        }
        self.notify_named(node, Some(self.files.names[index]), mask);
    }

    pub(crate) fn notify_named(&mut self, node: u16, entry: Option<crate::vfs::Name>, mask: u32) {
        if self.files.events.fans.active != 0
            && let Some(name) = entry
        {
            self.fan_notify(node, name, mask);
        }
        if self.files.events.monitors.active == 0 {
            return;
        }
        if let Some(entry) = entry
            && entry.parent != 0
            && let Ok(name) = entry.as_str()
            && !name.is_empty()
        {
            let dir = self.dir_flag(node);
            self.files.events.notice(Notice {
                node: entry.parent,
                name,
                mask: mask | dir,
                cookie: 0,
                deleted: entry.is_deleted(),
            });
        }
        self.notify_node(node, mask);
    }
}

impl Kernel<'_> {
    pub(crate) fn notify_unmount(&mut self, volume: usize) {
        let events = &mut self.files.events;
        events.fans.forget(|n| usize::from(n >> 13) == volume);
        for monitor in &mut events.monitors.slots {
            let Some(index) = monitor.index else {
                continue;
            };
            let mut changed = false;
            for slot in 0..MARKS {
                if let Some(watch) = monitor.marks[slot]
                    && usize::from(watch.node >> 13) == volume
                {
                    changed |= monitor.queue.push(watch.wd, IN_UNMOUNT, 0, "");
                    changed |= monitor.forget(slot);
                }
            }
            if changed {
                events.interests.notify(index, IN | RDNORM);
            }
        }
    }
}
