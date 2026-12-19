//! Descriptor-based fanotify notifications. Marks follow inodes; queued
//! records retain the exact selected name and a reference to the inode.
mod delivery;
use super::*;
use crate::vfs::Name;
use inotify::{IN_ACCESS, IN_CLOSE_NOWRITE, IN_CLOSE_WRITE, IN_MODIFY, IN_OPEN};

const GROUPS: usize = 4;
const MARKS: usize = 32;
const RECORDS: usize = 16;
const SIZE: usize = 24;

const FAN_CLOEXEC: usize = 1;
const FAN_NONBLOCK: usize = 2;
const REPORT_TID: usize = 0x100;
const REPORT_FD_ERROR: usize = 0x2000;
const ADD: u32 = 1;
const REMOVE: u32 = 2;
const DONT_FOLLOW: u32 = 4;
const ONLYDIR: u32 = 8;
const IGNORED_MASK: u32 = 0x20;
const SURVIVE: u32 = 0x40;
const FLUSH: u32 = 0x80;
const OVERFLOW: u32 = 0x4000;
const CHILD: u32 = 0x0800_0000;
const ONDIR: u32 = 0x4000_0000;
const SUPPORTED: u32 = IN_ACCESS | IN_MODIFY | IN_CLOSE_WRITE | IN_CLOSE_NOWRITE | IN_OPEN;

#[derive(Clone, Copy, Default)]
struct Mark {
    node: u16,
    mask: u32,
    ignored: u32,
    survive: bool,
}

#[derive(Clone, Copy)]
struct Record {
    node: u16,
    name: Name,
    mask: u32,
    pid: usize,
}

struct Group {
    index: Option<usize>,
    flags: usize,
    mode: usize,
    marks: [Option<Mark>; MARKS],
    queue: [Option<Record>; RECORDS],
    head: usize,
    count: usize,
    overflow: bool,
}

impl Group {
    const EMPTY: Self = Self {
        index: None,
        flags: 0,
        mode: 0,
        marks: [None; MARKS],
        queue: [None; RECORDS],
        head: 0,
        count: 0,
        overflow: false,
    };

    fn change(&mut self, node: u16, flags: u32, mask: u32) -> Result<usize> {
        let pos = self
            .marks
            .iter()
            .position(|m| m.is_some_and(|mark| mark.node == node));
        let pos = match pos {
            Some(i) => i,
            None if flags & REMOVE != 0 => return Err(ENOENT),
            None => self.marks.iter().position(Option::is_none).ok_or(ENOSPC)?,
        };
        let mark = self.marks[pos].get_or_insert(Mark {
            node,
            ..Mark::default()
        });
        let bits = if flags & IGNORED_MASK != 0 {
            if flags & ADD != 0 {
                mark.survive = flags & SURVIVE != 0;
            }
            &mut mark.ignored
        } else {
            &mut mark.mask
        };
        if flags & ADD != 0 {
            *bits |= mask;
        } else {
            *bits &= !mask;
        }
        if mark.mask | mark.ignored == 0 {
            self.marks[pos] = None;
        }
        Ok(0)
    }

    fn matches(&mut self, item: &Record, directory: bool) -> bool {
        let mut watch = 0;
        let mut ignore = 0;
        for m in self.marks.iter_mut().flatten() {
            if m.node != item.node && !(m.node == item.name.parent && m.mask & CHILD != 0) {
                continue;
            }
            if item.mask & IN_MODIFY != 0 && !m.survive {
                m.ignored = 0;
            }
            ignore |= m.ignored;
            if !directory || m.mask & ONDIR != 0 {
                watch |= m.mask;
            }
        }
        watch & !ignore & item.mask != 0
    }

    fn push(&mut self, item: Record) -> bool {
        if self.overflow {
            return false;
        }
        let next = (self.head + self.count) % RECORDS;
        if let Some(last) = &mut self.queue[(next + RECORDS - 1) % RECORDS]
            && last.node == item.node
            && last.name == item.name
            && last.pid == item.pid
        {
            last.mask |= item.mask;
            return false;
        }
        if self.count == RECORDS {
            self.overflow = true;
        } else {
            self.queue[next] = Some(item);
            self.count += 1;
        }
        true
    }

    fn len(&self) -> usize {
        self.count + usize::from(self.overflow)
    }
}

pub(super) struct Fans {
    groups: [Group; GROUPS],
    pub(super) active: usize,
    pub(super) silent: [bool; FILES],
}

impl Fans {
    pub(super) const fn new() -> Self {
        Self {
            groups: [const { Group::EMPTY }; GROUPS],
            active: 0,
            silent: [false; FILES],
        }
    }

    pub(super) fn forget(&mut self, test: impl Fn(u16) -> bool) {
        for g in self.groups.iter_mut().filter(|g| g.index.is_some()) {
            for m in &mut g.marks {
                if m.is_some_and(|entry| test(entry.node)) {
                    *m = None;
                }
            }
        }
    }

    pub(super) fn bytes(&self, slot: usize) -> usize {
        self.groups[slot].len() * SIZE
    }
    pub(super) fn ready(&self, slot: usize) -> u32 {
        u32::from(self.bytes(slot) != 0) * (IN | ready::RDNORM)
    }
}

impl Files {
    pub(crate) fn tracked_names(&mut self) -> impl Iterator<Item = &mut Name> {
        let queued = self
            .events
            .fans
            .groups
            .iter_mut()
            .filter(|g| g.count != 0)
            .flat_map(|g| g.queue.iter_mut().flatten().map(|r| &mut r.name));
        self.names.iter_mut().chain(queued)
    }
}

impl Events {
    pub(in crate::io) fn fan_holds(&self, test: impl Fn(u16) -> bool) -> bool {
        self.fans.active != 0
            && self
                .fans
                .groups
                .iter()
                .filter(|g| g.count != 0)
                .any(|g| g.queue.iter().flatten().any(|r| test(r.node)))
    }
}

impl Kernel<'_> {
    pub(super) fn fanotify_call(
        &mut self,
        op: usize,
        [a, b, c, d, e, _]: [usize; 6],
    ) -> Result<usize> {
        if op == FANOTIFY_INIT {
            let flags = a as u32 as usize;
            let mode = b as u32 as usize;
            self.tasks[self.current].id.require(caps::SYS_ADMIN)?;
            if flags & !(FAN_CLOEXEC | FAN_NONBLOCK | REPORT_TID | REPORT_FD_ERROR) != 0 {
                return Err(EOPNOTSUPP);
            }
            if mode & !(3 | APPEND | NONBLOCK | CLOEXEC | 0o100000) != 0 || mode & 3 == 3 {
                return Err(EINVAL);
            }
            let slot = self
                .files
                .events
                .fans
                .groups
                .iter()
                .position(|g| g.index.is_none())
                .ok_or(EMFILE)?;
            let f = (usize::from(flags & FAN_NONBLOCK != 0) * NONBLOCK)
                | (usize::from(flags & FAN_CLOEXEC != 0) * CLOEXEC);
            let fd = self.install_event(Event::Fanotify(slot), f)?;
            let index = self.file(fd)?;
            let groups = &mut self.files.events.fans;
            groups.groups[slot] = Group {
                index: Some(index),
                flags,
                mode,
                ..Group::EMPTY
            };
            groups.active += 1;
            return Ok(fd);
        }
        let index = self.file(a as u32 as usize)?;
        let Some(Event::Fanotify(slot)) = self.files.events.objects[index] else {
            return Err(EINVAL);
        };
        let flags = b as u32;
        if flags == FLUSH {
            self.files.events.fans.groups[slot].marks.fill(None);
            return Ok(0);
        }
        if (flags & (ADD | REMOVE | FLUSH)).count_ones() != 1 || c == 0 || c > u32::MAX as usize {
            return Err(EINVAL);
        }
        if flags & !(ADD | REMOVE | DONT_FOLLOW | ONLYDIR | IGNORED_MASK | SURVIVE) != 0
            || c as u32 & !(SUPPORTED | CHILD | ONDIR) != 0
        {
            // Permission events, FID-only masks and non-inode marks
            // require semantics that this descriptor mode cannot provide.
            return Err(EOPNOTSUPP);
        }
        let task = &self.tasks[self.current];
        let mut buf = [0; MAX_PATH];
        let (path, lookup) = if e == 0 {
            ("", AT_EMPTY_PATH)
        } else {
            (
                task.space.cstr(e, &mut buf)?,
                if flags & DONT_FOLLOW != 0 {
                    AT_SYMLINK_NOFOLLOW
                } else {
                    0
                },
            )
        };
        let (node, _) = self.resolve_named(d as i32 as isize as usize, path, lookup, task.id)?;
        let meta = self.fs.meta(node)?;
        if flags & ONLYDIR != 0 && meta.mode & 0xf000 != DIR {
            return Err(ENOTDIR);
        }
        if !matches!(meta.mode & 0xf000, FILE | DIR) || procfs::virtual_node(node) {
            return Err(EOPNOTSUPP);
        }
        self.fs.permit(node, &task.id, 4)?;
        self.files.events.fans.groups[slot].change(node, flags, c as u32)
    }

    pub(super) fn proc_fanotify(
        &self,
        slot: usize,
        out: &mut impl core::fmt::Write,
    ) -> core::fmt::Result {
        let g = &self.files.events.fans.groups[slot];
        writeln!(out, "fanotify flags:{:x} event-flags:{:x}", g.flags, g.mode)?;
        for mark in g.marks.iter().flatten() {
            let (ino, dev) = self.fdinfo_node(mark.node);
            let flags = if mark.survive { SURVIVE } else { 0 };
            writeln!(
                out,
                "fanotify ino:{ino:x} sdev:{dev:x} mflags:{flags:x} mask:{:x} ignored_mask:{:x}",
                mark.mask, mark.ignored
            )?;
        }
        Ok(())
    }
}
