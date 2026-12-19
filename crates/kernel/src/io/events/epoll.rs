//! Interests use the Linux key (open file description, fd number). A
//! closed fd number can be reused while another duplicate still keeps its
//! original target alive. Only last-close discards those subscriptions.
use super::*;
use ready::{ERR, HUP, PRI, RDHUP, RDNORM, WRNORM};

const ADD: usize = 1;
const DEL: usize = 2;
const MOD: usize = 3;
const ONESHOT: u32 = 1 << 30;
const EDGE: u32 = 1 << 31;
const ACCEPTED: u32 = IN | PRI | OUT | ERR | HUP | RDNORM | WRNORM | RDHUP | ONESHOT | EDGE;
const WATCHES: usize = 128;
const MAX_DEPTH: u8 = 4;
// x86-64 struct epoll_event is packed, including its 64-bit user datum.
const SIZE: usize = 12;

#[derive(Clone, Copy)]
struct Watch {
    owner: usize,
    target: usize,
    fd: usize,
    mask: u32,
    data: [u8; 8],
    delivered: u32,
    armed: bool,
}
impl Watch {
    fn ready(self, flags: u32) -> u32 {
        if !self.armed {
            return 0;
        }
        let bits = flags & (self.mask | ERR | HUP);
        if self.mask & EDGE == 0 || bits & !self.delivered != 0 {
            bits
        } else {
            0
        }
    }
}

pub(super) struct Interests {
    entries: [Option<Watch>; WATCHES],
    edges: usize,
}
impl Interests {
    pub(super) fn new() -> Self {
        Self {
            entries: [None; WATCHES],
            edges: 0,
        }
    }
    fn replace(&mut self, i: usize, watch: Option<Watch>) {
        self.edges -= usize::from(self.entries[i].is_some_and(|w| w.mask & EDGE != 0));
        self.edges += usize::from(watch.is_some_and(|w| w.mask & EDGE != 0));
        self.entries[i] = watch;
    }
    // eventfd writes wake readers even when the previous count was
    // nonzero. Drop only the delivered bits signaled by this wakeup.
    // Propagate the notification to any epoll observing that epoll.
    pub(super) fn notify(&mut self, target: usize, flags: u32) {
        if self.edges == 0 {
            return;
        }
        let mut changed = [0; FILES];
        changed[target] = flags;
        for _ in 0..=MAX_DEPTH {
            let mut more = false;
            for watch in self.entries.iter_mut().flatten() {
                let wake = changed[watch.target] & watch.mask;
                if watch.armed && wake != 0 {
                    watch.delivered &= !wake;
                    if changed[watch.owner] == 0 {
                        changed[watch.owner] = IN | RDNORM;
                        more = true;
                    }
                }
            }
            if !more {
                break;
            }
        }
    }
    pub(super) fn close(&mut self, idx: usize) {
        for i in 0..WATCHES {
            if self.entries[i].is_some_and(|w| w.owner == idx || w.target == idx) {
                self.replace(i, None);
            }
        }
    }
}

impl Events {
    fn is_epoll(&self, index: usize) -> bool {
        matches!(self.objects[index], Some(Event::Epoll { .. }))
    }

    // Relax depths with the proposed edge included. A cycle necessarily
    // pushes a depth past the limit. Non-epoll targets don't add a level.
    fn check_depth(&self, owner: usize, target: usize) -> Result<()> {
        if !self.is_epoll(target) {
            return Ok(());
        }
        let mut depths = [0u8; FILES];
        for _ in 0..=MAX_DEPTH {
            let mut changed = false;
            let links = self
                .interests
                .entries
                .iter()
                .flatten()
                .filter(|w| self.is_epoll(w.target))
                .map(|w| (w.owner, w.target));
            for (a, b) in links.chain(core::iter::once((owner, target))) {
                let depth = depths[b] + 1;
                if depth > MAX_DEPTH {
                    return Err(ELOOP);
                }
                if depths[a] < depth {
                    depths[a] = depth;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        Ok(())
    }
}

impl Kernel<'_> {
    pub(crate) fn epoll_target(&self, ep_index: usize, tfd: usize, offset: usize) -> Result<usize> {
        let events = &self.files.events;
        if !matches!(
            events.objects.get(ep_index),
            Some(Some(Event::Epoll { .. }))
        ) {
            return Err(EINVAL);
        }
        events
            .interests
            .entries
            .iter()
            .flatten()
            .filter(|w| w.owner == ep_index && w.fd == tfd)
            .nth(offset)
            .map(|w| w.target)
            .ok_or(ENOENT)
    }

    pub(super) fn proc_epoll(
        &self,
        index: usize,
        out: &mut impl core::fmt::Write,
    ) -> core::fmt::Result {
        for w in self
            .files
            .events
            .interests
            .entries
            .iter()
            .flatten()
            .filter(|w| w.owner == index)
        {
            let file = self.files.table[w.target];
            let (ino, dev) = match file.kind {
                Kind::Terminal(n, _) | Kind::Device(n, _) | Kind::Disk(n) => self.fdinfo_node(n),
                _ => (0, 0),
            };
            let mask = if w.armed {
                w.mask | ERR | HUP
            } else {
                w.mask & (ONESHOT | EDGE)
            };
            writeln!(
                out,
                "tfd: {:8} events: {mask:8x} data: {:16x}  pos:{} ino:{ino:x} sdev:{dev:x}",
                w.fd,
                u64::from_le_bytes(w.data),
                file.pos
            )?;
        }
        Ok(())
    }

    pub(super) fn epoll_ctl(
        &mut self,
        epfd: usize,
        op: usize,
        fd: usize,
        addr: usize,
    ) -> Result<usize> {
        let owner = self.file(epfd)?;
        let target = self.file(fd)?;
        let events = &self.files.events;
        if !events.is_epoll(owner) || owner == target || !matches!(op, ADD | DEL | MOD) {
            return Err(EINVAL);
        }
        let file = self.files.table[target];
        if file.flags & O_PATH != 0 {
            return Err(EBADF);
        }
        if matches!(file.kind, Kind::Disk(_) | Kind::Device(_, _)) {
            return Err(EPERM);
        }
        let entries = &events.interests.entries;
        let found = entries.iter().position(|slot| {
            slot.is_some_and(|w| w.owner == owner && w.target == target && w.fd == fd)
        });
        if op == DEL {
            self.files
                .events
                .interests
                .replace(found.ok_or(ENOENT)?, None);
            return Ok(0);
        }
        let mut raw = [0; SIZE];
        self.tasks[self.current].space.read(addr, &mut raw)?;
        let mask = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        if mask & !ACCEPTED != 0 {
            return Err(EINVAL);
        }
        let mut data = [0; 8];
        data.copy_from_slice(&raw[4..]);
        let slot = if op == MOD {
            found.ok_or(ENOENT)?
        } else {
            if found.is_some() {
                return Err(EEXIST);
            }
            events.check_depth(owner, target)?;
            entries.iter().position(Option::is_none).ok_or(ENOSPC)?
        };
        self.files.events.interests.replace(
            slot,
            Some(Watch {
                owner,
                target,
                fd,
                mask,
                data,
                delivered: 0,
                armed: true,
            }),
        );
        Ok(0)
    }

    // Resolve nested epolls bottom-up. A shared child is evaluated once per
    // level rather than recursively traversing every path to that child.
    pub(super) fn epoll_ready(&self, index: usize) -> Result<u32> {
        let events = &self.files.events;
        let entries = &events.interests.entries;
        let mut ready = [false; FILES];
        for watch in entries.iter().flatten() {
            if !events.is_epoll(watch.target) && watch.ready(self.readiness(watch.target)?) != 0 {
                ready[watch.owner] = true;
            }
        }
        for _ in 0..MAX_DEPTH {
            let mut changed = false;
            for watch in entries.iter().flatten() {
                if !ready[watch.owner] && ready[watch.target] && watch.ready(IN | RDNORM) != 0 {
                    ready[watch.owner] = true;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        Ok(if ready[index] { IN | RDNORM } else { 0 })
    }

    // The kernel serializes device and fd changes on one CPU. Detect a
    // drain before a later refill, even if no epoll_wait ran between them.
    pub fn refresh_event_edges(&mut self) {
        self.poll_aio();
        self.poll_uring();
        if self.files.events.interests.edges == 0 {
            return;
        }
        for i in 0..WATCHES {
            let Some(watch) = self.files.events.interests.entries[i] else {
                continue;
            };
            if watch.delivered != 0 {
                let ready = self.readiness(watch.target).unwrap_or(ERR);
                if let Some(w) = &mut self.files.events.interests.entries[i] {
                    w.delivered &= ready;
                }
            }
        }
    }

    pub(super) fn epoll_wait(
        &mut self,
        epfd: usize,
        addr: usize,
        limit: usize,
        deadline: usize,
    ) -> Result<usize> {
        let max = limit as i32;
        if max <= 0 || max as usize > i32::MAX as usize / SIZE {
            return Err(EINVAL);
        }
        let index = self.file(epfd)?;
        let Some(Event::Epoll { cursor }) = self.files.events.objects[index] else {
            return Err(EINVAL);
        };
        let mut next = cursor;
        let mut records = [0; WATCHES * SIZE];
        let mut slots = [0; WATCHES];
        let mut count = 0;
        for step in 0..WATCHES {
            let i = (step + cursor) % WATCHES;
            let Some(w) = self.files.events.interests.entries[i] else {
                continue;
            };
            if w.owner != index || !w.armed {
                continue;
            }
            let mask = w.ready(self.readiness(w.target)?);
            if mask == 0 {
                continue;
            }
            let record = &mut records[SIZE * count..SIZE * (count + 1)];
            record[..4].copy_from_slice(&mask.to_le_bytes());
            record[4..].copy_from_slice(&w.data);
            slots[count] = i;
            count += 1;
            next = (i + 1) % WATCHES;
            if count == max as usize {
                break;
            }
        }
        if self.wait_if_empty(count, deadline)? {
            return Ok(0);
        }
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, &records[..SIZE * count])?;
        // Consume edge and one-shot notifications only after copy-out.
        for (i, record) in slots[..count].iter().zip(records.as_chunks::<SIZE>().0) {
            if let Some(w) = &mut self.files.events.interests.entries[*i] {
                if w.mask & EDGE != 0 {
                    w.delivered = u32::from_le_bytes([record[0], record[1], record[2], record[3]]);
                }
                if w.mask & ONESHOT != 0 {
                    w.armed = false;
                }
            }
        }
        self.files.events.objects[index] = Some(Event::Epoll { cursor: next });
        Ok(count)
    }
}
