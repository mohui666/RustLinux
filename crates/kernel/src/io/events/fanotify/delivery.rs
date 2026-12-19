//! Defer opening an event fd until read. The recipient's current root,
//! credentials and filesystem restrictions apply to the new description.
use super::*;

impl Kernel<'_> {
    pub(in crate::io::events) fn fan_notify(&mut self, node: u16, name: Name, mask: u32) {
        if mask & SUPPORTED == 0 || procfs::virtual_node(node) {
            return;
        }
        let Ok(meta) = self.fs.meta(node) else { return };
        let directory = meta.mode & 0xf000 == DIR;
        if !directory && meta.mode & 0xf000 != FILE {
            return;
        }
        let task = &self.tasks[self.current];
        let events = &mut self.files.events;
        for g in &mut events.fans.groups {
            let Some(index) = g.index else { continue };
            let pid = if g.flags & REPORT_TID != 0 {
                task.pid
            } else {
                task.tgid
            };
            let item = Record {
                node,
                name,
                mask: mask & SUPPORTED,
                pid,
            };
            if g.matches(&item, directory) && g.push(item) {
                events.interests.notify(index, IN | ready::RDNORM);
            }
        }
    }

    fn fan_open(&mut self, record: Record, mode: usize) -> Result<usize> {
        let Record { node, name, .. } = record;
        let id = self.tasks[self.current].id;
        let mut path = [0; MAX_PATH];
        // Reconstruct and walk the name in the receiver's namespace.
        // Renames are reflected in the queued name. A deleted file may
        // only be reported to a privileged reader with parent access.
        let (expected, len) = if name.is_deleted() {
            id.require(caps::SYS_ADMIN)?;
            if name.parent == 0 {
                return Err(EACCES);
            }
            id.permit(self.fs.meta(name.parent)?, 1)?;
            (name.parent, self.dir_path(name.parent, &mut path)?)
        } else {
            (node, self.display_name(node, &name, &mut path)?)
        };
        let path = core::str::from_utf8(&path[..len]).map_err(|_| EIO)?;
        if self.nofollow(path)? != expected {
            return Err(EACCES);
        }
        let fd = self.open_node(node, false, mode, &name)?;
        let index = self.file(fd)?;
        self.files.names[index] = name;
        self.files.opened_by[index] = id;
        // Like FMODE_NONOTIFY: opening, reading and closing the delivered
        // description must not create another series of notifications.
        self.files.events.fans.silent[index] = true;
        Ok(fd)
    }

    fn fan_pop(&mut self, slot: usize) {
        let g = &mut self.files.events.fans.groups[slot];
        if g.count == 0 {
            g.overflow = false;
            return;
        }
        let record = g.queue[g.head].take();
        g.head = (g.head + 1) % RECORDS;
        g.count -= 1;
        if let Some(item) = record {
            if self.unused(item.node) && self.fs.meta(item.node).is_ok_and(|m| m.links == 0) {
                self.notify_unlinked(item.node);
                let _ = self.fs.reclaim(item.node);
            }
            if self.fs.detached(item.node) {
                self.reap_detached();
            }
        }
    }

    pub(in crate::io) fn release_fanotify(&mut self, index: usize) {
        self.files.events.fans.silent[index] = false;
        let Some(Event::Fanotify(slot)) = self.files.events.objects[index] else {
            return;
        };
        while self.files.events.fans.groups[slot].count != 0 {
            self.fan_pop(slot);
        }
        let fans = &mut self.files.events.fans;
        fans.groups[slot] = Group::EMPTY;
        fans.active -= 1;
    }

    pub(in crate::io::events) fn fanotify_io(
        &mut self,
        slot: usize,
        index: usize,
        addr: usize,
        count: usize,
        op: usize,
    ) -> Result<usize> {
        if op != READ {
            return Err(EINVAL);
        }
        if count < SIZE {
            return Err(EINVAL);
        }
        let group = &self.files.events.fans.groups[slot];
        let records = group.len().min(count / SIZE);
        if records == 0 {
            return self.block_event_io(index);
        }
        let (flags, mode) = (group.flags, group.mode);
        self.tasks[self.current]
            .space
            .check_write(&mut self.mem, addr, records * SIZE)?;
        for i in 0..records {
            let group = &self.files.events.fans.groups[slot];
            let (mask, fd, pid) = if let Some(record) = group.queue[group.head] {
                let fd = match self.fan_open(record, mode) {
                    Ok(fd) => fd as i32,
                    Err(e) if flags & REPORT_FD_ERROR != 0 => e as i32,
                    Err(e) => {
                        // For a transient descriptor limit, let the reader
                        // close a previous event fd and retry this one.
                        if e != EMFILE && e != ENOMEM {
                            self.fan_pop(slot);
                        }
                        return if i == 0 { Err(e) } else { Ok(i * SIZE) };
                    }
                };
                (record.mask, fd, record.pid)
            } else {
                (OVERFLOW, -1, 0)
            };
            let mut raw = [0u8; SIZE];
            raw[..4].copy_from_slice(&(SIZE as u32).to_le_bytes());
            raw[4] = 3;
            raw[6..8].copy_from_slice(&(SIZE as u16).to_le_bytes());
            raw[8..16].copy_from_slice(&u64::from(mask).to_le_bytes());
            raw[16..20].copy_from_slice(&fd.to_le_bytes());
            raw[20..24].copy_from_slice(&(pid as u32).to_le_bytes());
            if let Err(e) =
                self.tasks[self.current]
                    .space
                    .write(&mut self.mem, addr + i * SIZE, &raw)
            {
                if fd >= 0 {
                    let _ = self.close(self.current, fd as usize);
                }
                return if i == 0 { Err(e) } else { Ok(i * SIZE) };
            }
            self.fan_pop(slot);
        }
        Ok(records * SIZE)
    }
}
