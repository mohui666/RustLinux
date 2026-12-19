//! File references accompanying bytes in RustNet's Unix receive queues.
//! Positions count bytes on streams and packets (including empty ones) on
//! datagram sockets. A stream read stops after the first marked write.
use super::*;

const MAX_NAMES: usize = 253;
const RECORDS: usize = 64;
const HEADER: usize = 16;
const SCM_RIGHTS: u32 = 1;
const CTRUNC: usize = 8;

#[derive(Clone, Copy)]
pub(super) struct Rights {
    files: [u8; MAX_NAMES],
    count: usize,
}

#[derive(Clone, Copy)]
pub(super) struct Inbox {
    read: usize,
    written: usize,
    slots: [u8; RECORDS],
    used: usize,
}
impl Inbox {
    pub(super) const fn new() -> Self {
        Self {
            read: 0,
            written: 0,
            slots: [0; RECORDS],
            used: 0,
        }
    }
    pub(super) fn empty(&self) -> bool {
        self.used == 0
    }
}

#[derive(Clone, Copy)]
struct Record {
    start: usize,
    end: usize,
    rights: Rights,
}
pub(super) struct Queue([Option<Record>; RECORDS]);
impl Queue {
    pub(super) const fn new() -> Self {
        Self([None; RECORDS])
    }
    pub(super) fn sent(
        &mut self,
        inbox: &mut Inbox,
        units: usize,
        transfer: Option<(usize, Rights)>,
    ) {
        let start = inbox.written;
        inbox.written = start.wrapping_add(units);
        if let Some((slot, rights)) = transfer {
            // The single CPU cannot switch tasks between preflight and send.
            self.0[slot] = Some(Record {
                start,
                end: inbox.written,
                rights,
            });
            inbox.slots[inbox.used] = slot as u8;
            inbox.used += 1;
        }
    }
    fn front(&self, inbox: &Inbox) -> Option<&Record> {
        if inbox.empty() {
            return None;
        }
        self.0[usize::from(inbox.slots[0])].as_ref()
    }
    fn pop(&mut self, inbox: &mut Inbox) -> Option<Rights> {
        if inbox.empty() {
            return None;
        }
        let slot = inbox.slots[0];
        inbox.slots.copy_within(1..inbox.used, 0);
        inbox.used -= 1;
        self.0[usize::from(slot)].take().map(|record| record.rights)
    }
}

impl Network {
    pub(super) fn control_limit(&mut self, socket: Socket, limit: usize) -> usize {
        let Some(inbox) = self.tracker.inbox(socket) else {
            return limit;
        };
        self.control
            .front(inbox)
            .map_or(limit, |item| limit.min(item.end.wrapping_sub(inbox.read)))
    }
    pub(super) fn preview_rights(&mut self, socket: Socket, units: usize) -> Option<Rights> {
        let inbox = self.tracker.inbox(socket)?;
        let item = self.control.front(inbox)?;
        (item.start.wrapping_sub(inbox.read) < units).then_some(item.rights)
    }
}

impl Kernel<'_> {
    pub(super) fn outgoing_rights(
        &self,
        socket: Socket,
        ptr: usize,
        len: usize,
    ) -> Result<Option<(usize, Rights)>> {
        if len == 0 {
            return Ok(None);
        }
        let mut bytes = [0; PAGE];
        let bytes = bytes.get_mut(..len).ok_or(ENOBUFS)?;
        self.tasks[self.current].space.read(ptr, bytes)?;
        if !matches!(socket, Socket::Unix(_)) {
            return Err(EOPNOTSUPP);
        }
        let mut rights = Rights {
            files: [0; MAX_NAMES],
            count: 0,
        };
        let mut pos = 0;
        while len - pos >= HEADER {
            let fields = bytes[pos..].as_chunks::<8>().0;
            let size = usize::from_le_bytes(fields[0]);
            if !(HEADER..=len - pos).contains(&size) {
                return Err(EINVAL);
            }
            let [level, kind] = fields[1].as_chunks::<4>().0[0..2] else {
                return Err(EINVAL);
            };
            if u32::from_le_bytes(level) != SOL_SOCKET as u32
                || u32::from_le_bytes(kind) != SCM_RIGHTS
            {
                return Err(EINVAL);
            }
            for word in bytes[pos + HEADER..pos + size].as_chunks::<4>().0 {
                let slot = rights.files.get_mut(rights.count).ok_or(EINVAL)?;
                *slot = self.transferable_file(u32::from_le_bytes(*word) as usize)?;
                rights.count += 1;
            }
            pos = (pos + size.next_multiple_of(8)).min(len);
        }
        if rights.count == 0 {
            return Ok(None);
        }
        let slot = self
            .net
            .control
            .0
            .iter()
            .position(Option::is_none)
            .ok_or(ENOBUFS)?;
        Ok(Some((slot, rights)))
    }

    pub(super) fn hold_rights(&mut self, rights: Rights) {
        for &id in &rights.files[..rights.count] {
            self.files.retain(usize::from(id));
        }
    }
    fn release_rights(&mut self, rights: Rights) -> Result<()> {
        for &id in &rights.files[..rights.count] {
            self.put_file(usize::from(id), None)?;
        }
        Ok(())
    }
    pub(crate) fn discard_ancillary(&mut self, socket: Socket) -> Result<()> {
        let Socket::Unix(handle) = socket else {
            return Ok(());
        };
        while let Some(rights) = self
            .net
            .tracker
            .inbox(socket)
            .and_then(|inbox| self.net.control.pop(inbox))
        {
            self.release_rights(rights)?;
        }
        while let Some(inbox) = self.net.tracker.pending_inbox(handle) {
            if let Some(rights) = self.net.control.pop(inbox) {
                self.release_rights(rights)?;
            }
        }
        Ok(())
    }
    pub(super) fn consume_control(&mut self, socket: Socket, units: usize) -> Result<()> {
        if let Some(inbox) = self.net.tracker.inbox(socket) {
            let passed = self
                .net
                .control
                .front(inbox)
                .is_some_and(|r| r.start.wrapping_sub(inbox.read) < units);
            inbox.read = inbox.read.wrapping_add(units);
            if passed && let Some(rights) = self.net.control.pop(inbox) {
                self.release_rights(rights)?;
            }
        }
        Ok(())
    }

    // Copy out before installing any descriptor. A fault leaves the queue,
    // the caller's descriptor table and all reference counts untouched.
    pub(super) fn receive_rights(
        &mut self,
        rights: Rights,
        ptr: usize,
        room: usize,
        cloexec: bool,
    ) -> Result<(usize, usize)> {
        let i = self.current;
        let view = self.tasks[i].files_id;
        let max = (room.saturating_sub(HEADER) / 4).min(rights.count);
        let mut out = [0u8; HEADER + FD_COUNT * 4];
        let mut count = 0;
        if ptr != 0 {
            for (fd, entry) in self.files.views[view].fds[..self.fd_limit()]
                .iter()
                .enumerate()
            {
                if count == max {
                    break;
                }
                if entry.is_none() {
                    out[HEADER + count * 4..][..4].copy_from_slice(&(fd as u32).to_le_bytes());
                    count += 1;
                }
            }
        }
        if count == 0 {
            return Ok((0, CTRUNC));
        }
        let size = HEADER + 4 * count;
        let len = size.next_multiple_of(8).min(room);
        out[..8].copy_from_slice(&size.to_le_bytes());
        out[8..12].copy_from_slice(&(SOL_SOCKET as u32).to_le_bytes());
        out[12..16].copy_from_slice(&SCM_RIGHTS.to_le_bytes());
        self.tasks[i].space.write(&mut self.mem, ptr, &out[..len])?;
        for (chunk, &file) in out[HEADER..size]
            .as_chunks::<4>()
            .0
            .iter()
            .zip(&rights.files)
        {
            let fd = u32::from_le_bytes(*chunk) as usize;
            let index = usize::from(file);
            self.files.retain(index);
            let table = &mut self.files.views[view];
            table.fds[fd] = Some(index);
            if cloexec {
                table.cloexec |= 1 << fd;
            }
        }
        Ok((len, if count < rights.count { CTRUNC } else { 0 }))
    }
}
