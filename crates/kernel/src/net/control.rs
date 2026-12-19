//! File references accompanying bytes in RustNet's Unix receive queues.
//! Positions count bytes on streams and packets (including empty ones) on
//! datagrams. Adjacent stream writes from the same sender can share a
//! credential record. Passed descriptors always delimit a marked write.
use super::*;

const MAX_NAMES: usize = 253;
const RECORDS: usize = 64;
const HEADER: usize = 16;
const SCM_RIGHTS: u32 = 1;
const SCM_CREDENTIALS: u32 = 2;
const CTRUNC: usize = 8;

#[derive(Clone, Copy)]
pub(super) struct Rights {
    sender: Option<[u32; 3]>,
    files: [u8; MAX_NAMES],
    count: usize,
}

#[derive(Clone, Copy)]
pub(super) struct Inbox {
    pub(super) passcred: bool,
    read: usize,
    written: usize,
    slots: [u8; RECORDS],
    used: usize,
}
impl Inbox {
    pub(super) const fn new(passcred: bool) -> Self {
        Self {
            passcred,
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
            // Preflight may choose the existing tail only for contiguous
            // credential-only writes from one identity on a byte stream.
            if let Some(tail) = &mut self.0[slot] {
                tail.end = inbox.written;
                return;
            }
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
    fn matching_tail(&self, inbox: &Inbox, sender: Option<[u32; 3]>) -> Option<usize> {
        let slot = usize::from(*inbox.slots[..inbox.used].last()?);
        let tail = self.0[slot].as_ref()?;
        (tail.end == inbox.written && tail.rights.count == 0 && tail.rights.sender == sender)
            .then_some(slot)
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
        let Some(item) = self.control.front(inbox) else {
            return limit;
        };
        // Enabling credentials partway through a stream must not attach
        // a later sender's identity to older, uncredentialed bytes.
        let end = if inbox.passcred && item.start != inbox.read && item.rights.sender.is_some() {
            item.start
        } else {
            item.end
        };
        limit.min(end.wrapping_sub(inbox.read))
    }
    pub(super) fn preview_rights(&mut self, socket: Socket, units: usize) -> Option<Rights> {
        let inbox = self.tracker.inbox(socket)?;
        let item = self.control.front(inbox)?;
        (item.start.wrapping_sub(inbox.read) < units).then_some(item.rights)
    }
}

impl Kernel<'_> {
    fn check_sender(&self, sender: [u32; 3]) -> Result<()> {
        use crate::system::caps::{SETGID, SETUID, SYS_ADMIN};
        let [pid, uid, gid] = sender;
        let task = &self.tasks[self.current];
        let id = task.id;
        if uid == u32::MAX || gid == u32::MAX {
            return Err(EINVAL);
        }
        if pid as usize != task.tgid {
            id.require(SYS_ADMIN)?;
            if !self
                .tasks
                .iter()
                .any(|t| t.pid == pid as usize && t.alive())
            {
                return Err(ESRCH);
            }
        }
        if ![id.uid, id.euid, id.saved_uid].contains(&uid) {
            id.require(SETUID)?;
        }
        if ![id.gid, id.egid, id.saved_gid].contains(&gid) {
            id.require(SETGID)?;
        }
        Ok(())
    }

    pub(super) fn outgoing_rights(
        &mut self,
        socket: Socket,
        to: Option<&Address>,
        ptr: usize,
        len: usize,
        identity: Option<[u32; 3]>,
    ) -> Result<Option<(usize, Rights)>> {
        let Socket::Unix(h) = socket else {
            return if len == 0 { Ok(None) } else { Err(EOPNOTSUPP) };
        };
        let datagram = self.net.unix.kind(h).map_err(errno)? == Kind::Datagram;
        if datagram {
            self.net.autobind(h)?;
        }
        let target = match to {
            Some(Address::Unix(name)) => self.net.names.owner(*name),
            _ => self.net.tracker.datagram_target(h),
        };
        let task = &self.tasks[self.current];
        let sender = self
            .net
            .tracker
            .want_sender(h, target)
            .then_some(identity.unwrap_or([task.tgid as u32, task.id.uid, task.id.gid]));
        if len == 0 && sender.is_none() {
            return Ok(None);
        }
        let mut rights = Rights {
            sender,
            files: [0; MAX_NAMES],
            count: 0,
        };
        if len != 0 {
            let mut bytes = [0; PAGE];
            let bytes = bytes.get_mut(..len).ok_or(ENOBUFS)?;
            task.space.read(ptr, bytes)?;
            let mut pos = 0;
            while len - pos >= HEADER {
                let fields = bytes[pos..].as_chunks::<8>().0;
                let size = usize::from_le_bytes(fields[0]);
                if !(HEADER..=len - pos).contains(&size) {
                    return Err(EINVAL);
                }
                let kind = u64::from_le_bytes(fields[1]);
                if kind as u32 != SOL_SOCKET as u32 {
                    return Err(EINVAL);
                }
                let words = bytes[pos + HEADER..pos + size].as_chunks::<4>().0;
                match (kind >> 32) as u32 {
                    SCM_RIGHTS => {
                        for word in words {
                            let slot = rights.files.get_mut(rights.count).ok_or(EINVAL)?;
                            *slot = self.transferable_file(u32::from_le_bytes(*word) as usize)?;
                            rights.count += 1;
                        }
                    }
                    SCM_CREDENTIALS if size == HEADER + 12 => {
                        let identity = [words[0], words[1], words[2]].map(u32::from_le_bytes);
                        self.check_sender(identity)?;
                        rights.sender = Some(identity);
                    }
                    _ => return Err(EINVAL),
                }
                pos = (pos + size.next_multiple_of(8)).min(len);
            }
        }
        if rights.count == 0 && rights.sender.is_none() {
            return Ok(None);
        }
        if !datagram
            && rights.count == 0
            && let Some(inbox) = self.net.tracker.receiving_end(h, target)
            && let Some(slot) = self.net.control.matching_tail(inbox, rights.sender)
        {
            return Ok(Some((slot, rights)));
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
            if passed {
                let slot = usize::from(inbox.slots[0]);
                let item = self.net.control.0[slot].as_mut().ok_or(EIO)?;
                // Partial reads continue to report the same sender, but each
                // group of descriptors is consumed with its very first byte.
                let saved = item.rights;
                if saved.sender.is_some() && item.end != inbox.read {
                    item.start = inbox.read;
                    item.rights.count = 0;
                } else {
                    self.net.control.pop(inbox);
                }
                self.release_rights(saved)?;
            }
        }
        Ok(())
    }

    pub(super) fn receive_control(
        &mut self,
        socket: Socket,
        units: usize,
        ptr: usize,
        room: usize,
        cloexec: bool,
    ) -> Result<(usize, usize)> {
        let rights = self.net.preview_rights(socket, units);
        let mut used = 0;
        let mut flags = 0;
        if units != 0 && self.net.tracker.passcred(socket) {
            if ptr == 0 || room < HEADER {
                return Ok((0, CTRUNC));
            }
            // A sender that predated SO_PASSCRED has no saved identity.
            let sender = rights.and_then(|r| r.sender).unwrap_or([0, 65534, 65534]);
            let mut out = [0u8; 32];
            let len = room.min(HEADER + 12);
            if len < HEADER + 12 {
                flags |= CTRUNC;
            }
            out[..8].copy_from_slice(&len.to_le_bytes());
            out[8..12].copy_from_slice(&(SOL_SOCKET as u32).to_le_bytes());
            out[12..16].copy_from_slice(&SCM_CREDENTIALS.to_le_bytes());
            for (word, value) in out[HEADER..].as_chunks_mut::<4>().0.iter_mut().zip(sender) {
                *word = value.to_le_bytes();
            }
            used = room.min(out.len());
            self.tasks[self.current]
                .space
                .write(&mut self.mem, ptr, &out[..used])?;
        }
        if let Some(rights) = rights
            && rights.count != 0
        {
            let (n, f) = self.receive_rights(
                rights,
                ptr.checked_add(used).ok_or(EFAULT)?,
                room - used,
                cloexec,
            )?;
            used += n;
            flags |= f;
        }
        Ok((used, flags))
    }

    // Copy out before installing any descriptor. A fault leaves the queue,
    // the caller's descriptor table and all reference counts untouched.
    fn receive_rights(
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
