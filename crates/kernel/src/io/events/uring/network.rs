//! Deferred socket operations hold an open description. Address resolution,
//! access checks and identity snapshots happen in the submitting thread.
use super::*;
use crate::net::{Connection, Socket};

const ACCEPT_OP: usize = 13;
const CONNECT_OP: usize = 16;
const SEND_OP: usize = 26;
const RECV_OP: usize = 27;
const SHUTDOWN_OP: usize = 34;
pub(super) const CREATE: usize = 45;

const ACCEPT_DONTWAIT: usize = 2;
const MSG_DONTWAIT: usize = 0x40;
const MSG_TRUNC: usize = 0x20;
const MSG_NOSIGNAL: usize = 0x4000;

pub(super) fn supported(op: usize) -> bool {
    matches!(
        op,
        ACCEPT_OP | CONNECT_OP | SEND_OP | RECV_OP | SHUTDOWN_OP | CREATE
    )
}

#[derive(Clone, Copy)]
enum Action {
    Accept {
        addr: usize,
        size: usize,
        flags: usize,
        dest: usize,
        view: usize,
        domain: u64,
    },
    Connect(Connection),
    Bytes {
        base: usize,
        len: usize,
        flags: usize,
        identity: Option<[u32; 3]>,
    },
    Shutdown(usize),
}

#[derive(Clone, Copy)]
pub(super) struct SocketIo {
    pub target: usize,
    pub nowait: bool,
    connecting: bool,
    action: Action,
}

impl Kernel<'_> {
    pub(super) fn uring_socket(
        &mut self,
        slot: usize,
        [word, kind, _, protocol, _, extra, ..]: [usize; 8],
    ) -> Result<usize> {
        let output = self.uring_destination(slot, extra >> 32)?;
        let file = self.new_socket(word >> 32, kind, protocol, output.is_some())?;
        Ok(self.publish_uring_file(slot, output, file))
    }

    // A missing result denotes immediate SOCKET, which must use the live
    // caller's capabilities. No endpoint is created during preparation.
    pub(super) fn prepare_network(
        &mut self,
        slot: usize,
        [word, off, addr, length, _, extra, ..]: [usize; 8],
    ) -> Result<Option<Await>> {
        let op = word & 255;
        let priority = word as u32 as usize >> 16;
        let fixed = word & 0x100 != 0;
        let len = length as u32 as usize;
        let flags = length >> 32;
        let dest = extra >> 32;
        if extra as u32 != 0
            || (dest != 0 && !matches!(op, ACCEPT_OP | CREATE))
            || (priority != 0 && !(op == ACCEPT_OP && priority == ACCEPT_DONTWAIT))
        {
            return Err(EOPNOTSUPP);
        }
        if op == CREATE {
            if fixed || addr != 0 || flags != 0 || off > u32::MAX as usize {
                return Err(EINVAL);
            }
            return Ok(None);
        }
        let Ok(target) = self.uring_target(slot, word >> 32, fixed) else {
            return Ok(Some(Await::Immediate(EBADF)));
        };
        let Kind::Socket(socket) = self.files.table[target].kind else {
            return Ok(Some(Await::Immediate(ENOTSOCK)));
        };
        let task = &self.tasks[self.current];
        let action = match op {
            ACCEPT_OP => {
                if len != 0
                    || flags & !(NONBLOCK | CLOEXEC) != 0
                    || (dest != 0 && flags & CLOEXEC != 0)
                {
                    return Err(EINVAL);
                }
                Action::Accept {
                    addr,
                    size: off,
                    flags,
                    dest,
                    view: task.files_id,
                    domain: task.landlock,
                }
            }
            CONNECT_OP => {
                if length != 0 {
                    return Err(EINVAL);
                }
                Action::Connect(self.prepare_connection(socket, addr, off)?)
            }
            SEND_OP | RECV_OP => {
                let sending = op == SEND_OP;
                let allowed = if sending {
                    MSG_NOSIGNAL
                } else {
                    shared::socket::PEEK | MSG_TRUNC
                };
                if off != 0 || flags & !(MSG_DONTWAIT | allowed) != 0 {
                    return Err(EOPNOTSUPP);
                }
                let identity = sending.then_some([task.tgid as u32, task.id.uid, task.id.gid]);
                Action::Bytes {
                    base: addr,
                    len,
                    flags,
                    identity,
                }
            }
            SHUTDOWN_OP if addr == 0 && off == 0 && flags == 0 => Action::Shutdown(len),
            _ => return Err(EINVAL),
        };
        let nowait = priority == ACCEPT_DONTWAIT || flags & MSG_DONTWAIT != 0 || op == SHUTDOWN_OP;
        Ok(Some(Await::Socket(SocketIo {
            target,
            nowait,
            connecting: false,
            action,
        })))
    }
}

impl SocketIo {
    fn attempt(
        self,
        kernel: &mut Kernel<'_>,
        owner: usize,
        slot: usize,
        s: Socket,
    ) -> Result<usize> {
        match self.action {
            Action::Accept {
                addr,
                size,
                flags,
                dest,
                view,
                domain,
            } => {
                // A delayed ACCEPT must never install into a replacement
                // table after unshare, nor into the polling task's table.
                if kernel.tasks[owner].files_id != view || kernel.tasks[owner].landlock != domain {
                    return Err(CANCELLED);
                }
                let output = kernel.uring_destination(slot, dest)?;
                let file = kernel.accept_socket(owner, s, addr, size, flags, output.is_some())?;
                Ok(kernel.publish_uring_file(slot, output, file))
            }
            Action::Connect(to) => kernel.connect_socket(s, to),
            Action::Bytes {
                base,
                len,
                flags,
                identity,
            } => kernel.uring_bytes(owner, s, base, len, flags, identity),
            Action::Shutdown(how) => kernel.shutdown_socket(s, how),
        }
    }

    pub fn retry(&mut self, kernel: &mut Kernel<'_>, owner: usize, slot: usize) -> Option<isize> {
        let Kind::Socket(s) = kernel.files.table[self.target].kind else {
            return Some(EBADF);
        };
        kernel.net.poll(kernel.ticks);
        let result = loop {
            kernel.tasks[owner].space.missing.set(None);
            let result = self.attempt(kernel, owner, slot, s);
            if result == Err(EFAULT)
                && let Some(va) = kernel.tasks[owner].space.missing.take()
                && kernel.page_in_for(owner, va).is_ok()
            {
                continue;
            }
            break result;
        };
        kernel.net.poll(kernel.ticks);
        match result {
            // Only the request which started a TCP handshake may wait
            // through EALREADY. A second connect gets its own error.
            Err(EINPROGRESS) if matches!(self.action, Action::Connect(_)) => {
                self.connecting = true;
                None
            }
            Err(EALREADY) if self.connecting => None,
            // AF_UNIX with a full backlog cannot make progress by
            // polling the nonblocking client for writability.
            Err(EAGAIN)
                if matches!(self.action, Action::Connect(_))
                    && kernel.files.table[self.target].flags & NONBLOCK != 0 =>
            {
                Some(EAGAIN)
            }
            Err(EAGAIN) if !self.nowait => None,
            Err(error) => Some(error),
            Ok(n) => Some(n as isize),
        }
    }
}
