//! Linux distinguishes a readable stream with data from one which has
//! also received FIN. Preserve these flags for every open socket, including
//! when the peer disappears before accept, without probing the data queue.
use super::*;

const READ_END: u8 = 1;
const WRITE_END: u8 = 2;
const BOTH: u8 = READ_END | WRITE_END;

// SO_PEERCRED is a snapshot at listen/connect/socketpair. Retain it even
// after exit, uid changes or a hand-off to another task.
type Cred = [u8; 12];

pub(super) fn credentials(task: &crate::process::Task) -> Cred {
    let mut data = [0; 12];
    data[..4].copy_from_slice(&(task.tgid as u32).to_le_bytes());
    data[4..8].copy_from_slice(&task.id.euid.to_le_bytes());
    data[8..].copy_from_slice(&task.id.egid.to_le_bytes());
    data
}

#[derive(Clone, Copy)]
struct Pending {
    listener: Handle,
    client: Handle,
    source: u8,
    inbox: control::Inbox,
    cred: Cred,
}

#[derive(Clone, Copy)]
struct Entry {
    socket: Socket,
    inbox: control::Inbox,
    shut: u8,
    listening: bool,
    timeouts: [Option<usize>; 2],
    peer: Option<Handle>,
    datagram_target: Option<Handle>,
    sources: [u8; address::SENDERS],
    cred: Option<Cred>,
}

pub(super) struct Tracker {
    // A RustNet handle carries a generation. Reuse of an fd or a stack slot
    // therefore cannot inherit an old shutdown or peer relationship.
    entries: [Option<Entry>; INET_SOCKETS + UNIX_SOCKETS],
    // RustNet creates the server endpoint on connect but exposes its handle
    // on accept. Keep the same FIFO order for each local stream listener.
    pending: [Option<Pending>; UNIX_SOCKETS],
}

pub struct Readiness {
    pub io: rustnet::Ready,
    pub read_closed: bool,
    pub hung_up: bool,
}

impl Tracker {
    pub(super) fn new() -> Self {
        Self {
            entries: [None; INET_SOCKETS + UNIX_SOCKETS],
            pending: [None; UNIX_SOCKETS],
        }
    }
    pub(super) fn open(&mut self, socket: Socket) -> Result<()> {
        let slot = self
            .entries
            .iter_mut()
            .find(|e| e.is_none())
            .ok_or(ENOBUFS)?;
        *slot = Some(Entry {
            socket,
            inbox: control::Inbox::new(false),
            shut: 0,
            listening: false,
            timeouts: [None; 2],
            peer: None,
            datagram_target: None,
            sources: [0; address::SENDERS],
            cred: None,
        });
        Ok(())
    }
    fn get(&self, socket: Socket) -> Result<&Entry> {
        self.entries
            .iter()
            .flatten()
            .find(|e| e.socket == socket)
            .ok_or(EBADF)
    }
    fn get_mut(&mut self, socket: Socket) -> Result<&mut Entry> {
        self.entries
            .iter_mut()
            .flatten()
            .find(|e| e.socket == socket)
            .ok_or(EBADF)
    }
    pub(super) fn timeouts(&mut self, socket: Socket) -> Result<&mut [Option<usize>; 2]> {
        Ok(&mut self.get_mut(socket)?.timeouts)
    }
    pub(super) fn inbox(&mut self, socket: Socket) -> Option<&mut control::Inbox> {
        Some(&mut self.get_mut(socket).ok()?.inbox)
    }
    pub(super) fn passcred(&self, socket: Socket) -> bool {
        self.get(socket).is_ok_and(|entry| entry.inbox.passcred)
    }
    pub(super) fn want_sender(&self, from: Handle, datagram: Option<Handle>) -> bool {
        let Ok(sender) = self.get(Socket::Unix(from)) else {
            return false;
        };
        sender.inbox.passcred
            || match datagram.or(sender.peer) {
                Some(peer) => self.passcred(Socket::Unix(peer)),
                None => self.pending.iter().flatten().any(|p| p.client == from),
            }
    }
    pub(super) fn receiving_end(
        &mut self,
        from: Handle,
        datagram: Option<Handle>,
    ) -> Option<&mut control::Inbox> {
        if let Some(peer) = datagram.or(self.get(Socket::Unix(from)).ok()?.peer) {
            return self.inbox(Socket::Unix(peer));
        }
        // A stream may carry data and descriptors before accept.
        self.pending
            .iter_mut()
            .flatten()
            .find(|p| p.client == from)
            .map(|p| &mut p.inbox)
    }
    pub(super) fn pending_inbox(&mut self, listener: Handle) -> Option<&mut control::Inbox> {
        self.pending
            .iter_mut()
            .flatten()
            .find(|p| p.listener == listener && !p.inbox.empty())
            .map(|p| &mut p.inbox)
    }
    pub(super) fn peer_cred(&self, socket: Socket) -> Result<Cred> {
        let mut unknown = [0xff; 12];
        unknown[..4].fill(0);
        Ok(self.get(socket)?.cred.unwrap_or(unknown))
    }
    pub(super) fn listen(&mut self, socket: Socket, cred: Cred) -> Result<()> {
        let entry = self.get_mut(socket)?;
        entry.listening = true;
        if matches!(socket, Socket::Unix(_)) {
            entry.cred = Some(cred);
        }
        Ok(())
    }
    pub(super) fn listening(&self, socket: Socket) -> Result<bool> {
        Ok(self.get(socket)?.listening)
    }
    pub(super) fn used_names(&self, unix: &Local<UNIX_SOCKETS>) -> [bool; address::KEYS] {
        let mut used = [false; address::KEYS];
        for entry in self.entries.iter().flatten() {
            if let Socket::Unix(h) = entry.socket {
                for name in [unix.name(h), unix.peer(h)].into_iter().flatten() {
                    used[usize::from(address::index(name))] = true;
                }
                for id in entry.sources {
                    used[usize::from(id)] = true;
                }
            }
        }
        for pending in self.pending.iter().flatten() {
            used[usize::from(pending.source)] = true;
        }
        used
    }
    pub(super) fn datagram_target(&self, h: Handle) -> Option<Handle> {
        self.get(Socket::Unix(h)).ok()?.datagram_target
    }
    pub(super) fn sender(&mut self, h: Handle, name: Name, add: bool) {
        let id = address::index(name);
        let (old, new) = if add { (0, id) } else { (id, 0) };
        if id != 0
            && let Ok(e) = self.get_mut(Socket::Unix(h))
            && let Some(slot) = e.sources.iter_mut().find(|s| **s == old)
        {
            *slot = new;
        }
    }
    pub(super) fn connect(
        &mut self,
        unix: &Local<UNIX_SOCKETS>,
        client: Handle,
        listener: Handle,
        cred: Cred,
    ) -> Result<()> {
        if unix.kind(client).map_err(errno)? == Kind::Datagram {
            self.get_mut(Socket::Unix(client))?.datagram_target = Some(listener);
            return Ok(());
        }
        let source = address::index(unix.name(client).map_err(errno)?);
        let server = self.get(Socket::Unix(listener))?.cred;
        let passcred = self.passcred(Socket::Unix(listener));
        self.get_mut(Socket::Unix(client))?.cred = server;
        let slot = self
            .pending
            .iter_mut()
            .find(|e| e.is_none())
            .ok_or(ENOBUFS)?;
        *slot = Some(Pending {
            listener,
            client,
            inbox: control::Inbox::new(passcred),
            source,
            cred,
        });
        Ok(())
    }
    pub(super) fn accept(&mut self, parent: Handle, server: Handle) -> Result<()> {
        let pos = self
            .pending
            .iter()
            .position(|p| p.is_some_and(|entry| entry.listener == parent))
            .ok_or(ENOTCONN)?;
        let accepted = self.pending[pos].take().ok_or(ENOTCONN)?;
        let server_end = self.get_mut(Socket::Unix(server))?;
        server_end.cred = Some(accepted.cred);
        server_end.inbox = accepted.inbox;
        self.pending.copy_within(pos + 1.., pos);
        self.pending[UNIX_SOCKETS - 1] = None;
        self.link([accepted.client, server])
    }
    pub(super) fn pair(&mut self, handles: [Handle; 2], stream: bool, cred: Cred) -> Result<()> {
        for h in handles {
            self.get_mut(Socket::Unix(h))?.cred = Some(cred);
        }
        if stream {
            self.link(handles)?;
        } else {
            let [a, b] = handles;
            self.get_mut(Socket::Unix(a))?.datagram_target = Some(b);
            self.get_mut(Socket::Unix(b))?.datagram_target = Some(a);
        }
        Ok(())
    }
    fn link(&mut self, [client, server]: [Handle; 2]) -> Result<()> {
        let shut = if let Ok(other) = self.get_mut(Socket::Unix(client)) {
            other.peer = Some(server);
            other.shut
        } else {
            // The connection remains queued after its client closes.
            BOTH
        };
        let here = self.get_mut(Socket::Unix(server))?;
        here.peer = Some(client);
        here.shut |= reverse(shut);
        Ok(())
    }
    pub(super) fn shutdown(&mut self, socket: Socket, ends: u8) -> Result<()> {
        let e = self.get_mut(socket)?;
        e.shut |= ends;
        if let Some(peer) = e.peer
            && let Ok(other) = self.get_mut(Socket::Unix(peer))
        {
            other.shut |= reverse(ends);
        }
        Ok(())
    }
    pub(super) fn close(&mut self, socket: Socket) -> Result<()> {
        self.shutdown(socket, BOTH)?;
        let slot = self
            .entries
            .iter_mut()
            .find(|e| e.is_some_and(|x| x.socket == socket))
            .ok_or(EBADF)?;
        *slot = None;
        if let Socket::Unix(listener) = socket {
            // Compact so future accepts on other listeners keep FIFO order.
            let mut next = 0;
            for i in 0..self.pending.len() {
                if let Some(entry) = self.pending[i].take() {
                    if entry.listener == listener {
                        if let Ok(e) = self.get_mut(Socket::Unix(entry.client)) {
                            e.shut = BOTH;
                        }
                    } else {
                        self.pending[next] = Some(entry);
                        next += 1;
                    }
                }
            }
        }
        Ok(())
    }
}

fn reverse(ends: u8) -> u8 {
    ((ends & READ_END) << 1) | ((ends & WRITE_END) >> 1)
}

impl Network {
    pub fn ready(&self, socket: Socket) -> Result<Readiness> {
        use rustnet::State::*;
        let mut shut = self.tracker.get(socket)?.shut;
        let mut hung_up = false;
        let io = match socket {
            Socket::Unix(h) => self.unix.ready(h),
            Socket::Inet(h) => {
                let info = self.stack.info(h).map_err(errno)?;
                if info.protocol == Protocol::Tcp {
                    hung_up = matches!(info.state, Closed | Bound | TimeWait);
                    if matches!(info.state, CloseWait | Closing | LastAck | TimeWait)
                        || info.state == Closed && info.peer.is_some()
                    {
                        shut |= READ_END;
                    }
                }
                self.stack.ready(h)
            }
        }
        .map_err(errno)?;
        Ok(Readiness {
            io,
            read_closed: shut & READ_END != 0,
            hung_up: hung_up || shut == BOTH,
        })
    }
}
