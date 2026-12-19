//! Each operation tries the transport once. The syscall path decides when
//! to sleep. Deferred io_uring requests use the same operations without
//! changing the running task, its signal state, or its descriptor table.
use super::*;

#[derive(Clone, Copy)]
pub(crate) enum Connection {
    Inet(Endpoint),
    Unix { peer: Handle, credentials: [u8; 12] },
}

impl Kernel<'_> {
    pub(crate) fn new_socket(
        &mut self,
        domain: usize,
        kind: usize,
        protocol: usize,
        direct: bool,
    ) -> Result<usize> {
        let flags = kind & !15;
        let kind = kind & 15;
        if flags & !(NONBLOCK | CLOEXEC) != 0 || (direct && flags & CLOEXEC != 0) {
            return Err(EINVAL);
        }
        self.socket_slots(self.current, 1, direct)?;
        let socket = match domain {
            AF_INET => {
                let proto = match (kind, protocol) {
                    (DGRAM, 0 | 17) => Protocol::Udp,
                    (STREAM, 0 | 6) => Protocol::Tcp,
                    (RAW, 1) => {
                        self.tasks[self.current]
                            .id
                            .require(crate::system::caps::NET_RAW)?;
                        Protocol::Icmp
                    }
                    _ => return Err(EPROTONOSUPPORT),
                };
                Socket::Inet(self.net.stack.socket(proto).map_err(errno)?)
            }
            AF_UNIX if protocol == 0 => {
                Socket::Unix(self.net.unix.socket(local_kind(kind)?).map_err(errno)?)
            }
            _ => return Err(EAFNOSUPPORT),
        };
        self.socket_with_flags(self.current, socket, flags, direct)
    }

    pub(crate) fn prepare_connection(
        &mut self,
        s: Socket,
        ptr: usize,
        len: usize,
    ) -> Result<Connection> {
        match (s, self.net_addr(s, ptr, len, false)?) {
            (Socket::Inet(_), Address::Inet(addr)) => {
                if self.tasks[self.current].landlock != 0 && self.net.kind(s)? == STREAM {
                    self.landlock_tcp(addr.port, false)?;
                }
                Ok(Connection::Inet(addr))
            }
            (Socket::Unix(_), Address::Unix(addr)) => Ok(Connection::Unix {
                peer: self.net.names.owner(addr).ok_or(ECONNREFUSED)?,
                credentials: status::credentials(&self.tasks[self.current]),
            }),
            _ => Err(EAFNOSUPPORT),
        }
    }

    pub(crate) fn connect_socket(&mut self, s: Socket, to: Connection) -> Result<usize> {
        match (s, to) {
            (Socket::Inet(h), Connection::Inet(addr)) => {
                self.net.stack.connect(h, addr).map_err(errno)?
            }
            (Socket::Unix(h), Connection::Unix { peer, credentials }) => {
                // A recycled abstract name must not redirect an already
                // authorized request. RustNet handles include a generation.
                let name = self.net.unix.name(peer).map_err(|_| ECONNREFUSED)?;
                if self.net.names.owner(name) != Some(peer) {
                    return Err(ECONNREFUSED);
                }
                self.net.autobind(h)?;
                self.net.unix.connect(h, name).map_err(errno)?;
                self.net
                    .tracker
                    .connect(&self.net.unix, h, peer, credentials)?;
            }
            _ => return Err(EAFNOSUPPORT),
        }
        Ok(0)
    }

    pub(crate) fn accept_socket(
        &mut self,
        owner: usize,
        s: Socket,
        p: usize,
        count: usize,
        flags: usize,
        direct: bool,
    ) -> Result<usize> {
        if flags & !(NONBLOCK | CLOEXEC) != 0 || (direct && flags & CLOEXEC != 0) {
            return Err(EINVAL);
        }
        self.socket_slots(owner, 1, direct)?;
        let room = if p != 0 {
            Some(self.output_room(owner, p, count, ADDRESS_SIZE)?)
        } else {
            None
        };
        let (child, addr) = match s {
            Socket::Inet(h) => self
                .net
                .stack
                .accept(h)
                .map(|(child, addr)| (Socket::Inet(child), Address::Inet(addr))),
            Socket::Unix(h) => self
                .net
                .unix
                .accept(h)
                .map(|(child, addr)| (Socket::Unix(child), Address::Unix(addr))),
        }
        .map_err(errno)?;
        if let Some(cap) = room {
            self.write_address(owner, addr, p, count, cap)?;
        }
        let fd = self.socket_with_flags(owner, child, flags, direct)?;
        if let (Socket::Unix(listener), Socket::Unix(server)) = (s, child) {
            self.net.tracker.accept(listener, server)?;
        } else {
            let timeouts = *self.net.tracker.timeouts(s)?;
            *self.net.tracker.timeouts(child)? = timeouts;
        }
        Ok(fd)
    }

    pub(crate) fn shutdown_socket(&mut self, s: Socket, direction: usize) -> Result<usize> {
        let how = match direction {
            0 => Shutdown::Read,
            1 => Shutdown::Write,
            2 => Shutdown::Both,
            _ => return Err(EINVAL),
        };
        match s {
            Socket::Inet(h) => self.net.stack.shutdown(h, how),
            Socket::Unix(h) => self.net.unix.shutdown(h, how),
        }
        .map_err(errno)?;
        self.net.tracker.shutdown(s, (direction + 1) as u8)?;
        if direction != 1 {
            self.discard_ancillary(s)?;
        }
        Ok(0)
    }
}
