//! Native socket calls, descriptor adaptation and the network polling boundary.
//! RustNet never receives a user pointer or performs a privileged instruction.
mod address;
mod batch;
mod control;
mod message;
mod status;

const INET_SOCKETS: usize = 24;
const UNIX_SOCKETS: usize = 16;
use address::ADDRESS_SIZE;
pub use batch::Batch;

use crate::{
    nic::Board,
    process::{Kernel, State},
};
use core::fmt::Write;
use rustnet::{
    Endpoint, Error, Handle, Ip, Protocol, Receive, Setting, Shutdown, Stack,
    local::{Kind, Local, Name},
};
use shared::{abi::*, socket::*};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Socket {
    Inet(Handle),
    Unix(Handle),
}
enum Address {
    Inet(Endpoint),
    Unix(Name),
}
impl Address {
    fn encode(&self, names: &address::Namespace, out: &mut [u8; ADDRESS_SIZE]) -> usize {
        match self {
            Self::Inet(a) => {
                out[0] = AF_INET as u8;
                out[2..4].copy_from_slice(&a.port.to_be_bytes());
                out[4..8].copy_from_slice(&a.ip.octets());
                16
            }
            Self::Unix(a) => names.encode(*a, out),
        }
    }
}
fn errno(e: Error) -> isize {
    match e {
        Error::Invalid => EINVAL,
        Error::WouldBlock => EAGAIN,
        Error::NoBuffers => ENOBUFS,
        Error::BadHandle => EBADF,
        Error::NotConnected => ENOTCONN,
        Error::Connected => EISCONN,
        Error::InProgress => EINPROGRESS,
        Error::Already => EALREADY,
        Error::Refused => ECONNREFUSED,
        Error::Reset => ECONNRESET,
        Error::TimedOut => ETIMEDOUT,
        Error::BrokenPipe => EPIPE,
        Error::MissingDestination => EDESTADDRREQ,
        Error::AddressInUse => EADDRINUSE,
        Error::AddressUnavailable => EADDRNOTAVAIL,
        Error::Unreachable => ENETUNREACH,
        Error::NetworkDown => ENETDOWN,
        Error::TooLarge => EMSGSIZE,
        Error::Unsupported => EOPNOTSUPP,
        Error::Permission => EACCES,
    }
}
fn local_kind(t: usize) -> Result<Kind> {
    match t {
        STREAM => Ok(Kind::Stream),
        DGRAM => Ok(Kind::Datagram),
        _ => Err(EPROTONOSUPPORT),
    }
}

pub struct Network {
    device: Board,
    pub stack: Stack<INET_SOCKETS>,
    unix: Local<UNIX_SOCKETS>,
    tracker: status::Tracker,
    control: control::Queue,
    names: address::Namespace,
}
impl Network {
    pub fn new() -> Result<Self> {
        let (device, config) = Board::probe()?;
        // The counter and RTC decorrelate ephemeral ports between boots.
        // SAFETY: x86-64 provides RDTSC and this is the kernel bootstrap CPU.
        let seed = unsafe { core::arch::x86_64::_rdtsc() } as u32 ^ crate::system::rtc() as u32;
        Ok(Self {
            device,
            stack: Stack::new(config, seed),
            unix: Local::new(),
            tracker: status::Tracker::new(),
            control: control::Queue::new(),
            names: address::Namespace::new(seed),
        })
    }
    pub fn poll(&mut self, ticks: usize) {
        self.stack
            .poll(&mut self.device, ticks as u64 * (1000 / HZ as u64));
    }
    pub fn close(&mut self, s: Socket) -> Result<()> {
        match s {
            Socket::Inet(h) => self.stack.close(h),
            Socket::Unix(h) => self.unix.close(h),
        }
        .map_err(errno)?;
        if let Socket::Unix(h) = s {
            self.names.close(h);
        }
        self.tracker.close(s)
    }
    fn kind(&self, s: Socket) -> Result<usize> {
        Ok(match s {
            Socket::Inet(h) => match self.stack.info(h).map_err(errno)?.protocol {
                Protocol::Udp => DGRAM,
                Protocol::Tcp => STREAM,
                Protocol::Icmp => RAW,
            },
            Socket::Unix(h) => match self.unix.kind(h).map_err(errno)? {
                Kind::Stream => STREAM,
                Kind::Datagram => DGRAM,
            },
        })
    }
    fn get_name(&self, s: Socket, op: usize) -> Result<Address> {
        match s {
            Socket::Inet(h) => {
                let entry = self.stack.info(h).map_err(errno)?;
                Ok(Address::Inet(if op == GETSOCKNAME {
                    entry.local
                } else {
                    entry.peer.ok_or(ENOTCONN)?
                }))
            }
            Socket::Unix(h) => Ok(Address::Unix(
                if op == GETSOCKNAME {
                    self.unix.name(h)
                } else {
                    self.unix.peer(h)
                }
                .map_err(errno)?,
            )),
        }
    }
    fn autobind(&mut self, h: Handle) -> Result<()> {
        if self.tracker.passcred(Socket::Unix(h))
            && self.unix.name(h).map_err(errno)? == Name::UNNAMED
        {
            let name = self.local_address(h, &[], true)?;
            self.unix.bind(h, name).map_err(errno)?;
            self.names.activate(name, h);
        }
        Ok(())
    }

    fn option(&mut self, s: Socket, level: usize, opt: usize, value: Option<i32>) -> Result<i32> {
        if level == SOL_SOCKET && opt == SO_PASSCRED && matches!(s, Socket::Unix(_)) {
            let inbox = self.tracker.inbox(s).ok_or(EBADF)?;
            if let Some(value) = value {
                inbox.passcred = value != 0;
            }
            return Ok(i32::from(inbox.passcred));
        }
        if let Some(v) = value {
            let Socket::Inet(h) = s else {
                return Err(ENOPROTOOPT);
            };
            let setting = if v == 0 { Setting::Off } else { Setting::On };
            match (level, opt) {
                (SOL_SOCKET, SO_REUSEADDR) => self.stack.set_reuse(h, setting),
                (SOL_SOCKET, SO_BROADCAST) => self.stack.set_broadcast(h, setting),
                (0, IP_TTL) => self.stack.set_ttl(h, u8::try_from(v).map_err(|_| EINVAL)?),
                _ => return Err(ENOPROTOOPT),
            }
            .map_err(errno)?;
            return Ok(0);
        }
        Ok(match (s, level, opt) {
            (_, SOL_SOCKET, SO_TYPE) => self.kind(s)? as i32,
            (_, SOL_SOCKET, SO_ACCEPTCONN) => self.tracker.listening(s)? as i32,
            (Socket::Unix(_), SOL_SOCKET, SO_DOMAIN) => AF_UNIX as i32,
            (Socket::Inet(_), SOL_SOCKET, SO_DOMAIN) => AF_INET as i32,
            (Socket::Unix(_), SOL_SOCKET, SO_PROTOCOL) => 0,
            (Socket::Inet(h), SOL_SOCKET, SO_PROTOCOL) => {
                match self.stack.info(h).map_err(errno)?.protocol {
                    Protocol::Tcp => 6,
                    Protocol::Udp => 17,
                    Protocol::Icmp => 1,
                }
            }
            (Socket::Inet(h), SOL_SOCKET, SO_ERROR) => self
                .stack
                .take_error(h)
                .map_err(errno)?
                .map_or(0, |e| -errno(e) as i32),
            (Socket::Unix(_), SOL_SOCKET, SO_ERROR) => 0,
            (Socket::Inet(h), SOL_SOCKET, SO_REUSEADDR) => {
                self.stack.reuse(h).map_err(errno)? as i32
            }
            (Socket::Inet(h), SOL_SOCKET, SO_BROADCAST) => {
                self.stack.broadcast(h).map_err(errno)? as i32
            }
            (Socket::Inet(h), 0, IP_TTL) => self.stack.ttl(h).map_err(errno)?.into(),
            (_, SOL_SOCKET, SO_RCVBUF) => 4096,
            (Socket::Inet(_), SOL_SOCKET, SO_SNDBUF) => {
                if self.kind(s)? == STREAM {
                    1460
                } else {
                    1472
                }
            }
            (Socket::Unix(_), SOL_SOCKET, SO_SNDBUF) => 4096,
            _ => return Err(ENOPROTOOPT),
        })
    }
    pub fn report(&self, out: &mut impl Write) -> core::fmt::Result {
        let cfg = self.stack.config();
        let [a, b, c, d, e, f] = cfg.mac;
        let st = self.stack.stats();
        writeln!(out, "lo    127.0.0.1/8  packets {}", st.loopback)?;
        if !cfg.address.is_unspecified() {
            writeln!(
                out,
                "eth0  {}/{}  gw {}  virtio-net {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}",
                cfg.address, cfg.prefix, cfg.gateway
            )?;
        }
        writeln!(
            out,
            "rx {} tx {} drop {} icmp {} udp {} tcp {} retransmit {}",
            st.rx, st.tx, st.dropped, st.icmp, st.udp, st.tcp, st.retransmits
        )?;
        for (ip, [a, b, c, d, e, f]) in self.stack.neighbors() {
            writeln!(
                out,
                "arp   {ip} {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}"
            )?;
        }
        for entry in self.stack.connections() {
            let remote = entry.peer.unwrap_or(Endpoint::ANY);
            writeln!(
                out,
                "{:?}   {}:{}  {}:{}  {:?}",
                entry.protocol,
                entry.local.ip,
                entry.local.port,
                remote.ip,
                remote.port,
                entry.state
            )?;
        }
        Ok(())
    }
}
impl Kernel<'_> {
    fn net_addr(&mut self, s: Socket, p: usize, n: usize, bind: bool) -> Result<Address> {
        if !(2..=110).contains(&n) {
            return Err(EINVAL);
        }
        let mut raw = [0; 110];
        self.tasks[self.current].space.read(p, &mut raw[..n])?;
        match u16::from_le_bytes([raw[0], raw[1]]) as usize {
            // Linux accepts AF_UNSPEC as an IPv4 wildcard bind only.
            0 if bind && matches!(s, Socket::Inet(_)) => {
                if n < 16 {
                    return Err(EINVAL);
                }
                if raw[4..8] != [0; 4] {
                    return Err(EAFNOSUPPORT);
                }
                Ok(Address::Inet(Endpoint::new(
                    Ip::new(0, 0, 0, 0),
                    u16::from_be_bytes([raw[2], raw[3]]),
                )))
            }
            AF_INET if n >= 16 => Ok(Address::Inet(Endpoint::new(
                Ip::new(raw[4], raw[5], raw[6], raw[7]),
                u16::from_be_bytes([raw[2], raw[3]]),
            ))),
            AF_UNIX => {
                let Socket::Unix(h) = s else {
                    return Err(EAFNOSUPPORT);
                };
                if bind {
                    self.landlock_unix_bind(&raw[2..n])?;
                }
                let name = self.net.local_address(h, &raw[2..n], bind)?;
                if !bind && raw[2] == 0 {
                    let peer = self.net.names.owner(name).ok_or(ECONNREFUSED)?;
                    // An established datagram association, like an open
                    // stream, keeps the access granted when it connected.
                    if self.net.tracker.datagram_target(h) != Some(peer) {
                        self.landlock_unix_peer(peer)?;
                    }
                }
                Ok(Address::Unix(name))
            }
            AF_INET => Err(EINVAL),
            _ => Err(EAFNOSUPPORT),
        }
    }
    // Validate both output pointers before removing a packet or accepting a child.
    fn output_room(&mut self, p: usize, count: usize, max: usize) -> Result<usize> {
        let space = &mut self.tasks[self.current].space;
        let mut n = [0; 4];
        space.read(count, &mut n)?;
        let n = usize::try_from(i32::from_le_bytes(n))
            .map_err(|_| EINVAL)?
            .min(max);
        space.check_write(&mut self.mem, p, n)?;
        space.check_write(&mut self.mem, count, 4)?;
        Ok(n)
    }
    fn write_address(&mut self, addr: Address, p: usize, count: usize, room: usize) -> Result<()> {
        let space = &mut self.tasks[self.current].space;
        let mut raw = [0; ADDRESS_SIZE];
        let n = addr.encode(&self.net.names, &mut raw);
        space.write(&mut self.mem, p, &raw[..n.min(room)])?;
        space.write(&mut self.mem, count, &(n as u32).to_le_bytes())
    }
    fn wait_socket(&mut self, flags: usize, result: Result<usize>) -> Result<usize> {
        match result {
            Err(EAGAIN | EINPROGRESS | EALREADY) if flags & NONBLOCK == 0 => {
                let task = &mut self.tasks[self.current];
                if task.pending_signal() {
                    return Err(EINTR);
                }
                task.state = State::Io;
                Ok(0)
            }
            Err(EPIPE) => {
                self.tasks[self.current].post(13);
                Err(EPIPE)
            }
            other => other,
        }
    }
    fn socket_with_flags(&mut self, socket: Socket, flags: usize) -> Result<usize> {
        // The caller reserves both descriptor and file slots before
        // creating or accepting the protocol endpoint.
        self.net.tracker.open(socket)?;
        let fd = self.install_socket(socket)?;
        self.set_descriptor_flags(fd, flags)?;
        Ok(fd)
    }
    pub fn socket_call(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        let i = self.current;
        let [a, mut b, c, d, e, _] = args;
        let flags = match op {
            SOCKET | SOCKETPAIR => {
                let flags = b & !15;
                b &= 15;
                flags
            }
            ACCEPT4 => d,
            _ => 0,
        };
        if flags & !(NONBLOCK | CLOEXEC) != 0 {
            return Err(EINVAL);
        }
        match op {
            SOCKET => {
                self.socket_slots(1)?;
                let s = match a {
                    AF_INET => {
                        let proto = match (b, c) {
                            (DGRAM, 0 | 17) => Protocol::Udp,
                            (STREAM, 0 | 6) => Protocol::Tcp,
                            (RAW, 1) => {
                                self.tasks[i].id.require(crate::system::caps::NET_RAW)?;
                                Protocol::Icmp
                            }
                            _ => return Err(EPROTONOSUPPORT),
                        };
                        Socket::Inet(self.net.stack.socket(proto).map_err(errno)?)
                    }
                    AF_UNIX if c == 0 => {
                        Socket::Unix(self.net.unix.socket(local_kind(b)?).map_err(errno)?)
                    }
                    _ => return Err(EAFNOSUPPORT),
                };
                return self.socket_with_flags(s, flags);
            }
            SOCKETPAIR => {
                if a != AF_UNIX || c != 0 {
                    return Err(EOPNOTSUPP);
                }
                self.socket_slots(2)?;
                self.tasks[i].space.check_write(&mut self.mem, d, 8)?;
                let mut out = [0; 8];
                let handles = self.net.unix.pair(local_kind(b)?).map_err(errno)?;
                for (chunk, h) in out.chunks_mut(4).zip(handles) {
                    let fd = self.socket_with_flags(Socket::Unix(h), flags)?;
                    chunk.copy_from_slice(&(fd as u32).to_le_bytes());
                }
                self.net
                    .tracker
                    .pair(handles, b == STREAM, status::credentials(&self.tasks[i]))?;
                self.tasks[i].space.write(&mut self.mem, d, &out)?;
                return Ok(0);
            }
            SENDTO | RECVFROM | SENDMSG | RECVMSG => return self.socket_io(op, args),
            SENDMMSG | RECVMMSG => return self.socket_batch(op, args),
            _ => {}
        }
        let (s, mode) = self.socket_fd(a)?;
        self.net.poll(self.ticks);
        let result = match op {
            BIND | CONNECT => {
                let addr = self.net_addr(s, b, c, op == BIND)?;
                if self.tasks[i].landlock != 0
                    && matches!(s, Socket::Inet(_))
                    && let Address::Inet(peer) = &addr
                    && self.net.kind(s)? == STREAM
                {
                    self.landlock_tcp(peer.port, op == BIND)?;
                }
                match (s, addr) {
                    (Socket::Inet(h), Address::Inet(addr)) if op == BIND => {
                        if (1..1024).contains(&addr.port) {
                            self.tasks[i]
                                .id
                                .require(crate::system::caps::NET_BIND_SERVICE)?;
                        }
                        self.net.stack.bind(h, addr).map(|_| ())
                    }
                    (Socket::Inet(h), Address::Inet(addr)) => self.net.stack.connect(h, addr),
                    (Socket::Unix(h), Address::Unix(addr)) if op == BIND => {
                        let result = self.net.unix.bind(h, addr);
                        if result.is_ok() {
                            self.net.names.activate(addr, h);
                        }
                        result
                    }
                    (Socket::Unix(h), Address::Unix(addr)) => {
                        self.net.autobind(h)?;
                        let result = self.net.unix.connect(h, addr);
                        if result.is_ok() {
                            self.net.tracker.connect(
                                &self.net.unix,
                                h,
                                self.net.names.owner(addr).ok_or(ECONNREFUSED)?,
                                status::credentials(&self.tasks[i]),
                            )?;
                        }
                        result
                    }
                    _ => return Err(EAFNOSUPPORT),
                }
            }
            LISTEN => match s {
                Socket::Inet(h) => self.net.stack.listen(h, b),
                Socket::Unix(h) => self.net.unix.listen(h, b),
            },
            ACCEPT | ACCEPT4 => {
                self.socket_slots(1)?;
                let room = if b != 0 {
                    Some(self.output_room(b, c, ADDRESS_SIZE)?)
                } else {
                    None
                };
                let incoming = match s {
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
                };
                match incoming {
                    Ok((child, addr)) => {
                        if let Some(cap) = room {
                            self.write_address(addr, b, c, cap)?;
                        }
                        let fd = self.socket_with_flags(child, flags)?;
                        if let (Socket::Unix(listener), Socket::Unix(server)) = (s, child) {
                            self.net.tracker.accept(listener, server)?;
                        }
                        return Ok(fd);
                    }
                    Err(err) => Err(err),
                }
            }
            GETSOCKNAME | GETPEERNAME => {
                let cap = self.output_room(b, c, ADDRESS_SIZE)?;
                self.write_address(self.net.get_name(s, op)?, b, c, cap)?;
                Ok(())
            }
            SHUTDOWN => {
                let how = match b {
                    0 => Shutdown::Read,
                    1 => Shutdown::Write,
                    2 => Shutdown::Both,
                    _ => return Err(EINVAL),
                };
                match s {
                    Socket::Inet(h) => self.net.stack.shutdown(h, how),
                    Socket::Unix(h) => self.net.unix.shutdown(h, how),
                }
            }
            SETSOCKOPT => {
                if e < 4 {
                    return Err(EINVAL);
                }
                let mut word = [0; 4];
                self.tasks[i].space.read(d, &mut word)?;
                self.net.option(s, b, c, Some(i32::from_le_bytes(word)))?;
                Ok(())
            }
            GETSOCKOPT if b == SOL_SOCKET && c == SO_PEERPIDFD => {
                if self.output_room(d, e, 4)? < 4 {
                    return Err(EINVAL);
                }
                let cred = self.net.tracker.peer_cred(s)?;
                let pid = u32::from_le_bytes(cred.as_chunks::<4>().0[0]) as usize;
                if pid == 0 {
                    return Err(ENODATA);
                }
                // PIDs are never reused; a dead peer produces a stale pidfd.
                let reservation = self.reserve_pidfd(d)?;
                reservation.write(&mut self.tasks[i], &mut self.mem)?;
                self.tasks[i]
                    .space
                    .write(&mut self.mem, e, &4u32.to_le_bytes())?;
                reservation.install(self, pid, false);
                Ok(())
            }
            GETSOCKOPT => {
                let peer = b == SOL_SOCKET && c == SO_PEERCRED;
                let room = self.output_room(d, e, if peer { 12 } else { 4 })?;
                let mut value = [0; 12];
                if peer {
                    value = self.net.tracker.peer_cred(s)?;
                } else {
                    value[..4].copy_from_slice(&self.net.option(s, b, c, None)?.to_le_bytes());
                }
                self.tasks[i]
                    .space
                    .write(&mut self.mem, d, &value[..room])?;
                self.tasks[i]
                    .space
                    .write(&mut self.mem, e, &(room as u32).to_le_bytes())?;
                Ok(())
            }
            _ => return Err(EINVAL),
        };
        if result.is_ok() {
            match op {
                SHUTDOWN => {
                    self.net.tracker.shutdown(s, (b + 1) as u8)?;
                    if b != 1 {
                        self.discard_ancillary(s)?;
                    }
                }
                LISTEN => self
                    .net
                    .tracker
                    .listen(s, status::credentials(&self.tasks[i]))?,
                _ => {}
            }
        }
        self.net.poll(self.ticks);
        self.wait_socket(mode, result.map(|_| 0).map_err(errno))
    }
    pub fn socket_ioctl(&mut self, s: Socket, op: usize, p: usize) -> Result<usize> {
        let t = &mut self.tasks[self.current];
        if op == 0x541b {
            let n = match s {
                Socket::Inet(h) => self.net.stack.info(h).map_err(errno)?.available,
                Socket::Unix(h) => self.net.unix.available(h).map_err(errno)?,
            };
            t.space.write(&mut self.mem, p, &(n as u32).to_le_bytes())?;
        } else {
            let mut req = [0; 32];
            t.space.read(p, &mut req)?;
            let cfg = self.net.stack.config();
            let loopback = match req[..16].split(|&b| b == 0).next() {
                Some(b"eth0") if !cfg.address.is_unspecified() => false,
                Some(b"lo") => true,
                _ => return Err(ENODEV),
            };
            req[16..].fill(0);
            match op {
                0x8913 => req[16..18]
                    .copy_from_slice(&(if loopback { 0x49u16 } else { 0x43 }).to_le_bytes()),
                0x8915 | 0x891b => {
                    req[16] = AF_INET as u8;
                    let ip = match (op, loopback) {
                        (0x8915, true) => Ip::LOCALHOST,
                        (0x8915, false) => cfg.address,
                        (_, true) => Ip::new(255, 0, 0, 0),
                        (_, false) => cfg.mask(),
                    };
                    req[20..24].copy_from_slice(&ip.octets());
                }
                0x8921 => req[16..20].copy_from_slice(&(rustnet::MTU as u32).to_le_bytes()),
                0x8927 if !loopback => {
                    req[16] = 1;
                    req[18..24].copy_from_slice(&cfg.mac);
                }
                _ => return Err(ENOTTY),
            }
            t.space.write(&mut self.mem, p, &req)?;
        }
        Ok(0)
    }
    pub fn netinfo(&mut self, p: usize, count: usize) -> Result<usize> {
        let mut text = crate::syscall::Text::new();
        self.net.report(&mut text).map_err(|_| EIO)?;
        let bytes = text.as_bytes();
        let n = count.min(bytes.len());
        self.tasks[self.current]
            .space
            .write(&mut self.mem, p, &bytes[..n])?;
        Ok(n)
    }
}
