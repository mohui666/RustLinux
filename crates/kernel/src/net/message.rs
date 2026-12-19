//! Send and receive all iovecs with one protocol operation. A short stream
//! write can return a prefix. A datagram must stay a single record.
use super::*;
use crate::memory::Space;

pub(super) const MAX_IOV: usize = 1024;
const PAYLOAD: usize = 4096;
const MSG_TRUNC: usize = 0x20;
pub(super) const MSG_DONTWAIT: usize = 0x40;
const MSG_NOSIGNAL: usize = 0x4000;
const MSG_CMSG_CLOEXEC: usize = 0x4000_0000;

#[derive(Clone, Copy, Default)]
struct Buffer {
    base: usize,
    len: usize,
}

#[derive(Default)]
struct Message {
    header: usize,
    control: usize,
    control_len: usize,
    name: usize,
    // Address length for send, pointer to socklen_t for receive.
    name_len: usize,
    flags: usize,
    send: bool,
    identity: Option<[u32; 3]>,
}
impl Message {
    fn import(
        space: &Space,
        op: usize,
        [_, addr, count, flags, name, name_len]: [usize; 6],
        parts: &mut [Buffer],
    ) -> Result<(Self, usize)> {
        let send = matches!(op, SENDTO | SENDMSG | WRITEV);
        let (message, iov, n) = match op {
            SENDTO | RECVFROM => {
                parts[0] = Buffer {
                    base: addr,
                    len: count,
                };
                return Ok((
                    Self {
                        name,
                        name_len,
                        flags,
                        send,
                        ..Self::default()
                    },
                    1,
                ));
            }
            READV | WRITEV => (
                Self {
                    flags,
                    send,
                    ..Self::default()
                },
                addr,
                count,
            ),
            SENDMSG | RECVMSG => {
                // msghdr on x86-64 has a 32-bit namelen followed by
                // four padding bytes. All pointers and size_t are 64-bit.
                let mut raw = [0; 56];
                space.read(addr, &mut raw)?;
                let fields = raw.as_chunks::<8>().0;
                let word = |i: usize| usize::from_le_bytes(fields[i]);
                let len = word(1) as u32 as usize;
                let message = Self {
                    control: word(4),
                    control_len: word(5),
                    header: addr,
                    name: word(0),
                    name_len: if send { len } else { addr + 8 },
                    flags: count,
                    send,
                    identity: None,
                };
                (message, word(2), word(3))
            }
            _ => return Err(EINVAL),
        };
        if n > MAX_IOV {
            return Err(if message.header == 0 {
                EINVAL
            } else {
                EMSGSIZE
            });
        }
        for (index, part) in parts[..n].iter_mut().enumerate() {
            let mut raw = [0; 16];
            space.read(iov.checked_add(index * 16).ok_or(EFAULT)?, &mut raw)?;
            let fields = raw.as_chunks::<8>().0;
            *part = Buffer {
                base: usize::from_le_bytes(fields[0]),
                len: usize::from_le_bytes(fields[1]),
            };
        }
        Ok((message, n))
    }
}

impl Network {
    fn send_unix(
        &mut self,
        h: Handle,
        to: Option<Name>,
        data: &[u8],
        transfer: Option<(usize, control::Rights)>,
    ) -> core::result::Result<usize, Error> {
        let target = match to {
            Some(name) => self.names.owner(name),
            None => self.tracker.datagram_target(h),
        };
        let source = self.unix.name(h)?;
        let stream = self.unix.kind(h)? == Kind::Stream;
        let n = self.unix.send(h, to, data)?;
        if !stream || n > 0 {
            let inbox = self
                .tracker
                .receiving_end(h, target)
                .ok_or(Error::NotConnected)?;
            self.control
                .sent(inbox, if stream { n } else { 1 }, transfer);
        }
        if let Some(receiver) = target {
            self.tracker.sender(receiver, source, true);
        }
        Ok(n)
    }
    fn send(
        &mut self,
        s: Socket,
        to: Option<Address>,
        data: &[u8],
        transfer: Option<(usize, control::Rights)>,
    ) -> Result<usize> {
        match (s, to) {
            (Socket::Inet(h), Some(Address::Inet(a))) => self.stack.send(h, Some(a), data),
            (Socket::Inet(h), None) => self.stack.send(h, None, data),
            (Socket::Unix(h), Some(Address::Unix(a))) => self.send_unix(h, Some(a), data, transfer),
            (Socket::Unix(h), None) => self.send_unix(h, None, data, transfer),
            _ => return Err(EAFNOSUPPORT),
        }
        .map_err(errno)
    }
    fn receive(&mut self, s: Socket, buf: &mut [u8], mode: Receive) -> Result<(usize, Address)> {
        match s {
            Socket::Inet(h) => self
                .stack
                .recv(h, buf, mode)
                .map(|(n, a)| (n, Address::Inet(a))),
            Socket::Unix(h) => {
                let (n, from) = self.unix.recv(h, buf, mode).map_err(errno)?;
                if mode == Receive::Consume {
                    self.tracker.sender(h, from, false);
                }
                Ok((n, Address::Unix(from)))
            }
        }
        .map_err(errno)
    }
}

impl Kernel<'_> {
    pub fn socket_vector(
        &mut self,
        op: usize,
        fd: usize,
        addr: usize,
        count: usize,
        nowait: bool,
        nosignal: bool,
    ) -> Result<usize> {
        let flags = (usize::from(nowait) * MSG_DONTWAIT) | (usize::from(nosignal) * MSG_NOSIGNAL);
        self.socket_io(op, [fd, addr, count, flags, 0, 0])
    }

    pub fn socket_io(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        self.socket_message(op, args).map(|(n, _)| n)
    }

    // A batch stops on a short stream send, leaving its remaining entries
    // untouched. The second return value records that condition.
    pub(super) fn socket_message(&mut self, op: usize, args: [usize; 6]) -> Result<(usize, bool)> {
        let (socket, mut mode) = self.socket_fd(args[0])?;
        let mut vectors = [Buffer::default(); MAX_IOV];
        let (request, n) =
            Message::import(&self.tasks[self.current].space, op, args, &mut vectors)?;
        let parts = &vectors[..n];
        let allowed = if request.send {
            MSG_NOSIGNAL
        } else {
            PEEK | MSG_TRUNC | MSG_CMSG_CLOEXEC
        };
        if request.flags & !(allowed | MSG_DONTWAIT) != 0 {
            return Err(EOPNOTSUPP);
        }
        if request.flags & MSG_DONTWAIT != 0 {
            mode |= NONBLOCK;
        }
        let mut length = 0usize;
        for part in parts {
            length = length
                .checked_add(part.len)
                .filter(|&size| size <= isize::MAX as usize)
                .ok_or(EINVAL)?;
        }
        if matches!(op, READV | WRITEV) && length == 0 {
            return Ok((0, false));
        }
        let stream = self.net.kind(socket)? == STREAM;
        self.net.poll(self.ticks);
        let result = if request.send {
            if !stream && length > PAYLOAD {
                return Err(EMSGSIZE);
            }
            self.send_vectors(self.current, socket, &request, parts)
        } else {
            self.receive_vectors(self.current, socket, &request, parts, length, stream)
        };
        self.net.poll(self.ticks);
        if result == Err(EPIPE) && request.flags & MSG_NOSIGNAL != 0 {
            return Err(EPIPE);
        }
        let n = self.wait_socket(socket, request.send, mode, result)?;
        Ok((n, request.send && n < length))
    }

    // Connected io_uring operations have neither ancillary pointers nor
    // destination addresses. Copy the submitter's credentials for PASSCRED.
    pub(crate) fn uring_bytes(
        &mut self,
        owner: usize,
        s: Socket,
        base: usize,
        len: usize,
        flags: usize,
        identity: Option<[u32; 3]>,
    ) -> Result<usize> {
        let msg = Message {
            flags,
            identity,
            ..Message::default()
        };
        let parts = [Buffer { base, len }];
        let stream = self.net.kind(s)? == STREAM;
        if identity.is_some() {
            if !stream && len > PAYLOAD {
                return Err(EMSGSIZE);
            }
            self.send_vectors(owner, s, &msg, &parts)
        } else {
            self.receive_vectors(owner, s, &msg, &parts, len, stream)
        }
    }

    fn send_vectors(
        &mut self,
        owner: usize,
        s: Socket,
        msg: &Message,
        parts: &[Buffer],
    ) -> Result<usize> {
        let mut buf = [0; PAYLOAD];
        let mut used = 0;
        for part in parts {
            let n = part.len.min(buf.len() - used);
            self.tasks[owner]
                .space
                .read(part.base, &mut buf[used..used + n])?;
            used += n;
            if used == buf.len() {
                break;
            }
        }
        let to = if msg.name == 0 {
            None
        } else {
            Some(self.net_addr(s, msg.name, msg.name_len, false)?)
        };
        let transfer =
            self.outgoing_rights(s, to.as_ref(), msg.control, msg.control_len, msg.identity)?;
        let n = self.net.send(s, to, &buf[..used], transfer)?;
        if let Some((_, rights)) = transfer
            && (n > 0 || self.net.kind(s)? == DGRAM)
        {
            self.hold_rights(rights);
        }
        Ok(n)
    }

    fn receive_vectors(
        &mut self,
        i: usize,
        s: Socket,
        msg: &Message,
        parts: &[Buffer],
        length: usize,
        stream: bool,
    ) -> Result<usize> {
        let mut buf = [0; PAYLOAD];
        let limit = if stream {
            self.net.control_limit(s, length.min(PAYLOAD))
        } else {
            PAYLOAD
        };
        // Preview one message before validating the exact destination
        // ranges. A failed copy-out must not remove a datagram or advance
        // the receive stream. Single-CPU scheduling keeps it stable.
        let (available, from) = self.net.receive(s, &mut buf[..limit], Receive::Peek)?;
        let copied = available.min(length);
        let room = if msg.name != 0 {
            Some(self.output_room(i, msg.name, msg.name_len, ADDRESS_SIZE)?)
        } else {
            None
        };
        let space = &mut self.tasks[i].space;
        if msg.header != 0 {
            space.check_write(&mut self.mem, msg.header + 8, 4)?;
            space.check_write(&mut self.mem, msg.header + 40, 12)?;
        }
        let mut left = copied;
        for part in parts {
            let n = part.len.min(left);
            space.check_write(&mut self.mem, part.base, n)?;
            left -= n;
            if left == 0 {
                break;
            }
        }
        let units = if stream { copied } else { 1 };
        let (control_len, control_flags) = if msg.header != 0 {
            self.receive_control(
                s,
                units,
                msg.control,
                msg.control_len,
                msg.flags & MSG_CMSG_CLOEXEC != 0,
            )?
        } else {
            (0, 0)
        };
        if msg.flags & PEEK == 0 {
            self.net.receive(s, &mut buf[..limit], Receive::Consume)?;
            self.consume_control(s, units)?;
        }
        let space = &mut self.tasks[i].space;
        let mut offset = 0;
        for part in parts {
            let n = part.len.min(copied - offset);
            space.write(&mut self.mem, part.base, &buf[offset..offset + n])?;
            offset += n;
            if offset == copied {
                break;
            }
        }
        if msg.header != 0 {
            let mut flags = (msg.flags & MSG_CMSG_CLOEXEC) | control_flags;
            if available > copied {
                flags |= MSG_TRUNC;
            }
            if msg.name == 0 {
                space.write(&mut self.mem, msg.header + 8, &0u32.to_le_bytes())?;
            }
            space.write(&mut self.mem, msg.header + 40, &control_len.to_le_bytes())?;
            space.write(
                &mut self.mem,
                msg.header + 48,
                &(flags as u32).to_le_bytes(),
            )?;
        }
        if let Some(cap) = room {
            self.write_address(i, from, msg.name, msg.name_len, cap)?;
        }
        Ok(if !stream && msg.flags & MSG_TRUNC != 0 {
            available
        } else {
            copied
        })
    }
}

// Kernel-buffer transfers never expose an address in the user ABI. Restrict
// them to streams so a short pipe write cannot discard a datagram suffix.
impl Kernel<'_> {
    pub(crate) fn stream_read(
        &mut self,
        socket: Socket,
        out: &mut [u8],
        consume: bool,
    ) -> Result<usize> {
        if self.net.kind(socket)? != STREAM {
            return Err(EOPNOTSUPP);
        }
        let len = self.net.control_limit(socket, out.len());
        let mode = if consume {
            Receive::Consume
        } else {
            Receive::Peek
        };
        let (n, _) = self.net.receive(socket, &mut out[..len], mode)?;
        if consume {
            self.consume_control(socket, n)?;
        }
        Ok(n)
    }
}

impl Kernel<'_> {
    pub(crate) fn stream_write(&mut self, socket: Socket, data: &[u8]) -> Result<usize> {
        if self.net.kind(socket)? != STREAM {
            return Err(EOPNOTSUPP);
        }
        let transfer = self.outgoing_rights(socket, None, 0, 0, None)?;
        self.net.send(socket, None, data, transfer)
    }
}
