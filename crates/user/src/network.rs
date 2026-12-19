use user::{net::*, *};

fn ip(input: &str) -> Result<[u8; 4]> {
    let mut addr = [0; 4];
    let mut it = input.split('.');
    for octet in &mut addr {
        *octet = it.next().ok_or(EINVAL)?.parse().map_err(|_| EINVAL)?;
    }
    if it.next().is_some() {
        return Err(EINVAL);
    }
    Ok(addr)
}
pub fn ping(host: &str) -> Result<()> {
    let address = ip(host)?;
    let fd = socket(AF_INET, RAW, 1)?;
    connect(fd, &ipv4(address, 0))?;
    let mut request = *b"\x08\x00\x00\x00RL\x00\x01RustNet!";
    let mut sum: u32 = request
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&word| u16::from_be_bytes(word) as u32)
        .sum();
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    request[2..4].copy_from_slice(&(!(sum as u16)).to_be_bytes());
    let started = cvt(syscall(TICKS, 0, 0, 0))?;
    send(fd, &request)?;
    let mut buf = [0; 512];
    for _ in 0..8 {
        if !readable(fd, 3)? {
            break;
        }
        let n = recv(fd, &mut buf, 0)?;
        let h = (buf[0] & 15) as usize * 4;
        if h >= 20
            && n == h + request.len()
            && buf[12..16] == address
            && buf[h..h + 2] == [0, 0]
            && buf[h + 4..n] == request[4..]
        {
            let ms = (cvt(syscall(TICKS, 0, 0, 0))? - started) * 1000 / HZ;
            print!(
                "{} bytes from {host}: icmp_seq=1 ttl={} time={ms} ms\n",
                n - h,
                buf[8]
            );
            return close(fd);
        }
    }
    Err(ETIMEDOUT)
}
pub fn request(command: &str, args: &[&str]) -> Result<()> {
    let [host, port, text] = args else {
        return Err(EINVAL);
    };
    let addr = ipv4(ip(host)?, port.parse().map_err(|_| EINVAL)?);
    let fd = socket(AF_INET, if command == "tcp" { STREAM } else { DGRAM }, 0)?;
    connect(fd, &addr)?;
    write(fd, text.as_bytes())?;
    if !readable(fd, 4)? {
        return Err(ETIMEDOUT);
    }
    let mut buf = [0; 4096];
    let n = read(fd, &mut buf)?;
    write(1, &buf[..n])?;
    write(1, b"\n")?;
    close(fd)
}
pub fn echo(port: &str) -> Result<()> {
    let port = port.parse().map_err(|_| EINVAL)?;
    let listener = socket(AF_INET, STREAM, 0)?;
    reuse(listener)?;
    bind(listener, &ipv4([0; 4], port))?;
    listen(listener, 4)?;
    print!("listening on {port}\n");
    let fd = accept(listener)?;
    close(listener)?;
    let mut buf = [0; 4096];
    let mut total = 0usize;
    loop {
        let n = read(fd, &mut buf)?;
        if n == 0 {
            break;
        }
        write(fd, &buf[..n])?;
        total += n;
    }
    close(fd)?;
    print!("echoed {total} bytes\n");
    Ok(())
}
fn expect(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(EIO) }
}
fn name(op: usize, fd: usize) -> Result<[u8; 16]> {
    let mut a = [0; 16];
    let mut len = 16i32;
    call(op, &[fd, a.as_mut_ptr() as usize, (&raw mut len) as usize])?;
    expect(len == 16)?;
    Ok(a)
}
fn socket_option(fd: usize, opt: usize) -> Result<i32> {
    let mut value = 0i32;
    let mut len = 4i32;
    call(
        GETSOCKOPT,
        &[
            fd,
            SOL_SOCKET,
            opt,
            (&raw mut value) as usize,
            (&raw mut len) as usize,
        ],
    )?;
    expect(len == 4)?;
    Ok(value)
}

fn check_peer(fd: usize, pid: usize) -> Result<()> {
    let mut peer = [0u32; 3];
    let mut len = 12u32;
    call(
        GETSOCKOPT,
        &[
            fd,
            SOL_SOCKET,
            SO_PEERCRED,
            peer.as_mut_ptr() as usize,
            (&raw mut len) as usize,
        ],
    )?;
    expect(
        len == 12
            && peer
                == [
                    pid as u32,
                    syscall(GETEUID, 0, 0, 0) as u32,
                    syscall(GETEGID, 0, 0, 0) as u32,
                ],
    )
}

const POLLRDHUP: u16 = 0x2000;
const POLLHUP: u16 = 0x10;
const POLLIN: u16 = 1;

fn ready_flags(fd: usize) -> Result<u16> {
    let mut entry = [fd as u32, u32::from(POLLIN | POLLRDHUP)];
    cvt(syscall(POLL, entry.as_mut_ptr() as usize, 1, 0))?;
    Ok((entry[1] >> 16) as u16)
}

fn check_batch(a: usize, b: usize) -> Result<()> {
    const WAIT_FOR_ONE: usize = 0x10000;
    const DONTWAIT: usize = 0x40;
    // The kernel writes only the low 32 bits of the final padded word.
    const PAD: usize = 0x55aa_aa55_0000_0000;
    let record = |iov: &[usize; 2]| [0, 0, iov.as_ptr() as usize, 1, 0, 0, 0, PAD];
    let one = [b"one".as_ptr() as usize, 3];
    let two = [b"two!".as_ptr() as usize, 4];
    let bad = [0, 1];
    let mut tx = [record(&one), record(&two), record(&bad)];
    let send_ptr = tx.as_mut_ptr() as usize;
    expect(call(SENDMMSG, &[a, send_ptr, 3, 0])? == 2)?;
    expect(tx[0][7] == PAD | 3 && tx[1][7] == PAD | 4 && tx[2][7] == PAD)?;
    expect(call(SENDMMSG, &[a, send_ptr + 128, 1, 0]) == Err(EFAULT))?;
    let mut first = [0u8; 4];
    let mut second = [0u8; 2];
    let first_buf = [first.as_mut_ptr() as usize, first.len()];
    let second_buf = [second.as_mut_ptr() as usize, second.len()];
    let mut rx = [record(&first_buf), record(&second_buf), record(&first_buf)];
    let p = rx.as_mut_ptr() as usize;
    expect(call(RECVMMSG, &[b, p, 3, WAIT_FOR_ONE, 0])? == 2)?;
    expect(rx[0][7] == PAD | 3 && rx[1][7] == PAD | 2 && rx[1][6] == 0x20 && rx[2][7] == PAD)?;
    expect(&first[..3] == b"one" && &second == b"tw")?;
    expect(call(RECVMMSG, &[b, p, 1, DONTWAIT, 0]) == Err(EAGAIN))?;
    let mut timeout = [0usize, 1_000_000_000];
    expect(call(RECVMMSG, &[b, p, 1, 0, timeout.as_mut_ptr() as usize]) == Err(EINVAL))?;
    // A timeout after one completed receive resumes at record two.
    send(a, b"ab")?;
    timeout[1] = 20_000_000;
    expect(call(RECVMMSG, &[b, p, 2, 0, timeout.as_mut_ptr() as usize])? == 1)?;
    expect(timeout == [0, 0] && rx[0][7] == PAD | 2 && &first[..2] == b"ab")?;
    expect(call(RECVMMSG, &[b, p, 1, 0, timeout.as_mut_ptr() as usize])? == 0)
}

fn check_vectors() -> Result<()> {
    const MSG_TRUNC: usize = 0x20;
    const MSG_DONTWAIT: usize = 0x40;
    let mut pair = [0i32; 2];
    call(
        SOCKETPAIR,
        &[
            AF_UNIX,
            DGRAM | NONBLOCK | CLOEXEC,
            0,
            pair.as_mut_ptr() as usize,
        ],
    )?;
    let [a, b] = pair.map(|fd| fd as usize);
    for fd in [a, b] {
        check_peer(fd, cvt(syscall(GETPID, 0, 0, 0))?)?;
        expect(syscall(FCNTL, fd, 1, 0) == 1 && syscall(FCNTL, fd, 3, 0) as usize & NONBLOCK != 0)?;
    }
    let tx = [
        [b"ab".as_ptr() as usize, 2],
        [0, 0],
        [b"cdef".as_ptr() as usize, 4],
    ];
    let mut src = [0, 0, tx.as_ptr() as usize, tx.len(), 0, 0, 0];
    let p = src.as_ptr() as usize;
    expect(syscall(SENDMSG, a, p, 0) == 6)?;
    let mut head = [0u8; 1];
    let mut tail = [0u8; 5];
    let mut rx = [[head.as_mut_ptr() as usize, 1], [0, 5]];
    let mut dst = [0, 0, rx.as_ptr() as usize, rx.len(), 0, 0, 0];
    let q = dst.as_mut_ptr() as usize;
    expect(syscall(RECVMSG, b, q, 0) == EFAULT)?;
    rx[1] = [tail.as_mut_ptr() as usize, 2];
    expect(syscall(RECVMSG, b, q, PEEK | MSG_TRUNC) == 6 && dst[6] == MSG_TRUNC)?;
    expect(head[0] == b'a' && &tail[..2] == b"bc")?;
    rx[1][1] = 5;
    expect(syscall(RECVMSG, b, q, 0) == 6 && dst[6] == 0 && &tail == b"bcdef")?;
    expect(syscall(RECVMSG, b, q, 0) == EAGAIN)?;
    src[5] = 1;
    expect(syscall(SENDMSG, a, src.as_ptr() as usize, 0) == EOPNOTSUPP)?;
    expect(syscall(WRITEV, a, tx.as_ptr() as usize, tx.len()) == 6)?;
    tail.fill(0);
    expect(syscall(READV, b, rx.as_ptr() as usize, rx.len()) == 6 && &tail == b"bcdef")?;
    cvt(syscall(FCNTL, b, 4, 0))?;
    expect(syscall(RECVMSG, b, q, MSG_DONTWAIT) == EAGAIN)?;
    check_batch(a, b)?;
    close(a)?;
    close(b)
}
fn unix_name(fd: usize, op: usize, buf: &mut [u8]) -> Result<usize> {
    let mut len = buf.len() as u32;
    call(
        op,
        &[fd, buf.as_mut_ptr() as usize, (&raw mut len) as usize],
    )?;
    Ok(len as usize)
}
fn check_addresses() -> Result<()> {
    let receiver = socket(AF_UNIX, DGRAM, 0)?;
    let addr = b"\x01\0\0rl\0dgram\0";
    let mut buf = [0u8; 111];
    bind(receiver, addr)?;
    expect(
        unix_name(receiver, GETSOCKNAME, &mut buf[..3])? == addr.len() && buf[..3] == addr[..3],
    )?;
    let sender = socket(AF_UNIX, DGRAM, 0)?;
    expect(bind(sender, addr) == Err(EADDRINUSE))?;
    // The final zero is part of an abstract name, so this is distinct.
    let from = &addr[..addr.len() - 1];
    bind(sender, from)?;
    connect(sender, addr)?;
    expect(
        unix_name(sender, GETPEERNAME, &mut buf)? == addr.len() && buf[..addr.len()] == addr[..],
    )?;
    send(sender, b"q")?;
    close(sender)?;
    let other = socket(AF_UNIX, DGRAM, 0)?;
    bind(other, b"\x01\0")?;
    expect(
        unix_name(other, GETSOCKNAME, &mut buf)? == 8
            && buf[..3] == [1, 0, 0]
            && buf[3..8].iter().all(u8::is_ascii_hexdigit),
    )?;
    // Allocating a new name cannot overwrite a queued sender's address.
    let mut byte = 0u8;
    let mut len = 111u32;
    call(
        RECVFROM,
        &[
            receiver,
            (&raw mut byte) as usize,
            1,
            0,
            buf.as_mut_ptr() as usize,
            (&raw mut len) as usize,
        ],
    )?;
    expect(byte == b'q' && len as usize == from.len() && &buf[..from.len()] == from)?;
    close(other)?;
    close(receiver)?;
    let full = socket(AF_UNIX, DGRAM, 0)?;
    let mut path = [b'a'; 110];
    path[..2].copy_from_slice(&[1, 0]);
    bind(full, &path)?;
    expect(unix_name(full, GETSOCKNAME, &mut buf)? == 111 && buf[..110] == path && buf[110] == 0)?;
    close(full)
}

fn check_listener() -> Result<()> {
    let listener = socket(AF_UNIX, STREAM | NONBLOCK | CLOEXEC, 0)?;
    let addr = b"\x01\0/rl-net-check\0";
    bind(listener, addr)?;
    expect(
        socket_option(listener, SO_ACCEPTCONN)? == 0
            && socket_option(listener, SO_DOMAIN)? == AF_UNIX as i32,
    )?;
    listen(listener, 2)?;
    expect(socket_option(listener, SO_ACCEPTCONN)? == 1)?;
    expect(syscall5(ACCEPT4, listener, 0, 0, 0, 0) == EAGAIN)?;
    let parent = cvt(syscall(GETPID, 0, 0, 0))?;
    let child = fork()?;
    if child == 0 {
        let result = socket(AF_UNIX, STREAM, 0).and_then(|first| {
            connect(first, addr)?;
            check_peer(first, parent)?;
            close(first)
        });
        exit(usize::from(result.is_err()));
    }
    expect(wait(child, 0)?.1 == 0)?;
    let peer = socket(AF_UNIX, STREAM, 0)?;
    connect(peer, addr)?;
    expect(syscall5(ACCEPT4, listener, 0, 0, 1, 0) == EINVAL)?;
    let gone = cvt(syscall5(ACCEPT4, listener, 0, 0, 0, 0))?;
    check_peer(gone, child)?;
    expect(ready_flags(gone)? == POLLIN | POLLRDHUP | POLLHUP)?;
    close(gone)?;
    let fd = cvt(syscall5(ACCEPT4, listener, 0, 0, CLOEXEC | NONBLOCK, 0))?;
    expect(ready_flags(fd)? == 0 && socket_option(fd, SO_ACCEPTCONN)? == 0)?;
    expect(syscall(FCNTL, fd, 1, 0) == 1 && read(fd, &mut [0; 1]) == Err(EAGAIN))?;
    write(peer, b"A")?;
    let mut buf = [0; 1];
    expect(read(fd, &mut buf)? == 1 && buf == *b"A")?;
    close(peer)?;
    expect(ready_flags(fd)? == POLLIN | POLLRDHUP | POLLHUP)?;
    expect(read(fd, &mut buf)? == 0)?;
    expect(syscall5(SENDTO, fd, buf.as_ptr() as usize, 1, 0x4000, 0) == EPIPE)?;
    close(fd)?;
    close(listener)
}
pub fn verify() -> Result<()> {
    check_vectors()?;
    check_addresses()?;
    check_listener()?;
    let mut pair = [0i32; 2];
    expect(
        socket(0, STREAM, 0) == Err(EAFNOSUPPORT)
            && syscall5(SOCKETPAIR, AF_UNIX, STREAM, 0, 0, 0) == EFAULT,
    )?;
    call(
        SOCKETPAIR,
        &[AF_UNIX, STREAM, 0, pair.as_mut_ptr() as usize],
    )?;
    let [a, b] = pair.map(|x| x as usize);
    let mut buf = [0; 64];
    expect(!readable(b, 0)?)?;
    let dupe = cvt(syscall(DUP, a, 0, 0))?;
    close(a)?;
    expect(send(dupe, b"unix")? == 4 && readable(b, 0)?)?;
    expect(recv(b, &mut buf, PEEK)? == 4 && &buf[..4] == b"unix")?;
    shutdown(dupe, 1)?;
    expect(ready_flags(b)? == POLLIN | POLLRDHUP)?;
    expect(read(b, &mut buf)? == 4 && read(b, &mut buf)? == 0)?;
    close(b)?;
    expect(ready_flags(dupe)? == POLLIN | POLLRDHUP | POLLHUP)?;
    close(dupe)?;
    print!("socketpair dup select peek shutdown ok\n");
    let a = socket(AF_INET, DGRAM, 17)?;
    let b = socket(AF_INET, DGRAM, 0)?;
    let local = [127, 0, 0, 1];
    bind(b, &ipv4(local, 0))?;
    let addr = name(GETSOCKNAME, b)?;
    reuse(b)?;
    let (mut value, mut len) = (0i32, 4i32);
    call(
        GETSOCKOPT,
        &[
            b,
            SOL_SOCKET,
            SO_REUSEADDR,
            (&raw mut value) as usize,
            (&raw mut len) as usize,
        ],
    )?;
    expect(value == 1 && len == 4)?;
    cvt(syscall(FCNTL, b, 4, NONBLOCK))?;
    expect(recv(b, &mut buf, 0) == Err(EAGAIN))?;
    let msg = b"datagram";
    call(
        SENDTO,
        &[
            a,
            msg.as_ptr() as usize,
            msg.len(),
            0,
            addr.as_ptr() as usize,
            16,
        ],
    )?;
    expect(readable(b, 2)?)?;
    let mut from = [0u8; 16];
    len = 16;
    expect(
        call(
            RECVFROM,
            &[
                b,
                buf.as_mut_ptr() as usize,
                buf.len(),
                0,
                from.as_mut_ptr() as usize,
                (&raw mut len) as usize,
            ],
        )? == 8,
    )?;
    expect(&buf[..8] == msg && from[4..8] == local && from[2..4] == name(GETSOCKNAME, a)?[2..4])?;
    close(a)?;
    close(b)?;
    print!("udp loopback sockopt nonblock ok\n");
    let server = socket(AF_INET, STREAM, 6)?;
    bind(server, &ipv4(local, 0))?;
    listen(server, 2)?;
    let addr = name(GETSOCKNAME, server)?;
    let client = socket(AF_INET, STREAM, 0)?;
    expect(socket_option(client, SO_PROTOCOL)? == 6 && socket_option(server, SO_ACCEPTCONN)? == 1)?;
    connect(client, &addr)?;
    expect(name(GETPEERNAME, client)? == addr)?;
    let child = accept(server)?;
    expect(name(GETPEERNAME, child)? == name(GETSOCKNAME, client)?)?;
    write(client, b"stream")?;
    expect(readable(child, 2)? && read(child, &mut buf)? == 6 && &buf[..6] == b"stream")?;
    write(child, b"reply")?;
    close(child)?;
    expect(read(client, &mut buf)? == 5 && &buf[..5] == b"reply" && read(client, &mut buf)? == 0)?;
    expect(ready_flags(client)? & POLLRDHUP != 0)?;
    close(client)?;
    close(server)?;
    print!("tcp listen accept read write eof ok\n");
    Ok(())
}
