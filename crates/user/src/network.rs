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
pub fn verify() -> Result<()> {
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
    expect(read(b, &mut buf)? == 4 && read(b, &mut buf)? == 0)?;
    close(b)?;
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
    connect(client, &addr)?;
    expect(name(GETPEERNAME, client)? == addr)?;
    let child = accept(server)?;
    expect(name(GETPEERNAME, child)? == name(GETSOCKNAME, client)?)?;
    write(client, b"stream")?;
    expect(readable(child, 2)? && read(child, &mut buf)? == 6 && &buf[..6] == b"stream")?;
    write(child, b"reply")?;
    close(child)?;
    expect(read(client, &mut buf)? == 5 && &buf[..5] == b"reply" && read(client, &mut buf)? == 0)?;
    close(client)?;
    close(server)?;
    print!("tcp listen accept read write eof ok\n");
    Ok(())
}
