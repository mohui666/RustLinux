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
