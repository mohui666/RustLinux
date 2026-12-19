use user::{net::*, *};

fn expect(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(EIO) }
}
pub(crate) fn name(op: usize, fd: usize) -> Result<[u8; 16]> {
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

fn set_timeout(fd: usize, option: usize, micros: i64) -> Result<usize> {
    let tv = [0i64, micros];
    cvt(syscall5(
        SETSOCKOPT,
        fd,
        SOL_SOCKET,
        option,
        tv.as_ptr() as usize,
        16,
    ))
}

fn timeout_check(a: usize, b: usize) -> Result<()> {
    expect(set_timeout(b, SO_RCVTIMEO, 1_000_000) == Err(EDOM))?;
    set_timeout(b, SO_RCVTIMEO_NEW, 1)?;
    let mut tv = [0i64; 2];
    let mut len = 16u32;
    cvt(syscall5(
        GETSOCKOPT,
        b,
        SOL_SOCKET,
        SO_RCVTIMEO,
        tv.as_mut_ptr() as usize,
        (&raw mut len) as usize,
    ))?;
    expect(len == 16 && tv == [0, (1_000_000 / HZ) as i64])?;
    let mut buf = [0u8; PAGE];
    let iov = [buf.as_mut_ptr() as usize, 1];
    let ticks = || syscall(TIMES, 0, 0, 0);
    let before = ticks();
    expect(syscall(READV, b, iov.as_ptr() as usize, 1) == EAGAIN && ticks() > before)?;

    // The send timer belongs to the open socket, including duplicated fds.
    let alias = cvt(syscall(DUP, a, 0, 0))?;
    set_timeout(alias, SO_SNDTIMEO, 1)?;
    close(alias)?;
    expect(send(a, &buf)? == PAGE)?;
    let before = ticks();
    expect(send(a, b"!") == Err(EAGAIN) && ticks() > before)?;
    expect(read(b, &mut buf)? == PAGE)?;
    set_timeout(a, SO_SNDTIMEO_NEW, 0)?;

    // Socket timeouts make an interrupted read return EINTR even when
    // the handler requests SA_RESTART.
    extern "C" fn alarm(_: usize) {}
    #[unsafe(naked)]
    extern "C" fn restore() -> ! {
        // SAFETY: RET from the signal handler leaves the native frame on the stack.
        core::arch::naked_asm!("mov eax,{nr}","syscall","ud2",nr=const SIGRETURN);
    }
    let action = [
        alarm as *const () as usize,
        0x1400_0000,
        restore as *const () as usize,
        0,
    ];
    let mut old = [0usize; 4];
    cvt(syscall5(
        SIGACTION,
        14,
        action.as_ptr() as usize,
        old.as_mut_ptr() as usize,
        8,
        0,
    ))?;
    set_timeout(b, SO_RCVTIMEO, 300_000)?;
    let timer = [0usize, 0, 0, 30_000];
    cvt(syscall(SETITIMER, 0, timer.as_ptr() as usize, 0))?;
    expect(recv(b, &mut buf, 0) == Err(EINTR))?;
    cvt(syscall5(SIGACTION, 14, old.as_ptr() as usize, 0, 8, 0))?;
    set_timeout(b, SO_RCVTIMEO, 0)?;
    Ok(())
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
    expect(call(RECVMMSG, &[b, p, 1, 0, timeout.as_mut_ptr() as usize])? == 0)?;
    set_timeout(b, SO_RCVTIMEO, 1)?;
    send(a, b"xy")?;
    expect(call(RECVMMSG, &[b, p, 2, 0, 0])? == 1 && &first[..2] == b"xy")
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
    expect(syscall(SENDMSG, a, src.as_ptr() as usize, 0) == EFAULT)?;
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
    let yes = 1i32;
    call(
        SETSOCKOPT,
        &[
            listener,
            SOL_SOCKET,
            SO_PASSCRED,
            (&raw const yes) as usize,
            4,
        ],
    )?;
    listen(listener, 2)?;
    expect(socket_option(listener, SO_ACCEPTCONN)? == 1)?;
    expect(syscall5(ACCEPT4, listener, 0, 0, 0, 0) == EAGAIN)?;
    cvt(syscall(FCNTL, listener, 4, 0))?;
    set_timeout(listener, SO_RCVTIMEO, 1)?;
    expect(accept(listener) == Err(EAGAIN))?;
    cvt(syscall(FCNTL, listener, 4, NONBLOCK))?;
    let parent = cvt(syscall(GETPID, 0, 0, 0))?;
    let child = fork()?;
    if child == 0 {
        let result = socket(AF_UNIX, STREAM, 0).and_then(|first| {
            connect(first, addr)?;
            check_peer(first, parent)?;
            // SO_PEERCRED remains the connection-time snapshot. The data
            // sent after dropping privileges bears the new real IDs.
            cvt(syscall(SETGID, 56, 0, 0))?;
            cvt(syscall(SETUID, 78, 0, 0))?;
            write(first, b"ab")?;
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
    let pidfd = socket_option(gone, SO_PEERPIDFD)? as usize;
    expect(syscall(FCNTL, pidfd, 1, 0) == 1 && ready_flags(pidfd)? & POLLHUP != 0)?;
    close(pidfd)?;
    expect(socket_option(gone, SO_PASSCRED)? == 1)?;
    for expected in b"ab" {
        let mut control = [0usize; 4];
        let mut byte = 0u8;
        let io = [(&raw mut byte) as usize, 1];
        let mut msg = [
            0,
            0,
            io.as_ptr() as usize,
            1,
            control.as_mut_ptr() as usize,
            32,
            0,
        ];
        expect(syscall(RECVMSG, gone, msg.as_mut_ptr() as usize, 0) == 1 && byte == *expected)?;
        expect(
            msg[5] == 32
                && msg[6] == 0
                && control == [28, SOL_SOCKET | 2 << 32, child | 78 << 32, 56],
        )?;
    }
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
fn check_rights() -> Result<()> {
    const CMSG_CLOEXEC: usize = 0x4000_0000;
    const CTRUNC: usize = 8;
    // LP64 cmsghdr: CMSG_LEN(sizeof(int)) is 20, CMSG_SPACE is 24.
    const RIGHTS: usize = SOL_SOCKET | (1 << 32);
    for kind in [STREAM, DGRAM] {
        let mut pair = [0i32; 2];
        call(
            SOCKETPAIR,
            &[AF_UNIX, kind | NONBLOCK, 0, pair.as_mut_ptr() as usize],
        )?;
        let [a, b] = pair.map(|n| n as usize);
        let len = usize::from(kind == STREAM);
        let pass = |file| -> Result<()> {
            let cmsg = [20, RIGHTS, file];
            let iov = [b"!".as_ptr() as usize, len];
            let msg = [
                0,
                0,
                iov.as_ptr() as usize,
                len,
                cmsg.as_ptr() as usize,
                24,
                0,
            ];
            expect(call(SENDMSG, &[a, msg.as_ptr() as usize, 0])? == len)
        };
        let receive = |flags, room| -> Result<usize> {
            let mut cmsg = [0usize; 3];
            let mut byte = [0u8];
            let iov = [byte.as_mut_ptr() as usize, len];
            let control = if room == 0 {
                0
            } else {
                cmsg.as_mut_ptr() as usize
            };
            let mut msg = [0, 0, iov.as_ptr() as usize, len, control, room, 0];
            expect(call(RECVMSG, &[b, msg.as_mut_ptr() as usize, flags])? == len)?;
            expect(len == 0 || byte == *b"!")?;
            if room == 0 {
                expect(msg[5] == 0 && msg[6] & CTRUNC != 0)?;
            } else {
                expect(msg[5] == 24 && msg[6] & CTRUNC == 0 && cmsg[..2] == [20, RIGHTS])?;
            }
            Ok(cmsg[2] as u32 as usize)
        };
        let name = "/tmp/scm-rights";
        let file = open(name, RDWR | CREAT | EXCL)?;
        path_call(UNLINK, name, 0)?;
        write(file, b"xy")?;
        cvt(syscall(LSEEK, file, 0, 0))?;
        pass(file)?;
        close(file)?;
        let peek = receive(PEEK, 24)?;
        let got = receive(CMSG_CLOEXEC, 24)?;
        expect(peek != got && syscall(FCNTL, peek, 1, 0) == 0 && syscall(FCNTL, got, 1, 0) == 1)?;
        let mut data = [0u8; 2];
        expect(
            read(peek, &mut data[..1])? == 1 && read(got, &mut data[1..])? == 1 && data == *b"xy",
        )?;
        pass(got)?;
        receive(0, 0)?;
        for fd in [peek, got, a, b] {
            close(fd)?;
        }
    }
    Ok(())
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
    timeout_check(dupe, b)?;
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
    check_rights()?;
    Ok(())
}
