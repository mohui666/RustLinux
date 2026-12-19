//! Socket descriptors use the same native ABI as ordinary files.
use crate::*;
pub use shared::socket::*;

pub fn call(op: usize, args: &[usize]) -> Result<usize> {
    let count = match op {
        LISTEN | SHUTDOWN => 2,
        SOCKET | BIND | CONNECT | ACCEPT | GETSOCKNAME | GETPEERNAME | SENDMSG | RECVMSG => 3,
        SOCKETPAIR | ACCEPT4 | SENDMMSG => 4,
        SETSOCKOPT | GETSOCKOPT | RECVMMSG => 5,
        SENDTO | RECVFROM => 6,
        _ => return Err(EINVAL),
    };
    if args.len() != count {
        return Err(EINVAL);
    }
    let mut words = [0; 6];
    words[..count].copy_from_slice(args);
    cvt(syscall6(op, words))
}
pub fn socket(domain: usize, kind: usize, proto: usize) -> Result<usize> {
    call(SOCKET, &[domain, kind, proto])
}
pub fn ipv4(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut addr = [0; 16];
    addr[0] = AF_INET as u8;
    addr[2..4].copy_from_slice(&port.to_be_bytes());
    addr[4..8].copy_from_slice(&ip);
    addr
}
pub fn bind(fd: usize, addr: &[u8]) -> Result<()> {
    call(BIND, &[fd, addr.as_ptr() as usize, addr.len()])?;
    Ok(())
}
pub fn connect(fd: usize, addr: &[u8]) -> Result<()> {
    call(CONNECT, &[fd, addr.as_ptr() as usize, addr.len()])?;
    Ok(())
}
pub fn listen(fd: usize, backlog: usize) -> Result<()> {
    call(LISTEN, &[fd, backlog])?;
    Ok(())
}
pub fn accept(fd: usize) -> Result<usize> {
    call(ACCEPT, &[fd, 0, 0])
}
pub fn reuse(fd: usize) -> Result<()> {
    let one = 1i32;
    call(
        SETSOCKOPT,
        &[fd, SOL_SOCKET, SO_REUSEADDR, (&raw const one) as usize, 4],
    )?;
    Ok(())
}
pub fn send(fd: usize, data: &[u8]) -> Result<usize> {
    call(SENDTO, &[fd, data.as_ptr() as usize, data.len(), 0, 0, 0])
}
pub fn recv(fd: usize, data: &mut [u8], flags: usize) -> Result<usize> {
    call(
        RECVFROM,
        &[fd, data.as_mut_ptr() as usize, data.len(), flags, 0, 0],
    )
}
pub fn shutdown(fd: usize, how: usize) -> Result<()> {
    call(SHUTDOWN, &[fd, how])?;
    Ok(())
}
pub fn readable(fd: usize, seconds: u32) -> Result<bool> {
    if fd >= FD_COUNT {
        return Err(EBADF);
    }
    let mut mask = [0u64; FD_COUNT.div_ceil(64)];
    mask[fd / 64] = 1 << (fd % 64);
    let mut tv = [seconds as usize, 0];
    let set = [
        fd + 1,
        mask.as_mut_ptr() as usize,
        0,
        0,
        tv.as_mut_ptr() as usize,
    ];
    Ok(cvt(syscall5(SELECT, set[0], set[1], set[2], set[3], set[4]))? != 0)
}
