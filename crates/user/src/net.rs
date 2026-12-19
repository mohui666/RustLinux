//! Native socket helpers. Socket descriptors work with ordinary read, write,
//! select, dup, fork, fcntl and close as well as the multiplexed interface.
use crate::*;
pub use shared::socket::*;

pub fn call(op: usize, args: &[usize]) -> Result<usize> {
    if op == 0 || WORDS.get(op) != Some(&args.len()) {
        return Err(EINVAL);
    }
    cvt(syscall(SOCKETCALL, op, args.as_ptr() as usize, 0))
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
    call(SEND, &[fd, data.as_ptr() as usize, data.len(), 0])
}
pub fn recv(fd: usize, data: &mut [u8], flags: usize) -> Result<usize> {
    call(RECV, &[fd, data.as_mut_ptr() as usize, data.len(), flags])
}
pub fn shutdown(fd: usize, how: usize) -> Result<()> {
    call(SHUTDOWN, &[fd, how])?;
    Ok(())
}
pub fn readable(fd: usize, seconds: u32) -> Result<bool> {
    if fd >= FD_COUNT {
        return Err(EBADF);
    }
    let mut mask = 1u32 << fd;
    let mut tv = [seconds, 0u32];
    let set = [
        fd + 1,
        (&raw mut mask) as usize,
        0,
        0,
        tv.as_mut_ptr() as usize,
    ];
    Ok(cvt(syscall(SELECT, set.as_ptr() as usize, 0, 0))? != 0)
}
