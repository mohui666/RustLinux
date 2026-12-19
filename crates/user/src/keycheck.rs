//! Anonymous session roots disappear with the last participating child.
use crate::{atcheck::p, kernelcheck::check};
use user::*;

const THREAD: usize = (-1isize) as usize;
const PROCESS: usize = (-2isize) as usize;
const SESSION: usize = (-3isize) as usize;

fn ctl(op: usize, id: usize, a: usize, b: usize) -> isize {
    syscall5(KEYCTL, op, id, a, b, 0)
}

fn keys() -> Result<()> {
    let ty = p(c"user");
    let name = p(c"session-value");
    let session = cvt(ctl(1, 0, 0, 0))?;
    let ring = cvt(syscall5(
        ADD_KEY,
        p(c"keyring"),
        p(c"nested"),
        0,
        0,
        SESSION,
    ))?;
    check(ctl(8, session, ring, 0) == EDEADLK)?;
    let add = |data: &[u8]| syscall5(ADD_KEY, ty, name, data.as_ptr() as usize, data.len(), ring);
    let key = cvt(add(b"value"))?;
    check(add(b"a\0b") == key as isize && ctl(2, key, 1, 7) == EFAULT)?;
    let mut buf = [0u8; 64];
    let ptr = buf.as_mut_ptr() as usize;
    check(ctl(11, key, ptr, buf.len()) == 3 && &buf[..3] == b"a\0b")?;
    check(ctl(6, key, ptr, buf.len()) > 0 && buf.starts_with(b"user;"))?;
    let find = || syscall5(REQUEST_KEY, ty, name, 0, 0, 0);
    check(find() == key as isize && ctl(10, SESSION, ty, name) == key as isize)?;
    let thread = cvt(ctl(0, THREAD, 1, 0))?;
    let process = cvt(ctl(0, PROCESS, 1, 0))?;
    check(ctl(8, key, process, 0) == 0 && ctl(9, key, ring, 0) == 0)?;
    let child = fork()?;
    if child == 0 {
        let ok = ctl(0, THREAD, 0, 0) == ENOKEY
            && ctl(0, PROCESS, 0, 0) == ENOKEY
            && ctl(0, SESSION, 0, 0) == session as isize
            && find() == ENOKEY
            && ctl(11, key, 0, 0) == EACCES;
        exit(usize::from(!ok));
    }
    check(wait(child, 0)? == (child, 0))?;
    check(syscall5(KEYCTL, 30, key, process, thread, 0) == 0 && find() == key as isize)?;
    check(ctl(3, key, 0, 0) == 0 && ctl(11, key, 0, 0) == EKEYREVOKED)?;
    check(ctl(7, THREAD, 0, 0) == 0 && ctl(11, key, 0, 0) == ENOKEY)?;
    let fresh = cvt(add(b"new"))?;
    check(ctl(21, fresh, 0, 0) == 0 && find() == ENOKEY)
}

pub fn run() -> Result<()> {
    let pid = fork()?;
    if pid == 0 {
        exit(usize::from(keys().is_err()));
    }
    check(wait(pid, 0)? == (pid, 0))
}
