//! Only private test data in this guest process and its forked child.
use user::*;

type Iov = [usize; 2];

fn transfer(op: usize, pid: usize, local: &[Iov], remote: &[Iov]) -> isize {
    syscall6(
        op,
        [
            pid,
            local.as_ptr() as usize,
            local.len(),
            remote.as_ptr() as usize,
            remote.len(),
            0,
        ],
    )
}

pub fn run() -> Result<()> {
    let parent = cvt(syscall(GETPID, 0, 0, 0))?;
    let base = cvt(syscall6(MMAP, [0, 2 * PAGE, 3, 0x22, usize::MAX, 0]))?;
    let addr = base + PAGE - 2;
    let region = [[addr, 2], [addr + 2, 2]];
    let src = [
        [b"ab".as_ptr() as usize, 2],
        [0, 0],
        [b"cd".as_ptr() as usize, 2],
    ];
    if transfer(PROCESS_VM_WRITEV, parent, &src, &[[addr, 4]]) != 4 {
        return Err(EIO);
    }
    cvt(syscall(MPROTECT, base + PAGE, PAGE, 1))?;
    let mut pipe = [0i32; 2];
    cvt(syscall(PIPE, pipe.as_mut_ptr() as usize, 0, 0))?;
    let [r, w] = pipe.map(|n| n as usize);
    let mut data = [0u8; 4];
    let dst = [[data.as_mut_ptr() as usize, 4]];
    let child = fork()?;
    if child == 0 {
        let denied = transfer(PROCESS_VM_READV, parent, &dst, &region) == EPERM
            && transfer(PROCESS_VM_WRITEV, parent, &src, &region) == EPERM;
        let ready = close(w).is_ok() && read(r, &mut [0]) == Ok(1);
        exit(usize::from(!denied || !ready));
    }
    close(r)?;
    let change = [[b"XYZZ".as_ptr() as usize, 4]];
    let ok = transfer(PROCESS_VM_WRITEV, child, &change, &region) == 2
        && transfer(PROCESS_VM_WRITEV, child, &change, &region[1..]) == EFAULT
        && transfer(PROCESS_VM_READV, child, &dst, &region) == 4
        && data == *b"XYcd"
        && transfer(PROCESS_VM_READV, parent, &dst, &region) == 4
        && data == *b"abcd";
    write(w, b"!")?;
    close(w)?;
    let (_, status) = wait(child, 0)?;
    cvt(syscall(MUNMAP, base, 2 * PAGE, 0))?;
    if ok && status == 0 { Ok(()) } else { Err(EIO) }
}
