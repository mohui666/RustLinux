//! One grouped count spans a lazy anonymous fault and a real task switch.
use user::*;

fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(EIO) }
}

fn event(config: usize, format: usize, flags: usize, group: usize) -> isize {
    let mut attr = [(64 << 32) | 1, config, 0, 0, format, flags, 0, 0];
    syscall5(
        PERF_EVENT_OPEN,
        attr.as_mut_ptr() as usize,
        0,
        usize::MAX,
        group,
        8,
    )
}

pub fn run() -> Result<()> {
    let mut attr = [64usize << 32, 1, 0, 0, 0, 0, 0, 0];
    let open = |attr: &mut [usize; 8]| {
        syscall5(
            PERF_EVENT_OPEN,
            attr.as_mut_ptr() as usize,
            0,
            usize::MAX,
            usize::MAX,
            0,
        )
    };
    check(open(&mut attr) == EOPNOTSUPP)?;
    attr[0] |= 1;
    attr[2] = 10;
    check(open(&mut attr) == EOPNOTSUPP)?;
    attr[0] = (8 << 32) | 1;
    check(open(&mut attr) == E2BIG && attr[0] >> 32 == 176)?;

    let leader = cvt(event(1, 15, 1, usize::MAX))?;
    let minor = cvt(event(5, 0, 0, leader))?;
    let switches = cvt(event(3, 0, 0, leader))?;
    let mut id = 0usize;
    check(syscall(FCNTL, leader, 1, 0) == 1)?;
    cvt(syscall(IOCTL, leader, 0x8008_2407, (&raw mut id) as usize))?;
    let fd = cvt(syscall(DUP, leader, 0, 0))?;
    close(leader)?;
    let snapshot = || -> Result<[usize; 9]> {
        let mut data = [0usize; 9];
        check(syscall(READ, fd, data.as_mut_ptr() as usize, 72) == 72)?;
        Ok(data)
    };
    check(read(fd, &mut [0; 8]) == Err(ENOSPC) && snapshot()?[3] == 0)?;
    cvt(syscall(IOCTL, fd, 0x2400, 1))?;
    let page = cvt(syscall6(MMAP, [0, PAGE, 3, 0x22, usize::MAX, 0]))?;
    // SAFETY: the successful private anonymous mapping contains this byte.
    unsafe { (page as *mut u8).write_volatile(9) };
    cvt(syscall(MUNMAP, page, PAGE, 0))?;
    let child = fork()?;
    if child == 0 {
        let ok = snapshot().is_ok_and(|v| v[4] == id)
            && syscall(SETUID, 42, 0, 0) == 0
            && event(1, 0, 0, usize::MAX) == EACCES
            && event(1, 0, 32, usize::MAX) >= 0;
        exit(usize::from(!ok));
    }
    check(wait(child, 0)?.1 == 0)?;
    cvt(syscall(IOCTL, fd, 0x2401, 1))?;
    let data = snapshot()?;
    check(data == snapshot()? && data[0] == 3 && data[1] == data[2] && data[3] > 0)?;
    check(data[4] == id && data[5] > 0 && data[7] > 0)?;
    cvt(syscall(IOCTL, fd, 0x2403, 1))?;
    let zero = snapshot()?;
    check(zero[1] == data[1] && zero[3] | zero[5] | zero[7] == 0)?;
    close(fd)?;
    let mut raw = [0u8; 8];
    check(read(minor, &mut raw)? == 8 && raw == [0; 8])?;
    close(minor)?;
    close(switches)
}
