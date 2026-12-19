//! Exercise native Linux AIO, including direct libaio-style ring consumption.
use user::*;

type Request = [usize; 8];
type Record = [usize; 4];

macro_rules! ensure {
    ($ok:expr) => {
        if !($ok) {
            user::error!("aio_check failed on line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn context(n: usize) -> Result<usize> {
    let mut ctx = 0usize;
    cvt(syscall(IO_SETUP, n, (&raw mut ctx) as usize, 0))?;
    Ok(ctx)
}

fn request(fd: usize, cmd: usize, data: usize) -> Request {
    [data, u32::MAX as usize, (fd << 32) | cmd, 0, 0, 0, 0, 0]
}

fn submit<const N: usize>(ctx: usize, requests: &mut [Request; N]) -> isize {
    let addresses: [usize; N] = core::array::from_fn(|i| requests[i].as_mut_ptr() as usize);
    syscall(IO_SUBMIT, ctx, N, addresses.as_ptr() as usize)
}

fn get(ctx: usize, min: usize, out: &mut [Record]) -> Result<usize> {
    let timeout = [1usize, 0];
    cvt(syscall5(
        IO_GETEVENTS,
        ctx,
        min,
        out.len(),
        out.as_mut_ptr() as usize,
        timeout.as_ptr() as usize,
    ))
}

fn counter(fd: usize) -> Result<usize> {
    let mut b = [0; 8];
    ensure!(read(fd, &mut b)? == 8);
    Ok(usize::from_le_bytes(b))
}

fn positioned(ctx: usize, notify: usize) -> Result<()> {
    let name = "/tmp/aiocheck";
    let fd = open(name, CREAT | EXCL | RDWR)?;
    path_call(UNLINK, name, 0)?;
    write(fd, b"abcd")?;
    let mut scalar = [0u8; 4];
    let mut a = [0u8; 1];
    let mut b = [0u8; 3];
    let input = [[b"G".as_ptr() as usize, 1], [b"H".as_ptr() as usize, 1]];
    let output = [[a.as_mut_ptr() as usize, 1], [b.as_mut_ptr() as usize, 3]];
    let mut req = [
        request(fd, 1, 101),
        request(fd, 0, 102),
        request(fd, 8, 103),
        request(fd, 7, 104),
        request(fd, 2, 105),
        request(fd, 3, 106),
    ];
    req[0][3..6].copy_from_slice(&[b"EF".as_ptr() as usize, 2, 1]);
    req[1][3..6].copy_from_slice(&[scalar.as_mut_ptr() as usize, 4, 0]);
    req[2][3..6].copy_from_slice(&[input.as_ptr() as usize, 2, 2]);
    req[3][3..6].copy_from_slice(&[output.as_ptr() as usize, 2, 0]);
    for r in &mut req {
        r[7] = (notify << 32) | 1;
    }
    req[0][2] |= 0x4003 << 16; // IOCB_FLAG_IOPRIO, best effort 3.
    req[0][7] |= 2;
    ensure!(submit(ctx, &mut req) == 6);
    ensure!(counter(notify)? == 6);
    ensure!(syscall5(IO_GETEVENTS, ctx, 0, 6, 0, 0) == EFAULT);
    let mut records = [[0; 4]; 6];
    ensure!(get(ctx, 6, &mut records)? == 6);
    for (i, n) in [2, 4, 2, 4, 0, 0].into_iter().enumerate() {
        ensure!(req[i][1] == 0);
        ensure!(records[i] == [101 + i, req[i].as_ptr() as usize, n, 0]);
    }
    ensure!(scalar == *b"aEFd" && a == *b"a" && b == *b"EGH");
    ensure!(syscall(LSEEK, fd, 0, 1) == 4);
    let mut partial = [request(fd, 0, 401), request(fd, 6, 402)];
    ensure!(submit(ctx, &mut partial) == 1);
    ensure!(get(ctx, 0, &mut records)? == 1 && records[0][0] == 401);
    let mut bad = [request(fd, 1, 0)];
    bad[0][6] = 1;
    ensure!(submit(ctx, &mut bad) == EINVAL);
    bad[0][6] = 0;
    bad[0][7] = (fd << 32) | 1;
    ensure!(submit(ctx, &mut bad) == EINVAL);
    bad[0][7] = 2;
    bad[0][2] |= 0xe000 << 16;
    ensure!(submit(ctx, &mut bad) == EINVAL);
    bad[0][2] &= !(0xffff << 16);
    bad[0][7] = 0;
    bad[0][5] = usize::MAX;
    ensure!(submit(ctx, &mut bad) == EINVAL);
    ensure!(get(ctx, 0, &mut records)? == 0);
    close(fd)
}

fn polls(ctx: usize, notify: usize) -> Result<()> {
    let mut ends = [0i32; 2];
    cvt(syscall(PIPE, ends.as_mut_ptr() as usize, 0, 0))?;
    let [r, w] = ends.map(|i| i as usize);
    let mut req = [request(r, 5, 7)];
    req[0][3] = 1;
    req[0][7] = (notify << 32) | 1;
    let obj = req[0].as_mut_ptr() as usize;
    ensure!(submit(ctx, &mut req) == 1);
    let mut events = [[0; 4]; 2];
    ensure!(get(ctx, 0, &mut events)? == 0);
    ensure!(syscall(IO_CANCEL, ctx, obj, 1) == EINPROGRESS);
    ensure!(syscall(IO_CANCEL, ctx, obj, 1) == EINVAL);
    ensure!(get(ctx, 1, &mut events)? == 1 && events[0] == [7, obj, 0, 0]);
    ensure!(counter(notify)? == 1);
    req[0][3] = 1 << 16;
    ensure!(submit(ctx, &mut req) == EINVAL);
    req[0][3] = 1;
    ensure!(submit(ctx, &mut req) == 1);
    close(r)?;
    let reused = cvt(syscall(EVENTFD, 1, 0, 0))?;
    ensure!(reused == r && get(ctx, 0, &mut events)? == 0);
    let child = fork()?;
    if child == 0 {
        let ok = syscall(IO_DESTROY, ctx, 0, 0) == EINVAL && write(w, b"x").is_ok();
        exit(usize::from(!ok));
    }
    ensure!(get(ctx, 1, &mut events)? == 1 && events[0] == [7, obj, 1, 0]);
    ensure!(wait(child, 0)?.1 == 0 && counter(notify)? == 1);
    close(reused)?;
    close(w)?;
    Ok(())
}

fn timeout(ctx: usize) -> Result<()> {
    let mut event = [0usize; 4];
    let mask = 0usize;
    let delay = [0usize, 1_000_000];
    for (size, expected) in [(4, EINVAL), (8, 0)] {
        let pair = [(&raw const mask) as usize, size];
        let args = [
            ctx,
            1,
            1,
            event.as_mut_ptr() as usize,
            delay.as_ptr() as usize,
            pair.as_ptr() as usize,
        ];
        ensure!(syscall6(IO_PGETEVENTS, args) == expected);
    }
    ensure!(syscall5(IO_GETEVENTS, ctx, 2, 1, 0, 0) == EINVAL);
    Ok(())
}

fn mapped_ring(fd: usize) -> Result<()> {
    let ctx = context(1)?;
    // SAFETY: the live context maps a page-aligned header followed by
    // completion records. Read the producer fields with volatile accesses.
    let word = |n: usize| unsafe { core::ptr::read_volatile((ctx as *const u32).add(n)) };
    ensure!(word(4) == 0xa10a_10a1 && word(7) == 32);
    let capacity = word(1) as usize;
    ensure!(capacity == 127 && word(2) == 0 && word(3) == 0);
    let mut req = request(fd, 5, 501);
    req[3] = 4;
    let addrs = [req.as_mut_ptr() as usize; 130];
    ensure!(syscall(IO_SUBMIT, ctx, addrs.len(), addrs.as_ptr() as usize) == 126);
    ensure!(syscall(IO_SUBMIT, ctx, 1, addrs.as_ptr() as usize) == EAGAIN);
    ensure!(word(3) == 126 && word(8) == 501 && word(12) == 4);
    // SAFETY: head is the consumer-owned field at ring offset 8. Consume
    // 125 completions, leaving one before submitting across wraparound.
    unsafe { core::ptr::write_volatile((ctx + 8) as *mut u32, 125) };
    ensure!(syscall(IO_SUBMIT, ctx, 2, addrs.as_ptr() as usize) == 2);
    let mut events = [[0; 4]; 3];
    ensure!(word(3) == 1 && get(ctx, 3, &mut events)? == 3 && word(2) == 1);
    ensure!(events == [[501, addrs[0], 4, 0]; 3]);
    cvt(syscall(IO_DESTROY, ctx, 0, 0))?;
    Ok(())
}

pub fn run() -> Result<()> {
    ensure!(context(0) == Err(EINVAL));
    ensure!(syscall(IO_SETUP, 1, 0, 0) == EFAULT);
    let ctx = context(80)?;
    let mut same = ctx;
    ensure!(syscall(IO_SETUP, 2, (&raw mut same) as usize, 0) == EINVAL);
    ensure!(syscall(IO_SUBMIT, ctx, 1, 0) == EFAULT);
    ensure!(syscall(IO_SUBMIT, ctx, usize::MAX, 0) == EINVAL);
    let notify = cvt(syscall(EVENTFD2, 0, NONBLOCK, 0))?;
    positioned(ctx, notify)?;
    timeout(ctx)?;
    polls(ctx, notify)?;
    mapped_ring(notify)?;
    let mut req = [request(notify, 5, 99)];
    req[0][3] = 1;
    req[0][7] = (notify << 32) | 1;
    ensure!(submit(ctx, &mut req) == 1);
    cvt(syscall(IO_DESTROY, ctx, 0, 0))?;
    ensure!(counter(notify)? == 1);
    ensure!(syscall(IO_DESTROY, ctx, 0, 0) == EINVAL);
    close(notify)
}
