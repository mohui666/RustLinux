//! One small ring exercises the three native syscalls and mmap lifecycle.
use user::*;

macro_rules! ensure {
    ($ok:expr) => {
        if !($ok) {
            user::error!("uringcheck failed on line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn register(fd: usize, op: usize, ptr: usize, n: usize) -> isize {
    syscall5(IO_URING_REGISTER, fd, op, ptr, n, 0)
}

fn enter(fd: usize, count: usize, min: usize) -> isize {
    syscall6(IO_URING_ENTER, [fd, count, min, 1, 0, 0])
}

pub fn run() -> Result<()> {
    let mut p = [0u32; 30];
    p[2] = 1 << 12; // SINGLE_ISSUER
    let fd = cvt(syscall(IO_URING_SETUP, 4, p.as_mut_ptr() as usize, 0))?;
    ensure!(p[0] == 4 && p[1] == 8 && p[5] & 1 != 0 && syscall(FCNTL, fd, 1, 0) == 1);
    let map = |off| cvt(syscall6(MMAP, [0, PAGE, 3, 1, fd, off]));
    let sq = map(0)?;
    let cq = map(0x0800_0000)?;
    let sqes = map(0x1000_0000)?;
    ensure!(map(PAGE) == Err(EINVAL));
    let mut probe = [0u8; 16 + 24 * 8];
    ensure!(register(fd, 8, probe.as_mut_ptr() as usize, 24) == 0);
    ensure!(probe[1] == 24 && probe[18] == 1 && probe[18 + 4 * 8] == 0 && probe[18 + 23 * 8] == 1);
    let child = fork()?;
    if child == 0 {
        exit(usize::from(enter(fd, 0, 0) != EEXIST || close(fd).is_err()));
    }
    ensure!(wait(child, 0)?.1 == 0);
    let name = "/tmp/uringcheck";
    let file = open(name, CREAT | RDWR | EXCL)?;
    path_call(UNLINK, name, 0)?;
    let files = [file as i32];
    ensure!(register(fd, 2, files.as_ptr() as usize, 1) == 0);
    close(file)?;
    let counter = cvt(syscall(EVENTFD2, 0, NONBLOCK, 0))?;
    ensure!(counter == file && register(fd, 4, (&raw const counter) as usize, 1) == 0);

    // SAFETY: setup provided offsets inside the three live shared pages.
    // All accesses use the x86-64 ABI's alignment and volatile publication.
    let load = |addr| unsafe { core::ptr::read_volatile(addr as *const u32) };
    // SAFETY: only aligned consumer and producer fields in live mappings are written.
    let store = |addr, v| unsafe { core::ptr::write_volatile(addr as *mut u32, v) };
    let tail = sq + p[11] as usize;
    let head = cq + p[20] as usize;
    let array = sq + p[16] as usize;
    let submit = |request: [usize; 8]| {
        let next = load(tail);
        let i = (next & 3) as usize;
        // SAFETY: i is one of four 64-byte SQEs inside the mapped page.
        unsafe { core::ptr::write_volatile((sqes + i * 64) as *mut [usize; 8], request) };
        store(array + 4 * i, i as u32);
        store(tail, next.wrapping_add(1));
    };
    let push = |op, addr, len, data| submit([op, 0, addr, len, data, 0, 0, 0]);
    let pop = || {
        let next = load(head);
        let addr = cq + p[25] as usize + (next & 7) as usize * 16;
        // SAFETY: masked CQ head selects one of eight 16-byte records.
        let cqe = unsafe { core::ptr::read_volatile(addr as *const [usize; 2]) };
        store(head, next.wrapping_add(1));
        (cqe[0], cqe[1] as i32)
    };
    let mut out = [0u8; 3];
    let vec = [out.as_mut_ptr() as usize, out.len()];
    push(0, 0, 0, 11);
    push(0x100 | 23, b"abc".as_ptr() as usize, 3, 12);
    push(0x100 | 3, 0, 0, 13);
    push(0x100 | 1, vec.as_ptr() as usize, 1, 14);
    ensure!(enter(fd, 4, 4) == 4 && out == *b"abc");
    ensure!([pop(), pop(), pop(), pop()] == [(11, 0), (12, 3), (13, 0), (14, 3)]);
    let mut count = [0; 8];
    ensure!(read(counter, &mut count)? == 8 && usize::from_le_bytes(count) > 0);
    ensure!(register(fd, 5, 0, 0) == 0 && register(fd, 3, 0, 0) == 0);
    push(6 | (counter << 32), 0, 1 << 32, 15);
    push(7, 15, 0, 16);
    ensure!(enter(fd, 2, 2) == 2 && pop() == (15, -125) && pop() == (16, 0));
    let delay = [0usize, 1_000_000];
    push(11, delay.as_ptr() as usize, 1, 17);
    ensure!(enter(fd, 1, 1) == 1 && pop() == (17, -62));
    push(255, 0, 0, 18);
    ensure!(enter(fd, 1, 1) == 1 && pop() == (18, EOPNOTSUPP as i32));
    let mut ends = [0i32; 2];
    cvt(syscall(PIPE2, ends.as_mut_ptr() as usize, NONBLOCK, 0))?;
    let [r, w] = ends.map(|v| v as usize);
    let ptr = out.as_mut_ptr() as usize;
    let read_op = (r << 32) | 22;
    const LINK: usize = 4 << 8;
    const HARD: usize = 8 << 8;
    // An invalid tail fails preparation before the write has any effect.
    push((w << 32) | 23 | LINK, b"x".as_ptr() as usize, 1, 40);
    push(255, 0, 0, 41);
    ensure!(enter(fd, 2, 2) == 2 && pop() == (40, -125) && pop() == (41, EOPNOTSUPP as i32));
    for (link, result) in [(LINK, -125), (HARD, 0)] {
        push(read_op | link, ptr, (8 << 32) | 1, 42);
        push(0, 0, 0, 43);
        ensure!(enter(fd, 2, 2) == 2 && pop() == (42, EAGAIN as i32) && pop() == (43, result));
    }
    // A poll holds the following read until input arrives. The short
    // read then cancels its own successor.
    let poll_op = (r << 32) | 6;
    push(poll_op | LINK, 0, 1 << 32, 44);
    push(read_op | LINK, ptr, 2, 45);
    push(0, 0, 0, 46);
    ensure!(enter(fd, 3, 0) == 3);
    write(w, b"x")?;
    ensure!(enter(fd, 0, 3) == 0 && out[0] == b'x');
    ensure!([pop(), pop(), pop()] == [(44, 1), (45, 1), (46, -125)]);
    push(read_op | LINK, ptr, 1, 47);
    push(15, delay.as_ptr() as usize, 1, 48);
    ensure!(enter(fd, 2, 2) == 2 && pop() == (47, -125) && pop() == (48, -62));
    let long = [5usize, 0];
    push(poll_op | LINK, 0, 1 << 32, 49);
    push(15, long.as_ptr() as usize, 1, 50);
    push(read_op, ptr, 1, 51);
    push((r << 32) | 14, 0, 3 << 32, 52);
    ensure!(enter(fd, 4, 4) == 4);
    ensure!([pop(), pop(), pop(), pop()] == [(49, -125), (50, -125), (51, -125), (52, 2)]);
    push(11 | LINK, long.as_ptr() as usize, (32 << 32) | 1, 53);
    push(0, 0, 0, 54);
    submit([12, delay.as_ptr() as usize, 53, 2 << 32, 55, 0, 0, 0]);
    ensure!(enter(fd, 3, 3) == 3 && [pop(), pop(), pop()] == [(55, 0), (53, -62), (54, 0)]);
    // Three deferred reads compete for the same bytes. The first takes
    // its idle priority from the submitter. The next two tie at BE 1.
    let saved = cvt(syscall(IOPRIO_GET, 1, 0, 0))?;
    cvt(syscall(IOPRIO_SET, 1, 0, 0x6000))?;
    push(read_op, ptr + 2, 1, 23);
    push(read_op | (0x4001 << 16), ptr, 1, 24);
    push(read_op | (0x4001 << 16), ptr + 1, 1, 25);
    push(read_op | (0xe000 << 16), ptr, 1, 26);
    ensure!(enter(fd, 4, 1) == 4 && pop() == (26, EINVAL as i32));
    cvt(syscall(IOPRIO_SET, 1, 0, 0x4000))?;
    write(w, b"qrs")?;
    ensure!(enter(fd, 0, 3) == 0 && out == *b"qrs");
    ensure!([pop(), pop(), pop()] == [(24, 1), (25, 1), (23, 1)]);
    cvt(syscall(IOPRIO_SET, 1, 0, saved))?;
    let mut vec = [ptr, 1, ptr + 1, 2];
    push((r << 32) | 22, ptr, (8 << 32) | 3, 19); // Explicit RWF_NOWAIT.
    push((r << 32) | 1, vec.as_mut_ptr() as usize, 2, 20);
    push((r << 32) | 19, 0, 0, 21);
    ensure!(enter(fd, 3, 2) == 3 && pop() == (19, EAGAIN as i32) && pop() == (21, 0));
    core::hint::black_box(&mut vec).fill(0); // Only the output buffers stay live.
    push((w << 32) | 23, b"uvw".as_ptr() as usize, 3, 22);
    ensure!(enter(fd, 1, 2) == 1 && pop() == (22, 3) && pop() == (20, 3) && out == *b"uvw");
    close(w)?;

    // A descriptor opened directly into the ring survives an unlink.
    // Installing it produces a separate, close-on-exec descriptor.
    let empty = -1i32;
    ensure!(register(fd, 2, (&raw const empty) as usize, 1) == 0);
    let path = c"/tmp/uringcheck".as_ptr() as usize;
    let dest = c"/tmp/uring-moved".as_ptr() as usize;
    let cwd = AT_FDCWD << 32;
    let how = [CREAT | EXCL | RDWR, 0o600, 0];
    let mut stat = [0usize; 32];
    submit([28 | cwd, how.as_ptr() as usize, path, 24, 30, 1 << 32, 0, 0]);
    push(17 | 0x100, 128, 0, 31);
    submit([55 | 0x100, 17, 0, 0, 32, 0, 0, 0]);
    submit([35 | cwd, dest, path, AT_FDCWD as u32 as usize, 33, 0, 0, 0]);
    ensure!(enter(fd, 4, 4) == 4);
    ensure!([pop(), pop(), pop(), pop()] == [(30, 0), (31, 0), (32, 0), (33, 0)]);
    submit([
        21 | cwd,
        stat.as_mut_ptr() as usize,
        dest,
        0x7ff,
        34,
        0,
        0,
        0,
    ]);
    push(36 | cwd, dest, 0, 35);
    push(54 | 0x100, 0, 0, 36);
    submit([19, 0, 0, 0, 37, 1 << 32, 0, 0]);
    ensure!(enter(fd, 4, 4) == 4 && stat[5] == 17);
    ensure!(pop() == (34, 0) && pop() == (35, 0));
    let (tag, installed) = pop();
    ensure!(tag == 36 && installed > 2 && pop() == (37, 0));
    let file = installed as usize;
    ensure!(syscall(FCNTL, file, 1, 0) == 1 && syscall(LSEEK, file, 0, 2) == 17);
    close(file)?;

    // Connect a direct socket to a pending accept. An explicit DONTWAIT
    // completes immediately. A queued receive pins the original endpoint
    // across both cancellation and subsequent descriptor number reuse.
    let address = b"\x01\0\0uring";
    let listener = net::socket(net::AF_UNIX, net::STREAM, 0)?;
    net::bind(listener, address)?;
    net::listen(listener, 1)?;
    let create = (net::AF_UNIX << 32) | 45;
    submit([create, net::STREAM, 0, 0, 60, 1 << 32, 0, 0]);
    let accept = (listener << 32) | 13;
    push(accept, 0, (CLOEXEC | NONBLOCK) << 32, 61);
    submit([
        16 | 0x100,
        address.len(),
        address.as_ptr() as usize,
        0,
        62,
        0,
        0,
        0,
    ]);
    ensure!(enter(fd, 3, 3) == 3 && pop() == (60, 0) && pop() == (62, 0));
    let (tag, server) = pop();
    ensure!(tag == 61 && server >= 0);
    let server = server as usize;
    ensure!(syscall(FCNTL, server, 1, 0) == 1);
    let recv = (server << 32) | 27;
    push(recv, ptr, (0x40 << 32) | 3, 63);
    push(recv, ptr, 3, 64);
    push(14, 64, 0, 65);
    ensure!(
        enter(fd, 3, 3) == 3 && [pop(), pop(), pop()] == [(63, EAGAIN as i32), (64, -125), (65, 0)]
    );
    push(recv, ptr, 3, 66);
    ensure!(enter(fd, 1, 0) == 1);
    close(server)?;
    let replacement = cvt(syscall(DUP, listener, 0, 0))?;
    ensure!(replacement == server);
    push(26 | 0x100, b"xyz".as_ptr() as usize, 3, 67);
    push(34 | 0x100, 0, 1, 68);
    ensure!(enter(fd, 2, 3) == 2 && pop() == (67, 3) && pop() == (68, 0));
    ensure!(pop() == (66, 3) && out == *b"xyz");
    close(replacement)?;
    close(listener)?;
    ensure!(register(fd, 3, 0, 0) == 0);
    let submitted = load(tail);
    store(array + (submitted as usize & 3) * 4, 9);
    store(tail, submitted + 1);
    ensure!(enter(fd, 1, 0) == 0 && load(sq + p[15] as usize) == 1);
    close(counter)?;
    close(fd)?;
    ensure!(load(head) == submitted && load(sq + p[10] as usize) == submitted + 1);
    for addr in [sq, cq, sqes] {
        cvt(syscall(MUNMAP, addr, PAGE, 0))?;
    }
    Ok(())
}
