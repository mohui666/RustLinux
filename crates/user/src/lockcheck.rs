//! Record and whole-file locking through the Linux x86-64 ABI.
use user::*;

const GET: usize = 5;
const SET: usize = 6;
const WAIT: usize = 7;
const OFD_GET: usize = 36;
const OFD_SET: usize = 37;
const OFD_WAIT: usize = 38;
const SH: usize = 1;
const EX: usize = 2;
const NB: usize = 4;
const UN: usize = 8;
const R: i16 = 0;
const W: i16 = 1;
const U: i16 = 2;

macro_rules! ensure {
    ($condition:expr) => {
        if !($condition) {
            user::error!("lockcheck failed on line {}\n", line!());
            return Err(EIO);
        }
    };
}
#[repr(C)]
#[derive(Default)]
struct Range {
    kind: i16,
    base: i16,
    pad: u32,
    start: i64,
    len: i64,
    pid: i32,
    tail: u32,
}
const _: () = assert!(size_of::<Range>() == 32);

fn apply(fd: usize, op: usize, range: &mut Range) -> Result<()> {
    cvt(syscall(FCNTL, fd, op, (range as *mut Range) as usize))?;
    Ok(())
}
fn set(fd: usize, op: usize, kind: i16, start: i64, len: i64) -> Result<()> {
    apply(
        fd,
        op,
        &mut Range {
            kind,
            start,
            len,
            ..Range::default()
        },
    )
}
fn query(fd: usize, op: usize, kind: i16, start: i64, len: i64) -> Result<Range> {
    let mut range = Range {
        kind,
        start,
        len,
        ..Range::default()
    };
    apply(fd, op, &mut range)?;
    Ok(range)
}
fn lock(fd: usize, op: usize) -> Result<()> {
    cvt(syscall(FLOCK, fd, op, 0))?;
    Ok(())
}

fn ranges(a: usize, b: usize, readonly: usize) -> Result<()> {
    let pid = cvt(syscall(GETPID, 0, 0, 0))? as i32;
    ensure!(syscall(FCNTL, a, SET, 0) == EFAULT);
    ensure!(set(readonly, SET, W, 0, 1) == Err(EBADF));
    ensure!(set(a, SET, R, 2, -3) == Err(EINVAL));
    ensure!(set(a, SET, R, i64::MAX, 2) == Err(EOVERFLOW));
    ensure!(set(a, GET, U, 0, 0) == Err(EINVAL));
    let mut bad = Range {
        pid: 1,
        ..Range::default()
    };
    ensure!(apply(a, OFD_SET, &mut bad) == Err(EINVAL));
    set(a, SET, W, 2, 8)?;
    set(a, SET, W, 10, 4)?;
    // A different open description in this process shares POSIX locks.
    ensure!(query(b, GET, R, 0, 0)?.kind == U);
    let held = query(b, OFD_GET, R, 0, 0)?;
    ensure!(held.kind == W && held.start == 2 && held.len == 12 && held.pid == pid);
    // Replace an interior subrange and then split it with an unlock.
    set(b, SET, R, 5, 3)?;
    ensure!(query(b, OFD_GET, R, 5, 3)?.kind == U);
    let part = query(b, OFD_GET, W, 6, 1)?;
    ensure!(part.kind == R && part.start == 5 && part.len == 3);
    set(a, SET, U, 6, 1)?;
    ensure!(query(b, OFD_GET, W, 6, 1)?.kind == U);
    let suffix = query(b, OFD_GET, W, 7, 1)?;
    ensure!(suffix.kind == R && suffix.start == 7 && suffix.len == 1);
    set(a, SET, U, 0, 0)?;
    let mut backwards = Range {
        kind: W,
        base: 2,
        start: -2,
        len: -4,
        ..Range::default()
    };
    apply(a, SET, &mut backwards)?;
    let held = query(b, OFD_GET, W, 0, 0)?;
    ensure!(held.base == 0 && held.start == 10 && held.len == 4);
    let mut forward = Range {
        kind: W,
        base: 1,
        start: -2,
        len: 0,
        ..Range::default()
    };
    apply(a, SET, &mut forward)?;
    let held = query(b, OFD_GET, W, 50, 2)?;
    ensure!(held.start == 10 && held.len == 0);
    ensure!(set(a, OFD_SET, R, 12, 1) == Err(EAGAIN));
    // Closing any descriptor for the inode drops all this table's POSIX locks.
    close(readonly)?;
    ensure!(query(b, OFD_GET, W, 0, 0)?.kind == U);
    Ok(())
}

fn whole(a: usize, b: usize) -> Result<()> {
    ensure!(lock(a, SH | EX) == Err(EINVAL));
    lock(a, SH)?;
    lock(b, SH)?;
    ensure!(lock(a, EX | NB) == Err(EAGAIN));
    // Failed conversion released a's old shared lock.
    lock(b, EX | NB)?;
    ensure!(lock(a, EX | NB) == Err(EAGAIN));
    // Local flock and record locks are independent.
    set(a, SET, W, 0, 0)?;
    set(a, SET, U, 0, 0)?;
    lock(b, UN)
}

fn inheritance(a: usize, b: usize) -> Result<()> {
    let parent = cvt(syscall(GETPID, 0, 0, 0))? as i32;
    lock(a, EX)?;
    set(a, SET, W, 0, 2)?;
    set(a, OFD_SET, W, 4, 2)?;
    let child = fork()?;
    if child == 0 {
        let ok = query(a, GET, R, 0, 2).is_ok_and(|held| held.pid == parent)
            && set(a, SET, W, 0, 2) == Err(EAGAIN)
            && query(a, OFD_GET, R, 4, 2).is_ok_and(|held| held.kind == U)
            && set(b, OFD_SET, W, 4, 2) == Err(EAGAIN)
            && lock(b, EX | NB) == Err(EAGAIN)
            && lock(a, UN).is_ok();
        exit(usize::from(!ok));
    }
    ensure!(wait(child, 0)?.1 == 0);
    lock(b, EX | NB)?;
    lock(b, UN)?;
    ensure!(query(b, OFD_GET, W, 0, 2)?.pid == parent);
    set(a, SET, U, 0, 0)?;
    let other = query(a, GET, R, 4, 2)?;
    ensure!(other.kind == W && other.pid == -1);
    set(a, OFD_WAIT, U, 0, 0)
}

// Either task may be the second to wait. Exactly one must see EDEADLK,
// release its original range, and let the other finish.
fn cycle(a: usize, b: usize) -> Result<()> {
    set(a, SET, W, 0, 1)?;
    let mut pair = [0i32; 2];
    cvt(syscall(PIPE, pair.as_mut_ptr() as usize, 0, 0))?;
    let [r, w] = pair.map(|fd| fd as usize);
    let child = fork()?;
    if child == 0 {
        if close(r).is_err() || set(b, SET, W, 1, 1).is_err() || write(w, b"!").is_err() {
            exit(2);
        }
        let result = set(b, WAIT, W, 0, 1);
        if set(b, SET, U, 0, 0).is_err() {
            exit(3);
        }
        exit(match result {
            Ok(()) => 0,
            Err(EDEADLK) => 1,
            _ => 4,
        });
    }
    close(w)?;
    ensure!(read(r, &mut [0; 1])? == 1);
    close(r)?;
    let result = set(a, WAIT, W, 1, 1);
    set(a, SET, U, 0, 0)?;
    let status = wait(child, 0)?.1;
    ensure!(matches!(
        (result, status),
        (Ok(()), 256) | (Err(EDEADLK), 0)
    ));
    Ok(())
}

fn aliases(a: usize, b: usize) -> Result<()> {
    let alias = cvt(syscall(DUP, a, 0, 0))?;
    set(a, OFD_WAIT, W, 0, 0)?;
    lock(a, EX)?;
    close(a)?;
    ensure!(set(b, SET, R, 0, 1) == Err(EAGAIN));
    ensure!(lock(b, SH | NB) == Err(EAGAIN));
    close(alias)?;
    set(b, SET, W, 0, 0)?;
    lock(b, EX | NB)?;
    close(b)
}

pub fn run() -> Result<()> {
    let path = "/tmp/lockcheck";
    let a = open(path, CREAT | EXCL | RDWR)?;
    let b = open(path, RDWR)?;
    let readonly = open(path, RDONLY)?;
    path_call(UNLINK, path, 0)?;
    write(a, b"0123456789abcdef")?;
    ranges(a, b, readonly)?;
    whole(a, b)?;
    inheritance(a, b)?;
    reports(a, b)?;
    cycle(a, b)?;
    for style in [FLOCK, WAIT, OFD_WAIT] {
        restart(a, b, style)?;
    }
    aliases(a, b)
}

fn report(file: Option<usize>, buf: &mut [u8]) -> Result<&str> {
    let fd = if let Some(fd) = file {
        let prefix = b"/proc/self/fdinfo/";
        let mut path = [0u8; 64];
        let mut end = prefix.len();
        path[..end].copy_from_slice(prefix);
        if fd >= 10 {
            path[end] = b'0' + (fd / 10) as u8;
            end += 1;
        }
        path[end] = b'0' + (fd % 10) as u8;
        open(
            core::str::from_utf8(&path[..=end]).map_err(|_| EIO)?,
            RDONLY,
        )?
    } else {
        open("/proc/locks", RDONLY)?
    };
    let n = read(fd, buf)?;
    close(fd)?;
    core::str::from_utf8(&buf[..n]).map_err(|_| EIO)
}

fn reports(a: usize, b: usize) -> Result<()> {
    lock(a, SH)?;
    set(a, SET, W, 1, 3)?;
    set(b, OFD_SET, R, 10, 0)?;
    let mut buf = [0u8; 1024];
    let global = report(None, &mut buf)?;
    ensure!(
        global
            .lines()
            .any(|s| s.contains("POSIX") && s.ends_with(" 1 3"))
    );
    ensure!(
        global
            .lines()
            .any(|s| s.contains("OFDLCK") && s.contains("READ -1 ") && s.ends_with(" 10 EOF"))
    );
    ensure!(
        global
            .lines()
            .any(|s| s.contains("FLOCK") && s.ends_with(" 0 EOF"))
    );
    let info = report(Some(a), &mut buf)?;
    ensure!(
        info.contains("lock:\t")
            && info.contains("FLOCK")
            && info.contains("POSIX")
            && !info.contains("OFDLCK")
    );
    let info = report(Some(b), &mut buf)?;
    ensure!(info.contains("OFDLCK") && !info.contains("POSIX") && !info.contains("FLOCK"));
    set(a, SET, U, 0, 0)?;
    set(b, OFD_SET, U, 0, 0)?;
    lock(a, UN)?;

    // Require pagination and check that an unsuccessful split cannot
    // silently drop part of a lock when the fixed table fills.
    set(a, SET, W, 0, 3)?;
    let mut records = 1;
    for i in 1..=200 {
        match set(a, SET, W, i * 2 + 2, 1) {
            Ok(()) => records += 1,
            Err(ENOLCK) => {
                ensure!(set(a, SET, U, 1, 1) == Err(ENOLCK));
                let intact = query(b, OFD_GET, R, 1, 1)?;
                ensure!(intact.kind == W && intact.start == 0 && intact.len == 3);
                break;
            }
            Err(e) => return Err(e),
        }
    }
    let fd = open("/proc/locks", RDONLY)?;
    let (mut lines, mut total) = (0, 0);
    loop {
        let n = read(fd, &mut buf[..733])?;
        if n == 0 {
            break;
        }
        total += n;
        lines += buf[..n].iter().filter(|&&c| c == b'\n').count();
    }
    close(fd)?;
    ensure!(total > 4096 && lines >= records);
    set(a, SET, U, 0, 0)
}

static INTERRUPTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

extern "C" fn caught(_: usize) {
    INTERRUPTED.store(true, core::sync::atomic::Ordering::SeqCst);
}

#[unsafe(naked)]
extern "C" fn restore() -> ! {
    // SAFETY: the handler returned to this native signal trampoline.
    // Leave its stack pointer in place for rt_sigreturn.
    core::arch::naked_asm!("mov eax, {nr}", "syscall","ud2",nr=const SIGRETURN);
}

fn restart(a: usize, b: usize, style: usize) -> Result<()> {
    const SIG: usize = 12;
    let act = |fd: usize, unlock: bool| {
        if style == FLOCK {
            lock(fd, if unlock { UN } else { EX })
        } else {
            set(fd, style, if unlock { U } else { W }, 0, 0)
        }
    };
    act(a, false)?;
    let child = fork()?;
    if child == 0 {
        let action = [
            caught as *const () as usize,
            0x1400_0000,
            restore as *const () as usize,
            0,
        ];
        if syscall5(SIGACTION, SIG, action.as_ptr() as usize, 0, 8, 0) != 0 {
            exit(2);
        }
        let ok = act(b, false).is_ok()
            && INTERRUPTED.load(core::sync::atomic::Ordering::SeqCst)
            && act(b, true).is_ok();
        exit(usize::from(!ok));
    }
    let mut buf = [0; 1024];
    let mut blocked = false;
    for _ in 0..100 {
        if report(None, &mut buf)?.contains(": -> ") {
            blocked = true;
            break;
        }
        cvt(syscall(SLEEP, 1, 0, 0))?;
    }
    if blocked {
        cvt(syscall(KILL, child, SIG, 0))?;
    }
    act(a, true)?;
    let status = wait(child, 0)?.1;
    ensure!(blocked && status == 0);
    Ok(())
}
