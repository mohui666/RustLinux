//! Exercise the packed x86-64 poll/epoll ABI from an unprivileged process.
use user::*;

const IN: u32 = 1;
const OUT: u32 = 4;
const HUP: u16 = 16;
const INVALID: u16 = 32;
const ONESHOT: u32 = 1 << 30;
const EDGE: u32 = 1 << 31;

macro_rules! ensure {
    ($cond:expr) => {
        if !($cond) {
            user::error!("eventcheck failed on line {}\n", line!());
            return Err(EIO);
        }
    };
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: u16,
    returned: u16,
}
impl PollFd {
    fn new(fd: i32, events: u32) -> Self {
        Self {
            fd,
            events: events as u16,
            returned: 0xffff,
        }
    }
}
const _: () = assert!(size_of::<PollFd>() == 8);

fn poll(set: &mut [PollFd], ms: usize) -> Result<usize> {
    cvt(syscall(POLL, set.as_mut_ptr() as usize, set.len(), ms))
}
fn read_count(fd: usize) -> Result<u64> {
    let mut word = [0; 8];
    ensure!(read(fd, &mut word)? == 8);
    Ok(u64::from_le_bytes(word))
}

fn poll_pipe() -> Result<()> {
    let mut pair = [0i32; 2];
    cvt(syscall(PIPE, pair.as_mut_ptr() as usize, 0, 0))?;
    let [r, w] = pair.map(|v| v as usize);
    let mut set = [
        PollFd::new(-1, IN),
        PollFd::new(FD_COUNT as i32, 0),
        PollFd::new(pair[0], IN | OUT),
        PollFd::new(pair[1], IN | OUT),
    ];
    ensure!(poll(&mut set, 0)? == 2);
    ensure!(set.map(|p| p.returned) == [0, INVALID, 0, OUT as u16]);
    ensure!(syscall(POLL, 0, 1, 0) == EFAULT);
    let mut time = [0usize, 20_000_000];
    let mask = 0usize;
    let sig = (&raw const mask) as usize;
    let ptr = (&raw mut set[2]) as usize;
    let wait = time.as_mut_ptr() as usize;
    ensure!(syscall5(PPOLL, ptr, 1, wait, sig, 4) == EINVAL);
    ensure!(syscall5(PPOLL, ptr, 1, wait, sig, 8) == 0);
    ensure!(time == [0, 0] && set[2].returned == 0);
    write(w, b"x")?;
    close(w)?;
    let mut bits = 1usize << r;
    let ss = [sig, 8usize];
    ensure!(
        syscall6(
            PSELECT6,
            [
                r + 1,
                (&raw mut bits) as usize,
                0,
                0,
                wait,
                ss.as_ptr() as usize
            ]
        ) == 1
    );
    ensure!(bits == 1 << r);
    ensure!(poll(&mut set[2..3], 0)? == 1 && set[2].returned == IN as u16 | HUP);
    ensure!(read(r, &mut [0; 1])? == 1);
    ensure!(poll(&mut set[2..3], 0)? == 1 && set[2].returned == HUP);
    ensure!(read(r, &mut [0; 1])? == 0);
    close(r)
}

fn counters() -> Result<()> {
    let fd = cvt(syscall(EVENTFD2, 2, 1 | CLOEXEC | NONBLOCK, 0))?;
    ensure!(syscall(FCNTL, fd, 1, 0) == 1 && syscall(FCNTL, fd, 3, 0) as usize == RDWR | NONBLOCK);
    ensure!(syscall(READ, fd, 0, 8) == EFAULT);
    ensure!(read_count(fd)? == 1 && read_count(fd)? == 1);
    ensure!(read(fd, &mut [0; 8]) == Err(EAGAIN));
    ensure!(write(fd, &u64::MAX.to_le_bytes()) == Err(EINVAL));
    ensure!(write(fd, &[0; 7]) == Err(EINVAL));
    ensure!(write(fd, &[0; 9]) == Err(EINVAL));
    write(fd, &(u64::MAX - 1).to_le_bytes())?;
    ensure!(write(fd, &1u64.to_le_bytes()) == Err(EAGAIN));
    let mut set = [PollFd::new(fd as i32, IN | OUT)];
    ensure!(poll(&mut set, 0)? == 1 && set[0].returned == IN as u16);
    close(fd)?;
    let fd = cvt(syscall(EVENTFD, 0, 0, 0))?;
    let child = fork()?;
    if child == 0 {
        let status = write(fd, &(1u64 << 44).to_le_bytes()).is_err();
        exit(usize::from(status));
    }
    let mut set = [PollFd::new(fd as i32, IN)];
    ensure!(poll(&mut set, 1000)? == 1 && read_count(fd)? == 1 << 44);
    ensure!(wait(child, 0)?.1 == 0);
    close(fd)
}

fn ctl(ep: usize, op: usize, fd: usize, flags: u32, key: u64) -> Result<usize> {
    let mut event = [0; 12];
    event[..4].copy_from_slice(&flags.to_le_bytes());
    event[4..].copy_from_slice(&key.to_le_bytes());
    let ptr = if op == 2 { 0 } else { event.as_ptr() as usize };
    cvt(syscall5(EPOLL_CTL, ep, op, fd, ptr, 0))
}

fn next(ep: usize, call: usize) -> Result<Option<(u32, u64)>> {
    let mut event = [0; 12];
    let timeout = [0usize; 2];
    let mask = 0usize;
    let time = if call == EPOLL_PWAIT2 {
        timeout.as_ptr() as usize
    } else {
        0
    };
    let n = cvt(syscall6(
        call,
        [
            ep,
            event.as_mut_ptr() as usize,
            1,
            time,
            (&raw const mask) as usize,
            8,
        ],
    ))?;
    if n == 0 {
        return Ok(None);
    }
    let (bits, data) = event.split_at(4);
    Ok(Some((
        u32::from_le_bytes(bits.try_into().map_err(|_| EIO)?),
        u64::from_le_bytes(data.try_into().map_err(|_| EIO)?),
    )))
}

fn epoll() -> Result<()> {
    let ep = cvt(syscall(EPOLL_CREATE1, CLOEXEC, 0, 0))?;
    let outer = cvt(syscall(EPOLL_CREATE, 1, 0, 0))?;
    let fd = cvt(syscall(EVENTFD2, 0, NONBLOCK, 0))?;
    let tag = 0xaabb_ccdd_1122_3344;
    ensure!(ctl(ep, 1, ep, IN, 1) == Err(EINVAL));
    ensure!(ctl(ep, 3, fd, IN, 1) == Err(ENOENT));
    ctl(ep, 1, fd, IN | ONESHOT, tag)?;
    ensure!(ctl(ep, 1, fd, IN, 2) == Err(EEXIST));
    ctl(outer, 1, ep, IN, 77)?;
    ensure!(ctl(ep, 1, outer, IN, 9) == Err(ELOOP));
    ensure!(next(outer, EPOLL_WAIT)?.is_none());
    write(fd, &5u64.to_le_bytes())?;
    ensure!(next(outer, EPOLL_WAIT)? == Some((IN, 77)));
    ensure!(syscall5(EPOLL_WAIT, ep, 0, 1, 0, 0) == EFAULT);
    ensure!(next(ep, EPOLL_PWAIT2)? == Some((IN, tag)));
    ensure!(next(ep, EPOLL_WAIT)?.is_none());
    ctl(ep, 3, fd, IN | EDGE, 8)?;
    ensure!(next(ep, EPOLL_PWAIT)? == Some((IN, 8)));
    ensure!(next(ep, EPOLL_WAIT)?.is_none());
    // A second wakeup is observable even without draining the count.
    write(fd, &1u64.to_le_bytes())?;
    ensure!(next(ep, EPOLL_WAIT)? == Some((IN, 8)));
    ensure!(next(ep, EPOLL_WAIT)?.is_none());
    ensure!(read_count(fd)? == 6);
    write(fd, &2u64.to_le_bytes())?;
    ensure!(next(ep, EPOLL_WAIT)? == Some((IN, 8)));
    let alias = cvt(syscall(DUP, fd, 0, 0))?;
    ctl(ep, 3, fd, IN, 11)?;
    ctl(ep, 1, alias, IN, 22)?;
    let first = next(ep, EPOLL_WAIT)?.ok_or(EIO)?.1;
    let second = next(ep, EPOLL_WAIT)?.ok_or(EIO)?.1;
    ensure!(first != second && first + second == 33);
    ctl(ep, 2, alias, 0, 0)?;
    close(fd)?;
    ensure!(next(ep, EPOLL_WAIT)? == Some((IN, 11)));
    close(alias)?;
    let reused = cvt(syscall(EVENTFD, 3, 0, 0))?;
    ensure!(next(ep, EPOLL_WAIT)?.is_none());
    close(reused)?;
    close(ep)?;
    close(outer)
}

fn timer() -> Result<()> {
    ensure!(syscall(TIMERFD_CREATE, 3, 0, 0) == EINVAL);
    let fd = cvt(syscall(TIMERFD_CREATE, 1, NONBLOCK | CLOEXEC, 0))?;
    let mut old = [usize::MAX; 4];
    let output = old.as_mut_ptr() as usize;
    ensure!(syscall(TIMERFD_GETTIME, fd, output, 0) == 0 && old == [0; 4]);
    ensure!(read(fd, &mut [0; 8]) == Err(EAGAIN));
    let set = |new: [usize; 4], flags: usize| {
        cvt(syscall5(
            TIMERFD_SETTIME,
            fd,
            flags,
            new.as_ptr() as usize,
            output,
            0,
        ))
    };
    ensure!(set([0, 0, 0, 1_000_000_000], 0) == Err(EINVAL));
    set([0, 0, 0, 1], 1)?;
    ensure!(read_count(fd)? == 1 && read(fd, &mut [0; 8]) == Err(EAGAIN));
    set([0, 1_000_000, 0, 10_000_000], 0)?;
    let mut events = [PollFd::new(fd as i32, IN)];
    ensure!(poll(&mut events, 1000)? == 1);
    cvt(syscall(SLEEP, 3, 0, 0))?;
    ensure!(read_count(fd)? > 1);
    set([0; 4], 0)?;
    ensure!(old[1] == 1_000_000 && poll(&mut events, 0)? == 0);
    close(fd)
}
pub fn run() -> Result<()> {
    poll_pipe()?;
    counters()?;
    epoll()?;
    timer()
}
