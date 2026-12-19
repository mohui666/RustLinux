//! End-to-end signalfd reads through duplicated descriptors, poll, epoll,
//! the realtime queue, child notifications and POSIX interval timers.
use user::*;

const USR: usize = 1 << 9;
const ALARM: usize = 1 << 13;
const CHILD: usize = 1 << 16;
const QUEUED: usize = 1 << 41;
const TOKEN: usize = 0x1111_2222_3333_4444;
const RECORD: usize = 128;

fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(EIO) }
}
fn watch(fd: usize, mask: usize) -> Result<usize> {
    cvt(syscall(SIGNALFD, fd, (&raw const mask) as usize, 8))
}
fn ready(fd: usize, ep: usize, expected: bool) -> Result<()> {
    let mut pollfd = fd | (1usize << 32);
    let n = cvt(syscall(POLL, (&raw mut pollfd) as usize, 1, 0))?;
    check(n == usize::from(expected) && (pollfd >> 48) & 1 == n)?;
    let mut report = [0u32; 3];
    let count = cvt(syscall5(
        EPOLL_WAIT,
        ep,
        report.as_mut_ptr() as usize,
        1,
        0,
        0,
    ))?;
    check(count == n && (!expected || report == [1, 42, 0]))
}
fn queued(pid: usize, value: usize) -> Result<()> {
    let mut info = [0usize; 16];
    info[0] = 42;
    info[1] = u32::MAX as usize;
    info[3] = value;
    cvt(syscall(SIGQUEUEINFO, pid, 42, info.as_ptr() as usize))?;
    Ok(())
}
fn value(record: &[u32]) -> usize {
    record[12] as usize | ((record[13] as usize) << 32)
}
fn read_one(fd: usize) -> Result<[u32; 32]> {
    let mut words = [u32::MAX; 32];
    let n = cvt(syscall(READ, fd, words.as_mut_ptr() as usize, RECORD))?;
    check(n == RECORD)?;
    Ok(words)
}

fn mixed(pid: usize) -> Result<()> {
    let mask = USR;
    let fd = cvt(syscall5(
        SIGNALFD4,
        usize::MAX,
        (&raw const mask) as usize,
        8,
        CLOEXEC | NONBLOCK,
        0,
    ))?;
    let duplicate = cvt(syscall(DUP, fd, 0, 0))?;
    let ep = cvt(syscall(EPOLL_CREATE1, CLOEXEC, 0, 0))?;
    let interest = [1u32, 42, 0];
    cvt(syscall5(
        EPOLL_CTL,
        ep,
        1,
        fd,
        interest.as_ptr() as usize,
        0,
    ))?;
    queued(pid, TOKEN)?;
    ready(fd, ep, false)?;
    check(watch(duplicate, USR | QUEUED)? == duplicate)?;
    ready(fd, ep, true)?;
    queued(pid, TOKEN + 1)?;
    for _ in 0..2 {
        cvt(syscall(KILL, pid, 10, 0))?;
    }
    check(syscall(READ, fd, 1, RECORD) == EFAULT)?;
    let mut words = [0u32; 96];
    let p = words.as_mut_ptr() as usize;
    check(syscall(READ, fd, p, RECORD - 1) == EINVAL)?;
    check(cvt(syscall(READ, duplicate, p, 3 * RECORD))? == 3 * RECORD)?;
    let records = words.as_chunks::<32>().0;
    check(records[0][0] == 10 && records[0][2] == 0 && records[0][3] == pid as u32)?;
    for (index, record) in records[1..].iter().enumerate() {
        check(
            record[0] == 42
                && record[2] as i32 == -1
                && record[3] == pid as u32
                && record[11] == (TOKEN + index) as u32
                && value(record) == TOKEN + index,
        )?;
    }
    ready(fd, ep, false)?;
    close(duplicate)?;
    close(fd)?;
    close(ep)
}
fn stopped(fd: usize) -> Result<()> {
    let mut pipe = [0i32; 2];
    cvt(syscall(PIPE, pipe.as_mut_ptr() as usize, 0, 0))?;
    let [gate, release] = pipe.map(|n| n as usize);
    let child = fork()?;
    if child == 0 {
        if close(release).is_err()
            || syscall(KILL, syscall(GETPID, 0, 0, 0) as usize, 19, 0) != 0
            || read(gate, &mut [0]) != Ok(1)
        {
            exit(1);
        }
        exit(0)
    }
    close(gate)?;
    let stop = read_one(fd)?;
    check(stop[0] == 17 && stop[2] == 5 && stop[3] == child as u32 && stop[10] == 19)?;
    check(wait(child, 2)? == (child, 0x137f))?;
    cvt(syscall(KILL, child, 18, 0))?;
    let resumed = read_one(fd)?;
    check(resumed[0] == 17 && resumed[2] == 6 && resumed[3] == child as u32 && resumed[10] == 18)?;
    check(wait(child, 9)? == (child, 0xffff))?;
    write(release, b"x")?;
    close(release)?;
    let status = read_one(fd)?;
    check(status[0] == 17 && status[2] == 1 && status[3] == child as u32 && status[10] == 0)?;
    check(wait(child, 0)? == (child, 0))
}
fn blocking(pid: usize) -> Result<()> {
    let fd = watch(usize::MAX, USR | CHILD | ALARM)?;
    stopped(fd)?;
    let child = fork()?;
    if child == 0 {
        let delay = [0usize, 20_000_000];
        if syscall(NANOSLEEP, delay.as_ptr() as usize, 0, 0) != 0 || syscall(KILL, pid, 10, 0) != 0
        {
            exit(1);
        }
        exit(37)
    }
    let sender = read_one(fd)?;
    check(sender[0] == 10 && sender[3] == child as u32)?;
    let status = read_one(fd)?;
    check(status[0] == 17 && status[2] == 1 && status[3] == child as u32 && status[10] == 37)?;
    check(wait(child, 0)? == (child, 37 << 8))?;
    let mut event = [0usize; 8];
    event[0] = TOKEN;
    event[1] = 14;
    let mut id = 0u32;
    cvt(syscall(
        TIMER_CREATE,
        1,
        event.as_ptr() as usize,
        (&raw mut id) as usize,
    ))?;
    let deadline = [0usize, 0, 0, 10_000_000];
    cvt(syscall5(
        TIMER_SETTIME,
        id as usize,
        0,
        deadline.as_ptr() as usize,
        0,
        0,
    ))?;
    let timer = read_one(fd)?;
    check(
        timer[0] == 14
            && timer[2] as i32 == -2
            && timer[6] == id
            && timer[8] == 0
            && timer[11] == TOKEN as u32
            && value(&timer) == TOKEN,
    )?;
    cvt(syscall(TIMER_DELETE, id as usize, 0, 0))?;
    close(fd)
}
fn exercise() -> Result<()> {
    let mask = USR | CHILD | ALARM | QUEUED;
    cvt(syscall5(
        SIGPROCMASK,
        0,
        (&raw const mask) as usize,
        0,
        8,
        0,
    ))?;
    let pid = cvt(syscall(GETPID, 0, 0, 0))?;
    mixed(pid)?;
    blocking(pid)
}
pub fn run() -> Result<()> {
    let pid = fork()?;
    if pid == 0 {
        exit(usize::from(exercise().is_err()));
    }
    check(wait(pid, 0)? == (pid, 0))
}
