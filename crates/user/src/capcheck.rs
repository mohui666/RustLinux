//! Native v3 capability records and the decisions they control. Keep all
//! irreversible drops in children, and verify the result across a real exec.
use user::*;
mod file;
pub use file::after_exec;
pub(crate) use file::persist;

const VERSION: u32 = 0x2008_0522;
const FULL: u64 = (1 << 41) - 1;
const FS: u64 = 0x1f | 1 << 9 | 1 << 27 | 1 << 32;
const RAW: u64 = 1 << 13;
const LOG: u64 = 1 << 34;
const DIR: &str = "/tmp/.capcheck";
const FILE: &str = "/tmp/.capcheck/owned";

fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(EIO) }
}
fn prctl(op: usize, a: usize, b: usize) -> Result<usize> {
    cvt(syscall5(PRCTL, op, a, b, 0, 0))
}
fn get(pid: u32) -> Result<[u64; 3]> {
    let mut header = [VERSION, pid];
    let mut raw = [0u32; 6];
    cvt(syscall(
        CAPGET,
        header.as_mut_ptr() as usize,
        raw.as_mut_ptr() as usize,
        0,
    ))?;
    Ok([0, 1, 2].map(|i| u64::from(raw[i]) | u64::from(raw[i + 3]) << 32))
}
fn set(effective: u64, permitted: u64, inheritable: u64) -> Result<()> {
    let mut header = [VERSION, 0];
    let raw = [
        effective as u32,
        permitted as u32,
        inheritable as u32,
        (effective >> 32) as u32,
        (permitted >> 32) as u32,
        (inheritable >> 32) as u32,
    ];
    cvt(syscall(
        CAPSET,
        header.as_mut_ptr() as usize,
        raw.as_ptr() as usize,
        0,
    ))?;
    Ok(())
}
fn records() -> Result<()> {
    let mut header = [0u32; 2];
    let ptr = header.as_mut_ptr() as usize;
    let mut raw = [0u32; 6];
    let out = raw.as_mut_ptr() as usize;
    check(
        syscall(CAPGET, 1, 0, 0) == EFAULT
            && syscall(CAPGET, ptr, 0, 0) == 0
            && header[0] == VERSION,
    )?;
    header[0] = 0;
    check(syscall(CAPGET, ptr, out, 0) == EINVAL && header[0] == VERSION)?;
    header[0] = 0;
    check(syscall(CAPSET, ptr, out, 0) == EINVAL && header[0] == VERSION)?;
    check(syscall(CAPSET, ptr, 1, 0) == EFAULT && syscall(CAPGET, ptr, 1, 0) == EFAULT)?;
    check(get(u32::MAX) == Err(EINVAL) && get(i32::MAX as u32) == Err(ESRCH))?;
    let parent = cvt(syscall(GETPPID, 0, 0, 0))? as u32;
    header[1] = parent;
    check(
        syscall(CAPSET, header.as_mut_ptr() as usize, out, 0) == EPERM
            && get(parent)? == [FULL, FULL, 0],
    )?;
    let pid = cvt(syscall(GETTID, 0, 0, 0))? as u32;
    check(get(pid)? == [FULL, FULL, 0] && set(FULL, FULL & !RAW, 0) == Err(EPERM))?;
    set(FULL & !(RAW | LOG), FULL, LOG)?;
    check(get(0)? == [FULL & !(RAW | LOG), FULL, LOG])?;
    check(net::socket(net::AF_INET, net::RAW, 1) == Err(EPERM))?;
    set(FULL, FULL, 0)?;
    close(net::socket(net::AF_INET, net::RAW, 1)?)?;
    set(0, FULL, 0)?;
    check(syscall(SETUID, 23, 0, 0) == EPERM && syscall(SETGID, 23, 0, 0) == EPERM)?;
    check(syscall(SETGROUPS, 0, 0, 0) == EPERM && syscall(SETTIMEOFDAY, 0, 0, 0) == EPERM)?;
    check(path_call(CHROOT, "/tmp", 0) == Err(EPERM) && prctl(24, 13, 0) == Err(EPERM))?;
    set(0, 0, 0)?;
    check(set(0, RAW, 0) == Err(EPERM) && set(0, 0, LOG) == Err(EPERM) && get(0)? == [0; 3])
}

fn status(bytes: &[u8], field: &str) -> Result<u64> {
    let text = core::str::from_utf8(bytes).map_err(|_| EIO)?;
    let hex = text
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .ok_or(EIO)?;
    u64::from_str_radix(hex, 16).map_err(|_| EIO)
}

fn filesystem() -> Result<()> {
    cvt(syscall(UMASK, 0, 0, 0))?;
    path_call(MKDIR, DIR, 0o777)?;
    prctl(1, 10, 0)?;
    check(syscall(SETFSGID, 131091, 0, 0) == 0 && syscall(SETFSUID, 2147483685, 0, 0) == 0)?;
    check(syscall(GETEUID, 0, 0, 0) == 0 && syscall(GETEGID, 0, 0, 0) == 0)?;
    check(
        syscall(SETFSUID, usize::MAX, 0, 0) == 2147483685
            && syscall(SETFSGID, usize::MAX, 0, 0) == 131091,
    )?;
    let mut death = 1u32;
    prctl(2, (&raw mut death) as usize, 0)?;
    check(death == 0 && prctl(3, 0, 0)? == 0 && get(0)? == [FULL & !FS, FULL, 0])?;
    let mut bytes = [0; 4096];
    let proc = open("/proc/self/status", RDONLY)?;
    let n = read(proc, &mut bytes)?;
    close(proc)?;
    let fields = &bytes[..n];
    check(status(fields, "CapEff:\t")? == FULL & !FS)?;
    for line in ["Uid:\t0\t0\t0\t2147483685\n", "Gid:\t0\t0\t0\t131091\n"] {
        check(
            fields
                .windows(line.len())
                .any(|part| part == line.as_bytes()),
        )?;
    }
    check(open("/dev/port", RDONLY) == Err(EACCES) && path_call(ACCESS, "/dev/port", 4) == Ok(0))?;
    let fd = open(FILE, RDWR | CREAT | EXCL)?;
    let mut meta = Stat::default();
    cvt(syscall(FSTAT, fd, (&raw mut meta) as usize, 0))?;
    check((meta.uid, meta.gid) == (2147483685, 131091) && syscall(FCHOWN, fd, 0, 0) == EPERM)?;
    check(syscall(SETFSUID, 0, 0, 0) == 2147483685 && syscall(SETFSGID, 0, 0, 0) == 131091)?;
    check(get(0)? == [FULL, FULL, 0])?;
    cvt(syscall(FCHOWN, fd, 0xffff_fffe, 0x8000_0001))?;
    cvt(syscall(FCHOWN, fd, usize::MAX, usize::MAX))?;
    cvt(syscall(FSTAT, fd, (&raw mut meta) as usize, 0))?;
    check((meta.uid, meta.gid) == (0xffff_fffe, 0x8000_0001))?;
    cvt(syscall(FCHOWN, fd, 0, 0))?;
    cvt(syscall(FSTAT, fd, (&raw mut meta) as usize, 0))?;
    check((meta.uid, meta.gid) == (0, 0))?;
    close(fd)?;
    path_call(UNLINK, FILE, 0)?;
    path_call(RMDIR, DIR, 0)?;
    cvt(syscall(SETGID, 20, 0, 0))?;
    cvt(syscall(SETUID, 38, 0, 0))?;
    check(syscall(SETFSUID, 0, 0, 0) == 38 && syscall(SETFSGID, 0, 0, 0) == 20)?;
    check(
        syscall(SETFSUID, usize::MAX, 0, 0) == 38
            && syscall(SETFSGID, usize::MAX, 0, 0) == 20
            && get(0)? == [0; 3],
    )
}

fn check_exec(expected: u64, ambient: u64) -> Result<()> {
    let mut pipe = [0i32; 2];
    cvt(syscall(PIPE, pipe.as_mut_ptr() as usize, 0, 0))?;
    let [input, output] = pipe.map(|fd| fd as usize);
    let pid = fork()?;
    if pid == 0 {
        if close(input).is_ok() && syscall(DUP2, output, 1, 0) == 1 && close(output).is_ok() {
            let _ = exec("/bin/cat", &["cat", "/proc/self/status"]);
        }
        exit(1)
    }
    close(output)?;
    let mut bytes = [0; 4096];
    let mut n = 0;
    while n < bytes.len() {
        let got = read(input, &mut bytes[n..])?;
        if got == 0 {
            break;
        }
        n += got;
    }
    close(input)?;
    check(wait(pid, 0)? == (pid, 0))?;
    let fields = &bytes[..n];
    check(
        status(fields, "CapEff:\t")? == expected
            && status(fields, "CapPrm:\t")? == expected
            && status(fields, "CapAmb:\t")? == ambient,
    )
}
fn bounding() -> Result<()> {
    check(prctl(23, 41, 0) == Err(EINVAL) && prctl(24, 41, 0) == Err(EINVAL))?;
    check(prctl(23, 34, 0)? == 1)?;
    prctl(24, 34, 0)?;
    check(prctl(23, 34, 0)? == 0 && get(0)? == [FULL, FULL, 0])?;
    check(set(FULL, FULL, LOG) == Err(EPERM))?;
    check_exec(FULL & !LOG, 0)?;
    set(RAW, RAW, 0)?;
    prctl(38, 1, 0)?;
    check_exec(RAW, 0)
}
fn ambient() -> Result<()> {
    check(prctl(47, 2, 34) == Err(EPERM) && prctl(47, 1, 41) == Err(EINVAL))?;
    check(prctl(8, 2, 0) == Err(EINVAL) && prctl(7, 0, 0)? == 0)?;
    prctl(8, 1, 0)?;
    check(prctl(7, 0, 0)? == 1 && prctl(27, 0, 0)? == 16)?;
    set(FULL, FULL, LOG)?;
    prctl(47, 2, 34)?;
    check(prctl(47, 1, 34)? == 1)?;
    cvt(syscall(SETUID, 43, 0, 0))?;
    check(get(0)? == [0, FULL, LOG] && prctl(47, 1, 34)? == 0)?;
    prctl(47, 2, 34)?;
    check_exec(LOG, LOG)?;
    prctl(47, 3, 34)?;
    check(prctl(47, 1, 34)? == 0)?;
    prctl(47, 2, 34)?;
    check(prctl(47, 4, 1) == Err(EINVAL))?;
    prctl(47, 4, 0)?;
    check(prctl(47, 1, 34)? == 0)?;
    prctl(47, 2, 34)?;
    set(0, FULL, 0)?;
    check(prctl(47, 1, 34)? == 0)
}
fn securebits() -> Result<()> {
    prctl(28, 0x33, 0)?;
    check(
        prctl(27, 0, 0)? == 0x33 && prctl(28, 0, 0) == Err(EPERM) && prctl(8, 0, 0) == Err(EPERM),
    )?;
    check_exec(0, 0)
}
pub fn run() -> Result<()> {
    for test in [
        records,
        filesystem,
        bounding,
        ambient,
        securebits,
        file::run,
    ] {
        let child = fork()?;
        if child == 0 {
            exit(usize::from(test().is_err()));
        }
        check(wait(child, 0)? == (child, 0) && get(0)? == [FULL, FULL, 0])?;
    }
    Ok(())
}
