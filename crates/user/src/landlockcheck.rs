//! Exercise path grants using two names for a single inode and an inherited
//! descriptor. A nested layer survives replacement of the process image.
use crate::atcheck::{at, descriptor, open_at, p};
use user::*;

const ROOM: &str = "/tmp/.ll-room";
const OUTSIDE: &str = "/tmp/.ll-outside";
const INSIDE: &str = "/tmp/.ll-room/inside";
const EXEC: u64 = 1;
const WRITE_FILE: u64 = 2;
const READ_FILE: u64 = 4;
const READ_DIR: u64 = 8;
const REMOVE_FILE: u64 = 1 << 5;
const MAKE_REG: u64 = 1 << 8;
const REFER: u64 = 1 << 13;
const IOCTL_DEV: u64 = 1 << 15;

macro_rules! check {
    ($ok:expr) => {
        if !$ok {
            error!("landlockcheck failed at line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn create(mask: u64) -> Result<usize> {
    cvt(syscall(
        LANDLOCK_CREATE_RULESET,
        (&raw const mask) as usize,
        8,
        0,
    ))
}
fn grant(set: usize, fd: usize, allowed: u64) -> Result<usize> {
    add(set, 1, [allowed, fd as u64])
}
fn add(set: usize, kind: usize, rule: [u64; 2]) -> Result<usize> {
    cvt(syscall5(
        LANDLOCK_ADD_RULE,
        set,
        kind,
        rule.as_ptr() as usize,
        0,
        0,
    ))
}
fn restrict(set: usize) -> Result<usize> {
    cvt(syscall(LANDLOCK_RESTRICT_SELF, set, 0, 0))
}

pub fn after_exec() -> Result<()> {
    check!(open(OUTSIDE, RDONLY) == Err(EACCES) && open(INSIDE, WRONLY) == Err(EACCES));
    close(open(INSIDE, RDONLY)?)?;
    close(open("/proc/self/status", RDONLY)?)
}

fn ports() -> Result<()> {
    use user::net::*;
    let local = [127, 0, 0, 1];
    let server = socket(AF_INET, STREAM, 6)?;
    bind(server, &ipv4(local, 0))?;
    listen(server, 1)?;
    let target = crate::netcheck::name(GETSOCKNAME, server)?;
    let port = u16::from_be_bytes([target[2], target[3]]);
    let attr = [0u64, 3, 4, 1];
    let ptr = attr.as_ptr() as usize;
    check!(
        syscall(LANDLOCK_CREATE_RULESET, ptr, 32, 0) == E2BIG
            && syscall(LANDLOCK_CREATE_RULESET, ptr, 24, 0) == EINVAL
    );
    let set = cvt(syscall(LANDLOCK_CREATE_RULESET, ptr, 16, 0))?;
    check!(add(set, 2, [1, 65536]) == Err(EINVAL) && add(set, 2, [0, 0]) == Err(ENOMSG));
    add(set, 2, [1, 0])?;
    add(set, 2, [2, u64::from(port)])?;
    restrict(set)?;
    close(set)?;
    let client = socket(AF_INET, STREAM, 0)?;
    check!(bind(client, &target) == Err(EACCES));
    bind(client, &[0; 16])?;
    let denied = ipv4(local, port ^ 1);
    check!(connect(client, &denied) == Err(EACCES));
    connect(client, &target)?;
    close(accept(server)?)?;
    close(client)?;
    close(server)?;
    let udp = socket(AF_INET, DGRAM, 0)?;
    bind(udp, &target)?;
    connect(udp, &denied)?;
    close(udp)
}

fn scopes() -> Result<()> {
    use user::net::*;
    let outside = b"\x01\0\0old";
    let inside = b"\x01\0\0new";
    let datagram = socket(AF_UNIX, DGRAM, 0)?;
    bind(datagram, outside)?;
    let prior = socket(AF_UNIX, DGRAM, 0)?;
    connect(prior, outside)?;
    let parent = cvt(syscall(GETPPID, 0, 0, 0))?;
    cvt(syscall(KILL, parent, 0, 0))?;
    let attr = [0u64, 0, 3];
    let scope = cvt(syscall(
        LANDLOCK_CREATE_RULESET,
        attr.as_ptr() as usize,
        24,
        0,
    ))?;
    // CLONE_FILES leaves the listener in this table after its creator
    // exits. Installing the same ruleset again must form a distinct domain.
    let creator = cvt(syscall(CLONE, 0x400 | 17, 0, 0))?;
    if creator == 0 {
        restrict(scope)?;
        let server = socket(AF_UNIX, STREAM, 0)?;
        bind(server, outside)?;
        listen(server, 1)?;
        exit(server + 8);
    }
    let status = wait(creator, 0)?.1;
    check!(status & 255 == 0 && status >= 8 << 8);
    let server = (status as usize >> 8) - 8;
    restrict(scope)?;
    close(scope)?;
    let own = cvt(syscall(GETPID, 0, 0, 0))?;
    check!(syscall(KILL, parent, 0, 0) == EPERM && syscall(KILL, own, 0, 0) == 0);
    let client = socket(AF_UNIX, STREAM, 0)?;
    let later = socket(AF_UNIX, DGRAM, 0)?;
    check!(connect(client, outside) == Err(EPERM) && connect(later, outside) == Err(EPERM));
    check!(send(prior, b"ok")? == 2);
    let local = socket(AF_UNIX, STREAM, 0)?;
    bind(local, inside)?;
    listen(local, 1)?;
    connect(client, inside)?;
    close(accept(local)?)?;
    for fd in [server, datagram, prior, later, client, local] {
        close(fd)?;
    }
    Ok(())
}

fn devices(old: usize) -> Result<()> {
    let blocked = open("/dev/tty0", 0o400)?;
    let allowed = open("/dev/tty1", 0o400)?;
    let block = open("/dev/ram", RDONLY)?;
    let mut size = 0u64;
    let ptr = (&raw mut size) as usize;
    check!(syscall(IOCTL, old, 0x5413, ptr) == 0 && syscall(IOCTL, allowed, 0x5413, ptr) == 0);
    check!(
        syscall(IOCTL, blocked, 0x5413, ptr) == EACCES
            && syscall(IOCTL, block, 0x541b, ptr) == EACCES
    );
    cvt(syscall(IOCTL, blocked, 0x5451, 0))?;
    check!(syscall(FCNTL, blocked, 1, 0) == 1);
    for fd in [old, blocked, allowed, block] {
        close(fd)?;
    }
    Ok(())
}

fn sandbox(set: usize, dir: usize, file: usize) -> Result<()> {
    use user::net::*;
    ports()?;
    scopes()?;
    let tty = open("/dev/tty0", 0o400)?;
    restrict(set)?;
    devices(tty)?;
    let unix = socket(AF_UNIX, STREAM, 0)?;
    check!(bind(unix, b"\x01\0/tmp/.llsock\0") == Err(EACCES));
    bind(unix, b"\x01\0\0llsock")?;
    close(unix)?;
    grant(set, file, READ_FILE)?;
    close(set)?;
    check!(syscall(UMOUNT, p(c"/proc"), 0, 0) == EPERM);
    check!(open(OUTSIDE, RDONLY) == Err(EACCES) && open("/tmp", DIRECTORY) == Err(EACCES));
    close(open(OUTSIDE, O_PATH)?)?;
    let fds = open("/proc/self/fd", O_PATH)?;
    check!(open_at(fds, descriptor(file, &mut [0; 3])?, RDONLY) == Err(EACCES));
    close(fds)?;
    write(file, b"already open")?;
    let fresh = open(INSIDE, RDWR)?;
    check!(syscall(FTRUNCATE, fresh, 1, 0) == EACCES && syscall(FTRUNCATE, file, 1, 0) == 0);
    check!(
        path_call(TRUNCATE, INSIDE, 0) == Err(EACCES)
            && open(INSIDE, WRONLY | TRUNC) == Err(EACCES)
    );
    close(fresh)?;
    check!(open_at(dir, c"escape", RDONLY) == Err(EACCES));
    check!(at(MKDIRAT, dir, c"child", 0o755, 0, 0) == Err(EACCES));
    // Both parents allow REFER, but only the room grants WRITE_FILE.
    at(LINKAT, dir, c"inside", AT_FDCWD, p(c"/tmp/.ll-other"), 0)?;
    check!(at(RENAMEAT, AT_FDCWD, c"/tmp/.ll-other", dir, p(c"gain"), 0) == Err(EXDEV));
    path_call(UNLINK, "/tmp/.ll-other", 0)?;
    close(open_at(dir, c"new", CREAT | EXCL | WRONLY)?)?;
    at(RENAMEAT, dir, c"new", dir, p(c"moved"), 0)?;
    at(UNLINKAT, dir, c"moved", 0, 0, 0)?;
    check!(exec("/bin/box", &["id"]) == Err(EACCES));

    // Confirm the default denial before dropping DAC privileges on /tmp.
    let narrow = create(READ_DIR)?;
    restrict(narrow)?;
    close(narrow)?;
    check!(at(LINKAT, dir, c"inside", AT_FDCWD, p(c"/tmp/.ll-other"), 0) == Err(EXDEV));
    cvt(syscall(SETUID, 44, 0, 0))?;
    let more = create(WRITE_FILE)?;
    check!(restrict(more) == Err(EPERM));
    cvt(syscall5(PRCTL, 38, 1, 0, 0, 0))?;
    restrict(more)?;
    close(more)?;
    let child = fork()?;
    if child == 0 {
        let _ = exec("/bin/kerneltest", &["kerneltest", "landlock-exec"]);
        exit(120);
    }
    check!(wait(child, 0)?.1 == 0);
    Ok(())
}

pub fn run() -> Result<()> {
    check!(syscall(LANDLOCK_CREATE_RULESET, 0, 0, 1) == 6);
    check!(create(0) == Err(ENOMSG) && create(1 << 16) == Err(EINVAL));
    let set = create(0xffff)?;
    check!(syscall(FCNTL, set, 1, 0) == 1 && grant(set, set, READ_FILE) == Err(EBADFD));
    path_call(MKDIR, ROOM, 0o755)?;
    let dir = open(ROOM, O_PATH)?;
    let old = open(OUTSIDE, CREAT | EXCL | RDWR)?;
    check!(grant(set, old, READ_DIR) == Err(EINVAL));
    grant(set, old, READ_FILE)?;
    close(old)?;
    path_call(UNLINK, OUTSIDE, 0)?;
    let file = open(OUTSIDE, CREAT | EXCL | RDWR)?;
    cvt(syscall(FCHMOD, file, 0o666, 0))?;
    at(LINKAT, AT_FDCWD, c"/tmp/.ll-outside", dir, p(c"inside"), 0)?;
    cvt(syscall(SYMLINKAT, p(c"../.ll-outside"), dir, p(c"escape")))?;
    grant(set, dir, READ_FILE | READ_DIR | WRITE_FILE | REMOVE_FILE)?;
    for (path, rights) in [
        ("/tmp", MAKE_REG | REFER | REMOVE_FILE),
        ("/proc", READ_FILE),
        ("/dev", READ_FILE),
        ("/dev/tty1", IOCTL_DEV),
        ("/bin/kerneltest", READ_FILE | EXEC),
    ] {
        let fd = open(path, O_PATH)?;
        grant(set, fd, rights)?;
        close(fd)?;
    }
    let child = fork()?;
    if child == 0 {
        exit(usize::from(sandbox(set, dir, file).is_err()));
    }
    check!(wait(child, 0)?.1 == 0);
    for name in [c"inside", c"escape"] {
        at(UNLINKAT, dir, name, 0, 0, 0)?;
    }
    for fd in [dir, file, set] {
        close(fd)?;
    }
    path_call(RMDIR, ROOM, 0)?;
    path_call(UNLINK, OUTSIDE, 0)?;
    Ok(())
}
