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
    let rule = [allowed, fd as u64];
    cvt(syscall5(
        LANDLOCK_ADD_RULE,
        set,
        1,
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

fn sandbox(set: usize, dir: usize, file: usize) -> Result<()> {
    restrict(set)?;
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
    check!(syscall(LANDLOCK_CREATE_RULESET, 0, 0, 1) == 3);
    check!(create(0) == Err(ENOMSG) && create(1 << 15) == Err(EINVAL));
    let set = create(0x7fff)?;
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
