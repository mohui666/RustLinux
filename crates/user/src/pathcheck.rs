//! Unnamed files, atomic exchange and native x86-64 timeval requests.
use crate::atcheck::{at, descriptor, metadata, open_at, p, target};
use user::*;

macro_rules! check {
    ($ok:expr) => {
        if !$ok {
            error!("pathcheck failed at line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn publication(dir: usize, fds: usize) -> Result<()> {
    check!(open_at(dir, c".", TMPFILE) == Err(EINVAL));
    check!(open_at(dir, c".", TMPFILE | CREAT | RDWR) == Err(EINVAL));
    check!(open_at(dir, c".", (TMPFILE & !DIRECTORY) | RDWR) == Err(EINVAL));
    let file = open_at(dir, c".", TMPFILE | RDWR | CLOEXEC)?;
    check!(syscall(FCNTL, file, 1, 0) == 1);
    let before = metadata(file, c"", AT_EMPTY_PATH)?;
    check!(before.mode & 0o170777 == 0o100600 && before.nlink == 0);
    write(file, b"ready")?;
    let mut name = [0; 3];
    let mut buf = [0; 96];
    let filename = descriptor(file, &mut name)?;
    let shown = target(fds, filename, &mut buf)?;
    check!(shown.starts_with(b"/tmp/path-probe/#") && shown.ends_with(b" (deleted)"));
    check!(matches!(metadata(dir, c"data", 0), Err(ENOENT)));
    let copy = cvt(syscall(DUP, file, 0, 0))?;
    close(file)?;
    at(LINKAT, copy, c"", dir, p(c"data"), AT_EMPTY_PATH)?;
    let published = metadata(dir, c"data", 0)?;
    check!(published.ino == before.ino && published.nlink == 1 && published.size == 5);
    let named = open_at(dir, c"data", RDONLY)?;
    check!(read(named, &mut buf)? == 5 && &buf[..5] == b"ready");
    check!(open_at(dir, c"data", TMPFILE | WRONLY) == Err(ENOTDIR));
    at(UNLINKAT, dir, c"data", 0, 0, 0)?;
    check!(at(LINKAT, copy, c"", dir, p(c"again"), AT_EMPTY_PATH) == Err(ENOENT));
    check!(at(LINKAT, named, c"", dir, p(c"again"), AT_EMPTY_PATH) == Err(ENOENT));
    close(named)?;
    close(copy)?;

    let private = open_at(dir, c".", TMPFILE | EXCL | WRONLY)?;
    let filename = descriptor(private, &mut name)?;
    check!(at(LINKAT, private, c"", dir, p(c"denied"), AT_EMPTY_PATH) == Err(ENOENT));
    check!(at(LINKAT, fds, filename, dir, p(c"denied"), AT_SYMLINK_FOLLOW) == Err(ENOENT));
    write(private, b"discard")?;
    close(private)?;

    let how = [TMPFILE | RDWR, 0o600, 0];
    let file = at(OPENAT2, dir, c".", how.as_ptr() as usize, 24, 0)?;
    let filename = descriptor(file, &mut name)?;
    at(LINKAT, fds, filename, dir, p(c"data"), AT_SYMLINK_FOLLOW)?;
    check!(metadata(file, c"", AT_EMPTY_PATH)?.nlink == 1);
    close(file)
}

fn times(dir: usize, file: usize) -> Result<()> {
    let a = [110i64, 999_999, 120, 0];
    cvt(syscall(
        UTIMES,
        p(c"/tmp/path-probe/data"),
        a.as_ptr() as usize,
        0,
    ))?;
    let s = metadata(file, c"", AT_EMPTY_PATH)?;
    check!(s.atime == 110 && s.mtime == 120 && s.atime_nsec == 0);
    let b = [210i64, 1, 220, 2];
    at(FUTIMESAT, dir, c"data", b.as_ptr() as usize, 0, 0)?;
    let s = metadata(file, c"", AT_EMPTY_PATH)?;
    check!(s.atime == 210 && s.mtime == 220);
    for bad in [-1i64, 1_000_000, (1 << 30) - 1] {
        let t = [0, 0, 0, bad];
        check!(at(FUTIMESAT, dir, c"data", t.as_ptr() as usize, 0, 0) == Err(EINVAL));
    }
    check!(metadata(dir, c"data", 0)?.mtime == 220);
    cvt(syscall(FUTIMESAT, file, 0, a.as_ptr() as usize))?;
    check!(metadata(dir, c"data", 0)?.mtime == 120);
    let path_only = open_at(dir, c"data", O_PATH)?;
    check!(syscall(FUTIMESAT, path_only, 0, 0) == EBADF);
    close(path_only)
}

fn exchange(dir: usize, fds: usize) -> Result<()> {
    let file = open_at(dir, c"data", RDWR)?;
    times(dir, file)?;
    at(MKDIRAT, dir, c"base", 0o755, 0, 0)?;
    let base = open_at(dir, c"base", DIRECTORY)?;
    at(MKDIRAT, base, c"tree", 0o755, 0, 0)?;
    let tree = open_at(base, c"tree", DIRECTORY)?;
    let child = open_at(tree, c"item", CREAT | EXCL | WRONLY)?;
    write(child, b"inside")?;
    close(child)?;
    let regular = metadata(file, c"", AT_EMPTY_PATH)?;
    let directory = metadata(tree, c"", AT_EMPTY_PATH)?;
    let parent = metadata(dir, c"", AT_EMPTY_PATH)?;
    check!(at(RENAMEAT2, dir, c"data", base, p(c"missing"), 2) == Err(ENOENT));
    check!(at(RENAMEAT2, dir, c"data", base, p(c"tree"), 3) == Err(EINVAL));
    check!(at(RENAMEAT2, dir, c"base", tree, p(c"item"), 2) == Err(EINVAL));
    at(RENAMEAT2, dir, c"data", base, p(c"tree"), 2)?;
    check!(metadata(base, c"tree", 0)?.ino == regular.ino);
    check!(metadata(dir, c"data", 0)?.ino == directory.ino);
    check!(metadata(dir, c"data/item", 0)?.size == 6);
    check!(metadata(tree, c"..", 0)?.ino == parent.ino);
    check!(metadata(dir, c"", AT_EMPTY_PATH)?.nlink == parent.nlink + 1);
    let mut number = [0; 3];
    let mut buf = [0; 64];
    check!(target(fds, descriptor(file, &mut number)?, &mut buf)? == b"/tmp/path-probe/base/tree");
    check!(target(fds, descriptor(tree, &mut number)?, &mut buf)? == b"/tmp/path-probe/data");
    at(RENAMEAT2, dir, c"data", base, p(c"tree"), 2)?;
    check!(metadata(dir, c"data", 0)?.ino == regular.ino);
    check!(metadata(dir, c"", AT_EMPTY_PATH)?.nlink == parent.nlink);
    check!(target(fds, descriptor(file, &mut number)?, &mut buf)? == b"/tmp/path-probe/data");
    close(file)?;
    at(UNLINKAT, tree, c"item", 0, 0, 0)?;
    close(tree)?;
    at(UNLINKAT, base, c"tree", AT_REMOVEDIR, 0, 0)?;
    close(base)?;
    at(UNLINKAT, dir, c"base", AT_REMOVEDIR, 0, 0)?;
    at(UNLINKAT, dir, c"data", 0, 0, 0)?;
    Ok(())
}

fn unprivileged(dir: usize) -> Result<()> {
    let inherited = open_at(dir, c".", TMPFILE | RDWR)?;
    at(MKDIRAT, dir, c"scratch", 0o700, 0, 0)?;
    at(FCHMODAT, dir, c"scratch", 0o1777, 0, 0)?;
    let scratch = open_at(dir, c"scratch", DIRECTORY)?;
    let pid = fork()?;
    if pid == 0 {
        let ok = syscall(SETUID, 46, 0, 0) == 0
            && open_at(dir, c".", TMPFILE | WRONLY) == Err(EACCES)
            && at(
                LINKAT,
                inherited,
                c"",
                scratch,
                p(c"foreign"),
                AT_EMPTY_PATH,
            ) == Err(ENOENT)
            && open_at(scratch, c".", TMPFILE | RDWR).is_ok_and(|fd| {
                syscall(UMASK, 0o077, 0, 0) >= 0
                    && at(LINKAT, fd, c"", scratch, p(c"mine"), AT_EMPTY_PATH) == Ok(0)
                    && at(LINKAT, fd, c"", scratch, p(c"second"), AT_EMPTY_PATH) == Ok(0)
            });
        exit(usize::from(!ok));
    }
    check!(wait(pid, 0)?.1 == 0);
    close(inherited)?;
    let s = metadata(scratch, c"mine", 0)?;
    check!(s.uid == 46 && s.nlink == 2);
    at(UNLINKAT, scratch, c"mine", 0, 0, 0)?;
    at(UNLINKAT, scratch, c"second", 0, 0, 0)?;
    close(scratch)?;
    at(UNLINKAT, dir, c"scratch", AT_REMOVEDIR, 0, 0)?;
    Ok(())
}

pub fn run() -> Result<()> {
    let tmp = open("/tmp", DIRECTORY)?;
    at(MKDIRAT, tmp, c"path-probe", 0o755, 0, 0)?;
    let dir = open_at(tmp, c"path-probe", DIRECTORY)?;
    let fds = open("/proc/self/fd", DIRECTORY)?;
    publication(dir, fds)?;
    exchange(dir, fds)?;
    unprivileged(dir)?;
    close(fds)?;
    close(dir)?;
    at(UNLINKAT, tmp, c"path-probe", AT_REMOVEDIR, 0, 0)?;
    close(tmp)
}
