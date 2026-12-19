//! Keep the named IDs above 16 bits so the reboot check also covers
//! the full-width entries in an otherwise compact ext2 ACL.
use super::*;

const DIR: &CStr = c"/tmp/acl-persist";
const FILE: &CStr = c"/tmp/acl-persist/file";
const CHILD: &CStr = c"/tmp/acl-persist/child";
const ACCESS_KEY: &CStr = c"system.posix_acl_access";
const DEFAULT_KEY: &CStr = c"system.posix_acl_default";
const UID: u32 = 70001;
const GID: u32 = 90001;

fn acl(owner: u16, mask: u16) -> [u8; 52] {
    let mut out = [0xff; 52];
    out[..4].copy_from_slice(&2u32.to_le_bytes());
    let entries = [
        (1_u16, owner, u32::MAX),
        (2, 7, UID),
        (4, 5, u32::MAX),
        (8, 2, GID),
        (16, mask, u32::MAX),
        (32, 0, u32::MAX),
    ];
    for (row, (tag, perm, id)) in out[4..].as_chunks_mut::<8>().0.iter_mut().zip(entries) {
        row[..2].copy_from_slice(&tag.to_le_bytes());
        row[2..4].copy_from_slice(&perm.to_le_bytes());
        row[4..].copy_from_slice(&id.to_le_bytes());
    }
    out
}

fn as_user(named: bool, writable: bool) -> Result<()> {
    let pid = fork()?;
    if pid == 0 {
        let groups = [GID];
        let mut buf = [0; 52];
        let uid = if named { UID } else { UID + 1 };
        let mode = if writable { WRONLY } else { RDONLY };
        let ok = syscall(SETGROUPS, 1, groups.as_ptr() as usize, 0) == 0
            && syscall(SETGID, 42, 0, 0) == 0
            && syscall(SETUID, uid as usize, 0, 0) == 0
            && (syscall(ACCESS, p(CHILD), 1, 0) == 0) == named
            && (syscall(ACCESS, p(FILE), 4, 0) == 0) == named
            && (syscall(ACCESS, p(FILE), 2, 0) == 0) == writable
            && (syscall(OPEN, p(FILE), mode, 0) >= 0) == (named || writable)
            && get(GETXATTR, p(FILE), ACCESS_KEY, &mut buf) == 52
            && set(SETXATTR, p(FILE), ACCESS_KEY, &buf, 0) == EPERM;
        exit(usize::from(!ok));
    }
    check!(wait(pid, 0)?.1 == 0);
    Ok(())
}

pub(super) fn run() -> Result<()> {
    cvt(syscall(MKDIR, p(DIR), 0o755, 0))?;
    cvt(syscall(CHMOD, p(DIR), 0o755, 0))?;
    check!(set(SETXATTR, p(DIR), DEFAULT_KEY, &acl(7, 5), 0) == 0);
    let mask = cvt(syscall(UMASK, 0o077, 0, 0))?;
    cvt(syscall(MKDIR, p(CHILD), 0o755, 0))?;
    let file = cvt(syscall(OPEN, p(FILE), CREAT | EXCL | RDWR, 0o666))?;
    let tmp = cvt(syscall(OPEN, p(DIR), TMPFILE | RDWR, 0o666))?;
    cvt(syscall(UMASK, mask, 0, 0))?;
    let mut buf = [0; 52];
    for fd in [file, tmp] {
        check!(get(FGETXATTR, fd, ACCESS_KEY, &mut buf) == 52 && buf == acl(6, 4));
    }
    close(tmp)?;
    check!(get(GETXATTR, p(CHILD), DEFAULT_KEY, &mut buf) == 52 && buf == acl(7, 5));
    check!(set(FSETXATTR, file, DEFAULT_KEY, &buf, 0) == EACCES);
    check!(set(FSETXATTR, file, ACCESS_KEY, &buf[..36], 0) == EINVAL);
    as_user(true, false)?;
    as_user(false, false)?;
    cvt(syscall(FCHMOD, file, 0o660, 0))?;
    as_user(false, true)?;
    check!(get(FGETXATTR, file, ACCESS_KEY, &mut buf) == 52 && buf == acl(6, 6));
    check!(set(FSETXATTR, file, ACCESS_KEY, &acl(6, 4), 0) == 0);
    cvt(syscall(RMDIR, p(CHILD), 0, 0))?;
    cvt(syscall(FSYNC, file, 0, 0))?;
    close(file)
}

pub(super) fn verify() -> Result<()> {
    let mut buf = [0; 52];
    check!(get(GETXATTR, p(DIR), DEFAULT_KEY, &mut buf) == 52 && buf == acl(7, 5));
    check!(get(GETXATTR, p(FILE), ACCESS_KEY, &mut buf) == 52 && buf == acl(6, 4));
    let size = cvt(syscall(
        LISTXATTR,
        p(FILE),
        buf.as_mut_ptr() as usize,
        buf.len(),
    ))?;
    check!(&buf[..size] == ACCESS_KEY.to_bytes_with_nul());
    cvt(syscall(REMOVEXATTR, p(FILE), p(ACCESS_KEY), 0))?;
    check!(get(GETXATTR, p(FILE), ACCESS_KEY, &mut buf) == ENODATA);
    cvt(syscall(UNLINK, p(FILE), 0, 0))?;
    cvt(syscall(RMDIR, p(DIR), 0, 0))?;
    Ok(())
}
