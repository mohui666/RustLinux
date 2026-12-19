//! Native Linux file handles over ext2, including rename, deletion, inode
//! reuse, mount selection and directory-scoped reconnects.
use crate::atcheck::{at, descriptor, metadata, open_at, p, target};
use core::ffi::CStr;
use user::*;

const UNIQUE: usize = 1;
const CONNECTABLE: usize = 2;
const FID: usize = 0x200;
type Handle = [u32; 6];

macro_rules! check {
    ($ok:expr) => {
        if !$ok {
            error!("handlecheck failed at line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn encode(
    fd: usize,
    path: &CStr,
    flags: usize,
    data: &mut Handle,
    mount: &mut u64,
) -> Result<usize> {
    at(
        NAME_TO_HANDLE_AT,
        fd,
        path,
        data.as_mut_ptr() as usize,
        core::ptr::from_mut(mount) as usize,
        flags,
    )
}
fn get(fd: usize, path: &CStr, flags: usize) -> Result<(Handle, u64)> {
    let mut data = [16, 0, 0, 0, 0, 0];
    let mut id = 0;
    encode(fd, path, flags, &mut data, &mut id)?;
    Ok((data, id))
}
fn decode(fd: usize, data: &Handle, flags: usize) -> Result<usize> {
    cvt(syscall(
        OPEN_BY_HANDLE_AT,
        fd,
        data.as_ptr() as usize,
        flags,
    ))
}

fn volumes() -> Result<()> {
    let (root, _) = get(AT_FDCWD, c"/", 0)?;
    let point = c"/mnt";
    let mount = || cvt(syscall5(MOUNT, p(c"/dev/ram"), p(point), p(c"ext2"), 0, 0));
    mount()?;
    let ram = open_at(AT_FDCWD, point, DIRECTORY)?;
    let (handle, id) = get(ram, c"", AT_EMPTY_PATH | UNIQUE)?;
    check!(handle[2] == root[2] && handle[3] != root[3]);
    check!(decode(AT_FDCWD, &handle, DIRECTORY) == Err(ESTALE));
    check!(decode(ram, &root, DIRECTORY) == Err(ESTALE));
    close(ram)?;
    cvt(syscall(UMOUNT, p(point), 0, 0))?;
    mount()?;
    let ram = open_at(AT_FDCWD, point, DIRECTORY)?;
    let (same, new_id) = get(ram, c"", AT_EMPTY_PATH | UNIQUE)?;
    check!(handle == same && id != new_id);
    let fd = decode(ram, &handle, DIRECTORY)?;
    close(fd)?;
    close(ram)?;
    cvt(syscall(UMOUNT, p(point), 0, 0))?;
    Ok(())
}

pub fn run() -> Result<()> {
    let tmp = open("/tmp", DIRECTORY)?;
    at(MKDIRAT, tmp, c"handle-probe", 0o755, 0, 0)?;
    let dir = open_at(tmp, c"handle-probe", DIRECTORY)?;
    at(MKDIRAT, dir, c"sibling", 0o755, 0, 0)?;
    let sibling = open_at(dir, c"sibling", DIRECTORY)?;
    let file = open_at(dir, c"original", CREAT | EXCL | RDWR)?;
    write(file, b"stable")?;
    let mut short = [0; 6];
    let mut mount = 0;
    check!(encode(dir, c"original", 0, &mut short, &mut mount) == Err(EOVERFLOW));
    check!(short[0] == 8 && mount == 1);
    let (handle, unique) = get(dir, c"original", UNIQUE)?;
    check!(handle[0] == 8 && handle[1] == 1 && handle[3] != 0);
    check!(u64::from(handle[2]) == metadata(file, c"", AT_EMPTY_PATH)?.ino);
    let mut sx = [0u64; 32];
    at(
        STATX,
        file,
        c"",
        AT_EMPTY_PATH,
        0x4000,
        sx.as_mut_ptr() as usize,
    )?;
    check!(unique == sx[18]);
    check!(get(file, c"", AT_EMPTY_PATH)?.0 == handle);
    check!(get(dir, c"original", FID)?.0 == handle);
    check!(get(dir, c"original", CONNECTABLE | FID) == Err(EINVAL));
    check!(get(file, c"", CONNECTABLE | AT_EMPTY_PATH) == Err(EINVAL));
    check!(get(dir, c"/proc/self/status", 0) == Err(EOPNOTSUPP));
    let (connected, _) = get(dir, c"original", CONNECTABLE)?;
    check!(connected[0] == 16 && connected[1] == 0x10002);
    check!(decode(sibling, &connected, RDONLY) == Err(ESTALE));
    check!(decode(tmp, &handle, DIRECTORY) == Err(ENOTDIR));
    let mut bad = handle;
    bad[3] ^= 1;
    check!(decode(dir, &bad, RDONLY) == Err(ESTALE));
    let pid = fork()?;
    if pid == 0 {
        let ok = path_call(CHROOT, "/tmp/handle-probe/sibling", 0).is_ok()
            && decode(dir, &handle, RDONLY) == Err(ESTALE)
            && syscall(SETUID, 41, 0, 0) == 0
            && decode(dir, &handle, RDONLY) == Err(EPERM);
        exit(usize::from(!ok));
    }
    check!(wait(pid, 0)?.1 == 0);
    at(RENAMEAT, dir, c"original", dir, p(c"moved"), 0)?;
    let opened = decode(dir, &connected, CLOEXEC)?;
    check!(syscall(FCNTL, opened, 1, 0) == 1);
    let mut buf = [0u8; 96];
    check!(read(opened, &mut buf)? == 6 && &buf[..6] == b"stable");
    let fds = open("/proc/self/fd", DIRECTORY)?;
    check!(target(fds, descriptor(opened, &mut [0; 3])?, &mut buf)? == b"/tmp/handle-probe/moved");
    close(fds)?;
    close(opened)?;
    cvt(syscall(SYMLINKAT, p(c"moved"), dir, p(c"link")))?;
    let (link, _) = get(dir, c"link", 0)?;
    check!(link != handle && get(dir, c"link", AT_SYMLINK_FOLLOW)?.0 == handle);
    let linkfd = decode(dir, &link, O_PATH | NOFOLLOW)?;
    check!(target(linkfd, c"", &mut buf)? == b"moved");
    close(linkfd)?;
    close(file)?;
    at(UNLINKAT, dir, c"moved", 0, 0, 0)?;
    check!(decode(dir, &handle, RDONLY) == Err(ESTALE));
    let recycled = open_at(dir, c"recycled", CREAT | EXCL | RDWR)?;
    let (second, _) = get(dir, c"recycled", 0)?;
    check!(second[2] == handle[2] && second[3] != handle[3]);
    check!(decode(dir, &handle, RDONLY) == Err(ESTALE));
    close(decode(dir, &second, RDONLY)?)?;
    close(recycled)?;
    close(sibling)?;
    at(UNLINKAT, dir, c"sibling", AT_REMOVEDIR, 0, 0)?;
    for name in [c"link", c"recycled"] {
        at(UNLINKAT, dir, name, 0, 0, 0)?;
    }
    close(dir)?;
    at(UNLINKAT, tmp, c"handle-probe", AT_REMOVEDIR, 0, 0)?;
    close(tmp)?;
    volumes()
}
