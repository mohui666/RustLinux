//! Cross-check the same live mount in procfs, statx, fdinfo and fstatfs.
use crate::atcheck::{at, descriptor, metadata, open_at, p, target};
use core::ffi::CStr;
use user::*;

const DEVICE: &CStr = c"/dev/ram";
const POINT: &CStr = c"/tmp/mount space\t\\x";
const MNT_ID: usize = 0x1000;
const UNIQUE: usize = 0x4000;
const MOUNT_ROOT: u64 = 0x2000;

macro_rules! check {
    ($ok:expr) => {
        if !$ok {
            error!("mountcheck failed at line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn mount(flags: usize) -> Result<usize> {
    cvt(syscall5(MOUNT, p(DEVICE), p(POINT), p(c"ext2"), flags, 0))
}

fn contents<'a>(dir: usize, path: &CStr, buf: &'a mut [u8]) -> Result<&'a str> {
    let fd = open_at(dir, path, RDONLY)?;
    let mut pos = 0;
    // Deliberately split records in the middle of escaped path components.
    while pos < buf.len() {
        let end = buf.len().min(pos + 17);
        let n = read(fd, &mut buf[pos..end])?;
        if n == 0 {
            break;
        }
        pos += n;
    }
    close(fd)?;
    core::str::from_utf8(&buf[..pos]).map_err(|_| EIO)
}

fn mount_id(name: &CStr, requested: usize, root: bool) -> Result<u64> {
    let mut sx = [0u64; 32];
    at(
        STATX,
        AT_FDCWD,
        name,
        0,
        requested,
        sx.as_mut_ptr() as usize,
    )?;
    check!(sx[0] as usize & (MNT_ID | UNIQUE) == requested);
    check!(sx[7] & MOUNT_ROOT != 0 && (sx[1] & MOUNT_ROOT != 0) == root);
    check!(sx[18] > 0);
    Ok(sx[18])
}

fn descriptors(dir: usize, id: u64, readonly: bool) -> Result<()> {
    let infos = open("/proc/self/fdinfo", DIRECTORY)?;
    let mut buf = [0u8; 256];
    let mut name = [0; 3];
    let text = contents(infos, descriptor(dir, &mut name)?, &mut buf)?;
    check!(
        text.lines()
            .find_map(|s| s.strip_prefix("mnt_id:\t")?.parse().ok())
            == Some(id)
    );
    close(infos)?;
    let mut data = [0u64; 15];
    cvt(syscall(FSTATFS, dir, data.as_mut_ptr() as usize, 0))?;
    check!(data[0] == 0xef53 && data[10] & 1 == u64::from(readonly));
    Ok(())
}

fn detached() -> Result<(usize, u64)> {
    let ctx = cvt(syscall(FSOPEN, p(c"ext2"), 1, 0))?;
    check!(syscall(FSMOUNT, ctx, 0, 0) == EINVAL);
    cvt(syscall5(FSCONFIG, ctx, 1, p(c"source"), p(DEVICE), 0))?;
    cvt(syscall5(FSCONFIG, ctx, 6, 0, 0, 0))?;
    let fd = cvt(syscall(FSMOUNT, ctx, 1, 0))?;
    close(ctx)?;
    let mut sx = [0u64; 32];
    at(
        STATX,
        fd,
        c"",
        AT_EMPTY_PATH,
        UNIQUE,
        sx.as_mut_ptr() as usize,
    )?;
    Ok((fd, sx[18]))
}

fn change(tree: usize, set: u64, clear: u64) -> Result<usize> {
    let attrs = [set, clear, 0, 0];
    at(
        MOUNT_SETATTR,
        tree,
        c"",
        AT_EMPTY_PATH,
        attrs.as_ptr() as usize,
        32,
    )
}

fn restrictions(tree: usize) -> Result<()> {
    use crate::execatcheck::{capture, copy_image};
    let file = open_at(tree, c"image", CREAT | EXCL | WRONLY)?;
    copy_image("/bin/box", file)?;
    cvt(syscall(FCHOWN, file, 44, 45))?;
    cvt(syscall(FCHMOD, file, 0o6755, 0))?;
    close(file)?;
    let file = open_at(tree, c"image", RDONLY | CLOEXEC)?;
    let argv = [p(c"id"), 0];
    let env = [0usize];
    let launch = || {
        syscall5(
            EXECVEAT,
            file,
            p(c""),
            argv.as_ptr() as usize,
            env.as_ptr() as usize,
            AT_EMPTY_PATH,
        )
    };
    let mut buf = [0; 64];
    let n = capture(&mut buf, launch)?;
    check!(&buf[..n] == b"uid=0 gid=0 euid=44 egid=45\n");

    check!(change(tree, 0x10, 0) == Err(EINVAL));
    change(tree, 0x20_001e, 0x70)?;
    let mut info = [0u64; 15];
    cvt(syscall(FSTATFS, tree, info.as_mut_ptr() as usize, 0))?;
    check!(info[10] == 0x242e);
    at(MKNODAT, tree, c"device", 0o20600, 0x103, 0)?;
    check!(open_at(tree, c"device", RDONLY) == Err(EACCES));
    cvt(syscall(SYMLINKAT, p(c"image"), tree, p(c"alias")))?;
    check!(open_at(tree, c"alias", RDONLY) == Err(ELOOP));
    check!(target(tree, c"alias", &mut buf)? == b"image");
    let times = [100u64, 0, 101, 0];
    at(UTIMENSAT, tree, c"image", times.as_ptr() as usize, 0, 0)?;
    check!(read(file, &mut buf)? == buf.len() && metadata(file, c"", AT_EMPTY_PATH)?.atime == 100);
    check!(at(FACCESSAT2, tree, c"image", 1, 0, 0) == Err(EACCES));
    check!(launch() == EACCES && syscall6(MMAP, [0, PAGE, 5, 2, file, 0]) == EPERM);
    let page = cvt(syscall6(MMAP, [0, PAGE, 0, 2, file, 0]))?;
    check!(syscall(MPROTECT, page, PAGE, 5) == EACCES);
    cvt(syscall(MUNMAP, page, PAGE, 0))?;
    change(tree, 0, 8)?;
    let n = capture(&mut buf, launch)?;
    check!(&buf[..n] == b"uid=0 gid=0 euid=0 egid=0\n");
    close(file)?;
    for name in [c"image", c"device", c"alias"] {
        at(UNLINKAT, tree, name, 0, 0, 0)?;
    }
    Ok(())
}

fn mount_api() -> Result<()> {
    let (first, old) = detached()?;
    close(first)?;
    let (root, id) = detached()?;
    check!(id > old && list(&[24, u64::MAX, 0, 0, 0], &mut [0; 4], 0)? == 2);
    let at_root = open_at(root, c"..", DIRECTORY)?;
    let file = open_at(at_root, c"before", CREAT | EXCL | RDWR)?;
    check!(open_at(root, c"before", CREAT | EXCL | RDWR) == Err(EEXIST));
    let ro = [1u64, 0, 0, 0];
    let attrs = |n: usize| at(n, root, c"", AT_EMPTY_PATH, ro.as_ptr() as usize, 32);
    check!(attrs(MOUNT_SETATTR) == Err(EBUSY));
    close(file)?;
    let child = fork()?;
    if child == 0 {
        exit(usize::from(
            at(MOVE_MOUNT, root, c"", AT_FDCWD, p(POINT), 4).is_err(),
        ));
    }
    check!(wait(child, 0)?.1 == 0 && mount_id(POINT, UNIQUE, true)? == id);
    let tree = at(OPEN_TREE, AT_FDCWD, POINT, CLOEXEC, 0, 0)?;
    at(UNLINKAT, tree, c"before", 0, 0, 0)?;
    close(attrs(OPEN_TREE_ATTR)?)?;
    check!(open_at(tree, c"blocked", CREAT | RDWR) == Err(EROFS));
    change(tree, 0, 1)?;
    restrictions(tree)?;
    let pick = at(FSPICK, tree, c"", 8, 0, 0)?;
    cvt(syscall5(FSCONFIG, pick, 0, p(c"ro"), 0, 0))?;
    cvt(syscall5(FSCONFIG, pick, 7, 0, 0, 0))?;
    check!(open_at(tree, c".", TMPFILE | RDWR) == Err(EROFS));
    for fd in [pick, tree, at_root, root] {
        close(fd)?;
    }
    cvt(syscall(UMOUNT, p(POINT), 0, 0))?;
    Ok(())
}

pub fn run() -> Result<()> {
    let mut buf = [0u8; 512];
    check!(target(AT_FDCWD, c"/proc/mounts", &mut buf)? == b"self/mounts");
    check!(target(AT_FDCWD, c"/etc/mtab", &mut buf)? == b"/proc/self/mounts");
    check!(mount_id(c"/", MNT_ID, true)? == mount_id(c"/tmp", MNT_ID, false)?);
    check!(mount_id(c"/proc", MNT_ID, true)? == mount_id(c"/proc/mounts", MNT_ID, false)?);
    let baseline = contents(AT_FDCWD, c"/proc/mounts", &mut buf)?;
    check!(baseline.contains("/dev/vda / ext2 rw 0 0\n"));
    check!(baseline.contains("proc /proc proc ro 0 0\n"));
    check!(!baseline.contains("/dev/ram"));
    let mut other = [0u8; 512];
    for path in [
        c"/proc/self/mounts",
        c"/proc/thread-self/mounts",
        c"/etc/mtab",
    ] {
        check!(contents(AT_FDCWD, path, &mut other)? == baseline);
    }
    at(MKDIRAT, AT_FDCWD, POINT, 0o755, 0, 0)?;
    check!(syscall(UMOUNT, p(POINT), 0, 0) == EINVAL);
    check!(syscall5(MOUNT, p(c"/tmp"), p(POINT), p(c"ext2"), 0, 0) == ENOTBLK);
    check!(syscall5(MOUNT, p(DEVICE), p(POINT), p(c"unknown"), 0, 0) == ENODEV);
    mount(0)?;
    let id = mount_id(POINT, MNT_ID, true)?;
    let unique = mount_id(POINT, UNIQUE, true)?;
    mount_queries(id, unique)?;
    let mounts = contents(AT_FDCWD, c"/etc/mtab", &mut other)?;
    check!(mounts.contains(r"/dev/ram /tmp/mount\040space\011\134x ext2 rw,relatime 0 0"));
    let info = contents(AT_FDCWD, c"/proc/self/mountinfo", &mut other)?;
    check!(info.contains("1 1 254:0 / / rw - ext2 /dev/vda rw\n"));
    check!(info.contains("2 1 0:255 / /proc ro - proc proc ro\n"));
    let line = info
        .lines()
        .find(|line| line.ends_with(" - ext2 /dev/ram rw"))
        .ok_or(EIO)?;
    check!(line.contains(r" 1 1:1 / /tmp/mount\040space\011\134x rw,relatime "));
    check!(line.split_whitespace().next().and_then(|v| v.parse().ok()) == Some(id));
    let dir = open_at(AT_FDCWD, POINT, DIRECTORY)?;
    descriptors(dir, id, false)?;
    check!(syscall(UMOUNT, p(DEVICE), 0, 0) == EINVAL);
    check!(syscall(UMOUNT, p(POINT), 0, 0) == EBUSY);
    let file = open_at(dir, c"probe", CREAT | EXCL | RDWR)?;
    write(file, b"ram")?;
    close(file)?;
    at(UNLINKAT, dir, c"probe", 0, 0, 0)?;
    close(dir)?;
    cvt(syscall(UMOUNT, p(POINT), 0, 0))?;
    check!(contents(AT_FDCWD, c"/proc/self/mounts", &mut other)? == baseline);
    check!(stat(&[32, unique, 3, 0, 0], &mut other) == Err(ENOENT));
    mount(1 | 8)?;
    check!(mount_id(POINT, UNIQUE, true)? != unique);
    let dir = open_at(AT_FDCWD, POINT, DIRECTORY)?;
    descriptors(dir, mount_id(POINT, MNT_ID, true)?, true)?;
    check!(open_at(dir, c"denied", CREAT | WRONLY) == Err(EROFS));
    check!(open_at(dir, c".", TMPFILE | RDWR) == Err(EROFS));
    check!(
        contents(AT_FDCWD, c"/etc/mtab", &mut other)?
            .contains(r"/dev/ram /tmp/mount\040space\011\134x ext2 ro,noexec,relatime 0 0")
    );
    close(dir)?;
    cvt(syscall(UMOUNT, p(POINT), 0, 0))?;
    mount_api()?;
    at(UNLINKAT, AT_FDCWD, POINT, AT_REMOVEDIR, 0, 0)?;
    Ok(())
}

// mnt_id_req is 24 or 32 bytes. The optional fifth word tests tail validation.
fn list(req: &[u64; 5], ids: &mut [u64], flags: usize) -> Result<usize> {
    cvt(syscall5(
        LISTMOUNT,
        req.as_ptr() as usize,
        ids.as_mut_ptr() as usize,
        ids.len(),
        flags,
        0,
    ))
}
fn stat(req: &[u64; 5], buf: &mut [u8]) -> Result<usize> {
    cvt(syscall5(
        STATMOUNT,
        req.as_ptr() as usize,
        buf.as_mut_ptr() as usize,
        buf.len(),
        0,
        0,
    ))
}
fn word(buf: &[u8], offset: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(
        *buf.get(offset..).and_then(|s| s.first_chunk()).ok_or(EIO)?,
    ))
}
fn wide(buf: &[u8], offset: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(
        *buf.get(offset..).and_then(|s| s.first_chunk()).ok_or(EIO)?,
    ))
}
fn value(buf: &[u8], offset: usize) -> Result<&[u8]> {
    let start = 512 + word(buf, offset)? as usize;
    let data = buf.get(start..word(buf, 0)? as usize).ok_or(EIO)?;
    CStr::from_bytes_until_nul(data)
        .map(CStr::to_bytes)
        .map_err(|_| EIO)
}

fn mount_queries(old: u64, ram: u64) -> Result<()> {
    let root = mount_id(c"/", UNIQUE, true)?;
    let proc = mount_id(c"/proc", UNIQUE, true)?;
    let mut ids = [0; 4];
    let mut req = [24, u64::MAX, 0, 0, 0];
    check!(root > (1 << 31) && proc > root && ram > proc);
    check!(list(&req, &mut ids[..2], 0)? == 2 && ids[..2] == [root, proc]);
    req[2] = proc;
    check!(list(&req, &mut ids, 0)? == 1 && ids[0] == ram);
    check!(list(&req, &mut ids, 1)? == 1 && ids[0] == root);
    req = [32, root, 0, 0, 0];
    check!(list(&req, &mut ids, 1)? == 2 && ids[..2] == [ram, proc]);
    check!(list(&req, &mut ids, 2) == Err(EINVAL));
    req[1] = ram;
    check!(list(&req, &mut ids, 0)? == 0);
    req[2] = 0x127f;
    let mut buf = [0u8; 768];
    check!(stat(&req, &mut buf[..512]) == Err(EOVERFLOW));
    check!(stat(&req, &mut buf)? == 0);
    check!(wide(&buf, 8)? == 0x127f && wide(&buf, 144)? & 0x127f == 0x127f);
    check!(word(&buf, 16)? == 1 && word(&buf, 20)? == 1 && wide(&buf, 24)? == 0xef53);
    check!(wide(&buf, 40)? == ram && wide(&buf, 48)? == root);
    check!(u64::from(word(&buf, 56)?) == old && word(&buf, 60)? == 1);
    check!(value(&buf, 36)? == b"ext2" && value(&buf, 104)? == b"/");
    check!(value(&buf, 108)? == POINT.to_bytes() && value(&buf, 124)? == DEVICE.to_bytes());
    let ns = wide(&buf, 112)?;
    check!(ns != 0);
    req = [32, proc, 3, ns, 0];
    check!(stat(&req, &mut buf[..40])? == 0 && word(&buf, 0)? == 40);
    check!(wide(&buf, 24)? == 0x9fa0 && word(&buf, 32)? & 1 == 1);
    req[3] = ns + 1;
    check!(stat(&req, &mut buf) == Err(ENOENT));
    req = [40, ram, 0, 0, 1];
    check!(stat(&req, &mut buf) == Err(E2BIG));
    req = [32, old, 0, 0, 0];
    check!(stat(&req, &mut buf) == Err(EINVAL));
    let pid = fork()?;
    if pid == 0 {
        let ok = syscall(CHROOT, p(POINT), 0, 0) == 0
            && syscall(SETUID, 42, 0, 0) == 0
            && list(&[32, u64::MAX, 0, 0, 0], &mut ids, 0) == Ok(1)
            && ids[0] == ram
            && stat(&[32, root, 16, 0, 0], &mut buf) == Err(EPERM)
            && stat(&[32, ram, 16, 0, 0], &mut buf) == Ok(0)
            && value(&buf, 108) == Ok(b"/".as_slice());
        exit(usize::from(!ok));
    }
    check!(wait(pid, 0)?.1 == 0);
    Ok(())
}
