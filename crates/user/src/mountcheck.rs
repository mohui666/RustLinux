//! Cross-check the same live mount in procfs, statx, fdinfo and fstatfs.
use crate::atcheck::{at, descriptor, open_at, p, target};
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
    let mounts = contents(AT_FDCWD, c"/etc/mtab", &mut other)?;
    check!(mounts.contains(r"/dev/ram /tmp/mount\040space\011\134x ext2 rw 0 0"));
    let info = contents(AT_FDCWD, c"/proc/self/mountinfo", &mut other)?;
    check!(info.contains("1 1 254:0 / / rw - ext2 /dev/vda rw\n"));
    check!(info.contains("2 1 0:255 / /proc ro - proc proc ro\n"));
    let line = info
        .lines()
        .find(|line| line.ends_with(" - ext2 /dev/ram rw"))
        .ok_or(EIO)?;
    check!(line.contains(r" 1 1:1 / /tmp/mount\040space\011\134x rw "));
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
    mount(1)?;
    check!(mount_id(POINT, UNIQUE, true)? != unique);
    let dir = open_at(AT_FDCWD, POINT, DIRECTORY)?;
    descriptors(dir, mount_id(POINT, MNT_ID, true)?, true)?;
    check!(open_at(dir, c"denied", CREAT | WRONLY) == Err(EROFS));
    check!(open_at(dir, c".", TMPFILE | RDWR) == Err(EROFS));
    check!(
        contents(AT_FDCWD, c"/etc/mtab", &mut other)?
            .contains(r"/dev/ram /tmp/mount\040space\011\134x ext2 ro 0 0")
    );
    close(dir)?;
    cvt(syscall(UMOUNT, p(POINT), 0, 0))?;
    at(UNLINKAT, AT_FDCWD, POINT, AT_REMOVEDIR, 0, 0)?;
    Ok(())
}
