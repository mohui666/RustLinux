//! Exercise both quotactl entry points against real ext2 files.
use user::*;
const FILES: [&str; 2] = ["/aquota.user", "/aquota.group"];
const IDS: [usize; 2] = [70007, 80008];
const DIR: &str = "/tmp/.quota-check";
const FILE: &str = "/tmp/.quota-check/data";

macro_rules! check {
    ($ok:expr) => {
        if !$ok {
            error!("quotacheck failed at line {}\n", line!());
            return Err(EIO);
        }
    };
}
fn control(fd: usize, kind: usize, cmd: usize, id: usize, data: &mut [u64; 9]) -> Result<()> {
    let op = ((0x800000 + cmd) << 8) | kind;
    cvt(syscall5(
        QUOTACTL_FD,
        fd,
        op,
        id,
        data.as_mut_ptr() as usize,
        0,
    ))?;
    Ok(())
}
fn enable(kind: usize) -> Result<()> {
    let path = cstring(FILES[kind])?;
    cvt(syscall5(
        QUOTACTL,
        0x80000200 | kind,
        c"/dev/vda".as_ptr() as usize,
        4,
        path.as_ptr() as usize,
        0,
    ))?;
    Ok(())
}
fn worker(root: usize) -> Result<()> {
    cvt(syscall(SETGID, IDS[1], 0, 0))?;
    cvt(syscall(SETUID, IDS[0], 0, 0))?;
    let fd = open(FILE, CREAT | EXCL | RDWR)?;
    write(fd, &[1; 4096])?;
    check!(write(fd, b"X") == Err(EDQUOT));
    check!(open("/tmp/.quota-check/extra", CREAT | EXCL | RDWR) == Err(EDQUOT));
    let mut data = [0; 9];
    for (kind, id) in IDS.into_iter().enumerate() {
        control(root, kind, 7, id, &mut data)?;
        check!(data[2] == 4096 && data[5] == 1 && data[8] == 63);
    }
    check!(control(root, 0, 7, 0, &mut data) == Err(EPERM));
    check!(control(root, 0, 8, IDS[0], &mut data) == Err(EPERM));
    close(fd)
}
pub fn run() -> Result<()> {
    let root = open("/", O_PATH)?;
    path_call(MKDIR, DIR, 0)?;
    path_call(CHMOD, DIR, 0o777)?;
    for (kind, path) in FILES.into_iter().enumerate() {
        let file = open(path, CREAT | EXCL | WRONLY)?;
        let mut header = [0; 2048];
        let magic = [0xd9c0_1f11u32, 0xd9c0_1927][kind];
        for (part, n) in header
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip([magic, 1, 604800, 604800, 0, 2])
        {
            *part = n.to_le_bytes();
        }
        write(file, &header)?;
        close(file)?;
    }
    for (kind, id) in IDS.into_iter().enumerate() {
        enable(kind)?;
        check!(open(FILES[kind], WRONLY) == Err(EPERM));
        control(root, kind, 8, id, &mut [4, 0, 0, 1, 0, 0, 0, 0, 5])?;
    }
    let mut data = [0; 9];
    control(root, 0, 4, 0, &mut data)?;
    check!(data[0] == 4);
    control(root, 0, 6, 0, &mut [60, 0, 1 << 32, 0, 0, 0, 0, 0, 0])?;
    control(root, 0, 5, 0, &mut data)?;
    check!(data[..3] == [60, 604800, 7 << 32]);
    let child = fork()?;
    if child == 0 {
        exit(usize::from(worker(root).is_err()))
    }
    check!(wait(child, 0)?.1 == 0);
    control(root, 0, 1, 0, &mut data)?;
    for (kind, id) in IDS.into_iter().enumerate() {
        control(root, kind, 3, 0, &mut data)?;
        check!(control(root, kind, 4, 0, &mut data) == Err(ESRCH));
        enable(kind)?;
        control(root, kind, 9, id - 1, &mut data)?;
        check!(data[8] >> 32 == id as u64 && data[2] == 4096 && data[5] == 1);
    }
    path_call(UNLINK, FILE, 0)?;
    for (kind, id) in IDS.into_iter().enumerate() {
        control(root, kind, 7, id, &mut data)?;
        check!(data[2] == 0 && data[5] == 0);
        control(root, kind, 3, 0, &mut data)?;
    }
    for path in FILES {
        path_call(UNLINK, path, 0)?;
    }
    path_call(RMDIR, DIR, 0)?;
    close(root)
}
