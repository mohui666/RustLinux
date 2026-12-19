//! Verify sparse-file offsets, physical block counts and shared mappings.
use crate::atcheck::{metadata, open_at};
use user::*;

const KEEP: usize = 1;
const PUNCH: usize = 2 | KEEP;
const ZERO: usize = 16;
const DATA: usize = 3;
const HOLE: usize = 4;
const SECTORS: i64 = (PAGE / 512) as i64;

macro_rules! check {
    ($ok:expr) => {
        if !$ok {
            error!("sparsecheck failed at line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn range(fd: usize, op: usize, offset: usize, len: usize) -> Result<usize> {
    cvt(syscall5(FALLOCATE, fd, op, offset, len, 0))
}
fn seek(fd: usize, offset: usize, how: usize) -> Result<usize> {
    cvt(syscall(LSEEK, fd, offset, how))
}
fn stat(fd: usize) -> Result<Stat> {
    metadata(fd, c"", AT_EMPTY_PATH)
}
fn mapped(fd: usize) -> Result<()> {
    range(fd, KEEP, 2 * PAGE, PAGE)?;
    let map = cvt(syscall6(MMAP, [0, 3 * PAGE, 3, 1, fd, 0]))?;
    // SAFETY: the three pages are mapped shared and writable until munmap.
    unsafe {
        (map as *mut u8).write_volatile(31);
        ((map + PAGE + 4) as *mut u8).write_volatile(32);
        ((map + PAGE + 5) as *mut u8).write_volatile(33);
    }
    check!(seek(fd, 0, DATA)? == 0 && stat(fd)?.blocks == 3 * SECTORS);
    range(fd, PUNCH, 0, PAGE)?;
    check!(seek(fd, 0, DATA)? == PAGE);
    // SAFETY: these addresses are still in the live mapping.
    unsafe {
        check!((map as *const u8).read_volatile() == 0);
        check!(((map + PAGE + 4) as *const u8).read_volatile() == 32);
    }
    range(fd, ZERO | KEEP, PAGE + 4, 1)?;
    // SAFETY: both addresses are in the second mapped page.
    unsafe {
        check!(((map + PAGE + 4) as *const u8).read_volatile() == 0);
        check!(((map + PAGE + 5) as *const u8).read_volatile() == 33);
    }
    range(fd, PUNCH, PAGE, PAGE)?;
    cvt(syscall(MUNMAP, map, 3 * PAGE, 0))?;
    check!(seek(fd, 0, DATA)? == 2 * PAGE);
    check!(seek(fd, 2 * PAGE, HOLE)? == 3 * PAGE);
    check!(stat(fd)?.blocks == SECTORS);
    range(fd, PUNCH, 0, 3 * PAGE)?;
    Ok(())
}

pub fn run() -> Result<()> {
    let file = open_at(AT_FDCWD, c"/tmp", TMPFILE | RDWR)?;
    check!(seek(file, 0, DATA) == Err(ENXIO) && seek(file, 0, HOLE) == Err(ENXIO));
    check!(range(file, 0, 0, 0) == Err(EINVAL));
    check!(range(file, 0, usize::MAX, 1) == Err(EINVAL));
    check!(range(file, 2, 0, 1) == Err(EOPNOTSUPP));
    check!(range(file, PUNCH | ZERO, 0, PAGE) == Err(EOPNOTSUPP));
    check!(range(file, 0, isize::MAX as usize, 1) == Err(EFBIG));
    let readonly = open("/bin/sh", RDONLY)?;
    check!(range(readonly, 0, 0, PAGE) == Err(EBADF));
    close(readonly)?;
    let path = open("/tmp", O_PATH)?;
    check!(seek(path, 0, HOLE) == Err(EBADF));
    close(path)?;
    seek(file, 77, 0)?;
    range(file, 0, 11 * PAGE, 2 * PAGE)?;
    let first = stat(file)?;
    check!(first.size == (13 * PAGE) as i64 && first.blocks == 3 * SECTORS);
    check!(seek(file, 0, 1)? == 77);
    check!(seek(file, 0, DATA)? == 11 * PAGE);
    check!(seek(file, 11 * PAGE + 1, DATA)? == 11 * PAGE + 1);
    check!(seek(file, 12 * PAGE, HOLE)? == 13 * PAGE);
    check!(seek(file, 13 * PAGE, DATA) == Err(ENXIO));
    check!(seek(file, 13 * PAGE, HOLE) == Err(ENXIO));
    check!(seek(file, 0, 1)? == 13 * PAGE);
    range(file, PUNCH, 11 * PAGE, 2 * PAGE)?;
    check!(stat(file)?.blocks == 0 && seek(file, 9, HOLE)? == 9);
    mapped(file)?;

    let boundary = (12 + PAGE / 4) * PAGE;
    range(file, ZERO, boundary - PAGE, 2 * PAGE)?;
    let before = stat(file)?;
    check!(before.blocks == 5 * SECTORS);
    check!(seek(file, 0, DATA)? == boundary - PAGE);
    write(file, b"safe")?;
    // The disk cannot supply every block to a single inode: filesystem
    // metadata also occupies space. Even ZERO_RANGE must fail atomically.
    check!(range(file, ZERO, 0, shared::fs::MAX_FILE) == Err(ENOSPC));
    let after = stat(file)?;
    check!(after.blocks == before.blocks && after.size == before.size);
    check!(seek(file, 0, DATA)? == boundary - PAGE);
    let mut buf = [0; 4];
    check!(read(file, &mut buf)? == 4 && &buf == b"safe");
    range(file, PUNCH, boundary - PAGE, 2 * PAGE)?;
    check!(stat(file)?.blocks == 0 && seek(file, 0, DATA) == Err(ENXIO));
    close(file)
}
