//! Verify each xattr calling convention and leave one value for a second boot.
use core::ffi::CStr;
use user::*;

const PATH: &str = "/tmp/xattr-persist";
const FILE_NAME: &CStr = c"/tmp/xattr-persist";
const KEY: &CStr = c"user.rustlinux";
const VALUE: &[u8] = b"ext2-persist";
const CREATE: usize = 1;
const REPLACE: usize = 2;
macro_rules! check {
    ($ok:expr) => {
        if !$ok {
            error!("xattrcheck failed at line {}\n", line!());
            return Err(EIO);
        }
    };
}
mod acl;
fn p(name: &CStr) -> usize {
    name.as_ptr() as usize
}
fn set(op: usize, object: usize, key: &CStr, value: &[u8], flags: usize) -> isize {
    syscall5(
        op,
        object,
        p(key),
        value.as_ptr() as usize,
        value.len(),
        flags,
    )
}
fn get(op: usize, object: usize, key: &CStr, out: &mut [u8]) -> isize {
    syscall5(op, object, p(key), out.as_mut_ptr() as usize, out.len(), 0)
}
fn has(list: &[u8], key: &CStr) -> bool {
    list.split(|&b| b == 0).any(|name| name == key.to_bytes())
}

fn by_path(file: usize) -> Result<()> {
    let path = p(FILE_NAME);
    let empty = c"user.empty";
    let binary = c"user.binary";
    let mut buf = [0; 128];
    check!(set(SETXATTR, path, KEY, VALUE, CREATE) == 0);
    check!(set(SETXATTR, path, KEY, b"again", CREATE) == EEXIST);
    check!(set(SETXATTR, path, binary, b"none", REPLACE) == ENODATA);
    check!(set(SETXATTR, path, KEY, VALUE, 4) == EINVAL);
    check!(set(SETXATTR, path, c"other.test", b"x", 0) == EOPNOTSUPP);
    check!(set(SETXATTR, path, c"user.", b"x", 0) == EINVAL);
    check!(syscall5(SETXATTR, path, p(KEY), 0, 1, 0) == EFAULT);
    check!(syscall5(SETXATTR, path, p(KEY), 0, 65537, 0) == E2BIG);
    check!(syscall5(GETXATTR, path, p(KEY), 0, 0, 0) == VALUE.len() as isize);
    check!(get(GETXATTR, path, KEY, &mut buf[..1]) == ERANGE);
    check!(syscall5(GETXATTR, path, p(KEY), 0, VALUE.len(), 0) == EFAULT);
    check!(syscall5(LSETXATTR, path, p(empty), 0, 0, CREATE) == 0);
    check!(get(LGETXATTR, path, empty, &mut buf) == 0);
    let bytes = b"\0\xffx\0z";
    check!(set(FSETXATTR, file, binary, bytes, CREATE) == 0);
    let n = cvt(get(FGETXATTR, file, binary, &mut buf))?;
    check!(&buf[..n] == bytes);
    let expected = [KEY, empty, binary];
    for (op, arg) in [(LISTXATTR, path), (LLISTXATTR, path), (FLISTXATTR, file)] {
        let len = cvt(syscall(op, arg, 0, 0))?;
        check!(
            len == expected
                .iter()
                .map(|s| s.to_bytes_with_nul().len())
                .sum::<usize>()
        );
        check!(syscall(op, arg, buf.as_mut_ptr() as usize, len - 1) == ERANGE);
        let n = cvt(syscall(op, arg, buf.as_mut_ptr() as usize, buf.len()))?;
        check!(len == n && buf[n - 1] == 0 && expected.iter().all(|&key| has(&buf[..n], key)));
    }
    check!(syscall(LREMOVEXATTR, path, p(empty), 0) == 0);
    check!(syscall(FREMOVEXATTR, file, p(binary), 0) == 0);
    check!(syscall(REMOVEXATTR, path, p(empty), 0) == ENODATA);
    check!(set(SETXATTR, path, empty, b"replace", 0) == 0);
    check!(syscall(REMOVEXATTR, path, p(empty), 0) == 0);
    let handle = open(PATH, O_PATH)?;
    check!(get(FGETXATTR, handle, KEY, &mut buf) == EBADF);
    close(handle)
}

fn relative(file: usize) -> Result<()> {
    let dir = open("/tmp", O_PATH | DIRECTORY)?;
    let path = p(c"xattr-persist");
    let name = p(c"user.relative");
    let mut buf = [0u8; 128];
    let mut args = [buf.as_mut_ptr() as usize, buf.len(), 0];
    let ptr = args.as_mut_ptr() as usize;
    check!(syscall6(SETXATTRAT, [dir, path, 0, name, ptr, 15]) == EINVAL);
    args[2] = 1;
    check!(syscall6(SETXATTRAT, [dir, path, 0, name, args.as_ptr() as usize, 24]) == E2BIG);
    let input = b"dirfd";
    args = [input.as_ptr() as usize, input.len() | (CREATE << 32), 0];
    check!(syscall6(SETXATTRAT, [dir, path, 0, name, args.as_ptr() as usize, 16]) == 0);
    args = [buf.as_mut_ptr() as usize, buf.len(), 0];
    let ptr = args.as_ptr() as usize;
    let len = cvt(syscall6(GETXATTRAT, [dir, path, 0, name, ptr, 24]))?;
    check!(&buf[..len] == input);
    check!(syscall6(GETXATTRAT, [dir, path, 1, name, ptr, 16]) == EINVAL);
    let len = cvt(syscall6(
        GETXATTRAT,
        [file, 0, AT_EMPTY_PATH, p(KEY), ptr, 16],
    ))?;
    check!(&buf[..len] == VALUE);
    let len = cvt(syscall5(
        LISTXATTRAT,
        dir,
        path,
        0,
        buf.as_mut_ptr() as usize,
        buf.len(),
    ))?;
    check!(has(&buf[..len], KEY) && has(&buf[..len], c"user.relative"));
    check!(syscall5(REMOVEXATTRAT, file, p(c""), AT_EMPTY_PATH, name, 0) == 0);
    check!(syscall6(GETXATTRAT, [dir, path, 0, name, ptr, 16]) == ENODATA);
    close(dir)
}

fn permissions() -> Result<()> {
    let link = c"/tmp/xattr-link";
    cvt(syscall(SYMLINK, p(FILE_NAME), p(link), 0))?;
    let mut buf = [0; 64];
    check!(set(LSETXATTR, p(link), KEY, b"x", 0) == EPERM);
    check!(get(LGETXATTR, p(link), KEY, &mut buf) == ENODATA);
    check!(syscall(LLISTXATTR, p(link), 0, 0) == 0);
    let n = cvt(get(GETXATTR, p(link), KEY, &mut buf))?;
    check!(&buf[..n] == VALUE);
    cvt(syscall(UNLINK, p(link), 0, 0))?;
    path_call(CHMOD, PATH, 0o600)?;
    let child = fork()?;
    if child == 0 {
        let ok = syscall(SETUID, 44, 0, 0) == 0
            && get(GETXATTR, p(FILE_NAME), KEY, &mut buf) == EACCES
            && set(SETXATTR, p(FILE_NAME), KEY, b"bad", REPLACE) == EACCES;
        exit(usize::from(!ok));
    }
    check!(wait(child, 0)?.1 == 0);
    Ok(())
}

pub fn run() -> Result<()> {
    let file = open(PATH, CREAT | EXCL | RDWR)?;
    by_path(file)?;
    relative(file)?;
    permissions()?;
    acl::run()?;
    crate::capcheck::persist(false)?;
    cvt(syscall(FSYNC, file, 0, 0))?;
    close(file)
}

pub fn verify() -> Result<()> {
    acl::verify()?;
    crate::capcheck::persist(true)?;
    let mut buf = [0; 128];
    let n = cvt(get(GETXATTR, p(FILE_NAME), KEY, &mut buf))?;
    check!(&buf[..n] == VALUE);
    let n = cvt(syscall(
        LISTXATTR,
        p(FILE_NAME),
        buf.as_mut_ptr() as usize,
        buf.len(),
    ))?;
    check!(&buf[..n] == KEY.to_bytes_with_nul());
    path_call(UNLINK, PATH, 0)?;
    print!("ok  ext2 user xattr persisted\n");
    Ok(())
}
