//! Exercise native execveat through a real ELF image and a shebang.
use core::ffi::CStr;
use user::*;

macro_rules! check {
    ($ok:expr) => {
        if !$ok {
            error!("execatcheck failed at line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn p(value: &CStr) -> usize {
    value.as_ptr() as usize
}
fn execute(fd: usize, path: &CStr, flags: usize, script: bool) -> isize {
    let argv = if script {
        [p(c"script"), 0, 0]
    } else {
        [p(c"readlink"), p(c"/proc/self/exe"), 0]
    };
    let env = [0usize];
    syscall5(
        EXECVEAT,
        fd,
        p(path),
        argv.as_ptr() as usize,
        env.as_ptr() as usize,
        flags,
    )
}
pub(crate) fn output(
    fd: usize,
    path: &CStr,
    flags: usize,
    script: bool,
    data: &mut [u8],
) -> Result<usize> {
    capture(data, || execute(fd, path, flags, script))
}

pub(crate) fn capture(data: &mut [u8], launch: impl FnOnce() -> isize) -> Result<usize> {
    let mut pair = [0i32; 2];
    cvt(syscall(PIPE2, pair.as_mut_ptr() as usize, CLOEXEC, 0))?;
    let [r, w] = pair.map(|n| n as usize);
    let child = fork()?;
    if child == 0 {
        if syscall(DUP2, w, 1, 0) != 1 {
            exit(120);
        }
        let result = launch();
        error!("execveat returned {}\n", result);
        exit(121);
    }
    close(w)?;
    let mut size = 0;
    while size < data.len() {
        let n = read(r, &mut data[size..])?;
        if n == 0 {
            break;
        }
        size += n;
    }
    close(r)?;
    check!(wait(child, 0)?.1 == 0);
    Ok(size)
}
fn script_path(fd: usize, path: &CStr, flags: usize, suffix: &str) -> Result<()> {
    let mut data = [0; MAX_PATH];
    let n = output(fd, path, flags, true, &mut data)?;
    let value = core::str::from_utf8(&data[..n]).map_err(|_| EIO)?;
    check!(
        value
            .strip_prefix("/dev/fd/")
            .and_then(|s| s.strip_suffix(suffix))
            .and_then(|s| s.parse::<usize>().ok())
            == Some(fd)
    );
    Ok(())
}

const TEMP_IMAGE: &str = "/tmp/.exec-mapping";

// No parent descriptor pins this image. The last references are held by
// the executable itself and by either its mapping or a CLOEXEC descriptor.
pub fn mapped(action: &str) -> Result<()> {
    let fd = open(TEMP_IMAGE, RDONLY | CLOEXEC)?;
    path_call(UNLINK, TEMP_IMAGE, 0)?;
    if action != "cloexec" {
        cvt(syscall6(MMAP, [0, PAGE, 1, 2, fd, 0]))?;
        close(fd)?;
    }
    if action != "exit" {
        exec("/bin/cat", &["cat", "/dev/null"])?;
        return Err(EIO);
    }
    Ok(())
}
pub(crate) fn copy_image(path: &str, dest: usize) -> Result<()> {
    let input = open(path, RDONLY)?;
    let mut buf = [0; 8192];
    loop {
        let n = read(input, &mut buf)?;
        if n == 0 {
            break;
        }
        write(dest, &buf[..n])?;
    }
    close(input)
}
fn released_images() -> Result<()> {
    for action in ["exit", "exec", "cloexec"] {
        let output = open(TEMP_IMAGE, WRONLY | CREAT | EXCL)?;
        copy_image("/bin/kerneltest", output)?;
        cvt(syscall(FCHMOD, output, 0o755, 0))?;
        close(output)?;
        let pid = fork()?;
        if pid == 0 {
            let _ = exec(TEMP_IMAGE, &["kerneltest", "mapped-exe", action]);
            exit(120)
        }
        check!(wait(pid, 0)? == (pid, 0));
        check!(open(TEMP_IMAGE, RDONLY) == Err(ENOENT));
    }
    Ok(())
}
pub fn run() -> Result<()> {
    released_images()?;
    let bin = open("/bin", O_PATH | DIRECTORY | CLOEXEC)?;
    let file = open("/bin/echo", O_PATH | CLOEXEC)?;
    let mut data = [0; MAX_PATH];
    for (fd, name, flags) in [
        (bin, c"echo", 0),
        (usize::MAX, c"/bin/echo", 0),
        (file, c"", AT_EMPTY_PATH),
    ] {
        let n = output(fd, name, flags, false, &mut data)?;
        check!(&data[..n] == b"/bin/echo\n");
    }
    check!(execute(file, c"", 0, false) == ENOENT);
    check!(execute(file, c"echo", 0, false) == ENOTDIR);
    check!(execute(bin, c"", AT_EMPTY_PATH, false) == EACCES);
    check!(execute(usize::MAX, c"echo", 0, false) == EBADF);
    check!(execute(bin, c"echo", 1, false) == EINVAL);
    check!(execute(AT_FDCWD, c"/proc/self/exe", AT_SYMLINK_NOFOLLOW, false) == ELOOP);
    check!(execute(AT_FDCWD, c"/etc/motd", 0, false) == EACCES);
    close(file)?;
    close(bin)?;
    let script = "/tmp/execat-probe";
    let fd = open(script, CREAT | EXCL | WRONLY)?;
    write(fd, b"#!/bin/echo\n")?;
    close(fd)?;
    path_call(CHMOD, script, 0o700)?;
    let dir = open("/tmp", O_PATH | DIRECTORY)?;
    let file = open(script, O_PATH)?;
    script_path(dir, c"execat-probe", 0, "/execat-probe\n")?;
    script_path(file, c"", AT_EMPTY_PATH, "\n")?;
    // /bin/cat must actually be able to reopen the descriptor argument
    // through /dev/fd, both for a file and a directory plus relative name.
    let body = b"#!/bin/cat\nexecveat script\n";
    let writer = open(script, WRONLY | TRUNC)?;
    write(writer, body)?;
    close(writer)?;
    for (base, name, flags) in [(dir, c"execat-probe", 0), (file, c"", AT_EMPTY_PATH)] {
        let n = output(base, name, flags, true, &mut data)?;
        check!(&data[..n] == body);
    }
    // The interpreter cannot reopen a descriptor lost during exec.
    cvt(syscall(FCNTL, file, 2, 1))?;
    check!(execute(file, c"", AT_EMPTY_PATH, true) == ENOENT);
    cvt(syscall(FCNTL, dir, 2, 1))?;
    check!(execute(dir, c"execat-probe", 0, true) == ENOENT);
    close(file)?;
    close(dir)?;
    path_call(UNLINK, script, 0)?;
    Ok(())
}
