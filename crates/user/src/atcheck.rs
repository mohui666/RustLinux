//! Guest-side checks for dirfd resolution, file metadata and linux_dirent64.
use core::ffi::CStr;
use user::*;

macro_rules! check {
    ($ok:expr) => {
        if !$ok {
            error!("atcheck failed at line {}\n", line!());
            return Err(EIO);
        }
    };
}
pub(crate) fn p(name: &CStr) -> usize {
    name.as_ptr() as usize
}
pub(crate) fn at(n: usize, fd: usize, name: &CStr, c: usize, d: usize, e: usize) -> Result<usize> {
    cvt(syscall5(n, fd, p(name), c, d, e))
}
pub(crate) fn open_at(fd: usize, name: &CStr, flags: usize) -> Result<usize> {
    at(OPENAT, fd, name, flags, 0o600, 0)
}
fn how(fd: usize, name: &CStr, flags: usize, policy: usize) -> Result<usize> {
    let args = [flags, 0, policy];
    at(
        OPENAT2,
        fd,
        name,
        args.as_ptr() as usize,
        core::mem::size_of_val(&args),
        0,
    )
}
pub(crate) fn metadata(fd: usize, name: &CStr, flags: usize) -> Result<Stat> {
    let mut stat = Stat::default();
    at(NEWFSTATAT, fd, name, (&raw mut stat) as usize, flags, 0)?;
    Ok(stat)
}

fn listing(dir: usize) -> Result<()> {
    let mut buf = [0u8; 1024];
    let addr = buf.as_mut_ptr() as usize;
    check!(syscall(GETDENTS64, dir, addr, 23) == EINVAL);
    check!(syscall(GETDENTS64, dir, 0, 24) == EFAULT);
    let copy = cvt(syscall(DUP, dir, 0, 0))?;
    check!(syscall(GETDENTS64, copy, addr, 24) == 24 && &buf[19..21] == b".\0" && buf[18] == 4);
    close(copy)?;
    let len = cvt(syscall(GETDENTS64, dir, addr, buf.len()))?;
    check!(len > 24 && &buf[19..22] == b"..\0");
    let mut pos = 0;
    let mut found = 0;
    while pos < len {
        let record = &buf[pos..len];
        check!(record.len() >= 24);
        let size = u16::from_le_bytes([record[16], record[17]]) as usize;
        check!(size >= 24 && size.is_multiple_of(8) && size <= record.len());
        let name = CStr::from_bytes_until_nul(&record[19..size]).map_err(|_| EIO)?;
        let ino = u64::from_le_bytes(record[..8].try_into().map_err(|_| EIO)?);
        let stat = metadata(dir, name, AT_SYMLINK_NOFOLLOW)?;
        check!(ino == stat.ino && record[18] == (stat.mode >> 12) as u8);
        match name.to_bytes() {
            b"payload" => found |= 1,
            b"soft" => found |= 2,
            _ => {}
        }
        pos += size;
    }
    check!(found == 3 && syscall(GETDENTS64, dir, addr, buf.len()) == 0);
    let proc = open("/proc/self", RDONLY | DIRECTORY)?;
    check!(read(proc, &mut buf) == Err(EISDIR));
    check!(syscall(GETDENTS, proc, addr, 23) == EINVAL);
    check!(syscall(GETDENTS, proc, addr, 24) == 24 && &buf[18..20] == b".\0" && buf[23] == 4);
    let ino = u64::from_le_bytes(buf[..8].try_into().map_err(|_| EIO)?);
    check!(ino == metadata(proc, c"", AT_EMPTY_PATH)?.ino);
    check!(syscall(GETDENTS64, proc, addr, buf.len()) > 48 && &buf[19..22] == b"..\0");
    close(proc)
}

pub(crate) fn target<'a>(dir: usize, path: &CStr, buf: &'a mut [u8]) -> Result<&'a [u8]> {
    let n = at(
        READLINKAT,
        dir,
        path,
        buf.as_mut_ptr() as usize,
        buf.len(),
        0,
    )?;
    Ok(&buf[..n])
}
pub(crate) fn descriptor(mut fd: usize, name: &mut [u8]) -> Result<&CStr> {
    let (end, digits) = name.split_last_mut().ok_or(EIO)?;
    *end = 0;
    let mut start = digits.len();
    loop {
        start = start.checked_sub(1).ok_or(EIO)?;
        digits[start] = b'0' + (fd % 10) as u8;
        fd /= 10;
        if fd == 0 {
            break;
        }
    }
    CStr::from_bytes_with_nul(&name[start..]).map_err(|_| EIO)
}
fn anonymous_files(fds: usize) -> Result<()> {
    let mut pair = [0i32; 2];
    let mut a = [0; 64];
    let mut b = [0; 64];
    let mut name = [0; 3];
    cvt(syscall(PIPE2, pair.as_mut_ptr() as usize, CLOEXEC, 0))?;
    let [r, w] = pair.map(|fd| fd as usize);
    let first = target(fds, descriptor(r, &mut name)?, &mut a)?;
    let second = target(fds, descriptor(w, &mut name)?, &mut b)?;
    check!(first.starts_with(b"pipe:[") && first == second);
    close(r)?;
    close(w)?;
    let event = cvt(syscall(EVENTFD, 0, 0, 0))?;
    check!(target(fds, descriptor(event, &mut name)?, &mut a)? == b"anon_inode:[eventfd]");
    close(event)?;
    cvt(syscall5(
        SOCKETPAIR,
        net::AF_UNIX,
        net::STREAM,
        0,
        pair.as_mut_ptr() as usize,
        0,
    ))?;
    let [r, w] = pair.map(|fd| fd as usize);
    let first = target(fds, descriptor(r, &mut name)?, &mut a)?;
    let second = target(fds, descriptor(w, &mut name)?, &mut b)?;
    check!(first.starts_with(b"socket:[") && first != second);
    close(r)?;
    close(w)
}
fn snapshot<'a>(dir: usize, path: &CStr, dst: &'a mut [u8]) -> Result<&'a str> {
    let fd = open_at(dir, path, RDONLY)?;
    let len = read(fd, dst)?;
    close(fd)?;
    core::str::from_utf8(&dst[..len]).map_err(|_| EIO)
}
fn task_records(process: usize) -> Result<()> {
    let mut out = [0; 2048];
    let mut self_path = [0; 64];
    let path = target(AT_FDCWD, c"/proc/thread-self", &mut self_path)?;
    let (group, tid) = core::str::from_utf8(path)
        .map_err(|_| EIO)?
        .split_once("/task/")
        .ok_or(EIO)?;
    check!(group.parse::<usize>() == Ok(cvt(syscall(GETPID, 0, 0, 0))?));
    check!(tid.parse::<usize>() == Ok(cvt(syscall(GETTID, 0, 0, 0))?));
    let mut buf = [0u8; 24];
    buf[..tid.len()].copy_from_slice(tid.as_bytes());
    let id = CStr::from_bytes_until_nul(&buf).map_err(|_| EIO)?;
    let tasks = open_at(process, c"task", DIRECTORY)?;
    check!(syscall(GETDENTS64, tasks, out.as_mut_ptr() as usize, out.len()) > 48);
    check!(open_at(tasks, c"0", DIRECTORY) == Err(ENOENT));
    check!(open_at(tasks, c"1", DIRECTORY) == Err(ENOENT));
    let thread = open_at(tasks, id, DIRECTORY)?;
    check!(metadata(thread, c"..", 0)?.ino == metadata(tasks, c"", AT_EMPTY_PATH)?.ino);
    check!(
        metadata(thread, c"", AT_EMPTY_PATH)?.ino
            == metadata(AT_FDCWD, c"/proc/thread-self", 0)?.ino
    );
    check!(open_at(thread, c"task", DIRECTORY) == Err(ENOENT));
    for dir in [process, thread] {
        let name = snapshot(dir, c"comm", &mut out)?;
        check!(name == "kerneltest\n");
        let status = snapshot(dir, c"status", &mut out)?;
        check!(status.contains("Name:\tkerneltest\n") && status.contains("Threads:\t1\n"));
        for (key, expected) in [("Tgid:\t", group), ("Pid:\t", tid)] {
            check!(status.lines().find_map(|s| s.strip_prefix(key)) == Some(expected));
        }
        for key in [
            "SigPnd:\t",
            "ShdPnd:\t",
            "SigBlk:\t",
            "SigIgn:\t",
            "SigCgt:\t",
            "CapInh:\t",
            "CapPrm:\t",
            "CapEff:\t",
            "CapBnd:\t",
            "CapAmb:\t",
        ] {
            check!(
                status
                    .lines()
                    .find_map(|s| s.strip_prefix(key))
                    .is_some_and(|v| v.len() == 16 && u64::from_str_radix(v, 16).is_ok())
            );
        }
        let stat = snapshot(dir, c"stat", &mut out)?;
        let fields = stat.split_whitespace();
        check!(fields.clone().count() == 52 && fields.clone().next() == Some(tid));
        check!(
            fields.clone().nth(1) == Some("(kerneltest)") && fields.clone().nth(19) == Some("1")
        );
        check!(
            fields
                .clone()
                .nth(22)
                .and_then(|s| s.parse::<usize>().ok())
                .is_some_and(|size| size >= PAGE)
        );
        check!(
            snapshot(dir, c"statm", &mut out)?
                .split_whitespace()
                .count()
                == 7
        );
    }
    close(thread)?;
    close(tasks)
}
fn startup_data(process: usize) -> Result<()> {
    let mut data = [0u8; 2048];
    let limits = snapshot(process, c"limits", &mut data)?;
    check!(
        limits.lines().count() == 17
            && limits.contains("Soft Limit")
            && limits.contains("Hard Limit")
    );
    let bounds = limits
        .lines()
        .find_map(|s| s.strip_prefix("Max open files"))
        .ok_or(EIO)?;
    check!(
        bounds
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<usize>().ok())
            == Some(FD_COUNT)
    );
    let fd = open_at(process, c"auxv", RDONLY)?;
    let first = read(fd, &mut data[..5])?;
    let len = first + read(fd, &mut data[first..])?;
    check!(first == 5 && len >= 16 && len.is_multiple_of(16) && data[len - 16..len] == [0; 16]);
    check!(read(fd, &mut data[..1])? == 0);
    close(fd)?;
    let mut found = 0;
    for pair in data[..len].as_chunks::<16>().0 {
        let words = pair.as_chunks::<8>().0;
        let key = usize::from_le_bytes(words[0]);
        let value = usize::from_le_bytes(words[1]);
        match key {
            6 if value == PAGE => found |= 1,
            9 if (USER_BASE..USER_END).contains(&value) => found |= 2,
            17 if value == HZ => found |= 4,
            26 if value & 2 == 2 => found |= 64,
            51 if value >= 440 + core::arch::x86_64::__cpuid_count(0xd, 0).ebx as usize + 4
                && value.is_multiple_of(16) =>
            {
                found |= 32
            }
            31 if (USER_BASE..USER_END).contains(&value) => found |= 8,
            33 if value.is_multiple_of(PAGE) && (USER_BASE + PAGE..USER_END).contains(&value) => {
                // SAFETY: AT_SYSINFO_EHDR is the immutable ELF header
                // installed by the loader in this process at exec.
                let hdr = unsafe { core::slice::from_raw_parts(value as *const u8, 20) };
                check!(&hdr[..6] == b"\x7fELF\x02\x01" && hdr[16..] == [3, 0, 62, 0]);
                check!(syscall(MPROTECT, value - PAGE, 2 * PAGE, 3) == EPERM);
                found |= 16;
            }
            _ => {}
        }
    }
    check!(found == 127);
    check!(syscall(PERSONALITY, usize::MAX, 0, 0) == 0);
    check!(syscall(PERSONALITY, 8, 0, 0) == EINVAL);
    // Execute this inode again with a replacement argv and environment.
    let pid = fork()?;
    if pid == 0 {
        check!(syscall(PERSONALITY, 0x40000, 0, 0) == 0);
        let high = FD_COUNT - 1;
        check!(syscall(DUP3, process, high, CLOEXEC) == high as isize);
        check!(syscall(FCNTL, high, 1, 0) == 1);
        check!(syscall(FCNTL, high, 2, 0) == 0);
        check!(syscall(CLOSE_RANGE, high, high, 4) == 0);
        check!(syscall(DUP3, process, high - 1, 0) == (high - 1) as isize);
        let args = [p(c"kerneltest"), p(c"proc-startup"), 0];
        let env = [p(c"PROBE=procfs"), p(c"VALUE=second"), 0];
        syscall(
            EXECVE,
            p(c"/proc/self/exe"),
            args.as_ptr() as usize,
            env.as_ptr() as usize,
        );
        exit(121);
    }
    check!(wait(pid, 0)?.1 == 0);
    Ok(())
}
pub fn proc_startup() -> Result<()> {
    check!(syscall(PERSONALITY, usize::MAX, 0, 0) == 0x40000);
    check!(snapshot(AT_FDCWD, c"/proc/self/personality", &mut [0; 16])? == "00040000\n");
    check!(syscall(PERSONALITY, 0, 0, 0) == 0x40000);
    let kept = FD_COUNT - 2;
    check!(syscall(FCNTL, kept + 1, 1, 0) == EBADF);
    check!(syscall(FCNTL, kept, 1, 0) == 0 && net::readable(kept, 0)?);
    let infos = open("/proc/self/fdinfo", DIRECTORY)?;
    let mut buf = [0; 128];
    check!(snapshot(infos, descriptor(kept, &mut [0; 4])?, &mut buf)?.contains("mnt_id:"));
    close(infos)?;
    close(kept)?;
    for (name, expected) in [
        (
            "/proc/self/cmdline",
            b"kerneltest\0proc-startup\0".as_slice(),
        ),
        (
            "/proc/self/environ",
            b"PROBE=procfs\0VALUE=second\0".as_slice(),
        ),
    ] {
        let fd = open(name, RDONLY)?;
        let mut data = [0; 64];
        let n = read(fd, &mut data)?;
        check!(&data[..n] == expected && read(fd, &mut data)? == 0);
        close(fd)?;
    }
    Ok(())
}
fn proc_files(dir: usize, file: usize, ino: u64) -> Result<()> {
    let mut path = [0; MAX_PATH];
    let addr = path.as_mut_ptr() as usize;
    let n = cvt(syscall(READLINK, p(c"/proc/self/exe"), addr, path.len()))?;
    let exe = &path[..n];
    check!(exe.starts_with(b"/bin/"));
    let mut out = [0; 4096];
    let mut cwd = [0; MAX_PATH];
    let pid = target(AT_FDCWD, c"/proc/self", &mut out)?;
    let pid = core::str::from_utf8(pid)
        .map_err(|_| EIO)?
        .parse::<usize>()
        .map_err(|_| EIO)?;
    check!(pid == cvt(syscall(GETPID, 0, 0, 0))?);
    check!(how(AT_FDCWD, c"/proc/self", DIRECTORY, 4) == Err(ELOOP));
    let process = how(AT_FDCWD, c"/proc/self", DIRECTORY, 2)?;
    task_records(process)?;
    startup_data(process)?;
    check!(target(process, c"root", &mut out)? == b"/");
    check!(target(process, c"cwd", &mut out)? == getcwd(&mut cwd)?.as_bytes());
    let link = open_at(process, c"exe", O_PATH | NOFOLLOW)?;
    check!(target(link, c"", &mut out)? == exe);
    check!(how(process, c"exe", RDONLY, 2) == Err(ELOOP));
    check!(metadata(process, c"exe", AT_SYMLINK_NOFOLLOW)?.mode & 0xf000 == 0xa000);
    close(link)?;
    let elf = open_at(process, c"exe", RDONLY)?;
    check!(read(elf, &mut out[..4])? == 4 && &out[..4] == b"\x7fELF");
    close(elf)?;
    let cmd = open_at(process, c"cmdline", RDONLY)?;
    let len = read(cmd, &mut out)?;
    check!(out[..len].windows(11).any(|s| s == b"kerneltest\0"));
    close(cmd)?;
    let shared = cvt(syscall6(MMAP, [0, PAGE, 1, 1, file, 0]))?;
    let guard = cvt(syscall6(MMAP, [0, PAGE, 0, 0x22, usize::MAX, 0]))?;
    let maps = open_at(process, c"maps", RDONLY)?;
    let first = read(maps, &mut out[..13])?;
    let total = first + read(maps, &mut out[first..])?;
    let text = core::str::from_utf8(&out[..total]).map_err(|_| EIO)?;
    check!(first == 13 && text.contains("[stack]") && text.contains("r-xp"));
    for (name, perm) in [("[vvar]", "r--p"), ("[vdso]", "r-xp")] {
        check!(text.lines().any(|s| s.ends_with(name) && s.contains(perm)));
    }
    check!(text.as_bytes().windows(exe.len()).any(|s| s == exe));
    check!(text.contains("---p"));
    let mapped = text
        .lines()
        .find(|s| s.ends_with("/tmp/at-moved/payload"))
        .ok_or(EIO)?;
    check!(mapped.contains("r--s 00000000 "));
    let start = mapped.split('-').next().ok_or(EIO)?;
    check!(usize::from_str_radix(start, 16) == Ok(shared));
    check!(
        mapped
            .split_whitespace()
            .nth(4)
            .and_then(|s| s.parse::<u64>().ok())
            == Some(ino)
    );
    close(maps)?;
    cvt(syscall(MUNMAP, guard, PAGE, 0))?;
    cvt(syscall(MUNMAP, shared, PAGE, 0))?;
    let fds = open_at(process, c"fd", DIRECTORY)?;
    let infos = open_at(process, c"fdinfo", DIRECTORY)?;
    anonymous_files(fds)?;
    let mut name = [0; 3];
    let id = descriptor(file, &mut name)?;
    check!(target(fds, id, &mut out)? == b"/tmp/at-moved/payload");
    check!(metadata(fds, id, 0)?.ino == ino);
    check!(how(fds, id, RDONLY, 2) == Err(ELOOP));
    let copy = open_at(fds, id, RDONLY)?;
    check!(read(copy, &mut out)? == 6 && &out[..6] == b"native");
    close(copy)?;
    let info = open_at(infos, id, RDONLY)?;
    let n = read(info, &mut out)?;
    check!(out[..n].starts_with(b"pos:\t6\nflags:\t02\nmnt_id:\t1\nino:\t"));
    close(info)?;
    check!(syscall(GETDENTS64, fds, out.as_mut_ptr() as usize, out.len()) > 48);
    at(RENAMEAT, dir, c"payload", dir, p(c"renamed"), 0)?;
    check!(target(fds, id, &mut out)? == b"/tmp/at-moved/renamed");
    at(RENAMEAT, dir, c"renamed", dir, p(c"payload"), 0)?;
    let hard = open_at(dir, c"moved", RDONLY)?;
    let mut name = [0; 3];
    let alias = descriptor(hard, &mut name)?;
    at(UNLINKAT, dir, c"moved", 0, 0, 0)?;
    check!(target(fds, alias, &mut out)? == b"/tmp/at-moved/moved (deleted)");
    check!(target(fds, id, &mut out)? == b"/tmp/at-moved/payload");
    close(hard)?;
    check!(target(fds, alias, &mut out) == Err(ENOENT));
    close(infos)?;
    close(fds)?;
    close(process)
}

fn rooted(tmp: usize, dir: usize) -> Result<()> {
    at(MKDIRAT, dir, c"private/", 0o700, 0, 0)?;
    at(MKNODAT, dir, c"private/public", 0o644, 0, 0)?;
    path_call(MKDIR, "/tmp/at-moved/write/", 0o700)?;
    at(FCHMODAT, dir, c"write", 0o1777, 0, 0)?;
    check!(path_call(ACCESS, "/tmp/at-moved/payload", 8) == Err(EINVAL));
    check!(at(MKDIRAT, dir, c".", 0o755, 0, 0) == Err(EEXIST));
    check!(at(MKNODAT, dir, c"bad", 0o40755, 0, 0) == Err(EPERM));
    let proc = open("/proc/self", DIRECTORY)?;
    let pid = fork()?;
    if pid == 0 {
        let good = path_call(CHROOT, "/tmp/at-moved", 0).is_ok()
            && open_at(tmp, c"at-moved/payload", RDONLY) == Err(EACCES)
            && syscall(FCHDIR, tmp, 0, 0) == EACCES
            && open_at(proc, c"root", DIRECTORY) == Err(EACCES)
            && open_at(dir, c"../payload", RDONLY).is_ok()
            && open_at(dir, c"absolute", RDONLY).is_ok()
            && syscall(SETREUID, 45, 0, 0) == 0
            && at(FACCESSAT, dir, c"payload", 4, 0, 0) == Err(EACCES)
            && at(FACCESSAT2, dir, c"payload", 4, AT_EACCESS, 0) == Ok(0)
            && path_call(ACCESS, "/private/public", 4) == Err(EACCES)
            && at(FACCESSAT, dir, c"private/public", 4, 0, 0) == Err(EACCES)
            && at(FACCESSAT2, dir, c"private/public", 4, AT_EACCESS, 0) == Ok(0)
            && syscall(SETUID, 45, 0, 0) == 0
            && at(FACCESSAT2, dir, c"private/public", 4, AT_EACCESS, 0) == Err(EACCES)
            && path_call(MKNOD, "/write/file", 0o600) == Ok(0)
            && at(MKNODAT, dir, c"write/node", 0o100600, 0, 0) == Ok(0)
            && path_call(MKNOD, "/write/no-device", 0o20600) == Err(EPERM)
            && at(MKNODAT, dir, c"write/no-device", 0o20600, 0, 0) == Err(EPERM);
        exit(usize::from(!good));
    }
    check!(wait(pid, 0)?.1 == 0);
    close(proc)?;
    for path in [c"write/file", c"write/node"] {
        check!(metadata(dir, path, 0)?.uid == 45);
        at(UNLINKAT, dir, path, 0, 0, 0)?;
    }
    at(UNLINKAT, dir, c"private/public", 0, 0, 0)?;
    at(UNLINKAT, dir, c"private/", AT_REMOVEDIR, 0, 0)?;
    path_call(RMDIR, "/tmp/at-moved/write/", 0)?;
    Ok(())
}

pub fn run() -> Result<()> {
    let tmp = open_at(usize::MAX, c"/tmp", DIRECTORY | RDONLY)?;
    check!(open_at(usize::MAX, c"relative", RDONLY) == Err(EBADF));
    at(MKDIRAT, tmp, c"at-probe", 0o755, 0, 0)?;
    let dir = open_at(tmp, c"at-probe", DIRECTORY | CLOEXEC)?;
    check!(syscall(FCNTL, dir, 1, 0) == 1);
    at(RENAMEAT, tmp, c"at-probe", tmp, p(c"at-moved"), 0)?;
    let cwd = AT_FDCWD as u32 as usize;
    check!(metadata(cwd, c"/tmp/at-moved", 0)?.ino == metadata(dir, c"", AT_EMPTY_PATH)?.ino);
    at(MKNODAT, dir, c"stub", 0o100600, 0, 0)?;
    cvt(syscall(SYMLINKAT, p(c"payload"), dir, p(c"soft")))?;
    let file = open_at(dir, c"soft", CREAT | RDWR)?;
    write(file, b"native")?;
    let ino = metadata(file, c"", AT_EMPTY_PATH)?.ino;
    check!(metadata(dir, c"payload", 0)?.ino == ino);
    check!(open_at(file, c"payload", 0) == Err(ENOTDIR));
    check!(open_at(dir, c"payload", DIRECTORY) == Err(ENOTDIR));
    check!(open_at(dir, c"soft", NOFOLLOW) == Err(ELOOP));
    check!(open_at(dir, c"soft", CREAT | EXCL) == Err(EEXIST));
    let link = open_at(dir, c"soft", O_PATH | NOFOLLOW)?;
    check!(read(link, &mut [0]) == Err(EBADF));
    let mut name = [0u8; 10];
    check!(
        at(
            READLINKAT,
            link,
            c"",
            name.as_mut_ptr() as usize,
            name.len(),
            0
        )? == 7
            && &name[..7] == b"payload"
    );
    check!(metadata(link, c"", AT_EMPTY_PATH)?.mode & 0xf000 == 0xa000);
    cvt(syscall(LCHOWN, p(c"/tmp/at-moved/soft"), 44, 46))?;
    let owner = metadata(link, c"", AT_EMPTY_PATH)?;
    check!(owner.uid == 44 && owner.gid == 46 && metadata(dir, c"soft", 0)?.uid == 0);
    cvt(syscall(LCHOWN, p(c"/tmp/at-moved/soft"), 0, 0))?;
    close(link)?;
    at(FCHMODAT, dir, c"payload", 0o640, 0, 0)?;
    at(FCHOWNAT, dir, c"payload", 0, 0, 0)?;
    check!(metadata(dir, c"payload", 0)?.mode & 0o777 == 0o640);
    at(FCHMODAT2, file, c"", 0o600, AT_EMPTY_PATH, 0)?;
    at(FACCESSAT, dir, c"payload", 4, 0, 0)?;
    at(FACCESSAT2, file, c"", 4, AT_EACCESS | AT_EMPTY_PATH, 0)?;
    check!(at(FACCESSAT2, dir, c"payload", 8, 0, 0) == Err(EINVAL));
    let times = [1234i64, 100, 5678, 200];
    at(UTIMENSAT, dir, c"payload", times.as_ptr() as usize, 0, 0)?;
    let mut sx = [0u64; 32];
    at(STATX, dir, c"payload", 0, 0x7ff, sx.as_mut_ptr() as usize)?;
    check!(
        (sx[0] & 0x7ff) == 0x7ff && sx[4] == ino && sx[5] == 6 && sx[8] == 1234 && sx[14] == 5678
    );
    check!(at(STATX, dir, c"payload", 0, 1 << 31, 0) == Err(EINVAL));
    cvt(syscall(SYMLINKAT, p(c"/payload"), dir, p(c"absolute")))?;
    close(how(dir, c"absolute", RDONLY, 16)?)?;
    check!(how(dir, c"../at-moved/payload", RDONLY, 8) == Err(EXDEV));
    check!(how(dir, c"absolute", RDONLY, 8) == Err(EXDEV));
    check!(how(dir, c"soft", RDONLY, 4) == Err(ELOOP));
    check!(how(tmp, c"/proc", RDONLY, 1) == Err(EXDEV));
    check!(how(dir, c"payload", 1 << 45, 0) == Err(EINVAL));
    check!(how(dir, c"payload", RDONLY, 8 | 16) == Err(EINVAL));
    let extended = [0usize, 0, 0, 1];
    check!(at(OPENAT2, dir, c"payload", extended.as_ptr() as usize, 32, 0) == Err(E2BIG));
    at(LINKAT, dir, c"soft", dir, p(c"symbol"), 0)?;
    check!(metadata(dir, c"symbol", AT_SYMLINK_NOFOLLOW)?.mode & 0xf000 == 0xa000);
    at(LINKAT, dir, c"soft", dir, p(c"hard"), AT_SYMLINK_FOLLOW)?;
    check!(metadata(dir, c"hard", 0)?.ino == ino);
    check!(at(RENAMEAT2, dir, c"hard", dir, p(c"stub"), 1) == Err(EEXIST));
    at(RENAMEAT2, dir, c"hard", dir, p(c"moved"), 1)?;
    listing(dir)?;
    proc_files(dir, file, ino)?;
    rooted(tmp, dir)?;
    close(file)?;
    for name in [c"symbol", c"soft", c"absolute", c"payload", c"stub"] {
        at(UNLINKAT, dir, name, 0, 0, 0)?;
    }
    close(dir)?;
    at(UNLINKAT, tmp, c"at-moved", AT_REMOVEDIR, 0, 0)?;
    close(tmp)
}
