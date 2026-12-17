#![no_std]
#![no_main]

use shared::fs::ENTRY;
use user::*;

fn number(s: &str) -> Result<usize> {
    s.parse().map_err(|_| EINVAL)
}
fn input(path: Option<&&str>) -> Result<usize> {
    match path {
        Some(&name) if name != "-" => open(name, RDONLY),
        _ => Ok(0),
    }
}
fn stream(fd: usize, out: usize, mut lines: Option<usize>) -> Result<()> {
    let mut buf = [0; 2048];
    while lines != Some(0) {
        let n = read(fd, &mut buf)?;
        if n == 0 {
            break;
        }
        let mut end = n;
        if let Some(left) = &mut lines {
            for (i, &b) in buf[..n].iter().enumerate() {
                if b == b'\n' {
                    *left -= 1;
                    if *left == 0 {
                        end = i + 1;
                        break;
                    }
                }
            }
        }
        write(out, &buf[..end])?;
    }
    Ok(())
}
fn wc(fd: usize) -> Result<()> {
    let (mut lines, mut words, mut bytes) = (0, 0, 0);
    let mut inside = false;
    let mut buf = [0; 1024];
    loop {
        let n = read(fd, &mut buf)?;
        if n == 0 {
            break;
        }
        bytes += n;
        for &b in &buf[..n] {
            if b == b'\n' {
                lines += 1;
            }
            if !b.is_ascii_whitespace() && !inside {
                words += 1;
            }
            inside = !b.is_ascii_whitespace();
        }
    }
    print!("{lines} {words} {bytes}\n");
    Ok(())
}
fn stat(path: &str) -> Result<(u16, u16, u32)> {
    let mut bytes = [0u8; 8];
    path_call(STAT, path, bytes.as_mut_ptr() as usize)?;
    Ok((
        u16::from_le_bytes([bytes[0], bytes[1]]),
        u16::from_le_bytes([bytes[2], bytes[3]]),
        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
    ))
}
fn ls(path: &str) -> Result<()> {
    if stat(path)?.1 & 0xf000 != shared::fs::DIR {
        print!("{path}\n");
        return Ok(());
    }
    let fd = open(path, RDONLY)?;
    let mut data = [0; 1024];
    let mut first = true;
    loop {
        let n = read(fd, &mut data)?;
        if n == 0 {
            break;
        }
        for entry in data[..n].as_chunks::<ENTRY>().0 {
            if entry[..2] == [0, 0] {
                continue;
            }
            let name = core::str::from_utf8(&entry[2..])
                .map_err(|_| ENOTDIR)?
                .trim_end_matches('\0');
            if matches!(name, "." | "..") {
                continue;
            }
            if !first {
                print!("  ");
            }
            first = false;
            print!("{name}");
        }
    }
    print!("\n");
    close(fd)
}
fn report(op: usize) -> Result<()> {
    let mut buf = [0; 4096];
    let n = cvt(syscall(op, buf.as_mut_ptr() as usize, buf.len(), 0))?;
    write(1, &buf[..n])
}
fn echo(args: &[&str]) -> Result<()> {
    let mut line = [0u8; MAX_ARGS * MAX_PATH + 1];
    let mut n = 0;
    for (i, &arg) in args.iter().enumerate() {
        if i > 0 {
            line[n] = b' ';
            n += 1;
        }
        line[n..n + arg.len()].copy_from_slice(arg.as_bytes());
        n += arg.len();
    }
    line[n] = b'\n';
    write(1, &line[..=n])
}

fn run(command: &str, args: &[&str]) -> Result<()> {
    match command {
        "echo" => echo(args)?,
        "pwd" => {
            let mut buf = [0; MAX_PATH];
            print!("{}\n", getcwd(&mut buf)?);
        }
        "cat" if args.is_empty() => stream(0, 1, None)?,
        "cat" => {
            for &name in args {
                if stat(name)?.1 & 0xf000 == shared::fs::DIR {
                    return Err(EISDIR);
                }
                let fd = open(name, RDONLY)?;
                stream(fd, 1, None)?;
                close(fd)?;
            }
        }
        "head" => {
            let mut n = 10;
            let mut path = args.first();
            if args.first() == Some(&"-n") {
                n = number(args.get(1).ok_or(EINVAL)?)?;
                path = args.get(2);
            }
            stream(input(path)?, 1, Some(n))?;
        }
        "yes" => loop {
            match echo(if args.is_empty() { &["y"] } else { args }) {
                Err(EPIPE) => break,
                other => other?,
            }
        },
        "wc" => wc(input(args.first())?)?,
        "ls" => ls(args.first().copied().unwrap_or("."))?,
        "ln" if V012 && args.len() == 3 && args[0] == "-s" => {
            let dest = cstring(args[2])?;
            path_call(SYMLINK, args[1], dest.as_ptr() as usize)?;
        }
        "readlink" if V012 && args.len() == 1 => {
            let name = cstring(args[0])?;
            let mut buf = [0u8; MAX_PATH];
            let len = cvt(syscall(
                READLINK,
                name.as_ptr() as usize,
                buf.as_mut_ptr() as usize,
                buf.len(),
            ))?;
            write(1, &buf[..len])?;
            print!("\n");
        }
        "hostname" if V012 && args.len() <= 1 => {
            if let Some(name) = args.first() {
                cvt(syscall(SETHOSTNAME, name.as_ptr() as usize, name.len(), 0))?;
            } else {
                let mut name = [0; 45];
                cvt(syscall(UNAME, name.as_mut_ptr() as usize, 0, 0))?;
                print!(
                    "{}\n",
                    core::str::from_utf8(&name[9..18])
                        .map_err(|_| EINVAL)?
                        .trim_end_matches('\0')
                );
            }
        }
        "groups" if V012 => {
            let mut ids = [0u16; 32];
            let n = cvt(syscall(GETGROUPS, 32, ids.as_mut_ptr() as usize, 0))?;
            print!("{}", syscall(GETEGID, 0, 0, 0));
            for group in &ids[..n] {
                print!(" {group}");
            }
            print!("\n");
        }
        "ln" if args.len() == 2 => {
            let dest = cstring(args[1])?;
            path_call(LINK, args[0], dest.as_ptr() as usize)?;
        }
        "cp" if args.len() == 2 => {
            let (inode, mode, _) = stat(args[0])?;
            if mode & 0xf000 == shared::fs::DIR {
                return Err(EISDIR);
            }
            if stat(args[1]).is_ok_and(|info| info.0 == inode) {
                return Err(EINVAL);
            }
            let src = open(args[0], RDONLY)?;
            let dst = open(args[1], WRONLY | CREAT | TRUNC)?;
            stream(src, dst, None)?;
        }
        "touch" if !args.is_empty() => {
            for &name in args {
                close(open(name, CREAT | WRONLY)?)?;
            }
        }
        "rm" | "mkdir" | "rmdir" if !args.is_empty() => {
            let op = match command {
                "rm" => UNLINK,
                "mkdir" => MKDIR,
                _ => RMDIR,
            };
            for &name in args {
                path_call(op, name, 0)?;
            }
        }
        "sync" => {
            cvt(syscall(SYNC, 0, 0, 0))?;
        }
        "stat" if args.len() == 1 => {
            let (ino, mode, size) = stat(args[0])?;
            print!("{}  inode {ino}  mode {mode:o}  {size} bytes\n", args[0]);
        }
        "uname" => {
            let mut name = [0; 45];
            cvt(syscall(UNAME, name.as_mut_ptr() as usize, 0, 0))?;
            let fields = name.as_chunks::<9>().0;
            let field = |i: usize| {
                core::str::from_utf8(&fields[i])
                    .unwrap_or("?")
                    .trim_end_matches('\0')
            };
            print!("{} {} {}\n", field(0), field(2), field(4));
        }
        "id" => print!(
            "uid={} gid={} euid={} egid={}\n",
            syscall(GETUID, 0, 0, 0),
            syscall(GETGID, 0, 0, 0),
            syscall(GETEUID, 0, 0, 0),
            syscall(GETEGID, 0, 0, 0)
        ),
        "date" => print!("{}\n", syscall(TIME, 0, 0, 0)),
        "mount" if args.len() >= 2 => {
            let dest = cstring(args[1])?;
            let dev = cstring(args[0])?;
            cvt(syscall(
                MOUNT,
                dev.as_ptr() as usize,
                dest.as_ptr() as usize,
                usize::from(args.get(2) == Some(&"ro")),
            ))?;
        }
        "umount" if args.len() == 1 => {
            path_call(UMOUNT, args[0], 0)?;
        }
        "chmod" if args.len() == 2 => {
            path_call(
                CHMOD,
                args[1],
                usize::from_str_radix(args[0], 8).map_err(|_| EINVAL)?,
            )?;
        }
        "chown" if args.len() == 3 => {
            let p = cstring(args[2])?;
            cvt(syscall(
                CHOWN,
                p.as_ptr() as usize,
                number(args[0])?,
                number(args[1])?,
            ))?;
        }
        "mknod" if args.len() == 4 => {
            let p = cstring(args[0])?;
            let mode = match args[1] {
                "b" => shared::fs::BLK,
                "c" => shared::fs::CHAR,
                _ => return Err(EINVAL),
            };
            cvt(syscall(
                MKNOD,
                p.as_ptr() as usize,
                mode as usize | 0o600,
                number(args[2])? * 256 + number(args[3])?,
            ))?;
        }
        "chroot" if args.len() > 1 => {
            path_call(CHROOT, args[0], 0)?;
            exec(args[1], &args[1..])?;
        }
        "test012" if V012 => verify::verify012()?,
        "swaptest" if V012 => verify::swaptest()?,
        "test011" => verify011()?,

        "sleep" if args.len() == 1 => {
            let duration = number(args[0])?.checked_mul(HZ).ok_or(EINVAL)?;
            let deadline = cvt(syscall(TICKS, 0, 0, 0))?
                .checked_add(duration)
                .ok_or(EINVAL)?;
            loop {
                let remaining = deadline.saturating_sub(cvt(syscall(TICKS, 0, 0, 0))?);
                if remaining == 0 {
                    break;
                }
                // A stopped job may resume before the original wakeup tick.
                cvt(syscall(SLEEP, remaining, 0, 0))?;
            }
        }
        "kill" if args.len() == 1 => {
            cvt(syscall(KILL, number(args[0])?, 9, 0))?;
        }
        "uptime" => {
            let tick = cvt(syscall(TICKS, 0, 0, 0))?;
            print!("{}.{:02} s\n", tick / HZ, tick % HZ);
        }
        "ps" => report(TASKS)?,
        "free" => report(MEMINFO)?,
        "check" => check()?,
        _ => return Err(EINVAL),
    }
    Ok(())
}
#[unsafe(no_mangle)]
extern "C" fn _start(argc: usize, argv: *const *const u8, envp: *const *const u8) -> ! {
    set_env(envp as usize);
    // SAFETY: _start is entered directly by the ELF loader.
    let words = match unsafe { arguments(argc, argv) } {
        Ok(v) if argc > 0 => v,
        _ => exit(2),
    };
    let name = words[0].rsplit('/').next().unwrap_or("");
    if name == "env" {
        for index in 0..256 {
            // SAFETY: the ELF loader terminates envp and each string with NUL.
            let p = unsafe { *envp.add(index) };
            if p.is_null() {
                break;
            }
            // SAFETY: p points into the loader-owned environment area.
            let value = unsafe { core::ffi::CStr::from_ptr(p.cast()) };
            if write(1, value.to_bytes()).is_err() {
                exit(1);
            }
            print!("\n");
        }
        exit(0);
    }
    if let Err(e) = run(name, &words[1..argc]) {
        if e != EPIPE {
            error!("{name}: {}\n", reason(e));
        }
        exit(1);
    }
    exit(0)
}

fn check() -> Result<()> {
    // A writable heap page is shared at fork. Volatile accesses make both
    // sides read physical data after the child has changed its private copy.
    let old = cvt(syscall(BRK, 0, 0, 0))?;
    cvt(syscall(BRK, old + PAGE, 0, 0))?;
    let cell = old as *mut u8;
    // SAFETY: brk just allocated this byte in the current user address space.
    unsafe {
        cell.write_volatile(41);
    }
    let parent = syscall(GETPID, 0, 0, 0);
    let pid = fork()?;
    if pid == 0 {
        // SAFETY: the forked process inherited the writable mapping.
        unsafe {
            cell.write_volatile(99);
        }
        // SAFETY: still mapped until the child exits.
        let byte = unsafe { cell.read_volatile() };
        if byte == 99 && syscall(GETPPID, 0, 0, 0) == parent {
            exit(42);
        }
        exit(1);
    }
    // No sleep or blocking syscall. The timer must preempt this task to
    // let the child run before the deadline.
    let start = syscall(TICKS, 0, 0, 0);
    loop {
        let (id, status) = wait(pid, 1)?;
        if id == pid {
            if status != 42 << 8 {
                return Err(ECHILD);
            }
            break;
        }
        if syscall(TICKS, 0, 0, 0) - start > 100 {
            return Err(EAGAIN);
        }
    }
    // SAFETY: the parent has not yet shrunk its heap.
    if unsafe { cell.read_volatile() } != 41 {
        return Err(EFAULT);
    }
    cvt(syscall(BRK, old, 0, 0))?;
    print!("ok  fork / COW / waitpid / timer preemption\n");
    let fd = open("/etc/motd", RDONLY)?;
    if syscall(READ, fd, 0x10000, 1) != EFAULT
        || syscall(READ, fd, USER_BASE, 1) != EFAULT
        || syscall(READ, fd, USER_END - 1, 2) != EFAULT
        || syscall(WRITE, 1, usize::MAX, 2) != EFAULT
    {
        return Err(EFAULT);
    }
    let dup = cvt(syscall(DUP, fd, 0, 0))?;
    let mut two = [0; 2];
    if read(fd, &mut two[..1])? != 1 || read(dup, &mut two[1..])? != 1 || &two != b"Ru" {
        return Err(EIO);
    }
    close(fd)?;
    close(dup)?;
    print!("ok  user pointer checks / dup shared offset\n");
    let mut pair = [0i32; 2];
    cvt(syscall(PIPE, pair.as_mut_ptr() as usize, 0, 0))?;
    let (r, w) = (pair[0] as usize, pair[1] as usize);
    write(w, b"ok")?;
    close(w)?;
    if read(r, &mut two)? != 2 || &two != b"ok" || read(r, &mut two)? != 0 {
        return Err(EPIPE);
    }
    close(r)?;
    if exec("/etc/motd", &["bad"]) != Err(EACCES) {
        return Err(ENOEXEC);
    }
    print!("ok  pipe EOF / failed exec preserves process\n");
    Ok(())
}

#[path = "../verify.rs"]
mod verify;
use verify::verify011;
