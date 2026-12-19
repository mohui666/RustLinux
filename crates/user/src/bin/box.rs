#![no_std]
#![no_main]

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
    let mut info = Stat::default();
    path_call(STAT, path, (&raw mut info) as usize)?;
    Ok((info.ino as u16, info.mode as u16, info.size as u32))
}
fn ls(path: &str) -> Result<()> {
    if stat(path)?.1 & 0xf000 != shared::fs::DIR {
        print!("{path}\n");
        return Ok(());
    }
    let fd = open(path, RDONLY)?;
    let mut records = Directory::default();
    let mut first = true;
    let color = is_terminal(1);
    while let Some(name) = records.next_name(fd)? {
        if matches!(name, "." | "..") {
            continue;
        }
        if !first {
            print!("  ");
        }
        first = false;
        let mut full = [0; MAX_PATH];
        let n = path.len() + 1 + name.len();
        if color && n < MAX_PATH {
            full[..path.len()].copy_from_slice(path.as_bytes());
            full[path.len()] = b'/';
            full[path.len() + 1..n].copy_from_slice(name.as_bytes());
            let mut st = Stat::default();
            if syscall(LSTAT, full.as_ptr() as usize, (&raw mut st) as usize, 0) == 0 {
                let mode = st.mode as u16;
                let style = match mode & 0xf000 {
                    shared::fs::DIR => 94,
                    shared::fs::LINK_MODE => 96,
                    shared::fs::CHAR | shared::fs::BLK => 93,
                    _ if mode & 0o111 != 0 => 92,
                    _ => 0,
                };
                if style != 0 {
                    print!("\x1b[{style}m{name}\x1b[0m");
                    continue;
                }
            }
        }
        print!("{name}");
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
        "ln" if args.len() == 3 && args[0] == "-s" => {
            let dest = cstring(args[2])?;
            path_call(SYMLINK, args[1], dest.as_ptr() as usize)?;
        }
        "readlink" if args.len() == 1 => {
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
        "dmesg" => {
            let mut buf = [0; 4096];
            let n = cvt(syscall(SYSLOG, 3, buf.as_mut_ptr() as usize, buf.len()))?;
            write(1, &buf[..n])?;
        }
        "swapon" | "swapoff" if args.len() == 1 => {
            path_call(
                if command == "swapon" { SWAPON } else { SWAPOFF },
                args[0],
                0,
            )?;
        }
        "hostname" | "domainname" if args.len() <= 1 => {
            let domain = command == "domainname";
            if let Some(name) = args.first() {
                cvt(syscall(
                    if domain { SETDOMAINNAME } else { SETHOSTNAME },
                    name.as_ptr() as usize,
                    name.len(),
                    0,
                ))?;
            } else {
                let mut name = [0; 390];
                cvt(syscall(UNAME, name.as_mut_ptr() as usize, 0, 0))?;
                print!(
                    "{}\n",
                    core::str::from_utf8(if domain {
                        &name[325..390]
                    } else {
                        &name[65..130]
                    })
                    .map_err(|_| EINVAL)?
                    .trim_end_matches('\0')
                );
            }
        }
        "groups" => {
            let mut ids = [0u32; 32];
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
        "mv" if args.len() == 2 => {
            let dest = cstring(args[1])?;
            path_call(RENAME, args[0], dest.as_ptr() as usize)?;
        }
        "truncate" if args.len() == 2 => {
            path_call(TRUNCATE, args[0], number(args[1])?)?;
        }
        "df" => {
            let mut stat = [0u64; 15];
            path_call(
                STATFS,
                args.first().copied().unwrap_or("."),
                stat.as_mut_ptr() as usize,
            )?;
            print!(
                "{} KiB total, {} KiB free, {} of {} inodes free\n",
                stat[2] * (stat[1] / 1024),
                stat[3] * (stat[1] / 1024),
                stat[6],
                stat[5]
            );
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
            let mut name = [0; 390];
            cvt(syscall(UNAME, name.as_mut_ptr() as usize, 0, 0))?;
            let fields = name.as_chunks::<65>().0;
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
            cvt(syscall5(
                MOUNT,
                dev.as_ptr() as usize,
                dest.as_ptr() as usize,
                c"ext2".as_ptr() as usize,
                usize::from(args.get(2) == Some(&"ro")),
                0,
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
        "netstat" | "ifconfig" => report(NETINFO)?,
        "ping" if args.len() == 1 => network::ping(args[0])?,
        "tcpecho" if args.len() == 1 => network::echo(args[0])?,
        "tcp" | "udp" => network::request(command, args)?,
        "kerneltest" if args.first() == Some(&"mapped-exe") => {
            execatcheck::mapped(args.get(1).copied().ok_or(EINVAL)?)?
        }
        "kerneltest" if args == ["xattr-create"] => xattrcheck::run()?,
        "kerneltest" if args == ["xattr-verify"] => xattrcheck::verify()?,
        "kerneltest" => kernelcheck::run()?,
        "mediatest" => kernelcheck::media()?,
        "guitest" => kernelcheck::display()?,
        "nettest" => network::verify()?,
        "systest" => verify::system_interfaces()?,
        "swaptest" => verify::swaptest()?,
        "abitest" => verify::process_and_files()?,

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
user::entry!(start);
extern "C" fn start(argc: usize, argv: *const *const u8, envp: *const *const u8) -> ! {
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

#[path = "../atcheck.rs"]
mod atcheck;
#[path = "../cachecheck.rs"]
mod cachecheck;
#[path = "../capcheck.rs"]
mod capcheck;
#[path = "../clockcheck.rs"]
mod clockcheck;
#[path = "../eventcheck.rs"]
mod eventcheck;
#[path = "../execatcheck.rs"]
mod execatcheck;
#[path = "../futexcheck.rs"]
mod futexcheck;
#[path = "../handlecheck.rs"]
mod handlecheck;
#[path = "../inotifycheck.rs"]
mod inotifycheck;
#[path = "../kernelcheck.rs"]
mod kernelcheck;
#[path = "../lockcheck.rs"]
mod lockcheck;
#[path = "../mountcheck.rs"]
mod mountcheck;
#[path = "../mqcheck.rs"]
mod mqcheck;
#[path = "../nativecheck.rs"]
mod nativecheck;
#[path = "../network.rs"]
mod network;
#[path = "../pathcheck.rs"]
mod pathcheck;
#[path = "../pidfdcheck.rs"]
mod pidfdcheck;
#[path = "../prctlcheck.rs"]
mod prctlcheck;
#[path = "../resourcecheck.rs"]
mod resourcecheck;
#[path = "../rseqcheck.rs"]
mod rseqcheck;
#[path = "../schedcheck.rs"]
mod schedcheck;
#[path = "../signalcheck.rs"]
mod signalcheck;
#[path = "../signalfdcheck.rs"]
mod signalfdcheck;
#[path = "../sparsecheck.rs"]
mod sparsecheck;
#[path = "../threadsignal.rs"]
mod threadsignal;
#[path = "../timercheck.rs"]
mod timercheck;
#[path = "../transfercheck.rs"]
mod transfercheck;
#[path = "../vectorcheck.rs"]
mod vectorcheck;
#[path = "../verify.rs"]
mod verify;
#[path = "../vmcheck.rs"]
mod vmcheck;
#[path = "../waitcheck.rs"]
mod waitcheck;
#[path = "../xattrcheck.rs"]
mod xattrcheck;
