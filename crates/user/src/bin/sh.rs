#![no_std]
#![no_main]
use shared::shell::{self, Command, LINE, Pipeline, STAGES};
use user::*;

const HELP: &str = "RustLinux shell\n\
  cd  help  wait  exit  shutdown  umask\n\
  id  date  env  chmod  chown  chroot  mount  umount  mknod  test011\n\
  ls  pwd  mkdir  rmdir  touch  stat  cat  cp  ln  rm  sync\n\
  echo  wc  head  yes  ps  kill  sleep  uptime  free  uname  check\n\
  Pipes |   Redirect < > >>   Background &   Recall Up   Stop Ctrl-C\n\
  Try: echo hello > /home/note\n\
       cat /home/note | wc\n\
       sleep 5 &\n\
       ps\n";

fn replace(fd: usize, to: usize) -> Result<()> {
    if fd != to {
        cvt(syscall(DUP2, fd, to, 0))?;
        close(fd)?;
    }
    Ok(())
}
fn child(cmd: &Command<'_>, from: Option<usize>, pipe: Option<[i32; 2]>) -> Result<()> {
    if let Some(fd) = from {
        replace(fd, 0)?;
    }
    if let Some([r, w]) = pipe {
        close(r as usize)?;
        replace(w as usize, 1)?;
    }
    if let Some(input) = cmd.input {
        replace(open(input, RDONLY)?, 0)?;
    }
    if let Some(output) = cmd.output {
        let flags = WRONLY | CREAT | if cmd.append { APPEND } else { TRUNC };
        replace(open(output, flags)?, 1)?;
    }
    let cmd_name = cmd.args[0];
    let mut path = [0u8; MAX_PATH];
    let program = if cmd_name.contains('/') {
        cmd_name
    } else {
        let n = 5 + cmd_name.len();
        if n >= MAX_PATH {
            return Err(ENAMETOOLONG);
        }
        path[..5].copy_from_slice(b"/bin/");
        path[5..n].copy_from_slice(cmd_name.as_bytes());
        core::str::from_utf8(&path[..n]).map_err(|_| EINVAL)?
    };
    exec(program, &cmd.args[..cmd.count])?;
    Err(ENOEXEC)
}
fn builtin(cmd: &Command<'_>) -> Result<bool> {
    match cmd.args[0] {
        "cd" => {
            path_call(CHDIR, if cmd.count > 1 { cmd.args[1] } else { "/home" }, 0)?;
        }
        "umask" => {
            if cmd.count == 2 {
                cvt(syscall(
                    UMASK,
                    usize::from_str_radix(cmd.args[1], 8).map_err(|_| EINVAL)?,
                    0,
                    0,
                ))?;
            } else {
                let old = cvt(syscall(UMASK, 0, 0, 0))?;
                cvt(syscall(UMASK, old, 0, 0))?;
                print!("{old:03o}\n");
            }
        }
        "help" => {
            print!("{HELP}");
            if V012 {
                print!("  ln -s  readlink  hostname  groups  test012  swaptest  fg PID  bg PID\n");
            }
        }
        "fg" | "bg" if V012 && cmd.count == 2 => {
            let pid = cmd.args[1].parse::<usize>().map_err(|_| EINVAL)?;
            if pid < 2 || pid > i32::MAX as usize {
                return Err(EINVAL);
            }
            cvt(syscall(KILL, pid, 18, 0))?;
            if cmd.args[0] == "fg" {
                let _ = wait(pid, 2)?;
            }
        }
        "wait" => {
            while let Ok((pid, status)) = wait(usize::MAX, 0) {
                print!("[{pid}] exit {}\n", status >> 8);
            }
        }
        "exit" | "shutdown" => {
            if syscall(GETPID, 0, 0, 0) == 1 {
                cvt(syscall(POWEROFF, 0, 0, 0))?;
            }
            exit(0);
        }
        _ => return Ok(false),
    }
    Ok(true)
}
fn execute(p: &Pipeline<'_>) -> Result<()> {
    if p.count == 1 && builtin(&p.stages[0])? {
        return Ok(());
    }
    let mut pids = [0usize; STAGES];
    let mut from = None;
    for (j, cmd) in p.stages[..p.count].iter().enumerate() {
        let pipe = if j + 1 < p.count {
            let mut pair = [0i32; 2];
            if let Err(e) = cvt(syscall(PIPE, pair.as_mut_ptr() as usize, 0, 0)) {
                if let Some(fd) = from {
                    close(fd)?;
                }
                return Err(e);
            }
            Some(pair)
        } else {
            None
        };
        match fork() {
            Ok(0) => {
                if let Err(e) = child(cmd, from, pipe) {
                    error!("{}: {}\n", cmd.args[0], reason(e));
                }
                exit(127);
            }
            Err(e) => {
                if let Some(fd) = from {
                    close(fd)?;
                }
                if let Some([r, w]) = pipe {
                    close(r as usize)?;
                    close(w as usize)?;
                }
                return Err(e);
            }
            Ok(pid) => {
                pids[j] = pid;
                cvt(syscall(SETPGID, pid, pids[0], 0))?;
            }
        }
        if let Some(fd) = from {
            close(fd)?;
        }
        from = if let Some([r, w]) = pipe {
            close(w as usize)?;
            Some(r as usize)
        } else {
            None
        };
    }
    if p.background {
        print!("[{}]\n", pids[p.count - 1]);
        cvt(syscall(SLEEP, 1, 0, 0))?;
    } else {
        for &pid in &pids[..p.count] {
            let (_, status) = wait(pid, if V012 { 2 } else { 0 })?;
            if V012 && status & 255 == 127 {
                print!("[{pid}] stopped\n");
                continue;
            }
            if status & 127 != 0 && status & 127 != 13 {
                error!("[{pid}] signal {}\n", status & 127);
            }
        }
    }
    Ok(())
}
fn erase() {
    print!("\x08 \x08");
}
fn read_line(line: &mut [u8; LINE], prev: &[u8]) -> Result<usize> {
    let mut len = 0;
    let mut escape = 0;
    loop {
        let mut input = [0];
        if read(0, &mut input)? == 0 {
            return Ok(0);
        }
        let byte = input[0];
        if escape == 1 {
            escape = if byte == b'[' { 2 } else { 0 };
            continue;
        }
        if escape == 2 {
            escape = 0;
            if matches!(byte, b'A' | b'B') {
                for _ in 0..len {
                    erase();
                }
                len = 0;
                if byte == b'A' {
                    len = prev.len();
                    line[..len].copy_from_slice(prev);
                    write(1, prev)?;
                }
            }
            continue;
        }
        match byte {
            27 => escape = 1,
            b'\r' | b'\n' => {
                print!("\n");
                return Ok(len);
            }
            3 => {
                print!("^C\n");
                return Ok(0);
            }
            4 if len == 0 => {
                print!("exit\n");
                line[..4].copy_from_slice(b"exit");
                return Ok(4);
            }
            21 => {
                for _ in 0..len {
                    erase();
                }
                len = 0;
            }
            8 | 127 if len > 0 => {
                len -= 1;
                while len > 0 && line[len] & 0xc0 == 0x80 {
                    len -= 1;
                }
                erase();
            }
            32..=126 | 128..=255 if len < LINE => {
                line[len] = byte;
                len += 1;
                write(1, &input)?;
            }
            _ => {}
        }
    }
}
fn shell(args: &[&str]) -> Result<()> {
    if args.len() > 1 {
        if args[1] == "-c" && args.len() > 2 {
            let mut scratch = [0; LINE];
            return execute(&shell::parse(args[2].as_bytes(), &mut scratch)?);
        }
        let fd = open(args[1], RDONLY)?;
        let mut line = [0; LINE];
        let mut used = 0;
        loop {
            let mut byte = [0];
            let n = read(fd, &mut byte)?;
            if n == 0 || byte[0] == 10 {
                let raw = line[..used].trim_ascii();
                if !raw.is_empty() && raw[0] != b'#' {
                    let mut buf = [0; LINE];
                    execute(&shell::parse(raw, &mut buf)?)?;
                }
                used = 0;
                if n == 0 {
                    break;
                }
            } else {
                *line.get_mut(used).ok_or(E2BIG)? = byte[0];
                used += 1;
            }
        }
        return close(fd);
    }
    if syscall(GETPID, 0, 0, 0) == 1 {
        cvt(syscall(SETUP, 0, 0, 0))?;
    }

    if let Ok(fd) = open("/etc/motd", RDONLY) {
        let mut text = [0; 256];
        let n = read(fd, &mut text)?;
        write(1, &text[..n])?;
        close(fd)?;
    }
    let mut prev = [0u8; LINE];
    let mut used = 0;
    loop {
        while let Ok((1.., _)) = wait(usize::MAX, 1) {}
        let mut path = [0; MAX_PATH];
        print!("rl:{} $ ", getcwd(&mut path).unwrap_or("?"));
        let mut line = [0; LINE];
        let size = read_line(&mut line, &prev[..used])?;
        if line[..size].trim_ascii().is_empty() {
            continue;
        }
        used = size;
        prev[..used].copy_from_slice(&line[..used]);
        let mut scratch = [0; LINE];
        if let Err(e) = shell::parse(&line[..size], &mut scratch).and_then(|p| execute(&p)) {
            error!("sh: {}\n", reason(e));
        }
    }
}
#[unsafe(no_mangle)]
extern "C" fn _start(argc: usize, argv: *const *const u8, envp: *const *const u8) -> ! {
    set_env(envp as usize);
    // SAFETY: this is the entry point of the ELF loader.
    let args = match unsafe { arguments(argc, argv) } {
        Ok(v) => v,
        Err(_) => exit(2),
    };
    if let Err(e) = shell(&args[..argc]) {
        error!("sh: {}\n", reason(e));
        exit(1);
    }
    exit(0)
}
