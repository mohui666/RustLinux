#![no_std]
#![no_main]
use shared::shell::{self, Command, LINE, Pipeline, STAGES};
use user::*;

const HELP: &str = "RustLinux shell\n\
  cd  help  clear  history  wait  exit  shutdown  umask\n\
  id  date  env  chmod  chown  chroot  mount  umount  mknod\n\
  ln -s  readlink  hostname  domainname  groups  fg PID  bg PID\n\
  ls  pwd  mkdir  rmdir  touch  stat  cat  cp  mv  df  truncate  ln  rm  sync\n\
  echo  wc  head  yes  ps  kill  sleep  uptime  free  uname  check\n\
  swapon  swapoff  dmesg\n\
  ifconfig  netstat  ping IP  tcp/udp IP PORT TEXT  tcpecho PORT\n\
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
fn search_path() -> impl Iterator<Item = &'static str> {
    environment()
        .find_map(|v| v.strip_prefix(b"PATH="))
        .unwrap_or(b"/bin:/usr/bin")
        .split(|&c| c == b':')
        .filter_map(|dir| core::str::from_utf8(dir).ok())
        .map(|dir| if dir.is_empty() { "." } else { dir })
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
    let args = &cmd.args[..cmd.count];
    let name = args[0];
    if name.is_empty() {
        return Err(ENOENT);
    }
    if name.contains('/') {
        return exec(name, args).map(|_| ());
    }
    let mut path = [0; MAX_PATH];
    let mut error = ENOENT;
    for dir in search_path() {
        let dir = dir.as_bytes();
        let start = dir.len() + usize::from(!dir.ends_with(b"/"));
        let end = start + name.len();
        if end >= path.len() {
            if error == ENOENT {
                error = ENAMETOOLONG;
            }
            continue;
        }
        path[..dir.len()].copy_from_slice(dir);
        if start != dir.len() {
            path[dir.len()] = b'/';
        }
        path[start..end].copy_from_slice(name.as_bytes());
        let Ok(program) = core::str::from_utf8(&path[..end]) else {
            continue;
        };
        match exec(program, args) {
            Err(ENOENT | ENOTDIR) => {}
            Err(EACCES | EISDIR) => error = EACCES,
            result => return result.map(|_| ()),
        }
    }
    Err(error)
}
fn foreground(group: usize) -> Result<()> {
    let value = group as u32;
    cvt(syscall(IOCTL, 0, 0x5410, (&raw const value) as usize))?;
    Ok(())
}
struct Terminal(usize);
impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = foreground(self.0);
    }
}
fn builtin(cmd: &Command<'_>, jobs: bool) -> Result<bool> {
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
        "help" => print!("{HELP}"),
        "clear" => print!("\x1b[2J\x1b[H"),
        "fg" | "bg" if cmd.count == 2 => {
            if !jobs {
                return Err(ENOTTY);
            }
            let pid = cmd.args[1].parse::<usize>().map_err(|_| EINVAL)?;
            if pid < 2 || pid > i32::MAX as usize {
                return Err(EINVAL);
            }
            let group = cvt(syscall(GETPGID, pid, 0, 0))?;
            let _restore = Terminal(cvt(syscall(GETPGRP, 0, 0, 0))?);
            if cmd.args[0] == "fg" {
                foreground(group)?;
            }
            cvt(syscall(KILL, group.wrapping_neg(), 18, 0))?;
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
fn execute(p: &Pipeline<'_>, jobs: bool) -> Result<usize> {
    if p.count == 1 && builtin(&p.stages[0], jobs)? {
        return Ok(0);
    }
    let mut code = 0;
    // Only an interactive shell owns terminal job control. Commands run
    // by a parent with pipes or redirected stdin inherit its process group.
    let _restore = if jobs {
        Some(Terminal(cvt(syscall(GETPGRP, 0, 0, 0))?))
    } else {
        None
    };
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
                // Parent and child may run in either order after fork.
                let lead = if j == 0 {
                    syscall(GETPID, 0, 0, 0) as usize
                } else {
                    pids[0]
                };
                if jobs
                    && (syscall(SETPGID, 0, lead, 0) < 0
                        || (!p.background && foreground(lead).is_err()))
                {
                    exit(126);
                }
                if let Err(e) = child(cmd, from, pipe) {
                    error!("{}: {}\n", cmd.args[0], reason(e));
                    exit(if e == ENOENT { 127 } else { 126 });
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
                if jobs {
                    cvt(syscall(SETPGID, pid, pids[0], 0))?;
                    if j == 0 && !p.background {
                        foreground(pid)?;
                    }
                }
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
    if p.background && !jobs {
        return Ok(0);
    }
    if p.background {
        print!("[{}]\n", pids[p.count - 1]);
        cvt(syscall(SLEEP, 1, 0, 0))?;
    } else {
        for &pid in &pids[..p.count] {
            let (_, status) = wait(pid, if jobs { 2 } else { 0 })?;
            code = if status & 127 == 0 {
                (status >> 8) as usize & 255
            } else if status & 255 == 127 {
                128 + ((status >> 8) as usize & 255)
            } else {
                128 + (status as usize & 127)
            };
            if status & 255 == 127 {
                print!("[{pid}] stopped\n");
                continue;
            }
            if status & 127 != 0 && status & 127 != 13 {
                error!("[{pid}] signal {}\n", status & 127);
            }
        }
    }
    Ok(code)
}
#[path = "../editor.rs"]
mod editor;
fn prompt(dir: &str, ok: bool) -> usize {
    let folder = if dir == "/" {
        "RustLinux"
    } else {
        dir.rsplit('/').next().unwrap_or("RustLinux")
    };
    let title = &folder[..folder.floor_char_boundary(30.min(folder.len()))];
    let marker = if ok { 92 } else { 91 };
    let path = if dir.len() > 38 {
        &dir[dir.ceil_char_boundary(dir.len() - 34)..]
    } else {
        dir
    };
    let left = if dir.len() > 38 { "..." } else { "" };
    print!("\x1b]0;{title}  -  sh\x07\x1b[94m{left}{path}\x1b[0m \x1b[{marker}m> \x1b[0m\x1b[s");
    76 - path.len() - left.len()
}
fn shell(args: &[&str]) -> Result<()> {
    if args.len() > 1 {
        if args[1] == "-c" && args.len() > 2 {
            let mut scratch = [0; LINE];
            exit(execute(
                &shell::parse(args[2].as_bytes(), &mut scratch)?,
                false,
            )?);
        }
        exit(script(open(args[1], RDONLY)?)?);
    }
    if syscall(GETPID, 0, 0, 0) == 1 {
        cvt(syscall(SETUP, 0, 0, 0))?;
        match open("/etc/rc", RDONLY) {
            Ok(fd) => {
                if let Err(e) = script(fd) {
                    error!("sh: /etc/rc: {}\n", reason(e));
                }
            }
            Err(ENOENT) => {}
            Err(e) => error!("sh: /etc/rc: {}\n", reason(e)),
        }
    }
    if !is_terminal(0) {
        exit(script(0)?);
    }
    interactive()
}
fn script(fd: usize) -> Result<usize> {
    let result = (|| {
        let mut line = [0; LINE];
        let mut used = 0;
        let mut code = 0;
        loop {
            let mut byte = [0];
            let n = read(fd, &mut byte)?;
            if n == 0 || byte[0] == 10 {
                let raw = line[..used].trim_ascii();
                if !raw.is_empty() && raw[0] != b'#' {
                    let mut buf = [0; LINE];
                    code = execute(&shell::parse(raw, &mut buf)?, false)?;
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
        Ok(code)
    })();
    let closed = close(fd);
    result.and_then(|code| closed.map(|_| code))
}
fn interactive() -> Result<()> {
    if is_terminal(1) {
        print!(
            "\x1b[2J\x1b[H\x1b[95mRustLinux\x1b[0m \x1b[90m{ABI_RELEASE}  /  x86_64\x1b[0m   \x1b[36mhelp\x1b[0m for commands\n\n"
        );
    }
    let mut ok = true;
    let mut history = editor::History::new();
    loop {
        while let Ok((1.., _)) = wait(usize::MAX, 1) {}
        let mut path = [0; MAX_PATH];
        let dir = getcwd(&mut path).unwrap_or("?");
        let mut line = [0; LINE];
        let size = editor::read_line(&mut line, &mut history, dir, ok)?;
        if line[..size].trim_ascii().is_empty() {
            continue;
        }
        if line[..size].trim_ascii() == b"history" {
            history.show()?;
            ok = true;
            continue;
        }
        let mut scratch = [0; LINE];
        ok = match shell::parse(&line[..size], &mut scratch).and_then(|p| execute(&p, true)) {
            Ok(code) => code == 0,
            Err(e) => {
                error!("sh: {}\n", reason(e));
                false
            }
        };
    }
}
user::entry!(start);
extern "C" fn start(argc: usize, argv: *const *const u8, envp: *const *const u8) -> ! {
    // SAFETY: the initial environment stays above the stack until exec or exit.
    unsafe { set_env(envp) };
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
