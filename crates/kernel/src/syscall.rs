use crate::process::{Kernel, State};
use core::fmt::{self, Write};
use shared::abi::*;

pub struct Text {
    bytes: [u8; 4096],
    len: usize,
}
impl Text {
    pub const fn new() -> Self {
        Self {
            bytes: [0; 4096],
            len: 0,
        }
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}
impl Write for Text {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        self.bytes
            .get_mut(self.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}
impl Kernel<'_> {
    pub fn dispatch(&mut self) {
        let i = self.current;
        let f = &self.tasks[i].frame;
        let (op, a, b, c, d, e) = (f.rax, f.rdi, f.rsi, f.rdx, f.r10, f.r8);
        if op == SIGRETURN && self.tasks[i].restore().is_ok() {
            if cfg!(feature = "coverage") {
                self.calls[op / 64] |= 1 << (op % 64);
            }
            return;
        }
        let result = loop {
            self.tasks[i].space.missing.set(None);
            let result = self.syscall(op, [a, b, c, d, e]);
            if result == Err(EFAULT)
                && let Some(va) = self.tasks[i].space.missing.take()
                && self.page_in(va).is_ok()
            {
                continue;
            }
            break result;
        };
        if cfg!(feature = "coverage") && op < SYSCALL_COUNT {
            if !matches!(self.tasks[i].state, State::Wait(_) | State::Io)
                && (result.is_ok() || (matches!(op, PAUSE | SIGSUSPEND) && result == Err(EINTR)))
            {
                self.calls[op / 64] |= 1 << (op % 64);
            }
            if result == Err(ENOSYS) {
                self.nosys[op / 64] |= 1 << (op % 64);
            }
        }
        if cfg!(feature = "trace") && op != READ && op != WRITE {
            crate::arch::log(format_args!(
                "{}: {} {a:x} {b:x} {c:x} {result:?}\n",
                self.tasks[i].pid, op
            ));
        }
        let t = &mut self.tasks[i];
        if matches!(t.state, State::Wait(_) | State::Io) {
            // No bytes were consumed. Retry the two-byte int 0x80 on wakeup.
            t.frame.rip = t.frame.rip.wrapping_sub(2);
        } else {
            t.frame.rax = result.unwrap_or_else(|e| e as usize);
        }
    }
    fn syscall(&mut self, op: usize, [a, b, c, d, e]: [usize; 5]) -> Result<usize> {
        let i = self.current;
        match op {
            // Long mode has no virtual-8086 execution environment.
            VM86 => Err(EOPNOTSUPP),
            GETPRIORITY | SETPRIORITY => self.priority(op, a, b, c),
            SYSLOG => self.syslog(a, b, c),
            SYSINFO => self.sysinfo(a),
            ADJTIMEX => self.adjtimex(a),
            SWAPON | SWAPOFF => self.swap_control(op, a),
            REBOOT => self.reboot(a, b, c),
            IDLE => {
                self.tasks[i].counter = 0;
                Ok(0)
            }
            VHANGUP => {
                self.tasks[i].id.root()?;
                if self.tasks[i].has_tty {
                    let ch = self.tasks[i].channel;
                    let session = self.tasks[i].session;
                    for t in &mut self.tasks {
                        if t.has_tty && t.channel == ch && t.session == session {
                            t.has_tty = false;
                        }
                    }
                }
                Ok(0)
            }
            MMAP | MUNMAP | MPROTECT => self.mapping(op, a, b, c),
            IPC => {
                self.tasks[i].sem_wait = None;
                self.ipc(a, b, c, d, e)
            }
            CREATE_MODULE | INIT_MODULE | DELETE_MODULE | GET_KERNEL_SYMS => {
                self.module(op, a, b, c, d)
            }
            SOCKETCALL => self.socketcall(a, b),
            NETINFO => self.netinfo(a, b),
            GRAPHICS => self.graphics([a, b, c, d, e]),
            SELECT => self.select(a),
            USELIB => self.uselib(a),
            SETITIMER | GETITIMER => self.interval(op, a, b, c),
            SIGPROCMASK | SIGPENDING | SIGSUSPEND => self.signals(op, a, b, c),
            SETHOSTNAME..=SETGROUPS | SETDOMAINNAME => self.accounting(op, a, b),
            EXIT => {
                self.terminate(i, ((a & 255) << 8) as i32)?;
                Ok(0)
            }
            FORK => self.fork(0, 0x111),
            CLONE => self.fork(a, b),
            PTRACE => self.ptrace(a, b, c, d),
            IOPL | IOPERM | MODIFY_LDT => self.cpu_control(op, a, b, c),
            READ => self.read(a, b, c),
            WRITE => self.write(a, b, c),
            SETUP => {
                if i != 0 || self.setup_done {
                    return Err(EPERM);
                }
                self.fs.setup()?;
                self.setup_done = true;
                Ok(0)
            }
            OPEN | SYS_CREAT | CHDIR | CHROOT | MKDIR | UNLINK | RMDIR | EXECVE | LINK
            | OLDSTAT | SYMLINK | READLINK | OLDLSTAT | FULLSTAT | CHMOD | CHOWN | MKNOD
            | ACCESS | UTIME | MOUNT | UMOUNT | STAT | LSTAT | STATFS | TRUNCATE | RENAME => {
                let mut path = [0; MAX_PATH];
                let path = self.tasks[i].space.cstr(a, &mut path)?;
                match op {
                    OPEN => self.open(path, b, c),
                    SYS_CREAT => self.open(path, WRONLY | CREAT | TRUNC, b),
                    EXECVE => self.exec(path, b, c),
                    OLDLSTAT | LSTAT => self.stat(Some(self.nofollow(path)?), 0, b, op),
                    READLINK => self.readlink(path, b, c),
                    OLDSTAT | FULLSTAT | STAT => self.stat(Some(self.resolve(path)?), 0, b, op),
                    UMOUNT => self.mount(path, None, 0),
                    LINK | MOUNT | SYMLINK | RENAME => {
                        let mut other = [0; MAX_PATH];
                        let dest = self.tasks[i].space.cstr(b, &mut other)?;
                        if op == SYMLINK {
                            self.symlink(path, dest)
                        } else if op == RENAME {
                            self.rename(path, dest)
                        } else if op == LINK {
                            self.hard_link(path, dest)
                        } else {
                            self.mount(path, Some(dest), c)
                        }
                    }
                    _ => self.path_op(op, path, b, c),
                }
            }
            FCHDIR | FCHMOD | FCHOWN | FTRUNCATE | FSTATFS | FSYNC => self.file_op(op, a, b, c),
            READDIR => self.readdir(a, b),
            OLDFSTAT | FSTAT => self.stat(None, a, b, op),
            FCNTL => self.fcntl(a, b, c),
            IOCTL => self.ioctl(a, b, c),
            CLOSE => self.close(i, a),
            LSEEK => self.seek(a, b, c),
            DUP => self.duplicate(a, None),
            DUP2 => self.duplicate(a, Some(b)),
            PIPE => self.pipe(a),
            WAITPID | WAIT4 => self.wait(
                a as i32 as isize as usize,
                b,
                c,
                if op == WAIT4 { d } else { 0 },
            ),
            GETPID => Ok(self.tasks[i].pid),
            GETPPID => Ok(self.tasks[i].ppid),
            UNAME | OLDUNAME | GETPGID | SETPGID | GETPGRP | SETSID | SETUID | GETUID | TIME
            | STIME | NICE | TIMES | SETGID | GETGID | GETEUID | GETEGID | OLDOLDUNAME | UMASK
            | SETREUID | SETREGID => self.system(op, a, b),
            SIGNAL | KILL | ALARM | PAUSE | SIGACTION | SGETMASK | SSETMASK => {
                self.signals(op, a, b, c)
            }
            TICKS => Ok(self.ticks),
            SLEEP => {
                self.tasks[i].state = State::Sleep(self.ticks.saturating_add(a));
                Ok(0)
            }
            BRK => self.tasks[i].space.resize(&mut self.mem, a),
            GETCWD => {
                let mut buf = [0; MAX_PATH];
                let n = self.cwd(&mut buf[..b.min(MAX_PATH)])?;
                self.tasks[i].space.write(&mut self.mem, a, &buf[..n])?;
                Ok(n)
            }
            TASKS | MEMINFO => self.report(op, a, b),
            SYNC => {
                self.flush_maps()?;
                self.fs.sync()?;
                Ok(0)
            }
            POWEROFF if i == 0 => {
                self.terminate(0, 0)?;
                Ok(0)
            }
            _ => Err(ENOSYS),
        }
    }
    fn report(&mut self, op: usize, addr: usize, count: usize) -> Result<usize> {
        let mut out = Text {
            bytes: [0; 4096],
            len: 0,
        };
        if op == TASKS {
            writeln!(out, "  PID  PPID STATE   TICKS  CMD").map_err(|_| EIO)?;
            for t in &self.tasks {
                if t.state == State::Free {
                    continue;
                }
                let name = core::str::from_utf8(&t.name)
                    .unwrap_or("?")
                    .trim_end_matches('\0');
                writeln!(
                    out,
                    "{:5} {:5} {:6} {:6}  {}",
                    t.pid,
                    t.ppid,
                    t.state.name(),
                    t.ticks,
                    name
                )
                .map_err(|_| EIO)?;
            }
        } else {
            writeln!(
                out,
                "{} KiB free | {} COW copies",
                self.mem.free_pages() * 4,
                self.mem.copies
            )
            .map_err(|_| EIO)?;
        }
        if op == MEMINFO {
            writeln!(
                out,
                "swap: {} pages out, {} in",
                self.mem.swap.outs, self.mem.swap.ins
            )
            .map_err(|_| EIO)?;
        }
        let n = count.min(out.len);
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, &out.bytes[..n])?;
        Ok(n)
    }
}
