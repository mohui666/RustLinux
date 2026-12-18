use crate::process::{Kernel, State};
use core::fmt::{self, Write};
use shared::abi::*;

struct Text {
    bytes: [u8; 4096],
    len: usize,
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
        let (op, a, b, c) = if f.cs == 0x3b {
            (
                f.rax as u32 as usize,
                f.rbx as u32 as usize,
                f.rcx as u32 as usize,
                f.rdx as u32 as usize,
            )
        } else {
            (f.rax, f.rdi, f.rsi, f.rdx)
        };
        // Several utilities on the archived root disk use the later
        // oldlstat entry. Minix v1 here has no symbolic links.
        let op = if !V012 && f.cs == 0x3b && op == 84 && self.fs.root_dev == crate::vfs::ROOT_FD {
            STAT
        } else {
            op
        };
        if f.cs == 0x3b && op >= SYSCALL_COUNT {
            if cfg!(feature = "trace") {
                crate::arch::log(format_args!(
                    "{}: unknown {op} {a:x} {b:x} {c:x}\n",
                    self.tasks[i].pid
                ));
            }
            // Linux 0.11 bad_sys_call. Native extensions use a separate ABI.
            self.tasks[i].frame.rax = u32::MAX as usize;
            return;
        }
        if op == SIGRETURN && self.tasks[i].restore().is_ok() {
            return;
        }
        let result = loop {
            self.tasks[i].space.missing.set(None);
            let result = self.syscall(op, a, b, c);
            if result == Err(EFAULT)
                && let Some(va) = self.tasks[i].space.missing.take()
                && self.page_in(va).is_ok()
            {
                continue;
            }
            break result;
        };
        if cfg!(feature = "coverage") && op < SYSCALL_COUNT {
            if result.is_ok() || (matches!(op, PAUSE | SIGSUSPEND) && result == Err(EINTR)) {
                self.calls |= 1 << op;
            }
            if result == Err(ENOSYS) {
                self.nosys |= 1 << op;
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
    fn syscall(&mut self, op: usize, a: usize, b: usize, c: usize) -> Result<usize> {
        let i = self.current;
        if !V012 && (72..87).contains(&op) {
            return Err(ENOSYS);
        }
        match op {
            SELECT => self.select(a),
            USELIB => self.uselib(a),
            SIGPENDING | SIGSUSPEND => self.signals(op, a, b, c),
            SETHOSTNAME..=SETGROUPS => self.accounting(op, a, b),
            EXIT => {
                self.terminate(i, ((a & 255) << 8) as i32)?;
                Ok(0)
            }
            FORK => self.fork(),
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
            OPEN | SYS_CREAT | CHDIR | CHROOT | MKDIR | UNLINK | RMDIR | EXECVE | LINK | STAT
            | SYMLINK | READLINK | LSTAT | FULLSTAT | CHMOD | CHOWN | MKNOD | ACCESS | UTIME
            | MOUNT | UMOUNT => {
                let mut path = [0; MAX_PATH];
                let path = self.tasks[i].space.cstr(a, &mut path)?;
                match op {
                    OPEN => self.open(path, b, c),
                    SYS_CREAT => self.open(path, WRONLY | CREAT | TRUNC, b),
                    EXECVE => self.exec(path, b, c),
                    LSTAT => self.stat(Some(self.nofollow(path)?), 0, b, op),
                    READLINK => self.readlink(path, b, c),
                    STAT | FULLSTAT => self.stat(Some(self.resolve(path)?), 0, b, op),
                    UMOUNT => self.mount(path, None, 0),
                    LINK | MOUNT | SYMLINK => {
                        let mut other = [0; MAX_PATH];
                        let dest = self.tasks[i].space.cstr(b, &mut other)?;
                        if op == SYMLINK {
                            self.symlink(path, dest)
                        } else if op == LINK {
                            self.hard_link(path, dest)
                        } else {
                            self.mount(path, Some(dest), c)
                        }
                    }
                    _ => self.path_op(op, path, b, c),
                }
            }
            FSTAT => self.stat(None, a, b, op),
            FCNTL => self.fcntl(a, b, c),
            IOCTL => self.ioctl(a, b, c),
            CLOSE => self.close(i, a),
            LSEEK => self.seek(a, b, c),
            DUP => self.duplicate(a, None),
            DUP2 => self.duplicate(a, Some(b)),
            PIPE => self.pipe(a),
            WAITPID => self.wait(a as i32 as isize as usize, b, c),
            GETPID => Ok(self.tasks[i].pid),
            GETPPID => Ok(self.tasks[i].ppid),
            SETPGID | GETPGRP | SETSID | SETUID | GETUID | TIME | STIME | NICE | TIMES | SETGID
            | GETGID | GETEUID | GETEGID | UNAME | UMASK | SETREUID | SETREGID => {
                self.system(op, a, b)
            }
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
        if V012 && op == MEMINFO {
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
