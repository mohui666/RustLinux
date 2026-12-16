use crate::{
    disk,
    process::{Kernel, State},
};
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
        let result = self.syscall(f.rax, f.rdi, f.rsi, f.rdx);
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
        match op {
            EXIT => {
                self.terminate(i, ((a & 255) << 8) as i32)?;
                Ok(0)
            }
            FORK => self.fork(),
            READ => self.read(a, b, c),
            WRITE => self.write(a, b, c),
            OPEN | CHDIR | MKDIR | UNLINK | RMDIR | EXECVE | LINK | STAT => {
                let mut path = [0; MAX_PATH];
                let path = self.tasks[i].space.cstr(a, &mut path)?;
                match op {
                    OPEN => self.open(path, b),
                    STAT => {
                        let task = &mut self.tasks[i];
                        let n = self.fs.lookup(task.cwd, path)?;
                        let mut info = [0; 8];
                        info[..2].copy_from_slice(&n.to_le_bytes());
                        info[2..4].copy_from_slice(&self.fs.mode(n)?.to_le_bytes());
                        info[4..].copy_from_slice(&(self.fs.len(n)? as u32).to_le_bytes());
                        task.space.write(&mut self.mem, b, &info)?;
                        Ok(0)
                    }
                    EXECVE => self.exec(path, b),
                    LINK => {
                        let mut new = [0; MAX_PATH];
                        let new = self.tasks[i].space.cstr(b, &mut new)?;
                        self.fs.link(self.tasks[i].cwd, path, new)?;
                        Ok(0)
                    }
                    _ => self.path_op(op, path),
                }
            }
            CLOSE => self.close(i, a),
            LSEEK => self.seek(a, b, c),
            DUP => self.duplicate(a, None),
            DUP2 => self.duplicate(a, Some(b)),
            PIPE => self.pipe(a),
            WAITPID => self.wait(a, b, c),
            GETPID => Ok(self.tasks[i].pid),
            GETPPID => Ok(self.tasks[i].ppid),
            SETPGID => {
                let pid = self.tasks[i].pid;
                let t = self
                    .tasks
                    .iter_mut()
                    .find(|t| t.pid == a && t.ppid == pid)
                    .ok_or(ESRCH)?;
                t.group = if b == 0 { a } else { b };
                Ok(0)
            }
            TICKS => Ok(self.ticks),
            SLEEP => {
                self.tasks[i].state = State::Sleep(self.ticks.saturating_add(a));
                Ok(0)
            }
            KILL => {
                if a <= 1 || b != 9 {
                    return Err(EPERM);
                }
                let slot = self
                    .tasks
                    .iter()
                    .position(|t| t.pid == a && !matches!(t.state, State::Free | State::Zombie(_)))
                    .ok_or(ESRCH)?;
                self.terminate(slot, 9)?;
                Ok(0)
            }
            BRK => self.tasks[i].space.resize(&mut self.mem, a),
            GETCWD => {
                let mut buf = [0; MAX_PATH];
                let n = self
                    .fs
                    .cwd(self.tasks[i].cwd, &mut buf[..b.min(MAX_PATH)])?;
                self.tasks[i].space.write(&mut self.mem, a, &buf[..n])?;
                Ok(n)
            }
            TASKS | MEMINFO => self.report(op, a, b),
            SYNC => {
                disk::sync(&mut self.fs)?;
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
        let n = count.min(out.len);
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, &out.bytes[..n])?;
        Ok(n)
    }
}
