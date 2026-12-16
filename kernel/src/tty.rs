//! Serial receive queue with Ctrl-C delivery to the foreground pipeline.
use crate::{
    arch,
    process::{Kernel, State},
};
use shared::abi::Result;

pub struct Tty {
    bytes: [u8; 1024],
    next: usize,
    len: usize,
}
impl Tty {
    pub const fn new() -> Self {
        Self {
            bytes: [0; 1024],
            next: 0,
            len: 0,
        }
    }
    pub fn pop(&mut self) -> Option<u8> {
        if self.len == 0 {
            return None;
        }
        let b = self.bytes[self.next];
        self.next = (self.next + 1) % self.bytes.len();
        self.len -= 1;
        Some(b)
    }
}
impl Kernel<'_> {
    pub fn poll_tty(&mut self) -> Result<()> {
        while self.tty.len < self.tty.bytes.len() {
            let Some(b) = arch::receive() else { break };
            // PID 1 waits for foreground children by PID, and waits for
            // arbitrary children only when the shell's wait builtin is used.
            if b == 3
                && let State::Wait(pid) = self.tasks[0].state
                && let Some(group) = self.tasks.iter().find(|t| t.pid == pid).map(|t| t.group)
                && group > 1
            {
                arch::serial_write(b"^C\n");
                for i in 1..self.tasks.len() {
                    let t = &self.tasks[i];
                    if t.group == group && !matches!(t.state, State::Free | State::Zombie(_)) {
                        self.terminate(i, 2)?;
                    }
                }
                continue;
            }
            let i = (self.tty.next + self.tty.len) % self.tty.bytes.len();
            self.tty.bytes[i] = b;
            self.tty.len += 1;
        }
        Ok(())
    }
}
