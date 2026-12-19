//! Debugging a child process and maintaining the x86 task-local CPU state.
use crate::{
    arch::Frame,
    process::{Kernel, State},
};
use shared::abi::*;

#[derive(Default, Clone, Copy)]
pub struct Trace {
    pub attached: bool,
    pub syscall: bool,
    pub resume: bool,
    pub original: usize,
}

#[derive(Clone, Copy)]
pub struct Cpu {
    pub deny: [u8; 128],
    pub ldt: [u64; 32],
}
impl Default for Cpu {
    fn default() -> Self {
        Self {
            deny: [0xff; 128],
            ldt: [0; 32],
        }
    }
}
fn reg(f: &mut Frame, i: usize) -> Result<&mut usize> {
    match i {
        0 => Ok(&mut f.rbx),
        1 => Ok(&mut f.rcx),
        2 => Ok(&mut f.rdx),
        3 => Ok(&mut f.rsi),
        4 => Ok(&mut f.rdi),
        5 => Ok(&mut f.rbp),
        6 => Ok(&mut f.rax),
        12 => Ok(&mut f.rip),
        14 => Ok(&mut f.flags),
        15 => Ok(&mut f.rsp),
        _ => Err(EIO),
    }
}
impl Kernel<'_> {
    pub fn ptrace(
        &mut self,
        request: usize,
        pid: usize,
        addr: usize,
        data: usize,
    ) -> Result<usize> {
        let i = self.current;
        if request == 0 {
            if self.tasks[i].trace.attached || i == 0 {
                return Err(EPERM);
            }
            self.tasks[i].trace.attached = true;
            return Ok(0);
        }
        let parent = self.tasks[i].pid;
        let j = self
            .tasks
            .iter()
            .position(|t| {
                t.pid == pid
                    && t.ppid == parent
                    && !matches!(t.state, State::Free | State::Zombie(_))
            })
            .ok_or(ESRCH)?;
        let uid = self.tasks[i].id.euid;
        let child = &mut self.tasks[j];
        if uid != 0 && (uid != child.id.uid || uid != child.id.euid) {
            return Err(EPERM);
        }
        if request == 16 {
            if child.trace.attached {
                return Err(EPERM);
            }
            child.trace.attached = true;
            child.post(19);
            return Ok(0);
        }
        if !child.trace.attached || (request != 8 && !matches!(child.state, State::Stopped(_))) {
            return Err(ESRCH);
        }
        match request {
            1..=3 => {
                let mut word = [0; 4];
                if request == 3 {
                    if !addr.is_multiple_of(4) {
                        return Err(EIO);
                    }
                    let value = match addr / 4 {
                        7..=10 | 16 => child.frame.ss,
                        11 => child.trace.original,
                        13 => child.frame.cs,
                        v => *reg(&mut child.frame, v)?,
                    };
                    word = (value as u32).to_le_bytes();
                } else {
                    child.space.read(addr, &mut word)?;
                }
                self.tasks[i].space.write(&mut self.mem, data, &word)?;
            }
            4 | 5 => child
                .space
                .write(&mut self.mem, addr, &(data as u32).to_le_bytes())?,
            6 => {
                if !addr.is_multiple_of(4) {
                    return Err(EIO);
                }
                let slot = reg(&mut child.frame, addr / 4)?;
                *slot = if addr / 4 == 14 {
                    (*slot & !0xdd5) | (data & 0xdd5)
                } else {
                    data as u32 as usize
                };
            }
            7 | 9 | 17 | 24 => {
                if data > 32 {
                    return Err(EIO);
                }
                child.trace.attached = request != 17;
                child.trace.syscall = request == 24;
                child.trace.resume = data != 0;
                child.frame.flags =
                    (child.frame.flags & !0x100) | if request == 9 { 0x100 } else { 0 };
                child.state = State::Ready;
                if data != 0 {
                    child.post(data);
                }
            }
            8 => child.post(9),
            _ => return Err(EIO),
        }
        Ok(0)
    }
    pub fn cpu_control(&mut self, op: usize, a: usize, b: usize, c: usize) -> Result<usize> {
        let t = &mut self.tasks[self.current];
        match op {
            IOPL => {
                if a > 3 {
                    return Err(EINVAL);
                }
                if a > ((t.frame.flags >> 12) & 3) {
                    t.id.root()?;
                }
                t.frame.flags = (t.frame.flags & !0x3000) | (a << 12);
            }
            IOPERM => {
                let end = a
                    .checked_add(b)
                    .filter(|&v| v > a && v <= 1024)
                    .ok_or(EINVAL)?;
                if c != 0 {
                    t.id.root()?;
                }
                for port in a..end {
                    let bit = 1 << (port % 8);
                    let byte = &mut t.cpu.deny[port / 8];
                    if c == 0 {
                        *byte |= bit;
                    } else {
                        *byte &= !bit;
                    }
                }
            }
            MODIFY_LDT if a == 0 => {
                if t.cpu.ldt.iter().all(|&d| d == 0) {
                    return Ok(0);
                }
                let mut out = [0u8; 256];
                for (dst, d) in out.as_chunks_mut::<8>().0.iter_mut().zip(t.cpu.ldt) {
                    dst.copy_from_slice(&d.to_le_bytes());
                }
                let n = c.min(out.len());
                t.space.write(&mut self.mem, b, &out[..n])?;
                return Ok(n);
            }
            MODIFY_LDT if a == 1 && c == 16 => {
                let mut raw = [0; 16];
                t.space.read(b, &mut raw)?;
                let [index, base, limit, flags] = core::array::from_fn(|i| {
                    u32::from_le_bytes(raw.as_chunks::<4>().0[i]) as usize
                });
                let slot = t.cpu.ldt.get_mut(index).ok_or(EINVAL)?;
                let contents = (flags >> 1) & 3;
                if contents >= 2 || limit > 0xfffff || flags > 31 {
                    return Err(EINVAL);
                }
                if base == 0 && limit == 0 {
                    *slot = 0;
                    return Ok(0);
                }
                let end = if flags & 16 != 0 {
                    (limit << 12) | 4095
                } else {
                    limit
                };
                if base + end >= 0xc000_0000 {
                    return Err(EINVAL);
                }
                let access = 0xf0 | (contents << 2) | (((flags >> 3) & 1) ^ 1) << 1;
                *slot = ((limit & 0xffff)
                    | ((base & 0xffffff) << 16)
                    | (access << 40)
                    | ((limit & 0xf0000) << 32)
                    | ((flags & 1) << 54)
                    | ((flags & 16) << 51)
                    | ((base & 0xff000000) << 32)) as u64;
            }
            _ => return Err(EINVAL),
        }
        Ok(0)
    }
}
