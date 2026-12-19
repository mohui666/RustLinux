//! Debugging a child process and maintaining the x86 task-local CPU state.
mod kcmp;
use crate::{
    arch::{Frame, xstate},
    memory::user_range,
    process::{Kernel, State, Task},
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
    pub rseq: crate::system::rseq::Rseq,
    pub fs_base: usize,
    pub gs_base: usize,
    pub deny: [u8; 128],
    pub ldt: [u64; 32],
}
impl Default for Cpu {
    fn default() -> Self {
        Self {
            rseq: crate::system::rseq::Rseq::default(),
            fs_base: 0,
            gs_base: 0,
            deny: [0xff; 128],
            ldt: [0; 32],
        }
    }
}

const GETREGS: usize = 12;
const SETREGS: usize = 13;
const GETFPREGS: usize = 14;
const SETFPREGS: usize = 15;
const GETREGSET: usize = 0x4204;
const SETREGSET: usize = 0x4205;
const GET_RSEQ_CONFIGURATION: usize = 0x420f;
const PRSTATUS: usize = 1;
const FPREGSET: usize = 2;
const XSTATE: usize = 0x202;
const GPRS: usize = 27;
const USER_FLAGS: usize = 0x25_0dd5;

impl Task {
    // user_regs_struct, including orig_rax, the TLS bases, and the selectors
    // actually loaded by the long-mode switch code in entry.S.
    fn registers(&self) -> [usize; GPRS] {
        let f = self.frame;
        [
            f.r15,
            f.r14,
            f.r13,
            f.r12,
            f.rbp,
            f.rbx,
            f.r11,
            f.r10,
            f.r9,
            f.r8,
            f.rax,
            f.rcx,
            f.rdx,
            f.rsi,
            f.rdi,
            self.trace.original,
            f.rip,
            f.cs,
            f.flags,
            f.rsp,
            f.ss,
            self.cpu.fs_base,
            self.cpu.gs_base,
            f.ss,
            f.ss,
            0,
            0,
        ]
    }
    fn set_registers(&mut self, r: [usize; GPRS]) -> Result<()> {
        let [
            r15,
            r14,
            r13,
            r12,
            rbp,
            rbx,
            r11,
            r10,
            r9,
            r8,
            rax,
            rcx,
            rdx,
            rsi,
            rdi,
            original,
            rip,
            cs,
            flags,
            rsp,
            ss,
            fs_base,
            gs_base,
            ds,
            es,
            fs,
            gs,
        ] = r;
        // Validate every field before changing any part of the saved task.
        // No selector changes, new IOPL, kernel pointers or noncanonical
        // addresses can reach IRETQ or the MSR restore path.
        if [cs, ss, ds, es, fs, gs] != [0x23, 0x1b, 0x1b, 0x1b, 0, 0]
            || (flags ^ self.frame.flags) & !USER_FLAGS != 0
            || flags & 0x202 != 0x202
            || !user_range(rip, rip.saturating_add(1))
            || !user_range(rsp.saturating_sub(1), rsp)
            || fs_base >= 1 << 47
            || gs_base >= 1 << 47
        {
            return Err(EIO);
        }
        self.frame = Frame {
            r15,
            r14,
            r13,
            r12,
            rbp,
            rbx,
            r11,
            r10,
            r9,
            r8,
            rax,
            rcx,
            rdx,
            rsi,
            rdi,
            rip,
            flags,
            rsp,
            ..self.frame
        };
        self.trace.original = original;
        self.cpu.fs_base = fs_base;
        self.cpu.gs_base = gs_base;
        Ok(())
    }
    // Landlock permits tracing only within this domain and descendants.
    pub(crate) fn can_trace_domain(&self, target: &Self) -> bool {
        self.landlock & !target.landlock == 0
    }
    // PTRACE_MODE_ATTACH_REALCREDS is shared by ptrace and pidfd_getfd.
    // Read the caller's real IDs, not effective or filesystem identities.
    pub(crate) fn may_attach(&self, target: &Self) -> bool {
        if !self.can_trace_domain(target) {
            return false;
        }
        let id = target.id;
        self.tgid == target.tgid
            || self.id.has(crate::system::caps::SYS_PTRACE)
            || (!target.nondumpable
                && [id.uid, id.euid, id.saved_uid] == [self.id.uid; 3]
                && [id.gid, id.egid, id.saved_gid] == [self.id.gid; 3]
                && id.caps.permitted & !self.id.caps.permitted == 0)
    }
    fn may_trace(&self, child: &Self) -> bool {
        self.tgid != child.tgid && self.may_attach(child)
    }
}
impl Kernel<'_> {
    pub fn arch_prctl(&mut self, code: usize, addr: usize) -> Result<usize> {
        let task = &mut self.tasks[self.current];
        match code {
            0x1001 | 0x1002 => {
                if addr >= 1 << 47 {
                    return Err(EPERM);
                }
                if code == 0x1002 {
                    task.cpu.fs_base = addr;
                } else {
                    task.cpu.gs_base = addr;
                }
            }
            0x1003 | 0x1004 => {
                let base = if code == 0x1003 {
                    task.cpu.fs_base
                } else {
                    task.cpu.gs_base
                };
                task.space.write(&mut self.mem, addr, &base.to_le_bytes())?;
            }
            // All supported components are enabled at exec, with no
            // dynamic supervisor or large tile state on this CPU.
            0x1021 | 0x1022 => {
                task.space
                    .write(&mut self.mem, addr, &xstate::features().to_le_bytes())?
            }
            0x1023 if addr < 19 => return Err(EOPNOTSUPP),
            _ => return Err(EINVAL),
        }
        Ok(0)
    }

    fn ptrace_regs(&mut self, j: usize, request: usize, addr: usize, data: usize) -> Result<usize> {
        let set = matches!(request, SETREGS | SETFPREGS | SETREGSET);
        let kind = match request {
            GETREGS | SETREGS => PRSTATUS,
            GETFPREGS | SETFPREGS => FPREGSET,
            _ => addr,
        };
        let mut image = self.tasks[j].fpu.regset();
        let bytes = &mut image.0;
        let len = match kind {
            PRSTATUS => {
                for (out, n) in bytes
                    .as_chunks_mut::<8>()
                    .0
                    .iter_mut()
                    .zip(self.tasks[j].registers())
                {
                    *out = n.to_le_bytes();
                }
                8 * GPRS
            }
            FPREGSET => xstate::HEADER,
            XSTATE => xstate::size(),
            _ => return Err(EINVAL),
        };
        let vector = matches!(request, GETREGSET | SETREGSET);
        let caller = &mut self.tasks[self.current].space;
        let (base, count) = if vector {
            let mut raw = [0; 16];
            caller.read(data, &mut raw)?;
            let w = raw.as_chunks::<8>().0;
            let size = usize::from_le_bytes(w[1]);
            if !size.is_multiple_of(8) {
                return Err(EINVAL);
            }
            caller.check_write(&mut self.mem, data + 8, 8)?;
            (usize::from_le_bytes(w[0]), size.min(len))
        } else {
            (data, len)
        };
        if set {
            if count != len && kind != PRSTATUS {
                return Err(if kind == XSTATE { EFAULT } else { EINVAL });
            }
            caller.read(base, &mut bytes[..count])?;
            let child = &mut self.tasks[j];
            if kind == PRSTATUS {
                let words = bytes.as_chunks::<8>().0;
                child.set_registers(core::array::from_fn(|n| usize::from_le_bytes(words[n])))?;
            } else {
                if kind == FPREGSET {
                    image.bits(image.used() | 3);
                }
                image.validate()?;
                child.fpu = image;
            }
        } else {
            caller.write(&mut self.mem, base, &bytes[..count])?;
        }
        if vector {
            self.tasks[self.current]
                .space
                .write(&mut self.mem, data + 8, &count.to_le_bytes())?;
        }
        Ok(0)
    }
    pub fn ptrace(
        &mut self,
        request: usize,
        pid: usize,
        addr: usize,
        data: usize,
    ) -> Result<usize> {
        let i = self.current;
        if request == 0 {
            let child = &self.tasks[i];
            if child.trace.attached
                || i == 0
                || !self.tasks.iter().any(|p| {
                    p.pid == child.ppid
                        && !matches!(p.state, State::Free | State::Zombie(_))
                        && p.may_trace(child)
                })
            {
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
        if !self.tasks[i].may_trace(&self.tasks[j]) {
            return Err(EPERM);
        }
        let child = &mut self.tasks[j];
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
                let mut word = [0u8; 8];
                if request == 3 {
                    if !addr.is_multiple_of(8) {
                        return Err(EIO);
                    }
                    word = child.registers().get(addr / 8).ok_or(EIO)?.to_le_bytes();
                } else {
                    child.space.read(addr, &mut word).map_err(|_| EIO)?;
                }
                self.tasks[i].space.write(&mut self.mem, data, &word)?;
            }
            4 | 5 => child
                .space
                .write(&mut self.mem, addr, &data.to_le_bytes())
                .map_err(|_| EIO)?,
            6 => {
                if !addr.is_multiple_of(8) {
                    return Err(EIO);
                }
                let mut regs = child.registers();
                *regs.get_mut(addr / 8).ok_or(EIO)? = data;
                child.set_registers(regs)?;
            }
            GET_RSEQ_CONFIGURATION => {
                let config = child.cpu.rseq.configuration();
                self.tasks[i].space.write(
                    &mut self.mem,
                    data,
                    &config[..addr.min(config.len())],
                )?;
                return Ok(config.len());
            }
            GETREGS | SETREGS | GETFPREGS | SETFPREGS | GETREGSET | SETREGSET => {
                return self.ptrace_regs(j, request, addr, data);
            }
            7 | 9 | 17 | 24 => {
                if data > 64 {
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
                    t.id.require(crate::system::caps::SYS_RAWIO)?;
                }
                t.frame.flags = (t.frame.flags & !0x3000) | (a << 12);
            }
            IOPERM => {
                let end = a
                    .checked_add(b)
                    .filter(|&v| v > a && v <= 1024)
                    .ok_or(EINVAL)?;
                if c != 0 {
                    t.id.require(crate::system::caps::SYS_RAWIO)?;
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
