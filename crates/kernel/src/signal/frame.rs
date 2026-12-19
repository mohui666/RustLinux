//! x86-64 rt_sigframe with the native 64-bit ucontext and an aligned
//! XSAVE area. The caller's red zone is untouched, including on nesting.
use super::*;
use crate::{
    arch::{self, Frame, xstate},
    memory::{Memory, user_range},
};

const SS_ONSTACK: u32 = 1;
const SS_DISABLE: u32 = 2;
const SS_AUTODISARM: u32 = 1 << 31;
const MIN_STACK: usize = 2048;
const MAGIC1: u32 = 0x4650_5853;
const MAGIC2: u32 = 0x4650_5845;
pub fn minimum_stack() -> usize {
    (SIZE + 15 + xstate::size() + 4 + 63).next_multiple_of(16)
}
const UC: usize = 8;
const STACK: usize = UC + 16;
const MCONTEXT: usize = STACK + 24;
const MASK: usize = MCONTEXT + 256;
const INFO: usize = MASK + 8;
const SIZE: usize = INFO + 128;
const _: () = assert!(MCONTEXT == 48 && MASK == 304 && INFO == 312 && SIZE == 440);

#[derive(Default, Clone, Copy)]
pub(super) struct AltStack {
    base: usize,
    len: usize,
    flags: u32,
}
impl AltStack {
    fn contains(self, sp: usize) -> bool {
        sp > self.base && sp <= self.base + self.len
    }
    fn encode(self, sp: usize) -> [u8; 24] {
        let mut data = [0; 24];
        let state = if self.len == 0 {
            SS_DISABLE
        } else {
            self.flags | u32::from(self.contains(sp))
        };
        data[..8].copy_from_slice(&self.base.to_le_bytes());
        data[8..12].copy_from_slice(&state.to_le_bytes());
        data[16..].copy_from_slice(&self.len.to_le_bytes());
        data
    }
    fn decode(raw: &[u8], restore: bool) -> Result<Self> {
        let words = raw.as_chunks::<8>().0;
        let base = usize::from_le_bytes(words[0]);
        let mut flags = usize::from_le_bytes(words[1]) as u32;
        let len = usize::from_le_bytes(words[2]);
        if restore {
            flags &= !SS_ONSTACK;
        }
        if flags == SS_DISABLE {
            return Ok(Self::default());
        }
        if flags & !SS_AUTODISARM != 0 {
            return Err(EINVAL);
        }
        if len < MIN_STACK {
            return Err(ENOMEM);
        }
        if !user_range(base, base.checked_add(len).ok_or(EFAULT)?) {
            return Err(EFAULT);
        }
        Ok(Self { base, len, flags })
    }
}
impl Task {
    pub(super) fn altstack(&mut self, mem: &mut Memory, new: usize, old: usize) -> Result<usize> {
        let stack = self.signals.alt;
        let next = if new != 0 {
            if stack.contains(self.frame.rsp) {
                return Err(EPERM);
            }
            let mut data = [0; 24];
            self.space.read(new, &mut data)?;
            AltStack::decode(&data, false)?
        } else {
            stack
        };
        if old != 0 {
            self.space.write(mem, old, &stack.encode(self.frame.rsp))?;
        }
        self.signals.alt = next;
        Ok(0)
    }
    pub(super) fn handler(
        &mut self,
        mem: &mut Memory,
        sig: usize,
        a: Action,
        info: Info,
    ) -> Result<()> {
        let f = self.frame;
        if !user_range(a.handler, a.handler.saturating_add(1))
            || a.flags & RESTORER == 0
            || !user_range(a.restorer, a.restorer.saturating_add(1))
        {
            return Err(EFAULT);
        }
        let s = &mut self.signals;
        let stack = s.alt;
        let active = stack.contains(f.rsp);
        let switch = a.flags & ONSTACK != 0 && stack.len != 0 && !active;
        let top = if switch {
            stack.base + stack.len
        } else {
            f.rsp.checked_sub(128).ok_or(EFAULT)?
        };
        let bytes = xstate::size();
        let fp = top.checked_sub(bytes + 4).ok_or(EFAULT)? & !63;
        // An ordinary SysV function starts eight bytes below a 16-byte boundary.
        let base = (fp.checked_sub(SIZE).ok_or(EFAULT)? & !15)
            .checked_sub(8)
            .ok_or(EFAULT)?;
        if (active || switch) && base < stack.base {
            return Err(EFAULT);
        }
        let saved_mask = s.suspended.unwrap_or(s.mask);
        let mut data = [0u8; SIZE];
        data[..8].copy_from_slice(&a.restorer.to_le_bytes());
        // UC_FP_XSTATE | UC_SIGCONTEXT_SS | UC_STRICT_RESTORE_SS.
        data[UC..UC + 8].copy_from_slice(&7usize.to_le_bytes());
        data[STACK..MCONTEXT].copy_from_slice(&stack.encode(f.rsp));
        let segments = f.cs | f.ss << 48;
        let fault = if info.fault { info.value } else { 0 };
        let gregs = [
            f.r8,
            f.r9,
            f.r10,
            f.r11,
            f.r12,
            f.r13,
            f.r14,
            f.r15,
            f.rdi,
            f.rsi,
            f.rbp,
            f.rbx,
            f.rdx,
            f.rax,
            f.rcx,
            f.rsp,
            f.rip,
            f.flags,
            segments,
            f.error,
            f.vector,
            saved_mask as usize,
            fault,
            fp,
        ];
        for (slot, value) in data[MCONTEXT..]
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(gregs)
        {
            *slot = value.to_le_bytes();
        }
        data[MASK..INFO].copy_from_slice(&saved_mask.to_le_bytes());
        data[INFO..].copy_from_slice(&info.bytes(sig));
        let mut image = self.fpu;
        image.bits(image.used() | 3);
        image.0[464..468].copy_from_slice(&MAGIC1.to_le_bytes());
        image.0[468..472].copy_from_slice(&((bytes + 4) as u32).to_le_bytes());
        image.0[472..480].copy_from_slice(&xstate::features().to_le_bytes());
        image.0[480..484].copy_from_slice(&(bytes as u32).to_le_bytes());
        // The interrupted thread might have disabled writes to its stack.
        // Keep the original PKRU in the frame and reset it for the handler.
        self.space.update_pkru(0);
        let result = (|| {
            self.space.check_write(mem, base, fp + bytes + 4 - base)?;
            self.space.write(mem, fp, &image.0[..bytes])?;
            self.space.write(mem, fp + bytes, &MAGIC2.to_le_bytes())?;
            self.space.write(mem, base, &data)
        })();
        self.space.update_pkru(self.fpu.pkru());
        result?;
        if switch && stack.flags & SS_AUTODISARM != 0 {
            s.alt = AltStack::default();
        }
        s.suspended = None;
        s.mask |= a.mask;
        if a.flags & NODEFER == 0 {
            s.mask |= bit(sig);
        }
        let mut frame = f;
        frame.rip = a.handler;
        frame.rsp = base;
        frame.rdi = sig;
        frame.rsi = base + INFO;
        frame.rdx = base + UC;
        frame.rax = 0;
        frame.flags &= !(0x100 | 0x400 | 0x10000);
        self.frame = frame;
        self.fpu = arch::Fpu::default();
        self.space.update_pkru(self.fpu.pkru());
        Ok(())
    }
    pub fn restore(&mut self) -> Result<()> {
        // The handler's RET has already consumed the restorer pointer.
        let base = self.frame.rsp.checked_sub(8).ok_or(EFAULT)?;
        let mut data = [0u8; INFO];
        self.space.read(base, &mut data)?;
        let stack = AltStack::decode(&data[STACK..MCONTEXT], true)?;
        let words = data[MCONTEXT..MASK].as_chunks::<8>().0;
        let g = |n: usize| usize::from_le_bytes(words[n]);
        let mask =
            u64::from_le_bytes(data[MASK..INFO].try_into().map_err(|_| EFAULT)?) & !UNBLOCKABLE;
        // Never trust selectors or privilege bits from the user stack.
        if (g(18) & 0xffff) != 0x23
            || g(18) >> 48 != 0x1b
            || !user_range(g(16), g(16).saturating_add(1))
            || !user_range(g(15).saturating_sub(1), g(15))
        {
            return Err(EFAULT);
        }
        let frame = Frame {
            r8: g(0),
            r9: g(1),
            r10: g(2),
            r11: g(3),
            r12: g(4),
            r13: g(5),
            r14: g(6),
            r15: g(7),
            rdi: g(8),
            rsi: g(9),
            rbp: g(10),
            rbx: g(11),
            rdx: g(12),
            rax: g(13),
            rcx: g(14),
            rsp: g(15),
            rip: g(16),
            flags: 0x202 | (g(17) & 0x50dd5) | (self.frame.flags & 0x3000),
            cs: 0x23,
            ss: 0x1b,
            ..Frame::default()
        };
        let mut fpu = arch::Fpu::default();
        if g(23) != 0 {
            let fp = g(23);
            self.space.read(fp, &mut fpu.0[..xstate::HEADER])?;
            let bytes = fpu.word(480) as usize;
            let mut tail = [0; 4];
            let extended = if fpu.word(464) == MAGIC1
                && (576..=xstate::size()).contains(&bytes)
                && bytes <= fpu.word(468) as usize
            {
                self.space
                    .read(fp.checked_add(bytes).ok_or(EFAULT)?, &mut tail)?;
                tail == MAGIC2.to_le_bytes()
            } else {
                false
            };
            if extended {
                if !fp.is_multiple_of(64) {
                    return Err(EFAULT);
                }
                let mask = u64::from_le_bytes(fpu.0[472..480].try_into().map_err(|_| EFAULT)?);
                self.space
                    .read(fp + xstate::HEADER, &mut fpu.0[xstate::HEADER..bytes])?;
                if fpu.used() & !xstate::features() != 0 {
                    return Err(EINVAL);
                }
                fpu.bits(fpu.used() & mask);
            } else {
                fpu.bits(3);
            }
            fpu.validate()?;
        }
        self.frame = frame;
        self.signals.mask = mask;
        self.signals.alt = stack;
        self.fpu = fpu;
        self.space.update_pkru(self.fpu.pkru());
        Ok(())
    }
}
