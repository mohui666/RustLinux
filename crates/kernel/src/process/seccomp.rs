//! Per-thread syscall confinement. Filters are immutable once published.
//! Fork copies only a handle and exec keeps the chain; the next installation
//! reclaims filters no longer reachable from a live task.
mod bpf;

use super::{Kernel, Task};
use crate::{arch::Frame, system::caps::SYS_ADMIN};
use core::fmt::Write;
use shared::abi::*;

const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;
const TSYNC: usize = 1;
const LOG_FAILURES: usize = 2;
const TSYNC_ESRCH: usize = 16;
const KILL_PROCESS: u32 = 0x8000_0000;
const KILL_THREAD: u32 = 0;
const TRAP: u32 = 0x0003_0000;
const ERRNO: u32 = 0x0005_0000;
const USER_NOTIF: u32 = 0x7fc0_0000;
const TRACE: u32 = 0x7ff0_0000;
const LOG: u32 = 0x7ffc_0000;
const ALLOW: u32 = 0x7fff_0000;
const ACTION: u32 = 0xffff_0000;
const ENTRIES: usize = u64::BITS as usize;

#[derive(Clone, Copy, Default)]
pub struct Policy {
    strict: bool,
    head: Option<u8>,
    count: u8,
}
impl Policy {
    pub fn mode(self) -> usize {
        if self.strict {
            1
        } else if self.head.is_some() {
            2
        } else {
            0
        }
    }
    pub fn count(self) -> usize {
        self.count.into()
    }
}

#[derive(Clone, Copy)]
struct Entry {
    start: usize,
    len: usize,
    previous: Option<u8>,
    log: bool,
}
pub struct Programs {
    code: [u8; bpf::MAX * 8],
    entries: [Option<Entry>; ENTRIES],
}
impl Programs {
    pub const fn new() -> Self {
        Self {
            code: [0; bpf::MAX * 8],
            entries: [None; ENTRIES],
        }
    }

    fn ancestors(&self, mut head: Option<u8>) -> Result<u64> {
        let mut seen = 0;
        while let Some(slot) = head {
            if seen & (1u64 << slot) != 0 {
                return Err(EIO);
            }
            seen |= 1u64 << slot;
            head = self.entries[slot as usize].ok_or(EIO)?.previous;
        }
        Ok(seen)
    }

    fn reserve(&mut self, tasks: &[Task], len: usize) -> Result<(usize, usize)> {
        let mut keep = 0;
        for task in tasks.iter().filter(|t| t.alive()) {
            keep |= self.ancestors(task.seccomp.head)?;
        }
        for (index, entry) in self.entries.iter_mut().enumerate() {
            if keep & (1u64 << index) == 0 {
                *entry = None;
            }
        }
        let slot = self
            .entries
            .iter()
            .position(Option::is_none)
            .ok_or(ENOMEM)?;
        // Move in ascending address order; no live source can be overwritten.
        // The fixed slot numbers are stable even when the byte ranges move.
        let mut end = 0;
        while keep != 0 {
            let (index, entry) = self
                .entries
                .iter_mut()
                .enumerate()
                .filter(|(n, _)| keep & (1u64 << n) != 0)
                .filter_map(|(n, slot)| Some((n, slot.as_mut()?)))
                .min_by_key(|(_, entry)| entry.start)
                .ok_or(EIO)?;
            self.code
                .copy_within(entry.start..entry.start + entry.len, end);
            entry.start = end;
            end += entry.len;
            keep &= !(1u64 << index);
        }
        if end + len > self.code.len() {
            return Err(ENOMEM);
        }
        Ok((slot, end))
    }

    fn evaluate(&self, mut head: Option<u8>, frame: &Frame) -> (u32, bool) {
        let mut data = [0; bpf::WORDS];
        data[0] = frame.rax as u32;
        data[1] = AUDIT_ARCH_X86_64;
        let native = [
            frame.rip, frame.rdi, frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9,
        ];
        for (words, value) in data[2..].as_chunks_mut::<2>().0.iter_mut().zip(native) {
            words[0] = value as u32;
            words[1] = (value >> 32) as u32;
        }
        let mut decision = (ALLOW, false);
        let mut remaining = ENTRIES;
        while let Some(slot) = head {
            // A missing or cyclic chain cannot justify allowing a syscall.
            let Some(entry) = self.entries[slot as usize].filter(|_| remaining > 0) else {
                return (KILL_PROCESS, true);
            };
            remaining -= 1;
            let code = &self.code[entry.start..entry.start + entry.len];
            let result = bpf::run(code.as_chunks::<8>().0, &data);
            let action = result & ACTION;
            if !matches!(
                action,
                KILL_PROCESS | KILL_THREAD | TRAP | ERRNO | USER_NOTIF | TRACE | LOG | ALLOW
            ) {
                return (KILL_PROCESS, entry.log);
            }
            // Newest wins ties. Linux orders actions as signed values so
            // KILL_PROCESS outranks KILL_THREAD independently of data bits.
            if (action as i32) < ((decision.0 & ACTION) as i32) {
                decision = (result, entry.log);
            }
            head = entry.previous;
        }
        decision
    }
}

impl Kernel<'_> {
    pub fn seccomp(&mut self, op: usize, flags: usize, arg: usize) -> Result<usize> {
        let task = &mut self.tasks[self.current];
        match op {
            0 if flags == 0 && arg == 0 && task.seccomp.mode() == 0 => {
                task.seccomp.strict = true;
            }
            1 => return self.install_filter(flags, arg),
            2 if flags == 0 => {
                let mut raw = [0; 4];
                task.space.read(arg, &mut raw)?;
                match u32::from_le_bytes(raw) {
                    KILL_PROCESS | KILL_THREAD | TRAP | ERRNO | LOG | ALLOW => {}
                    _ => return Err(EOPNOTSUPP),
                }
            }
            3 if flags == 0 => return Err(EOPNOTSUPP),
            _ => return Err(EINVAL),
        }
        Ok(0)
    }

    fn install_filter(&mut self, flags: usize, arg: usize) -> Result<usize> {
        if flags & !(TSYNC | LOG_FAILURES | TSYNC_ESRCH) != 0
            || (flags & TSYNC_ESRCH != 0 && flags & TSYNC == 0)
        {
            return Err(EINVAL);
        }
        let i = self.current;
        let task = &self.tasks[i];
        let (old, nnp, group) = (task.seccomp, task.no_new_privs, task.tgid);
        if old.strict {
            return Err(EINVAL);
        }
        if !nnp && !task.id.has(SYS_ADMIN) {
            return Err(EACCES);
        }
        // sock_fprog on x86-64 has a u16 length and six bytes of padding.
        let mut header = [0; 16];
        task.space.read(arg, &mut header)?;
        let count = u16::from_le_bytes([header[0], header[1]]) as usize;
        let ptr = usize::from_le_bytes(header.as_chunks::<8>().0[1]);
        if !(1..=bpf::MAX).contains(&count) {
            return Err(EINVAL);
        }
        let len = count * 8;
        let (slot, start) = self.filters.reserve(&self.tasks, len)?;
        let code = &mut self.filters.code[start..start + len];
        task.space.read(ptr, code)?;
        bpf::validate(code.as_chunks::<8>().0)?;

        // A sibling may only move down its existing chain, never sideways
        // to a different policy. Complete the checks before publishing.
        let sync = flags & TSYNC != 0;
        if sync {
            let ancestors = self.filters.ancestors(old.head)?;
            for sibling in self.tasks.iter().filter(|t| t.tgid == group && t.alive()) {
                let policy = sibling.seccomp;
                if policy.strict || policy.head.is_some_and(|s| ancestors & (1u64 << s) == 0) {
                    return if flags & TSYNC_ESRCH != 0 {
                        Err(ESRCH)
                    } else {
                        Ok(sibling.pid)
                    };
                }
            }
        }
        self.filters.entries[slot] = Some(Entry {
            start,
            len,
            previous: old.head,
            log: flags & LOG_FAILURES != 0,
        });
        for (j, member) in self.tasks.iter_mut().enumerate() {
            if i == j || (sync && member.tgid == group && member.alive()) {
                member.seccomp = Policy {
                    strict: false,
                    head: Some(slot as u8),
                    count: old.count + 1,
                };
                member.no_new_privs |= nnp;
            }
        }
        Ok(0)
    }

    /// Gate every syscall including rt_sigreturn and private services.
    /// On denial the caller must not dispatch or overwrite the result.
    pub fn permit_syscall(&mut self) -> Result<bool> {
        let i = self.current;
        let task = &mut self.tasks[i];
        if task.seccomp.strict {
            if matches!(task.frame.rax, READ | WRITE | EXIT | SIGRETURN) {
                return Ok(true);
            }
            self.terminate(i, 9)?;
            return Ok(false);
        }
        if task.seccomp.head.is_none() {
            return Ok(true);
        }
        let (ret, log) = self.filters.evaluate(task.seccomp.head, &task.frame);
        let action = ret & ACTION;
        let data = ret & !ACTION;
        if action == LOG || (log && action != ALLOW) {
            let _ = writeln!(
                self.machine,
                "<5>seccomp pid={} syscall={} action={ret:#010x}",
                task.pid, task.frame.rax
            );
        }
        match action {
            ALLOW | LOG => return Ok(true),
            ERRNO => task.frame.rax = 0usize.wrapping_sub(data.min(4095) as usize),
            TRAP => task.seccomp_trap(data, AUDIT_ARCH_X86_64),
            // Neither a seccomp listener nor a tracing event is attached.
            USER_NOTIF | TRACE => task.frame.rax = ENOSYS as usize,
            KILL_THREAD => self.terminate(i, 31)?,
            _ => self.terminate_group(i, 31)?,
        }
        Ok(false)
    }
}
