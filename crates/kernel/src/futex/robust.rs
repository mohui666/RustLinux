//! x86-64 robust lists are untrusted user pointers. Walk a bounded snapshot
//! while the old address space is live. An invalid node must not block exit.
use super::{Kernel, MATCH_ALL};
use shared::abi::*;

const HEAD_SIZE: usize = 24;
const OWNER_MASK: u32 = 0x3fff_ffff;
const DIED: u32 = 1 << 30;
const WAITERS: u32 = 1 << 31;

impl Kernel<'_> {
    pub fn robust(&mut self, op: usize, a: usize, b: usize, c: usize) -> Result<usize> {
        let i = self.current;
        if op == SET_ROBUST_LIST {
            if b != HEAD_SIZE {
                return Err(EINVAL);
            }
            self.tasks[i].robust = a;
            return Ok(0);
        }
        let target = if a as i32 == 0 {
            i
        } else {
            self.tasks
                .iter()
                .position(|t| t.pid == a as u32 as usize && t.alive())
                .ok_or(ESRCH)?
        };
        let from = &self.tasks[i];
        let other = &self.tasks[target];
        if from.tgid != other.tgid
            && !from.id.has(crate::system::caps::SYS_PTRACE)
            && (from.id.uid != other.id.uid || from.id.euid != other.id.euid)
        {
            return Err(EPERM);
        }
        let head = other.robust;
        let space = &mut self.tasks[i].space;
        space.check_write(&mut self.mem, b, 8)?;
        space.write(&mut self.mem, c, &HEAD_SIZE.to_le_bytes())?;
        space.write(&mut self.mem, b, &head.to_le_bytes())?;
        Ok(0)
    }
    fn abandon_word(&mut self, i: usize, node: usize, offset: isize, pending: bool) -> Result<()> {
        // The low bit identifies priority-inheritance records. Do not
        // change an owner word whose kernel PI state is not implemented.
        if node & 1 != 0 {
            return Ok(());
        }
        let addr = node.checked_add_signed(offset).ok_or(EFAULT)?;
        let key = self.tasks[i].space.futex_key(&self.mem, addr, false)?;
        let value = self.read_word(i, addr)?;
        if pending && value & OWNER_MASK == 0 {
            self.wake(key, 1, MATCH_ALL);
        } else if value & OWNER_MASK == self.tasks[i].pid as u32 {
            let dead = (value & WAITERS) | DIED;
            self.tasks[i]
                .space
                .write(&mut self.mem, addr, &dead.to_le_bytes())?;
            if value & WAITERS != 0 {
                self.wake(key, 1, MATCH_ALL);
            }
        }
        Ok(())
    }
    fn abandon_list(&mut self, i: usize, head: usize) -> Result<()> {
        let mut bytes = [0; HEAD_SIZE];
        self.tasks[i].space.read(head, &mut bytes)?;
        let words = bytes.as_chunks::<8>().0;
        let mut next = usize::from_le_bytes(words[0]);
        let offset = isize::from_le_bytes(words[1]);
        let pending = usize::from_le_bytes(words[2]);
        for _ in 0..2048 {
            if next & !1 == head || next == 0 {
                break;
            }
            let mut link = [0; 8];
            let following = self.tasks[i].space.read(next & !1, &mut link);
            if next & !1 != pending & !1 {
                self.abandon_word(i, next, offset, false)?;
            }
            following?;
            next = usize::from_le_bytes(link);
        }
        if pending != 0 {
            self.abandon_word(i, pending, offset, true)?;
        }
        Ok(())
    }
    pub fn release_futexes(&mut self, i: usize) {
        self.tasks[i].futex = None;
        let head = core::mem::take(&mut self.tasks[i].robust);
        if head != 0 {
            let _ = self.abandon_list(i, head);
        }
        let clear = core::mem::take(&mut self.tasks[i].clear_tid);
        if clear != 0
            && self.tasks[i]
                .space
                .write(&mut self.mem, clear, &0u32.to_le_bytes())
                .is_ok()
            && let Ok(key) = self.tasks[i].space.futex_key(&self.mem, clear, false)
        {
            self.wake(key, 1, MATCH_ALL);
        }
    }
}
