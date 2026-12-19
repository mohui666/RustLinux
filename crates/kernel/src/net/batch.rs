//! A native mmsghdr holds the 56-byte msghdr, a u32 msg_len and four
//! padding bytes. Only completed records get a length. A sleeping task
//! resumes at its first unfinished record, with the original deadline.
use super::*;
use message::{MAX_IOV, MSG_DONTWAIT};

const MSG_WAITFORONE: usize = 0x10000;
const RECORD: usize = 64;
const LEN_OFFSET: usize = 56;
const SECOND: u64 = 1_000_000_000;

#[derive(Clone, Copy)]
pub struct Batch {
    pub completed: usize,
    deadline: Option<u64>,
}

impl Kernel<'_> {
    pub(super) fn socket_batch(
        &mut self,
        op: usize,
        [fd, base, count, flags, timeout, _]: [usize; 6],
    ) -> Result<usize> {
        let task = self.current;
        let recv = op == RECVMMSG;
        let single = if recv { RECVMSG } else { SENDMSG };
        let limit = (count as u32 as usize).min(MAX_IOV);
        let mut batch = self.tasks[task].batch.take().unwrap_or(Batch {
            completed: 0,
            deadline: None,
        });
        self.socket_fd(fd)?;
        if recv && timeout != 0 {
            let space = &mut self.tasks[task].space;
            space.check_write(&mut self.mem, timeout, 16)?;
            if batch.deadline.is_none() {
                let mut raw = [0; 16];
                space.read(timeout, &mut raw)?;
                let duration = crate::time::decode(raw)?;
                batch.deadline = Some(self.clock_ns(1)?.saturating_add(duration));
            }
        }
        while batch.completed < limit {
            let expired = batch
                .deadline
                .is_some_and(|t| crate::timer::monotonic_ns() >= t);
            if expired && batch.completed != 0 {
                break;
            }
            let mut mode = flags;
            if recv && flags & MSG_WAITFORONE != 0 {
                mode &= !MSG_WAITFORONE;
                if batch.completed != 0 {
                    mode |= MSG_DONTWAIT;
                }
            }
            let result = self.batch_record(single, fd, base, batch.completed, mode);
            match result {
                Ok(_) if self.tasks[task].state == State::Io => {
                    if expired {
                        self.tasks[task].state = State::Ready;
                        break;
                    }
                    self.tasks[task].batch = Some(batch);
                    return Ok(0);
                }
                Ok(short) => {
                    batch.completed += 1;
                    if short {
                        break;
                    }
                }
                Err(_) if batch.completed != 0 => break,
                Err(error) => return Err(error),
            }
        }
        if let Some(end) = batch.deadline {
            let left = end.saturating_sub(self.clock_ns(1)?);
            let mut raw = [0; 16];
            raw[..8].copy_from_slice(&(left / SECOND).to_le_bytes());
            raw[8..].copy_from_slice(&(left % SECOND).to_le_bytes());
            self.tasks[task].space.write(&mut self.mem, timeout, &raw)?;
        }
        Ok(batch.completed)
    }

    fn batch_record(
        &mut self,
        op: usize,
        fd: usize,
        base: usize,
        index: usize,
        flags: usize,
    ) -> Result<bool> {
        let header = base.checked_add(index * RECORD).ok_or(EFAULT)?;
        let len = header.checked_add(LEN_OFFSET).ok_or(EFAULT)?;
        let task = self.current;
        self.tasks[task].space.check_write(&mut self.mem, len, 4)?;
        let (n, short) = self.socket_message(op, [fd, header, flags, 0, 0, 0])?;
        if self.tasks[task].state != State::Io {
            self.tasks[task]
                .space
                .write(&mut self.mem, len, &(n as u32).to_le_bytes())?;
        }
        Ok(short)
    }
}
