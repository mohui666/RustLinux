//! signalfd has its own fixed-width 128-byte record. It consumes the
//! calling thread's queue and the process queue, just like sigtimedwait.
use super::*;
const RECORD: usize = 128;

impl Info {
    fn fd_record(self, sig: usize) -> [u8; RECORD] {
        let mut raw = [0u8; RECORD];
        let words = raw.as_chunks_mut::<4>().0;
        words[0] = (sig as u32).to_le_bytes();
        words[1] = self.errno.to_le_bytes();
        words[2] = self.code.to_le_bytes();
        if self.fault {
            if sig == 31 {
                words[21] = self.pid.to_le_bytes();
                words[24] = self.uid.to_le_bytes();
                raw[88..96].copy_from_slice(&self.value.to_le_bytes());
            } else {
                raw[72..80].copy_from_slice(&self.value.to_le_bytes());
            }
            return raw;
        }
        if self.timer {
            words[6] = self.pid.to_le_bytes();
            words[8] = self.uid.to_le_bytes();
        } else {
            words[3] = self.pid.to_le_bytes();
            words[4] = self.uid.to_le_bytes();
        }
        if sig == CHILD && (1..=6).contains(&self.code) {
            words[10] = (self.value as u32).to_le_bytes();
            raw[56..64].copy_from_slice(&self.child_time[0].to_le_bytes());
            raw[64..72].copy_from_slice(&self.child_time[1].to_le_bytes());
        } else if self.timer || self.code < 0 {
            words[11] = (self.value as u32).to_le_bytes();
            raw[48..56].copy_from_slice(&self.value.to_le_bytes());
        }
        raw
    }
}

impl Task {
    pub fn signalfd_ready(&self, mask: u64) -> bool {
        self.signals.takeable(mask & !UNBLOCKABLE).is_some()
    }
}
impl Kernel<'_> {
    pub fn read_signalfd(
        &mut self,
        mask: u64,
        addr: usize,
        len: usize,
        nonblock: bool,
    ) -> Result<usize> {
        if len < RECORD {
            return Err(EINVAL);
        }
        let i = self.current;
        let mut filled = 0;
        while len - filled >= RECORD {
            let task = &mut self.tasks[i];
            let Some(sig) = task.signals.takeable(mask & !UNBLOCKABLE) else {
                if filled != 0 {
                    break;
                }
                if nonblock {
                    return Err(EAGAIN);
                }
                if task.pending_signal() {
                    return Err(EINTR);
                }
                task.state = State::Io;
                break;
            };
            let out = addr.checked_add(filled).ok_or(EFAULT)?;
            if let Err(e) = task.space.check_write(&mut self.mem, out, RECORD) {
                if filled != 0 {
                    break;
                }
                return Err(e);
            }
            let info = self.take_info(i, sig);
            self.tasks[i]
                .space
                .write(&mut self.mem, out, &info.fd_record(sig))?;
            filled += RECORD;
        }
        Ok(filled)
    }
}
