//! Decode the LP64 iocb without assuming alignment of user buffers.
use super::*;

const RESFD: usize = 1;
const IOPRIO: usize = 2;
const POLL_REQUEST: usize = 5;

impl Kernel<'_> {
    pub(super) fn submit_aio(&mut self, slot: usize, count: usize, ptr: usize) -> Result<usize> {
        if count > isize::MAX as usize {
            return Err(EINVAL);
        }
        for i in 0..count {
            // Each accepted request consumes one ring credit, so the
            // offset stays bounded even for an untrusted submission count.
            let result = ptr
                .checked_add(i * 8)
                .ok_or(EFAULT)
                .and_then(|p| self.submit_one(slot, p));
            if let Err(e) = result {
                return if i == 0 { Err(e) } else { Ok(i) };
            }
        }
        Ok(count)
    }

    fn submit_one(&mut self, slot: usize, ptr: usize) -> Result<()> {
        let space = &self.tasks[self.current].space;
        let mut address = [0; 8];
        space.read(ptr, &mut address)?;
        let object = usize::from_le_bytes(address);
        let mut raw = [[0; 8]; 8];
        space.read(object, raw.as_flattened_mut())?;
        let [data, key, op, buf, count, offset, reserved, options] = raw.map(usize::from_le_bytes);
        let flags = options as u32 as usize;
        if reserved != 0 || count > isize::MAX as usize || flags & !(RESFD | IOPRIO) != 0 {
            return Err(EINVAL);
        }
        if self.files.events.aio.contexts[slot].full() {
            return Err(EAGAIN);
        }
        let fd = op >> 32;
        let target = self.file(fd)?;
        let notifier = if flags & RESFD != 0 {
            let index = self.file(options >> 32)?;
            if !matches!(
                self.files.events.objects[index],
                Some(Event::Counter { .. })
            ) {
                return Err(EINVAL);
            }
            Some(index)
        } else {
            None
        };
        if flags & IOPRIO != 0 {
            if !matches!(op as u16, 0 | 1 | 7 | 8) {
                return Err(EOPNOTSUPP);
            }
            // Disk requests complete synchronously on the serial device.
            // Validate an explicit priority before publishing aio_key.
            self.tasks[self.current].request_priority((op >> 16) as u16)?;
        }
        // The kernel owns aio_key. Preserve the adjacent aio_rw_flags.
        self.tasks[self.current].space.write(
            &mut self.mem,
            object.checked_add(8).ok_or(EFAULT)?,
            &[0; 4],
        )?;
        let completion = Completion {
            data: data as u64,
            object,
            notifier,
        };
        let rwf = key >> 32;
        let command = op as u16 as usize;
        let result = match command {
            POLL_REQUEST => {
                if buf > u16::MAX as usize || count != 0 || offset != 0 || rwf != 0 {
                    return Err(EINVAL);
                }
                let mask = (buf as u32) | ERR | ready::HUP;
                return self.submit_poll(Pending {
                    slot,
                    target,
                    mask,
                    completion,
                    submitter: self.tasks[self.current].pid,
                });
            }
            2 | 3 => {
                if buf != 0
                    || count != 0
                    || offset != 0
                    || rwf != 0
                    || !matches!(self.files.table[target].kind, Kind::Disk(_))
                {
                    return Err(EINVAL);
                }
                self.file_op(FSYNC, fd, 0, 0)
            }
            0 | 1 | 7 | 8 => {
                let op = match command {
                    0 => PREAD64,
                    1 => PWRITE64,
                    7 => PREADV,
                    _ => PWRITEV,
                };
                if !matches!(
                    self.files.table[target].kind,
                    Kind::Disk(_) | Kind::Device(_, _)
                ) {
                    return Err(EOPNOTSUPP);
                }
                loop {
                    let result = self.io_with_flags(op, [fd, buf, count, offset, 0, 0], rwf);
                    // Handle lazy pages before publishing the completion.
                    // Retrying io_submit itself would repeat prior writes.
                    if result == Err(EFAULT)
                        && let Some(va) = self.tasks[self.current].space.missing.take()
                        && self.page_in(va).is_ok()
                    {
                        continue;
                    }
                    match result {
                        Err(e @ (EINVAL | EBADF | EOPNOTSUPP | ESPIPE)) => return Err(e),
                        _ => break result,
                    }
                }
            }
            _ => return Err(EINVAL),
        };
        self.complete_aio(slot, completion, result.map_or_else(|e| e, |n| n as isize));
        Ok(())
    }

    fn submit_poll(&mut self, poll: Pending) -> Result<()> {
        let target = poll.target;
        if self.files.table[target].flags & O_PATH != 0 {
            return Err(EBADF);
        }
        let bits = self.readiness(target)? & poll.mask;
        if bits != 0 {
            self.complete_aio(poll.slot, poll.completion, bits as isize);
            return Ok(());
        }
        if matches!(
            self.files.table[target].kind,
            Kind::Disk(_) | Kind::Device(_, _)
        ) {
            return Err(EINVAL);
        }
        let index = self
            .files
            .events
            .aio
            .polls
            .iter()
            .position(Option::is_none)
            .ok_or(EAGAIN)?;
        self.files.retain(target);
        if let Some(index) = poll.completion.notifier {
            self.files.retain(index);
        }
        let aio = &mut self.files.events.aio;
        aio.polls[index] = Some(poll);
        aio.active += 1;
        aio.contexts[poll.slot].pending += 1;
        Ok(())
    }
}
