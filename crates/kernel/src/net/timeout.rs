//! Native x86-64 SOL_SOCKET timeouts. Both option numbers use a pair of
//! signed 64-bit timeval fields. Round up once, when the option is set.
use super::*;

const USEC_PER_TICK: usize = 1_000_000 / HZ;

fn duration(sec: i64, usec: i64) -> Result<Option<usize>> {
    if !(0..1_000_000).contains(&usec) {
        return Err(EDOM);
    }
    if sec < 0 {
        return Ok(Some(0));
    }
    let secs = sec as usize;
    if (secs == 0 && usec == 0) || secs >= isize::MAX as usize / HZ - 1 {
        return Ok(None);
    }
    Ok(Some(secs * HZ + (usec as usize).div_ceil(USEC_PER_TICK)))
}

pub(super) fn direction(level: usize, option: usize) -> Option<bool> {
    match (level, option) {
        (SOL_SOCKET, SO_RCVTIMEO | SO_RCVTIMEO_NEW) => Some(false),
        (SOL_SOCKET, SO_SNDTIMEO | SO_SNDTIMEO_NEW) => Some(true),
        _ => None,
    }
}

impl Kernel<'_> {
    pub(super) fn socket_timeout(
        &mut self,
        socket: Socket,
        send: bool,
        op: usize,
        value: usize,
        len: usize,
    ) -> Result<usize> {
        let i = usize::from(send);
        if op == SETSOCKOPT {
            if (len as i32) < 16 {
                return Err(EINVAL);
            }
            let mut raw = [[0; 8]; 2];
            self.tasks[self.current]
                .space
                .read(value, raw.as_flattened_mut())?;
            let [seconds, micros] = raw.map(i64::from_le_bytes);
            self.net.tracker.timeouts(socket)?[i] = duration(seconds, micros)?;
        } else {
            let room = self.output_room(self.current, value, len, 16)?;
            let ticks = self.net.tracker.timeouts(socket)?[i].unwrap_or_default();
            let raw = [ticks / HZ, (ticks % HZ) * USEC_PER_TICK].map(usize::to_le_bytes);
            let space = &mut self.tasks[self.current].space;
            space.write(&mut self.mem, value, &raw.as_flattened()[..room])?;
            space.write(&mut self.mem, len, &(room as u32).to_le_bytes())?;
        }
        Ok(0)
    }

    pub(super) fn wait_socket(
        &mut self,
        socket: Socket,
        send: bool,
        flags: usize,
        result: Result<usize>,
    ) -> Result<usize> {
        let task = &mut self.tasks[self.current];
        // Each successful message in a batch ends its own wait. Unrelated
        // wakeups and retries on this same socket keep the first deadline.
        let saved = task.socket_wait.take();
        match result {
            Err(e @ (EAGAIN | EINPROGRESS | EALREADY)) if flags & NONBLOCK == 0 => {
                let prior = saved.filter(|&(s, _)| s == socket).map(|(_, t)| t);
                let ticks = self.net.tracker.timeouts(socket)?[usize::from(send)];
                let deadline = prior.or_else(|| ticks.map(|t| self.ticks.saturating_add(t)));
                if let Some(end) = deadline {
                    if self.ticks >= end {
                        return Err(if e == EAGAIN { EAGAIN } else { EINPROGRESS });
                    }
                    task.socket_wait = Some((socket, end));
                }
                if task.pending_signal() {
                    return Err(EINTR);
                }
                task.state = State::Io;
                Ok(0)
            }
            Err(EPIPE) => {
                task.post(13);
                Err(EPIPE)
            }
            other => other,
        }
    }
}
