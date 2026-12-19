//! Wall-clock changes leave monotonic sleep and relative POSIX timers alone.
use super::*;
const SECOND: u64 = 1_000_000_000;
const MAX_SECONDS: u64 = i64::MAX as u64 / SECOND - 30 * 365 * 86_400;

impl Kernel<'_> {
    pub fn realtime_ns(&self) -> u64 {
        let micros = (self.machine.elapsed + self.micros) % 1_000_000;
        (self.now() as u64)
            .saturating_mul(SECOND)
            .saturating_add(micros as u64 * 1000 + u64::from(self.machine.submicro))
    }
    pub(crate) fn set_realtime(&mut self, seconds: usize, nanos: usize) -> Result<()> {
        if seconds as u64 > MAX_SECONDS
            || nanos as u64 >= SECOND
            || seconds as u64 * SECOND + (nanos as u64) < crate::timer::monotonic_ns()
        {
            return Err(EINVAL);
        }
        let elapsed = self.machine.elapsed;
        self.machine.submicro = (nanos % 1000) as u16;
        self.micros = (nanos / 1000 + 1_000_000 - elapsed % 1_000_000) % 1_000_000;
        self.epoch = seconds.wrapping_sub((elapsed + self.micros) / 1_000_000);
        self.publish_clock();
        Ok(())
    }

    pub fn wall_clock(&mut self, op: usize, id: usize, addr: usize) -> Result<usize> {
        if op == CLOCK_ADJTIME {
            return match id {
                0 => self.adjtimex(addr),
                1..=7 => Err(EOPNOTSUPP),
                _ => Err(EINVAL),
            };
        }
        if id != 0 {
            return Err(EINVAL);
        }
        let t = &self.tasks[self.current];
        let mut buf = [0; 16];
        t.space.read(addr, &mut buf)?;
        let pair = buf.as_chunks::<8>().0;
        let sec = usize::from_le_bytes(pair[0]);
        let ns = usize::from_le_bytes(pair[1]);
        t.id.require(crate::system::caps::SYS_TIME)?;
        self.set_realtime(sec, ns)?;
        Ok(0)
    }
}
