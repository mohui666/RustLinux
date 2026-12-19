//! CPU resource limits. CPU is charged to the entire process, while
//! RTTIME is charged separately for each uninterrupted real-time thread.
use super::*;
const CPU: usize = 0;
const RTTIME: usize = 15;
const USEC: u64 = 1_000_000;

impl Kernel<'_> {
    pub(super) fn check_cpu_limits(&mut self) {
        let i = self.current;
        let task = &mut self.tasks[i];
        // The scheduler also calls process_timers() for idle ticks.
        if task.state != State::Ready {
            return;
        }
        let cpu = task.limits[CPU][0] != u64::MAX;
        let realtime = task.schedule.realtime != 0 && task.limits[RTTIME][0] != u64::MAX;
        if !cpu && !realtime {
            return;
        }
        let mut sig = 0;
        let leader = self.group_leader(i);
        if realtime {
            let ticks = self.tasks[i].signals.rt_ticks.saturating_add(1);
            self.tasks[i].signals.rt_ticks = ticks;
            let tick = USEC / HZ as u64;
            let used = ticks.saturating_mul(tick);
            if ticks > self.tasks[i].limits[RTTIME][0].div_ceil(tick) {
                sig = self.check_limit(i, RTTIME, used, USEC);
            }
        }
        if cpu && sig != 9 {
            let [user, system, ..] = self.group_times(leader);
            let used = user.saturating_add(system) as u64 / HZ as u64;
            let process_signal = self.check_limit(i, CPU, used, 1);
            if process_signal != 0 {
                sig = process_signal;
            }
        }
        if sig != 0 {
            let _ = self.post_process(
                leader,
                sig,
                Info {
                    code: 128,
                    ..Info::default()
                },
            );
        }
    }

    fn check_limit(&mut self, i: usize, resource: usize, used: u64, second: u64) -> usize {
        let [soft, hard] = self.tasks[i].limits[resource];
        if used >= hard {
            return 9;
        }
        if used < soft {
            return 0;
        }
        // Linux advances the process-wide soft limit by one second after
        // each warning. The hard ceiling remains in force.
        let next = soft.saturating_add(second).min(hard);
        let group = self.tasks[i].tgid;
        for task in &mut self.tasks {
            if task.tgid == group && task.state != State::Free {
                task.limits[resource][0] = next;
            }
        }
        24
    }
}
