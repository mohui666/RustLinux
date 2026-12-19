//! Task-local counts are independent of descriptor ownership. HPET reads are
//! only needed when an event watches the task. Never charge time off the CPU.
use super::{EXCLUDE_KERNEL, EXCLUDE_USER};
use crate::timer::monotonic_ns;

#[derive(Default, Clone, Copy)]
pub(super) struct Sample {
    user: u64,
    kernel: u64,
    switches: u64,
    minor: u64,
    major: u64,
}

impl Sample {
    pub(super) fn cpu(self) -> u64 {
        self.user + self.kernel
    }

    pub(super) fn value(self, config: u64, flags: u64) -> u64 {
        let user = flags & EXCLUDE_USER == 0;
        let kernel = flags & EXCLUDE_KERNEL == 0;
        match config {
            0 | 1 => u64::from(user) * self.user + u64::from(kernel) * self.kernel,
            2 if user => self.minor + self.major,
            3 if kernel => self.switches,
            5 if user => self.minor,
            6 if user => self.major,
            // No migration on a single CPU. PERF_COUNT_SW_DUMMY also stays 0.
            _ => 0,
        }
    }
}

#[derive(Default)]
pub(crate) struct Stats {
    watchers: usize,
    stamp: Option<u64>,
    total: Sample,
    retired_faults: [u64; 2],
}

impl Stats {
    pub(super) fn watch(&mut self) {
        self.watchers += 1;
        self.scheduled();
    }

    pub(super) fn unwatch(&mut self) {
        self.watchers -= 1;
        if self.watchers == 0 {
            self.stop();
        }
    }

    pub(super) fn watched(&self) -> bool {
        self.watchers != 0
    }

    pub(crate) fn scheduled(&mut self) {
        if self.watched() && self.stamp.is_none() {
            self.stamp = Some(monotonic_ns());
        }
    }

    pub(crate) fn switched_out(&mut self) {
        if let Some(start) = self.stamp.take() {
            self.total.kernel += monotonic_ns().saturating_sub(start);
            self.total.switches += 1;
        }
    }

    pub(crate) fn enter_user(&mut self) {
        if let Some(start) = &mut self.stamp {
            let now = monotonic_ns();
            self.total.kernel += now.saturating_sub(*start);
            *start = now;
        }
    }

    pub(crate) fn enter_kernel(&mut self) {
        if let Some(start) = &mut self.stamp {
            let now = monotonic_ns();
            self.total.user += now.saturating_sub(*start);
            *start = now;
        }
    }

    pub(super) fn stop(&mut self) {
        self.watchers = 0;
        self.stamp = None;
        self.total.user = 0;
        self.total.kernel = 0;
        self.total.switches = 0;
    }

    // Lifetime faults are needed at process exit without a perf watcher.
    // Performance events continue to subtract their own starting sample.
    pub(crate) fn fault(&mut self, major: bool) {
        if major {
            self.total.major += 1;
        } else {
            self.total.minor += 1;
        }
    }
    pub(crate) fn faults(&self) -> [u64; 2] {
        [
            self.total.minor + self.retired_faults[0],
            self.total.major + self.retired_faults[1],
        ]
    }
    pub(crate) fn collect_faults(&mut self, retired: &Self) {
        for (total, n) in self.retired_faults.iter_mut().zip(retired.faults()) {
            *total += n;
        }
    }

    // All snapshots occur in kernel mode, possibly from another task
    // holding a duplicate while the measured task is sleeping.
    pub(super) fn sample(&self) -> Sample {
        let mut sample = self.total;
        if let Some(start) = self.stamp {
            sample.kernel += monotonic_ns().saturating_sub(start);
        }
        sample
    }
}
