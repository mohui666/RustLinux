//! Add type-specific lines to the streaming /proc/<pid>/fdinfo/<fd> view.
//! Reading fdinfo must not consume events, expire a timer, or rearm epoll.
use super::*;
use core::fmt;

impl Kernel<'_> {
    pub fn proc_event_info(
        &self,
        task: usize,
        fd: usize,
        out: &mut impl fmt::Write,
    ) -> fmt::Result {
        let Some(index) = self.files.views[self.tasks[task].files_id]
            .fds
            .get(fd)
            .copied()
            .flatten()
        else {
            return Ok(());
        };
        match self.files.events.objects[index] {
            Some(Event::Counter { value, semaphore }) => {
                writeln!(out, "eventfd-count: {value:16x}")?;
                writeln!(out, "eventfd-id: {index}")?;
                writeln!(out, "eventfd-semaphore: {}", u8::from(semaphore))
            }
            Some(Event::Signal { mask }) => writeln!(out, "sigmask:\t{mask:016x}"),
            Some(Event::Timer(timer)) => {
                let now = timer.now(self).map_err(|_| fmt::Error)?;
                let left = timer.next(now).unwrap_or(now) - now;
                writeln!(out, "clockid: {}", timer.clock)?;
                writeln!(out, "ticks: {}", timer.pending(now))?;
                writeln!(out, "settime flags: 0{:o}", u8::from(timer.absolute))?;
                for (name, time) in [("it_value", left), ("it_interval", timer.period)] {
                    writeln!(
                        out,
                        "{name}: ({}, {})",
                        time / NANOS_PER_SECOND,
                        time % NANOS_PER_SECOND
                    )?;
                }
                Ok(())
            }
            Some(Event::Epoll { .. }) => self.proc_epoll(index, out),
            Some(Event::Uring(slot)) => self.files.events.uring.info(slot, out),
            Some(Event::Fanotify(slot)) => self.proc_fanotify(slot, out),
            Some(Event::Inotify(slot)) => self.proc_inotify(slot, out),
            Some(Event::Pid(pid, _)) => {
                let nr = if self.pidfd_task(pid).is_some() {
                    pid as isize
                } else {
                    -1
                };
                writeln!(out, "Pid:\t{nr}\nNSpid:\t{nr}")
            }
            Some(Event::Queue(_)) => {
                let stat = self.files.events.queue_stat(index).ok_or(fmt::Error)?;
                writeln!(out, "ino:\t{}", stat.ino)
            }
            Some(Event::Userfault(ctx)) => self.uffd_info(index, ctx, out),
            Some(Event::Perf(_)) | None => Ok(()),
        }
    }

    // fdinfo prints the kernel dev_t, with 20 bits for the minor number.
    pub(super) fn fdinfo_node(&self, node: u16) -> (u16, u32) {
        let dev = u32::from(self.fs.dev(node));
        (crate::vfs::inode(node), (dev >> 8) << 20 | (dev & 0xff))
    }
}
