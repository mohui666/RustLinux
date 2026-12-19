//! Per-process and per-thread records. Keep the numeric fields positional:
//! libc and /proc readers depend on all 52 fields of stat, even for fields
//! the current scheduler does not track.
use super::*;
use core::fmt;

fn comm(t: &Task) -> &str {
    let name = label(t);
    &name[..name.floor_char_boundary(15.min(name.len()))]
}
fn tty(channel: usize) -> usize {
    match channel {
        0..=7 => 0x401 + channel,
        8..=9 => 0x440 + channel - 8,
        10..=13 => 0x480 + channel - 10,
        _ => 0x4c0 + channel - 14,
    }
}
impl Kernel<'_> {
    pub(super) fn task_text(&self, n: u16, out: &mut Text) -> fmt::Result {
        let task = &self.tasks[task_index(n)];
        match part(n) {
            COMM => return writeln!(out, "{}", comm(task)),
            LIMITS => return limits::render(task, out),
            _ => {}
        }
        let pages = task.space.pages(&self.mem);
        let group = self
            .tasks
            .iter()
            .filter(|t| t.state != State::Free && t.tgid == task.tgid);
        let threads = group.clone().count();
        match part(n) {
            1 => {
                let times = if is_thread(n) || task.pid != task.tgid {
                    [task.ticks, task.system_ticks]
                } else {
                    group.fold([0, 0], |[u, s], t| [u + t.ticks, s + t.system_ticks])
                };
                self.task_stat(task, pages, threads, times, out)
            }
            2 => self.task_status(task, pages, threads, out),
            4 => {
                let [resident, swapped, shared] = pages;
                let [code, end, _, _] = task.space.proc_layout();
                let text = end.saturating_sub(code).div_ceil(PAGE);
                writeln!(
                    out,
                    "{} {resident} {shared} {text} 0 0 0",
                    resident + swapped
                )
            }
            _ => Err(fmt::Error),
        }
    }
    fn task_status(
        &self,
        t: &Task,
        [resident, swapped, _]: [usize; 3],
        threads: usize,
        out: &mut Text,
    ) -> fmt::Result {
        let state_name = match t.state {
            State::Ready => "running",
            State::Stopped(_) => "stopped",
            State::Zombie(_) => "zombie",
            _ => "sleeping",
        };
        let id = t.id;
        out.write_str("Name:\t")?;
        for c in comm(t).chars() {
            match c {
                '\n' => out.write_str("\\n")?,
                '\\' => out.write_str("\\\\")?,
                _ => out.write_char(c)?,
            }
        }
        write!(
            out,
            "\nUmask:\t{:04o}\nState:\t{} ({state_name})\nTgid:\t{}\nPid:\t{}\nPPid:\t{}\nTracerPid:\t{}\n",
            id.mask,
            state(t),
            t.tgid,
            t.pid,
            t.ppid,
            if t.trace.attached { t.ppid } else { 0 }
        )?;
        writeln!(
            out,
            "Uid:\t{}\t{}\t{}\t{}",
            id.uid, id.euid, id.saved_uid, id.fsuid
        )?;
        writeln!(
            out,
            "Gid:\t{}\t{}\t{}\t{}",
            id.gid, id.egid, id.saved_gid, id.fsgid
        )?;
        write!(out, "FDSize:\t{FD_COUNT}\nGroups:\t")?;
        for gid in &id.groups[..id.count] {
            write!(out, "{gid} ")?;
        }
        write!(
            out,
            "\nNStgid:\t{}\nNSpid:\t{}\nNSpgid:\t{}\nNSsid:\t{}\n",
            t.tgid, t.pid, t.group, t.session
        )?;
        let kb = PAGE / 1024;
        writeln!(
            out,
            "VmSize:\t{} kB\nVmRSS:\t{} kB\nVmSwap:\t{} kB",
            (resident + swapped) * kb,
            resident * kb,
            swapped * kb
        )?;
        let [pending, blocked, ignored, caught] = t.signals.proc_masks();
        let shared = t.signals.shared_pending();
        writeln!(
            out,
            "Threads:\t{threads}\nSigPnd:\t{pending:016x}\nShdPnd:\t{shared:016x}\nSigBlk:\t{blocked:016x}\nSigIgn:\t{ignored:016x}\nSigCgt:\t{caught:016x}"
        )?;
        for (label, bits) in [
            ("CapInh", id.caps.inheritable),
            ("CapPrm", id.caps.permitted),
            ("CapEff", id.caps.effective),
            ("CapBnd", id.caps.bounding),
            ("CapAmb", id.caps.ambient),
        ] {
            writeln!(out, "{label}:\t{bits:016x}")?;
        }
        writeln!(out, "NoNewPrivs:\t{}", usize::from(t.no_new_privs))?;
        writeln!(out, "Seccomp:\t{}", t.seccomp.mode())?;
        writeln!(out, "Seccomp_filters:\t{}", t.seccomp.count())?;
        out.write_str("Cpus_allowed:\t00000001\nCpus_allowed_list:\t0\nMems_allowed:\t00000001\nMems_allowed_list:\t0\n")
    }
    fn task_stat(
        &self,
        t: &Task,
        [resident, swapped, _]: [usize; 3],
        threads: usize,
        [user, system]: [usize; 2],
        out: &mut Text,
    ) -> fmt::Result {
        let (dev, fg) = if t.has_tty {
            (tty(t.channel), self.terminals[t.channel].pgrp as isize)
        } else {
            (0, -1)
        };
        // 1..13: identity, controlling terminal, flags, page faults.
        write!(
            out,
            "{} ({}) {} {} {} {} {dev} {fg} 0 0 0 0 0",
            t.pid,
            comm(t),
            state(t),
            t.ppid,
            t.group,
            t.session
        )?;
        // 14..22: CPU time, priority, thread count and start time.
        write!(
            out,
            " {user} {system} {} {} {} {} {threads} 0 {}",
            t.child_ticks,
            t.child_system,
            t.schedule.proc_priority(t.priority),
            20 - i32::from(t.priority),
            t.start_ticks
        )?;
        let inspect = self.inspect_task(t);
        let [code, end, data, data_end] = if inspect {
            t.space.proc_layout()
        } else {
            [0; 4]
        };
        // 23..30: memory usage and addresses; omit kernel register values.
        write!(
            out,
            " {} {resident} {} {code} {end} 0 0 0",
            (resident + swapped) * PAGE,
            t.limits[5][0]
        )?;
        // 31..34 are the low 31 bits; full masks are in status.
        for mask in t.signals.proc_masks() {
            write!(out, " {}", mask & 0x7fff_ffff)?;
        }
        // 35..44: wchan, swap counts, exit signal, CPU, RT/guest stats.
        write!(
            out,
            " 0 0 0 {} 0 {} {} 0 0 0",
            t.exit_signal, t.schedule.realtime, t.schedule.policy
        )?;
        let (args, size) = if inspect { t.space.cmdline } else { (0, 0) };
        let heap = if inspect { t.space.heap } else { 0 };
        let (env, len) = if inspect { t.space.environ } else { (0, 0) };
        let exit = match t.state {
            State::Zombie(status) if inspect => status,
            _ => 0,
        };
        // 45..52: data, heap, arguments, environment and exit status.
        writeln!(
            out,
            " {data} {data_end} {heap} {args} {} {env} {} {exit}",
            args + size,
            env + len
        )
    }
}
