//! Process-group aware Linux wait4 and waitid. A wait event is consumed
//! only after its complete user-space result has been copied successfully.
use super::{Kernel, State, Task};
use shared::abi::{EAGAIN, ECHILD, EINVAL, ESRCH, Result};

const NOHANG: u32 = 1;
const STOPPED: u32 = 2;
const EXITED: u32 = 4;
const CONTINUED: u32 = 8;
const NOWAIT: u32 = 0x0100_0000;
const THIS_THREAD: u32 = 0x2000_0000;
const ALL_CHILDREN: u32 = 0x4000_0000;
const CLONE_CHILDREN: u32 = 0x8000_0000;
const COMMON: u32 = NOHANG | STOPPED | CONTINUED | THIS_THREAD | ALL_CHILDREN | CLONE_CHILDREN;

#[derive(Clone, Copy)]
enum Target {
    All,
    Process(usize),
    Group(usize),
}
impl Target {
    fn matches(self, child: &Task) -> bool {
        match self {
            Self::All => true,
            Self::Process(pid) => child.pid == pid,
            Self::Group(pgid) => child.group == pgid,
        }
    }
    fn selector(self) -> usize {
        match self {
            Self::All => usize::MAX,
            Self::Process(pid) => pid,
            Self::Group(pgid) => pgid.wrapping_neg(),
        }
    }
}

#[derive(Clone, Copy)]
enum Output {
    Status(usize),
    Info { addr: usize, nonblock: bool },
}

#[derive(Clone, Copy)]
enum Event {
    Exit(i32),
    Stop(usize),
    Continue,
}
impl Event {
    fn status(self) -> i32 {
        match self {
            Self::Exit(status) => status,
            Self::Stop(sig) => (sig as i32) << 8 | 0x7f,
            Self::Continue => 0xffff,
        }
    }
    fn info(self, child: &Task) -> [u8; 128] {
        let (cause, value) = match self {
            Self::Exit(status) if status & 0x7f == 0 => (1, status >> 8 & 255),
            Self::Exit(status) if status & 0x80 == 0 => (2, status & 0x7f),
            Self::Exit(status) => (3, status & 0x7f),
            Self::Stop(sig) => (if child.trace.attached { 4 } else { 5 }, sig as i32),
            Self::Continue => (6, 18),
        };
        let mut bytes = [0u8; 128];
        // x86-64 siginfo_t: the SIGCHLD union starts at offset 16.
        let fields = [
            17i32,
            0,
            cause,
            0,
            child.pid as i32,
            child.id.uid as i32,
            value,
        ];
        for (dst, value) in bytes.as_chunks_mut::<4>().0.iter_mut().zip(fields) {
            *dst = value.to_le_bytes();
        }
        bytes
    }
}

impl Kernel<'_> {
    pub fn wait(
        &mut self,
        wanted: usize,
        addr: usize,
        flags: usize,
        usage: usize,
    ) -> Result<usize> {
        let options = flags as u32;
        if options & !COMMON != 0 {
            return Err(EINVAL);
        }
        let target = match wanted as i32 {
            i32::MIN => return Err(ESRCH),
            -1 => Target::All,
            0 => Target::Group(self.tasks[self.current].group),
            n if n < 0 => Target::Group(n.unsigned_abs() as usize),
            pid => Target::Process(pid as usize),
        };
        self.wait_event(target, Output::Status(addr), options | EXITED, usage)
    }

    pub fn waitid(
        &mut self,
        kind: usize,
        id: usize,
        addr: usize,
        flags: usize,
        usage: usize,
    ) -> Result<usize> {
        let options = flags as u32;
        if options & !(COMMON | EXITED | NOWAIT) != 0
            || options & (EXITED | STOPPED | CONTINUED) == 0
        {
            return Err(EINVAL);
        }
        let mut nonblock = false;
        let target = match (kind as i32, id as i32) {
            (0, _) => Target::All,
            (1, pid) if pid > 0 => Target::Process(pid as usize),
            (2, 0) => Target::Group(self.tasks[self.current].group),
            (2, pgid) if pgid > 0 => Target::Group(pgid as usize),
            (3, fd) if fd >= 0 => {
                let (pid, flags, _) = self
                    .pidfd_target(fd as usize)
                    .map_err(|e| if e == ESRCH { ECHILD } else { e })?;
                nonblock = flags;
                Target::Process(pid)
            }
            _ => return Err(EINVAL),
        };
        self.wait_event(target, Output::Info { addr, nonblock }, options, usage)
    }

    fn wait_event(
        &mut self,
        target: Target,
        output: Output,
        options: u32,
        usage: usize,
    ) -> Result<usize> {
        let i = self.current;
        let parent = self.tasks[i].tgid;
        let mut any = false;
        for j in 0..self.tasks.len() {
            let child = &self.tasks[j];
            if child.state == State::Free
                || child.tgid != child.pid
                || child.ppid != parent
                || options & THIS_THREAD != 0 && child.creator != self.tasks[i].pid
                || !target.matches(child)
            {
                continue;
            }
            // Ordinary wait selects SIGCHLD children. __WCLONE selects
            // other exit notifications. __WALL and tracing include both.
            if options & ALL_CHILDREN == 0
                && !child.trace.attached
                && (child.exit_signal != 17) != (options & CLONE_CHILDREN != 0)
            {
                continue;
            }
            any = true;
            let pid = child.pid;
            let event = match child.state {
                State::Zombie(status) if options & EXITED != 0 => {
                    // A process leader may have exited before its other
                    // threads. It still owns their wait status and identity.
                    if self.tasks.iter().any(|t| {
                        t.tgid == pid
                            && t.pid != pid
                            && !matches!(t.state, State::Free | State::Zombie(_))
                    }) {
                        continue;
                    }
                    Event::Exit(status)
                }
                State::Stopped(sig)
                    if sig != 0 && (options & STOPPED != 0 || child.trace.attached) =>
                {
                    Event::Stop(sig)
                }
                _ if options & CONTINUED != 0 && child.signals.continued => Event::Continue,
                _ => continue,
            };
            let info = event.info(child);
            let mut user = 0usize;
            let mut system = 0usize;
            for member in self
                .tasks
                .iter()
                .filter(|t| t.state != State::Free && t.tgid == pid)
            {
                user = user
                    .saturating_add(member.ticks)
                    .saturating_add(member.child_ticks);
                system = system
                    .saturating_add(member.system_ticks)
                    .saturating_add(member.child_system);
            }
            let space = &mut self.tasks[i].space;
            if usage != 0 {
                space.write(&mut self.mem, usage, &crate::info::usage(user, system))?;
            }
            match output {
                Output::Status(addr) if addr != 0 => {
                    space.write(&mut self.mem, addr, &event.status().to_le_bytes())?
                }
                Output::Info { addr, .. } if addr != 0 => {
                    space.write(&mut self.mem, addr, &info)?
                }
                _ => {}
            }
            if options & NOWAIT == 0 {
                match event {
                    Event::Exit(status) => {
                        self.record_pidfd_exit(pid, status);
                        self.tasks[j] = Task::default();
                        self.tasks[i].child_ticks = self.tasks[i].child_ticks.saturating_add(user);
                        self.tasks[i].child_system =
                            self.tasks[i].child_system.saturating_add(system);
                    }
                    Event::Stop(_) => self.tasks[j].state = State::Stopped(0),
                    Event::Continue => self.tasks[j].signals.continued = false,
                }
            }
            return Ok(match output {
                Output::Status(_) => pid,
                Output::Info { .. } => 0,
            });
        }
        if !any {
            return Err(ECHILD);
        }
        let nonblock = matches!(output, Output::Info { nonblock: true, .. });
        if nonblock || options & NOHANG != 0 {
            if let Output::Info { addr, .. } = output
                && addr != 0
            {
                self.tasks[i]
                    .space
                    .write(&mut self.mem, addr, &[0u8; 128])?;
            }
            return if options & NOHANG != 0 {
                Ok(0)
            } else {
                Err(EAGAIN)
            };
        }
        self.tasks[i].state = State::Wait(target.selector());
        Ok(0)
    }
}
