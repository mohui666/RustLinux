use crate::{
    arch::{self, Frame},
    disk,
    elf::{self, Args},
    io::Files,
    memory::{Memory, Space},
};
use shared::{
    abi::*,
    fs::ROOT,
    sched::{Budget, choose},
};

pub const SLOTS: usize = 64;
const PRIORITY: u16 = 15;
#[derive(Default, Clone, Copy, PartialEq)]
pub enum State {
    #[default]
    Free,
    Ready,
    Wait(usize),
    Io,
    Sleep(usize),
    Stopped(usize),
    Zombie(i32),
}
impl State {
    pub fn name(self) -> &'static str {
        match self {
            Self::Free => "free",
            Self::Ready => "run",
            Self::Wait(_) => "wait",
            Self::Io => "io",
            Self::Sleep(_) => "sleep",
            Self::Stopped(_) => "stop",
            Self::Zombie(_) => "zombie",
        }
    }
}
#[derive(Default)]
pub struct Task {
    pub id: crate::system::Credentials,
    pub cpu: crate::debug::Cpu,
    pub trace: crate::debug::Trace,
    pub session: usize,
    pub leader: bool,
    pub has_tty: bool,
    pub channel: usize,
    pub select_until: Option<usize>,
    pub limits: [[u32; 2]; 6],
    pub sem_wait: Option<(usize, usize, bool)>,
    pub tty_wait: Option<(usize, usize)>,
    pub priority: u16,
    pub root: u16,
    pub cloexec: u32,
    pub signals: crate::signal::Signals,
    pub system_ticks: usize,
    pub child_ticks: usize,
    pub child_system: usize,
    pub fpu: arch::Fpu,
    pub pid: usize,
    pub exe: u16,
    pub ppid: usize,
    pub exit_signal: usize,
    pub group: usize,
    pub state: State,
    pub counter: u16,
    pub ticks: usize,
    pub name: [u8; 32],
    pub frame: Frame,
    pub space: Space,
    pub fds: [Option<usize>; FD_COUNT],
    pub cwd: u16,
}
pub struct Kernel<'a> {
    pub fs: crate::vfs::Vfs<'a>,
    pub hostname: [u8; 65],
    pub domain: [u8; 65],
    pub machine: crate::info::Machine,
    pub timezone: [u8; 8],
    pub micros: usize,
    pub epoch: usize,
    pub setup_done: bool,
    pub calls: [u64; 3],
    pub nosys: [u64; 3],
    pub net: crate::net::Network,
    pub ipc: crate::ipc::Ipc,
    pub modules: crate::modules::Modules,
    pub mem: Memory,
    pub tasks: [Task; SLOTS],
    pub files: Files,
    pub ticks: usize,
    pub current: usize,
    pub terminals: [crate::tty::Tty; 18],
    pub keyboard: crate::input::Input,
    pub pointer: Option<crate::input::Input>,
    pub active: usize,
    pub idle_ticks: usize,
    pub kernel_ticks: usize,
    next_pid: usize,
}
fn initial_name() -> [u8; 65] {
    let mut out = [0; 65];
    out[..6].copy_from_slice(b"(none)");
    out
}
pub fn boot() -> Result<()> {
    let (fs, device) = disk::load()?;
    let mut mem = Memory::new();
    mem.swap.start()?;
    let executable = fs.lookup(ROOT, "/bin/sh")?;
    let (space, frame) = elf::image(&fs, executable, &mut mem, &Args::shell())?;
    let mut kernel = Kernel {
        fs: crate::vfs::Vfs::new(fs, device)?,
        hostname: initial_name(),
        domain: initial_name(),
        machine: crate::info::Machine::new(),
        timezone: [0; 8],
        micros: 0,
        epoch: crate::system::rtc(),
        setup_done: false,
        calls: [0; 3],
        nosys: [0; 3],
        net: crate::net::Network::new()?,
        ipc: crate::ipc::Ipc::default(),
        modules: crate::modules::Modules::new(),
        mem,
        tasks: core::array::from_fn(|_| Task::default()),
        files: Files::new(),
        ticks: 0,
        current: 0,
        terminals: core::array::from_fn(crate::tty::Tty::new),
        keyboard: crate::input::Input::keyboard()?,
        pointer: crate::input::Input::pointer()?,
        active: 0,
        idle_ticks: 0,
        kernel_ticks: 0,
        next_pid: 2,
    };
    let init = &mut kernel.tasks[0];
    init.pid = 1;
    init.exit_signal = 17;
    init.limits = [[0x7fffffff; 2]; 6];
    init.exe = executable;
    init.priority = PRIORITY;
    init.root = ROOT;
    init.has_tty = true;
    init.id.mask = 0o022;
    init.session = 1;
    init.group = 1;
    init.name[..2].copy_from_slice(b"sh");
    init.counter = PRIORITY;
    init.state = State::Ready;
    init.cwd = ROOT;
    init.fds[..3].copy_from_slice(&[Some(0), Some(1), Some(1)]);
    init.space = space;
    init.frame = frame;
    kernel.terminals[0].output(b"RustLinux | x86_64 UEFI | 32 MiB page pool | 100 Hz\n");
    kernel.terminals[0].output(b"root: ext2 on vda | init: /bin/sh (pid 1, ring 3)\n");
    use core::fmt::Write;
    let _ = writeln!(
        kernel.machine,
        "<6>RustLinux {ABI_RELEASE} x86_64  APIC {HZ} Hz"
    );
    let _ = writeln!(
        kernel.machine,
        "<6>ext2 root {:04x}, swap vdb",
        kernel.fs.root_dev
    );
    let _ = kernel.net.report(&mut kernel.machine);
    kernel.run()
}

impl Kernel<'_> {
    pub fn last_pid(&self) -> usize {
        self.next_pid - 1
    }
    pub fn uselib(&mut self, addr: usize) -> Result<usize> {
        let i = self.current;
        let n = if addr == 0 {
            0
        } else {
            let mut buf = [0; MAX_PATH];
            let name = self.tasks[i].space.cstr(addr, &mut buf)?;
            let n = self.resolve(name)?;
            let m = self.fs.meta(n)?;
            if crate::procfs::virtual_node(n) || m.mode & 0xf000 != shared::fs::FILE {
                return Err(ENOEXEC);
            }
            self.tasks[i].id.permit(m, 4)?;
            n
        };
        let old = self.tasks[i].space.replace_library(&mut self.mem, n);
        if old != 0 && self.unused(old) {
            self.fs.reclaim(old)?;
        }
        Ok(0)
    }
    pub fn page_in(&mut self, va: usize) -> Result<()> {
        let i = self.current;
        let library = self.tasks[i].space.is_library(va);
        let source = |t: &Task| if library { t.space.library } else { t.exe };
        let exe = source(&self.tasks[i]);
        let shared = self
            .tasks
            .iter()
            .enumerate()
            .filter(|(j, t)| *j != i && source(t) == exe && t.space.root() != 0)
            .find_map(|(_, t)| t.space.shared_code(va));
        self.tasks[i]
            .space
            .page_in(&mut self.mem, va, &self.fs, exe, shared)
    }
    pub fn unused(&self, n: u16) -> bool {
        !self.files.open(n)
            && !self.mem.mapped(n)
            && !self
                .tasks
                .iter()
                .any(|t| t.exe == n || t.space.library == n)
    }
    fn pick(&mut self) -> Option<usize> {
        let mut budgets: [Budget; SLOTS] = core::array::from_fn(|i| Budget {
            runnable: self.tasks[i].state == State::Ready,
            counter: self.tasks[i].counter,
            priority: self.tasks[i].priority,
        });
        let chosen = choose(&mut budgets)?;
        for (t, b) in self.tasks.iter_mut().zip(budgets) {
            t.counter = b.counter;
        }
        Some(chosen)
    }
    fn tick(&mut self) -> Result<()> {
        self.ticks += 1;
        let runnable = self
            .tasks
            .iter()
            .filter(|t| t.state == State::Ready)
            .count();
        self.machine.tick(self.ticks, runnable);
        self.net.poll(self.ticks);
        self.poll_tty()?;
        for task in &mut self.tasks {
            if !matches!(task.state, State::Free | State::Zombie(_)) {
                task.timers(self.ticks);
            }
            if task.state == State::Io || matches!(task.state,State::Sleep(t) if t<=self.ticks) {
                task.state = State::Ready;
            }
        }
        Ok(())
    }
    fn run(&mut self) -> Result<()> {
        loop {
            let t = &self.tasks[self.current];
            if t.state != State::Ready || t.counter == 0 {
                let Some(next) = self.pick() else {
                    arch::idle();
                    self.idle_ticks += 1;
                    self.tick()?;
                    continue;
                };
                self.current = next;
            }
            let i = self.current;
            if self.mem.free_pages() < 120 {
                for j in 1..=SLOTS {
                    if self.tasks[(i + j) % SLOTS]
                        .space
                        .evict(&mut self.mem)
                        .unwrap_or(false)
                    {
                        break;
                    }
                }
            }
            if self.deliver(i).is_err() {
                self.terminate(i, 11)?;
            }
            if self.tasks[i].state != State::Ready {
                continue;
            }
            let task = &mut self.tasks[i];
            // A pending APIC interrupt before returning to user mode was
            // accumulated during kernel work, not during user execution.
            let system_tick = crate::timer::pending();
            arch::activate(&task.cpu);
            task.fpu.run(&mut task.frame, task.space.root());
            match task.frame.vector {
                32 => {
                    crate::timer::ack();
                    task.counter -= 1;
                    if system_tick {
                        task.system_ticks += 1;
                        self.kernel_ticks += 1;
                    } else {
                        task.ticks += 1;
                    }
                    self.tick()?;
                }
                128 => {
                    task.trace.original = task.frame.rax;
                    self.dispatch();
                    let t = &mut self.tasks[i];
                    if t.trace.syscall && t.state == State::Ready {
                        t.post(5);
                    }
                }
                1 | 3 if task.trace.attached => {
                    task.frame.flags &= !0x100;
                    task.post(5);
                }
                14 => {
                    if task
                        .space
                        .fault(&mut self.mem, arch::fault_address(), task.frame.error)
                        .is_err()
                    {
                        let missing = task.space.missing.take();
                        if missing.is_none_or(|va| self.page_in(va).is_err()) {
                            if cfg!(feature = "trace") {
                                let t = &self.tasks[i];
                                arch::log(format_args!(
                                    "pid {}: fault ip={:x} addr={:x} err={:x}\n",
                                    t.pid,
                                    t.frame.rip,
                                    arch::fault_address(),
                                    t.frame.error
                                ));
                            }
                            self.tasks[i].post(11);
                        }
                    }
                }
                trap => {
                    arch::log(format_args!(
                        "pid {}: trap {trap} at {:#x} addr={:#x} err={:x}\n",
                        task.pid,
                        task.frame.rip,
                        arch::fault_address(),
                        task.frame.error
                    ));
                    self.tasks[i].post(match trap {
                        0 | 16 | 19 => 8,
                        1 | 3 => 5,
                        6 => 4,
                        _ => 11,
                    });
                }
            }
        }
    }
    pub fn fork(&mut self, stack: usize, flags: usize) -> Result<usize> {
        // Linux uses child ESP first, then COPYVM | exit_signal.
        if flags & !0x1ff != 0 || flags & 255 > 32 {
            return Err(EINVAL);
        }
        let slot = self
            .tasks
            .iter()
            .position(|t| t.state == State::Free)
            .ok_or(EAGAIN)?;
        let parent = &mut self.tasks[self.current];
        let shared = stack != 0 && stack != parent.frame.rsp && flags & 0x100 == 0;
        if stack != 0 {
            parent
                .space
                .check_write(&mut self.mem, stack.checked_sub(1).ok_or(EFAULT)?, 1)?;
        }
        let space = if shared {
            parent.space.share(&mut self.mem)
        } else {
            parent.space.fork(&mut self.mem)?
        };
        let pid = self.next_pid;
        self.next_pid += 1;
        for &idx in parent.fds.iter().flatten() {
            self.files.retain(idx);
        }
        self.tasks[slot] = Task {
            pid,
            exe: parent.exe,
            id: parent.id,
            cpu: crate::debug::Cpu {
                ldt: parent.cpu.ldt,
                ..crate::debug::Cpu::default()
            },
            trace: crate::debug::Trace::default(),
            signals: parent.signals.fork(),
            session: parent.session,
            leader: false,
            priority: parent.priority,
            cloexec: parent.cloexec,
            has_tty: parent.has_tty,
            channel: parent.channel,
            sem_wait: None,
            tty_wait: None,
            select_until: None,
            limits: parent.limits,
            root: parent.root,
            system_ticks: 0,
            child_ticks: 0,
            child_system: 0,
            fpu: parent.fpu,
            ppid: parent.pid,
            exit_signal: flags & 255,
            group: parent.group,
            state: State::Ready,
            counter: parent.priority,
            ticks: 0,
            name: parent.name,
            frame: Frame {
                rax: 0,
                rsp: if stack == 0 { parent.frame.rsp } else { stack },
                flags: parent.frame.flags & !0x3000,
                ..parent.frame
            },
            space,
            fds: parent.fds,
            cwd: parent.cwd,
        };
        Ok(pid)
    }
    pub fn exec(&mut self, path: &str, argv: usize, env: usize) -> Result<usize> {
        let i = self.current;
        self.flush_maps()?;
        let mut n = self.resolve(path)?;
        let mut args = Args::copy(&self.tasks[i].space, argv, env)?;
        let id = self.tasks[i].id;
        id.permit(self.fs.meta(n)?, 1)?;
        let mut line = [0u8; 1024];
        let len = self.fs.read(n, 0, &mut line)?;
        if line.starts_with(b"#!") {
            let end = line[..len].iter().position(|&b| b == 10).ok_or(ENOEXEC)?;
            let text = core::str::from_utf8(&line[2..end])
                .map_err(|_| ENOEXEC)?
                .trim();
            let (exe, opt) = match text.split_once(char::is_whitespace) {
                Some((a, b)) => (a, Some(b.trim())),
                None => (text, None),
            };
            args.script(exe.rsplit('/').next().ok_or(ENOEXEC)?, opt, path)?;
            n = self.resolve(exe)?;
        }
        let m = self.fs.meta(n)?;
        id.permit(m, 1)?;
        let (vol, local) = self.fs.split(n);
        let (mut space, frame) = elf::image(vol, local, &mut self.mem, &args)?;
        for fd in 0..FD_COUNT {
            if self.tasks[i].cloexec & (1 << fd) != 0 {
                self.close(i, fd)?;
            }
        }
        self.release_screen(i);
        let t = &mut self.tasks[i];
        t.signals.reset_exec();
        t.cpu = crate::debug::Cpu::default();
        if t.trace.attached {
            t.post(5);
        }
        if i != 0 && t.leader && t.has_tty {
            self.terminals[t.channel].set_group(t.group);
        }
        let old = t.exe;
        t.exe = n;
        t.fpu = arch::Fpu::default();
        if !t.trace.attached && m.mode & 0o4000 != 0 {
            t.id.euid = m.uid;
        }
        if !t.trace.attached && m.mode & 0o2000 != 0 {
            t.id.egid = m.gid;
        }
        space.library = t.space.library;
        core::mem::replace(&mut t.space, space).destroy(&mut self.mem);
        t.frame = frame;
        t.name.fill(0);
        let name = path.rsplit('/').next().unwrap_or("");
        let count = name.floor_char_boundary(t.name.len().min(name.len()));
        t.name[..count].copy_from_slice(&name.as_bytes()[..count]);
        self.reap_mappings()?;
        self.ipc.collect(&mut self.mem);
        if old != n && self.unused(old) {
            self.fs.reclaim(old)?;
        }
        Ok(0)
    }
    pub fn terminate(&mut self, i: usize, status: i32) -> Result<()> {
        self.release_screen(i);
        self.flush_maps()?;
        if i == 0 {
            self.fs.sync()?;
            if cfg!(feature = "coverage") {
                arch::log(format_args!(
                    "syscalls {:016x}{:016x}{:016x} {:016x}{:016x}{:016x}\n",
                    self.calls[2],
                    self.calls[1],
                    self.calls[0],
                    self.nosys[2],
                    self.nosys[1],
                    self.nosys[0]
                ));
            }
            arch::serial_write(b"sync complete | power off\n");
            arch::poweroff();
        }
        for fd in 0..FD_COUNT {
            if self.tasks[i].fds[fd].is_some() {
                self.close(i, fd)?;
            }
        }
        let t = &mut self.tasks[i];
        let library = t.space.library;
        core::mem::take(&mut t.space).destroy(&mut self.mem);
        t.state = State::Zombie(status);
        let (pid, ppid, exit_signal) = (t.pid, t.ppid, t.exit_signal);
        let session = t.leader.then_some(t.session);
        let old = core::mem::take(&mut t.exe);
        self.reap_mappings()?;
        self.ipc.exit(&mut self.mem, pid);
        if self.unused(old) {
            self.fs.reclaim(old)?;
        }
        if library != 0 && library != old && self.unused(library) {
            self.fs.reclaim(library)?;
        }
        for other in &mut self.tasks {
            if session == Some(other.session) {
                other.post(1);
            }
            if other.pid == ppid {
                other.post(exit_signal);
            }
            if other.ppid == pid {
                if other.trace.attached {
                    other.trace = crate::debug::Trace::default();
                    if matches!(other.state, State::Stopped(_)) {
                        other.post(18);
                    }
                }
                other.ppid = 1;
                other.exit_signal = 17;
            }
            if (other.pid == ppid || other.pid == 1) && matches!(other.state, State::Wait(_)) {
                other.state = State::Ready;
            }
        }
        Ok(())
    }
    pub fn wait(
        &mut self,
        wanted: usize,
        addr: usize,
        flags: usize,
        usage: usize,
    ) -> Result<usize> {
        let i = self.current;
        let pid = self.tasks[i].pid;
        let mut any = false;
        for j in 0..SLOTS {
            let child = &self.tasks[j];
            let matches = match wanted as isize {
                -1 => true,
                0 => child.group == self.tasks[i].group,
                x if x < 0 => child.group == x.unsigned_abs(),
                _ => child.pid == wanted,
            };
            if child.ppid != pid
                || !matches
                || (child.exit_signal != 17) != (flags & 0x80000000 != 0)
            {
                continue;
            }
            any = true;
            let record = crate::info::usage(
                child.ticks + child.child_ticks,
                child.system_ticks + child.child_system,
            );
            if let State::Stopped(sig) = child.state
                && sig != 0
                && (flags & 2 != 0 || child.trace.attached)
            {
                let id = child.pid;
                let status = ((sig as u32) << 8) | 0x7f;
                if usage != 0 {
                    self.tasks[i].space.write(&mut self.mem, usage, &record)?;
                }
                if addr != 0 {
                    self.tasks[i]
                        .space
                        .write(&mut self.mem, addr, &status.to_le_bytes())?;
                }
                self.tasks[j].state = State::Stopped(0);
                return Ok(id);
            }
            if let State::Zombie(status) = child.state {
                let id = child.pid;
                if usage != 0 {
                    self.tasks[i].space.write(&mut self.mem, usage, &record)?;
                }
                if addr != 0 {
                    self.tasks[i]
                        .space
                        .write(&mut self.mem, addr, &status.to_le_bytes())?;
                }
                let done = core::mem::take(&mut self.tasks[j]);
                self.tasks[i].child_ticks += done.ticks + done.child_ticks;
                self.tasks[i].child_system += done.system_ticks + done.child_system;
                return Ok(id);
            }
        }
        if !any {
            return Err(ECHILD);
        }
        if flags & 1 != 0 {
            return Ok(0);
        }
        self.tasks[i].state = State::Wait(wanted);
        Ok(0)
    }
}
