mod control;
mod keyring;
mod reparent;
pub mod seccomp;
mod spawn;
mod wait;
use crate::{
    arch::{self, Frame},
    disk,
    elf::{self, Args},
    io::Files,
    memory::{Memory, Space},
};
use shared::{abi::*, fs::ROOT};

pub const SLOTS: usize = 64;
const PRIORITY: u16 = 20;
const ADDR_NO_RANDOMIZE: u32 = 0x0004_0000;

impl Task {
    pub fn pkru(&self) -> u32 {
        self.fpu.pkru()
    }
    pub fn set_pkru(&mut self, value: u32) {
        self.fpu.set_pkru(value);
        self.space.update_pkru(value);
    }
    pub fn set_personality(&mut self, value: u32) -> Result<usize> {
        let old = self.personality;
        match value {
            u32::MAX => {}
            0 | ADDR_NO_RANDOMIZE => self.personality = value,
            _ => return Err(EINVAL),
        }
        Ok(old as usize)
    }
}
#[derive(Default, Clone, Copy, PartialEq)]
pub enum State {
    #[default]
    Free,
    Ready,
    Wait(usize),
    Vfork(usize),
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
            Self::Vfork(_) => "vfork",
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
    pub perf: crate::io::PerfStats,
    pub fork_no_exec: bool,
    pub superpriv: bool,
    pub uffd: Option<crate::io::PendingFault>,
    pub trace: crate::debug::Trace,
    pub session: usize,
    pub leader: bool,
    pub has_tty: bool,
    pub channel: usize,
    pub select_until: Option<usize>,
    pub limits: [[u64; 2]; 16],
    pub tgid: usize,
    pub sighand_id: usize,
    pub fs_id: usize,
    pub files_id: usize,
    pub undo_id: usize,
    pub parent_death: usize,
    pub creator: usize,
    pub no_new_privs: bool,
    pub futex: Option<crate::futex::Wait>,
    pub robust: usize,
    pub clear_tid: usize,
    pub delay: Option<crate::time::Delay>,
    pub batch: Option<crate::net::Batch>,
    pub socket_wait: Option<(crate::net::Socket, usize)>,
    pub uring_wait: Option<(usize, usize)>,
    pub nondumpable: bool,
    pub subreaper: bool,
    pub mempolicy: u16,
    pub personality: u32,
    pub seccomp: seccomp::Policy,
    pub landlock: u64,
    pub io_priority: crate::system::IoPriority,
    pub mq_receiver: Option<usize>,
    pub sem_until: Option<u64>,
    pub sem_wait: Option<(usize, usize, bool)>,
    pub tty_wait: Option<(usize, usize)>,
    pub schedule: shared::sched::Schedule,
    pub priority: u16,
    pub root: u16,
    pub signals: crate::signal::Signals,
    keys: keyring::Attached,
    pub start_ticks: usize,
    pub system_ticks: usize,
    pub child_ticks: usize,
    pub child_system: usize,
    pub fpu: arch::Fpu,
    pub pid: usize,
    pub exe: u16,
    pub exe_name: crate::vfs::Name,
    pub ppid: usize,
    pub exit_signal: usize,
    pub group: usize,
    pub state: State,
    pub counter: u16,
    pub ticks: usize,
    pub name: [u8; 32],
    pub frame: Frame,
    pub space: Space,
    pub cwd: u16,
}
pub struct Kernel<'a> {
    pub fs: crate::vfs::Vfs<'a>,
    pub hostname: [u8; 65],
    pub domain: [u8; 65],
    pub machine: crate::info::Machine,
    pub filters: seccomp::Programs,
    keys: keyring::Store,
    pub timezone: [u8; 8],
    pub micros: usize,
    pub epoch: usize,
    pub setup_done: bool,
    pub calls: [u64; COVERAGE_WORDS],
    pub entropy: crate::entropy::Source,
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
    pub next_waiter: u64,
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
    mem.init_vdso()?;
    let executable = fs.lookup(ROOT, "/bin/sh")?;
    let mut entropy = crate::entropy::Source::open()?;
    let start = elf::Startup {
        path: "/bin/sh",
        stack_limit: crate::system::initial_limits()[3][0],
        id: crate::system::Credentials::default(),
        secure: false,
        random: entropy.seed()?,
        vdso_seed: u32::from_le_bytes(entropy.seed()?.as_chunks::<4>().0[0]),
        layout_seed: u32::from_le_bytes(entropy.seed()?.as_chunks::<4>().0[0]),
    };
    let fs = crate::vfs::Vfs::new(fs, device, entropy.seed()?)?;
    let init = elf::Program::parse(&fs, executable, 0, false)?;
    let (space, frame) = elf::image(&fs, &init, None, &mut mem, &Args::shell(), &start)?;
    let mut kernel = Kernel {
        fs,
        hostname: initial_name(),
        domain: initial_name(),
        machine: crate::info::Machine::new(),
        filters: seccomp::Programs::new(),
        keys: keyring::Store::new(),
        timezone: [0; 8],
        micros: 0,
        epoch: crate::system::rtc(),
        setup_done: false,
        calls: [0; COVERAGE_WORDS],
        entropy,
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
        next_waiter: 1,
        next_pid: 2,
    };
    let init = &mut kernel.tasks[0];
    init.pid = 1;
    init.tgid = 1;
    init.undo_id = 1;
    init.sighand_id = 1;
    init.fs_id = 1;
    init.exit_signal = 17;
    init.limits = crate::system::initial_limits();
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
    init.space = space;
    init.frame = frame;
    kernel.tasks[0].exe_name = kernel.file_name(ROOT, "/bin/sh", executable)?;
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
    kernel.publish_clock();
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
            self.fs.permit(n, &self.tasks[i].id, 4)?;
            self.check_text(n)?;
            if self.tasks[i].landlock != 0 {
                self.landlock_exec(n, &self.file_name(self.tasks[i].cwd, name, n)?)?;
            }
            if self.fs.options(n).noexec() {
                return Err(EACCES);
            }
            n
        };
        let old = self.tasks[i].space.replace_library(&mut self.mem, n);
        if old != 0 && self.unused(old) {
            self.notify_unlinked(old);
            self.fs.reclaim(old)?;
        }
        Ok(0)
    }
    pub fn page_in(&mut self, va: usize) -> Result<()> {
        self.page_in_for(self.current, va)
    }
    pub(crate) fn page_in_for(&mut self, i: usize, va: usize) -> Result<()> {
        self.load_page(i, va).map(|_| ())
    }
    fn load_page(&mut self, i: usize, va: usize) -> Result<bool> {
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
                .any(|t| t.exe == n || t.space.library == n || t.space.interp == n)
    }
    fn tick(&mut self) -> Result<()> {
        self.ticks += 1;
        let runnable = self
            .tasks
            .iter()
            .filter(|t| t.state == State::Ready)
            .count();
        self.machine.tick(self.ticks, runnable);
        self.publish_clock();
        self.net.poll(self.ticks);
        self.poll_tty()?;
        self.process_timers();
        self.futex_timeouts();
        self.poll_aio();
        self.poll_uring();
        for task in &mut self.tasks {
            if (task.state == State::Io && task.futex.is_none())
                || matches!(task.state,State::Sleep(t) if t<=self.ticks)
            {
                task.state = State::Ready;
            }
        }
        Ok(())
    }
    fn run(&mut self) -> Result<()> {
        loop {
            if self.should_pick() {
                let chosen = self.pick();
                if chosen != Some(self.current) {
                    self.tasks[self.current].perf.switched_out();
                }
                let Some(next) = chosen else {
                    arch::idle();
                    self.idle_ticks += 1;
                    self.tick()?;
                    continue;
                };
                self.current = next;
            }
            let i = self.current;
            self.tasks[i].space.activate_pkru(self.tasks[i].pkru());
            self.tasks[i].perf.scheduled();
            self.tasks[i].uffd = None;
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
            self.finish_delay(i);
            if self.deliver(i).is_err() {
                self.terminate_group(i, 11)?;
            }
            if self.tasks[i].state != State::Ready {
                continue;
            }
            let task = &mut self.tasks[i];
            // A pending APIC interrupt before returning to user mode was
            // accumulated during kernel work, not during user execution.
            let system_tick = crate::timer::pending();
            arch::activate(&task.cpu);
            task.perf.enter_user();
            let bases = task.fpu.run(&mut task.frame, task.space.root());
            task.cpu.fs_base = bases.fs;
            task.cpu.gs_base = bases.gs;
            task.perf.enter_kernel();
            task.space.activate_pkru(task.pkru());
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
                arch::SYSCALL_VECTOR => {
                    task.trace.original = task.frame.rax;
                    if self.permit_syscall()? {
                        crate::system::caps::take_grant();
                        let now = self.now() as u64;
                        let privileged = self.tasks[i].id.has(crate::system::caps::SYS_RESOURCE);
                        self.fs.quota_context(now, privileged);
                        self.dispatch();
                        self.fs.quota_context(now, false);
                        let used = crate::system::caps::take_grant();
                        if used && self.tasks[i].alive() {
                            self.tasks[i].superpriv = true;
                        }
                    } else {
                        self.tasks[i].discard_restart();
                    }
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
                    let address = arch::fault_address();
                    if task.frame.error & 32 != 0 {
                        task.fault_signal(11, address);
                        continue;
                    }
                    if self.handle_secret_fault(i, address)
                        || self.handle_uffd_fault(i, address)
                        || self.handle_file_fault(i, address)
                    {
                        continue;
                    }
                    let task = &mut self.tasks[i];
                    if task
                        .space
                        .fault(&mut self.mem, address, task.frame.error)
                        .is_err()
                    {
                        let missing = task.space.missing.take();
                        if let Some(major) = missing.and_then(|va| self.load_page(i, va).ok()) {
                            self.tasks[i].perf.fault(major);
                        } else {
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
                            self.tasks[i].fault_signal(11, arch::fault_address());
                        }
                    } else {
                        task.perf.fault(false);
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
                    let ip = task.frame.rip;
                    task.fault_signal(
                        match trap {
                            0 | 16 | 19 => 8,
                            1 | 3 => 5,
                            6 => 4,
                            _ => 11,
                        },
                        ip,
                    );
                }
            }
        }
    }
    pub fn exec(
        &mut self,
        fd: usize,
        requested: &str,
        argv: usize,
        env: usize,
        flags: usize,
    ) -> Result<usize> {
        let i = self.current;
        self.flush_maps()?;
        let (mut n, mut exe_name) = self.exec_target(fd, requested, flags)?;
        let mut filename = [0; MAX_PATH];
        let path = self.exec_path(fd, requested, &mut filename)?;
        let fd = fd as i32 as isize as usize;
        let mut args = Args::copy(&self.tasks[i].space, argv, env)?;
        let id = self.tasks[i].id;
        if self.fs.options(n).noexec() {
            return Err(EACCES);
        }
        self.fs.permit(n, &id, 1)?;
        self.landlock_exec(n, &exe_name)?;
        self.check_text(n)?;
        let mut line = [0u8; 1024];
        let len = self.fs.read(n, 0, &mut line)?;
        if line.starts_with(b"#!") {
            if !requested.starts_with('/')
                && fd != AT_FDCWD
                && fd < FD_COUNT
                && self.files.views[self.tasks[i].files_id].cloexec & (1 << fd) != 0
            {
                return Err(ENOENT);
            }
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
            self.check_text(n)?;
            exe_name = self.file_name(self.tasks[i].cwd, exe, n)?;
            self.landlock_exec(n, &exe_name)?;
        }
        let m = self.fs.meta(n)?;
        let options = self.fs.options(n);
        if options.noexec() {
            return Err(EACCES);
        }
        self.fs.permit(n, &id, 1)?;
        let mut exec_id = id;
        let limited = self.tasks[i].trace.attached || self.tasks[i].no_new_privs;
        let file_caps = if options.nosuid() {
            None
        } else {
            if !limited {
                if m.mode & 0o4000 != 0 {
                    exec_id.euid = m.uid;
                }
                if m.mode & 0o2010 == 0o2010 {
                    exec_id.egid = m.gid;
                }
            }
            let (disk, index) = self.fs.split(n);
            disk.file_caps(index)?
        };
        let changed = (exec_id.euid, exec_id.egid) != (id.euid, id.egid);
        let secure_exec = exec_id.exec_caps(limited, changed, file_caps)?;
        // Privilege transitions clear the layout flag. AT_RANDOM always
        // gets its own fresh entropy, independently of address placement.
        let personality = if secure_exec {
            0
        } else {
            self.tasks[i].personality
        };
        let random = if personality & ADDR_NO_RANDOMIZE != 0 {
            [0; 16]
        } else {
            self.entropy.seed()?
        };
        let seed =
            |i: usize| u32::from_le_bytes([random[i], random[i + 1], random[i + 2], random[i + 3]]);
        let program = elf::Program::parse(&self.fs, n, seed(0), false)?;
        let mut buf = [0; MAX_PATH];
        let loader = if let Some(path) = program.interpreter(&self.fs, &mut buf)? {
            let loader = self.resolve(path)?;
            if self.fs.is_dir(loader)? {
                return Err(EISDIR);
            }
            if self.fs.options(loader).noexec() {
                return Err(EACCES);
            }
            self.fs.permit(loader, &id, 1)?;
            self.check_text(loader)?;
            let name = self.file_name(self.tasks[i].cwd, path, loader)?;
            self.landlock_exec(loader, &name)?;
            let image = elf::Program::parse(&self.fs, loader, seed(4), true).map_err(|e| {
                if e == ENOEXEC || e == EINVAL {
                    ELIBBAD
                } else {
                    e
                }
            })?;
            Some((image, name))
        } else {
            None
        };
        let start = elf::Startup {
            stack_limit: self.tasks[i].limits[3][0],
            path,
            id: exec_id,
            secure: secure_exec,
            random: self.entropy.seed()?,
            vdso_seed: seed(8),
            layout_seed: seed(12),
        };
        let (mut space, frame) =
            elf::image(&self.fs, &program, loader, &mut self.mem, &args, &start)?;
        if let Err(e) = self.unshare_files(i) {
            space.destroy(&mut self.mem);
            return Err(e);
        }
        self.release_futexes(i);
        self.release_vfork(self.tasks[i].pid);
        self.finish_exec_group(i)?;
        self.cancel_uring_task(i);
        self.release_aio(i);
        self.detach_uffd(i);
        self.detach_actions(i);
        self.release_screen(i);
        let t = &mut self.tasks[i];
        t.personality = personality;
        t.signals.reset_exec();
        t.keys.reset_exec();
        t.clear_tid = 0;
        t.delay = None;
        t.batch = None;
        t.socket_wait = None;
        t.uring_wait = None;
        t.cpu = crate::debug::Cpu::default();
        if t.trace.attached {
            t.post(5);
        }
        if i != 0 && t.leader && t.has_tty {
            self.terminals[t.channel].set_group(t.group);
        }
        let old_interp = t.space.interp;
        let old = t.exe;
        t.exe = n;
        t.exe_name = exe_name;
        t.fpu = arch::Fpu::default();
        if secure_exec
            || t.id.euid != start.id.euid
            || t.id.egid != start.id.egid
            || t.id.fsuid != start.id.fsuid
            || t.id.fsgid != start.id.fsgid
        {
            t.parent_death = 0;
        }
        t.nondumpable = start.id.uid != start.id.euid
            || start.id.gid != start.id.egid
            || self.fs.permit(n, &id, 4).is_err()
            || start.id.caps.permitted & !id.caps.permitted != 0;
        t.id = start.id;
        space.library = t.space.library;
        core::mem::replace(&mut t.space, space).destroy(&mut self.mem);
        t.frame = frame;
        t.fork_no_exec = false;
        t.name.fill(0);
        let name = path.rsplit('/').next().unwrap_or("");
        let count = name.floor_char_boundary(t.name.len().min(name.len()));
        t.name[..count].copy_from_slice(&name.as_bytes()[..count]);
        if t.nondumpable {
            self.retire_perf(i);
        }
        self.collect_keys();
        // Release old image references before close-on-exec and retiring
        // mappings. If another kind of reference remains, its last release
        // owns reclamation. An unlinked inode must only be freed once.
        if old_interp != 0 && old_interp != old && self.unused(old_interp) {
            self.notify_unlinked(old_interp);
            self.fs.reclaim(old_interp)?;
        }
        if old != n && self.unused(old) {
            self.notify_unlinked(old);
            self.fs.reclaim(old)?;
        }
        // Pin the new executable and interpreter before dropping the last
        // CLOEXEC reference to an unlinked executable opened by descriptor.
        for fd in 0..FD_COUNT {
            if self.files.views[self.tasks[i].files_id].cloexec & (1 << fd) != 0 {
                self.close(i, fd)?;
            }
        }
        self.reap_mappings()?;
        self.ipc.collect(&mut self.mem);
        Ok(0)
    }
    // Every thread except the caller disappears on successful exec. A
    // non-leader takes over the thread group ID and its wait relationship.
    fn finish_exec_group(&mut self, i: usize) -> Result<()> {
        let group = self.tasks[i].tgid;
        for j in 0..SLOTS {
            if i != j && self.tasks[j].tgid == group && self.tasks[j].alive() {
                self.terminate(j, 0)?;
            }
        }
        if self.tasks[i].pid != group {
            let j = self
                .tasks
                .iter()
                .position(|t| t.pid == group)
                .ok_or(ESRCH)?;
            let previous = self.tasks[i].pid;
            for child in &mut self.tasks {
                if child.creator == previous && child.ppid == group {
                    child.creator = group;
                }
            }
            self.record_pidfd_exit(previous, 0);
            let old = core::mem::take(&mut self.tasks[j]);
            let task = &mut self.tasks[i];
            task.pid = group;
            task.start_ticks = old.start_ticks;
            task.leader = old.leader;
            task.exit_signal = old.exit_signal;
            task.superpriv |= old.superpriv;
            task.perf.collect_faults(&old.perf);
            task.ticks += old.ticks;
            task.system_ticks += old.system_ticks;
            task.child_ticks += old.child_ticks;
            task.child_system += old.child_system;
        }
        Ok(())
    }
    pub fn terminate_group(&mut self, i: usize, status: i32) -> Result<()> {
        let tgid = self.tasks[i].tgid;
        if let Some(leader) = self
            .tasks
            .iter_mut()
            .find(|t| t.pid == tgid && matches!(t.state, State::Zombie(_)))
        {
            leader.state = State::Zombie(status);
        }
        for j in 0..SLOTS {
            if j != i
                && self.tasks[j].tgid == tgid
                && !matches!(self.tasks[j].state, State::Free | State::Zombie(_))
            {
                self.terminate(j, status)?;
            }
        }
        self.terminate(i, status)
    }
    pub fn terminate(&mut self, i: usize, status: i32) -> Result<()> {
        self.release_futexes(i);
        self.release_screen(i);
        self.flush_maps()?;
        self.account_exit(i, status);
        if self.tasks[i].pid == 1
            && !self
                .tasks
                .iter()
                .any(|t| t.pid != 1 && t.tgid == 1 && t.alive())
        {
            self.fs.sync()?;
            if cfg!(feature = "coverage") {
                arch::serial_write(b"syscalls ");
                for word in self.calls.iter().rev() {
                    arch::log(format_args!("{word:016x}"));
                }
                arch::serial_write(b"\n");
            }
            arch::serial_write(b"sync complete | power off\n");
            arch::poweroff();
        }
        self.retire_perf(i);
        self.cancel_uring_task(i);
        self.release_aio(i);
        self.detach_uffd(i);
        self.release_files(i)?;
        let t = &mut self.tasks[i];
        let interp = t.space.interp;
        let library = t.space.library;
        core::mem::take(&mut t.space).destroy(&mut self.mem);
        t.state = State::Zombie(status);
        let (tid, group, undo_id) = (t.pid, t.tgid, t.undo_id);
        let old = core::mem::take(&mut t.exe);
        self.collect_keys();
        self.release_vfork(tid);
        if self.tasks.iter().any(|t| t.alive() && t.undo_id == undo_id) {
            self.ipc.collect(&mut self.mem);
        } else {
            self.ipc.exit(&mut self.mem, undo_id);
        }
        if self.unused(old) {
            self.notify_unlinked(old);
            self.fs.reclaim(old)?;
        }
        if interp != 0 && interp != old && interp != library && self.unused(interp) {
            self.notify_unlinked(interp);
            self.fs.reclaim(interp)?;
        }
        if library != 0 && library != old && self.unused(library) {
            self.notify_unlinked(library);
            self.fs.reclaim(library)?;
        }
        self.reap_mappings()?;
        self.reparent(i);
        let leader = if tid == group {
            i
        } else {
            let leader = self
                .tasks
                .iter()
                .position(|t| t.pid == group)
                .ok_or(ESRCH)?;
            self.record_pidfd_exit(tid, status);
            let retired = core::mem::take(&mut self.tasks[i]);
            let head = &mut self.tasks[leader];
            head.superpriv |= retired.superpriv;
            head.perf.collect_faults(&retired.perf);
            head.ticks += retired.ticks;
            head.system_ticks += retired.system_ticks;
            head.child_ticks += retired.child_ticks;
            head.child_system += retired.child_system;
            leader
        };
        // Retain an exited leader until all workers have dropped their
        // memory and files. One wait event represents the entire process.
        if self.tasks.iter().any(|t| t.tgid == group && t.alive()) {
            return Ok(());
        }
        let head = &self.tasks[leader];
        let State::Zombie(status) = head.state else {
            return Err(ESRCH);
        };
        let (pid, ppid, exit_signal, uid) = (group, head.ppid, head.exit_signal, head.id.uid);
        let session = head.leader.then_some(head.session);
        let auto = exit_signal == 17
            && !head.trace.attached
            && self
                .tasks
                .iter()
                .any(|t| t.pid == ppid && t.signals.auto_reap());
        self.notify_exit(ppid, exit_signal, pid, uid, status);
        for other in &mut self.tasks {
            if other.state == State::Free {
                continue;
            }
            if session == Some(other.session) {
                other.post(1);
            }
            if other.tgid == ppid && matches!(other.state, State::Wait(_)) {
                other.state = State::Ready;
            }
        }
        if auto {
            self.record_pidfd_exit(pid, status);
            self.tasks[leader] = Task::default();
        }
        Ok(())
    }
}

impl Task {
    pub fn alive(&self) -> bool {
        !matches!(self.state, State::Free | State::Zombie(_))
    }
}
