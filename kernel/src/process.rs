use crate::{
    arch::{self, Frame},
    disk,
    elf::{self, Args},
    io::Files,
    memory::{Memory, Space},
};
use shared::{
    abi::*,
    fs::{Fs, NAME, ROOT},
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
            Self::Zombie(_) => "zombie",
        }
    }
}
#[derive(Default)]
pub struct Task {
    pub pid: usize,
    pub ppid: usize,
    pub group: usize,
    pub state: State,
    pub counter: u16,
    pub ticks: usize,
    pub name: [u8; NAME],
    pub frame: Frame,
    pub space: Space,
    pub fds: [Option<usize>; FD_COUNT],
    pub cwd: u16,
}
pub struct Kernel<'a> {
    pub fs: Fs<'a>,
    pub mem: Memory,
    pub tasks: [Task; SLOTS],
    pub files: Files,
    pub ticks: usize,
    pub current: usize,
    pub tty: crate::tty::Tty,
    next_pid: usize,
}
pub fn boot() -> Result<()> {
    let fs = disk::load()?;
    let mut mem = Memory::new();
    let (space, frame) = elf::image(&fs, fs.lookup(ROOT, "/bin/sh")?, &mut mem, &Args::shell())?;
    let mut kernel = Kernel {
        fs,
        mem,
        tasks: core::array::from_fn(|_| Task::default()),
        files: Files::new(),
        ticks: 0,
        current: 0,
        tty: crate::tty::Tty::new(),
        next_pid: 2,
    };
    let init = &mut kernel.tasks[0];
    init.pid = 1;
    init.group = 1;
    init.name[..2].copy_from_slice(b"sh");
    init.counter = PRIORITY;
    init.state = State::Ready;
    init.cwd = ROOT;
    init.fds[..3].copy_from_slice(&[Some(0), Some(1), Some(1)]);
    init.space = space;
    init.frame = frame;
    arch::serial_write(b"root: Minix v1 on hdb | init: /bin/sh (pid 1, ring 3)\n");
    kernel.run()
}

impl Kernel<'_> {
    fn pick(&mut self) -> Option<usize> {
        let mut budgets: [Budget; SLOTS] = core::array::from_fn(|i| Budget {
            runnable: self.tasks[i].state == State::Ready,
            counter: self.tasks[i].counter,
            priority: PRIORITY,
        });
        let chosen = choose(&mut budgets)?;
        for (t, b) in self.tasks.iter_mut().zip(budgets) {
            t.counter = b.counter;
        }
        Some(chosen)
    }
    fn tick(&mut self) -> Result<()> {
        self.ticks += 1;
        self.poll_tty()?;
        for task in &mut self.tasks {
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
                    self.tick()?;
                    continue;
                };
                self.current = next;
            }
            let i = self.current;
            let task = &mut self.tasks[i];
            arch::run(&mut task.frame, task.space.root());
            match task.frame.vector {
                32 => {
                    arch::out8(0x20, 0x20);
                    task.counter -= 1;
                    task.ticks += 1;
                    self.tick()?;
                }
                128 => self.dispatch(),
                14 if task.frame.error & 7 == 7
                    && task.space.cow(&mut self.mem, arch::fault_address()).is_ok() => {}
                trap => {
                    arch::log(format_args!(
                        "pid {}: trap {trap} at {:#x}\n",
                        task.pid, task.frame.rip
                    ));
                    self.terminate(i, if trap == 6 { 4 } else { 11 })?;
                }
            }
        }
    }
    pub fn fork(&mut self) -> Result<usize> {
        let slot = self
            .tasks
            .iter()
            .position(|t| t.state == State::Free)
            .ok_or(EAGAIN)?;
        let parent = &mut self.tasks[self.current];
        let space = parent.space.fork(&mut self.mem)?;
        let pid = self.next_pid;
        self.next_pid += 1;
        for &idx in parent.fds.iter().flatten() {
            self.files.retain(idx);
        }
        self.tasks[slot] = Task {
            pid,
            ppid: parent.pid,
            group: parent.group,
            state: State::Ready,
            counter: PRIORITY,
            ticks: 0,
            name: parent.name,
            frame: Frame {
                rax: 0,
                ..parent.frame
            },
            space,
            fds: parent.fds,
            cwd: parent.cwd,
        };
        Ok(pid)
    }
    pub fn exec(&mut self, path: &str, argv: usize) -> Result<usize> {
        let t = &mut self.tasks[self.current];
        let n = self.fs.lookup(t.cwd, path)?;
        let args = Args::copy(&t.space, argv)?;
        let (space, frame) = elf::image(&self.fs, n, &mut self.mem, &args)?;
        core::mem::replace(&mut t.space, space).destroy(&mut self.mem);
        t.frame = frame;
        t.name.fill(0);
        let name = path.rsplit('/').next().unwrap_or("");
        let count = name.len().min(NAME);
        t.name[..count].copy_from_slice(&name.as_bytes()[..count]);
        Ok(0)
    }
    pub fn terminate(&mut self, i: usize, status: i32) -> Result<()> {
        if i == 0 {
            disk::sync(&mut self.fs)?;
            arch::serial_write(b"sync complete | power off\n");
            arch::poweroff();
        }
        for fd in 0..FD_COUNT {
            if self.tasks[i].fds[fd].is_some() {
                self.close(i, fd)?;
            }
        }
        let t = &mut self.tasks[i];
        core::mem::take(&mut t.space).destroy(&mut self.mem);
        t.state = State::Zombie(status);
        let (pid, ppid) = (t.pid, t.ppid);
        for other in &mut self.tasks {
            if other.ppid == pid {
                other.ppid = 1;
            }
            if (other.pid == ppid || other.pid == 1) && matches!(other.state, State::Wait(_)) {
                other.state = State::Ready;
            }
        }
        Ok(())
    }
    pub fn wait(&mut self, wanted: usize, addr: usize, flags: usize) -> Result<usize> {
        let i = self.current;
        let pid = self.tasks[i].pid;
        let mut any = false;
        for j in 0..SLOTS {
            let child = &self.tasks[j];
            if child.ppid != pid || (wanted != usize::MAX && child.pid != wanted) {
                continue;
            }
            any = true;
            if let State::Zombie(status) = child.state {
                let id = child.pid;
                if addr != 0 {
                    self.tasks[i]
                        .space
                        .write(&mut self.mem, addr, &status.to_le_bytes())?;
                }
                self.tasks[j] = Task::default();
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
