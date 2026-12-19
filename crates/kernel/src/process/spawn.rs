//! Native x86-64 clone and clone3. All resources are installed in a
//! non-runnable slot before the scheduler can see the new task.
use super::*;
const VM: usize = 0x100;
const FS: usize = 0x200;
const FILES: usize = 0x400;
const SIGHAND: usize = 0x800;
const PIDFD: usize = 0x1000;
const VFORK_FLAG: usize = 0x4000;
const PARENT: usize = 0x8000;
const THREAD: usize = 0x10000;
const SYSVSEM: usize = 0x40000;
const SETTLS: usize = 0x80000;
const PARENT_SETTID: usize = 0x100000;
const CHILD_CLEARTID: usize = 0x200000;
const DETACHED: usize = 0x400000;
const CHILD_SETTID: usize = 0x1000000;
const CLONE_IO: usize = 0x8000_0000;
const ALLOWED: usize = VM
    | CLONE_IO
    | FS
    | FILES
    | SIGHAND
    | PIDFD
    | VFORK_FLAG
    | PARENT
    | THREAD
    | SYSVSEM
    | SETTLS
    | PARENT_SETTID
    | CHILD_CLEARTID
    | DETACHED
    | CHILD_SETTID;
const SIGCHLD: usize = 17;

#[derive(Default)]
struct Clone {
    flags: usize,
    signal: usize,
    stack: usize,
    pidfd: usize,
    parent_tid: usize,
    child_tid: usize,
    tls: usize,
}

impl Kernel<'_> {
    pub fn unshare(&mut self, flags: usize) -> Result<usize> {
        if flags & !(FILES | FS | SYSVSEM | THREAD | SIGHAND | VM) != 0 {
            return Err(EINVAL);
        }
        let i = self.current;
        let caller = &self.tasks[i];
        let others = || {
            self.tasks
                .iter()
                .filter(|t| t.alive() && t.pid != caller.pid)
        };
        if flags & (THREAD | SIGHAND | VM) != 0 && others().any(|t| t.tgid == caller.tgid)
            || flags & (SIGHAND | VM) != 0 && others().any(|t| t.sighand_id == caller.sighand_id)
            || flags & VM != 0 && others().any(|t| t.space.root() == caller.space.root())
        {
            return Err(EINVAL);
        }
        // A sharing group can outlive the task which created it. Allocate
        // from a disjoint range so an unsharing parent never reuses its PID.
        let key = (1..=2 * SLOTS + 1)
            .map(|n| usize::MAX - n)
            .find(|&id| {
                !self
                    .tasks
                    .iter()
                    .any(|t| t.alive() && (t.fs_id == id || t.undo_id == id))
            })
            .ok_or(EAGAIN)?;
        if flags & FILES != 0 {
            self.unshare_files(i)?;
        }
        if flags & FS != 0 {
            self.tasks[i].fs_id = key;
        }
        if flags & SYSVSEM != 0 {
            let old = core::mem::replace(&mut self.tasks[i].undo_id, key);
            if !self.tasks.iter().any(|t| t.alive() && t.undo_id == old) {
                self.ipc.exit(&mut self.mem, old);
            }
        }
        Ok(0)
    }
    pub fn create_task(&mut self, op: usize, [a, b, c, d, e, ..]: [usize; 6]) -> Result<usize> {
        let params = match op {
            FORK | VFORK => Clone {
                flags: if op == VFORK { VM | VFORK_FLAG } else { 0 },
                signal: SIGCHLD,
                ..Clone::default()
            },
            CLONE => Clone {
                flags: a & !255,
                signal: a & 255,
                stack: b,
                pidfd: c,
                parent_tid: c,
                child_tid: d,
                tls: e,
            },
            CLONE3 => {
                if b > PAGE {
                    return Err(E2BIG);
                }
                if b < 64 {
                    return Err(EINVAL);
                }
                let mut data = [0; PAGE];
                self.tasks[self.current].space.read(a, &mut data[..b])?;
                if data[88..b.max(88)].iter().any(|&x| x != 0) {
                    return Err(E2BIG);
                }
                let words = data.as_chunks::<8>().0;
                let w = |n: usize| usize::from_ne_bytes(words[n]);
                let flags = w(0);
                let signal = w(4);
                if flags & DETACHED != 0
                    || flags & (THREAD | PARENT) != 0 && signal != 0
                    || (w(5) == 0) != (w(6) == 0)
                {
                    return Err(EINVAL);
                }
                if w(9) != 0 {
                    return Err(EOPNOTSUPP);
                }
                let stack = w(5).checked_add(w(6)).ok_or(EINVAL)?;
                if stack != 0 && !crate::memory::user_range(w(5), stack) {
                    return Err(EINVAL);
                }
                Clone {
                    flags,
                    signal,
                    stack,
                    pidfd: w(1),
                    parent_tid: w(3),
                    child_tid: w(2),
                    tls: w(7),
                }
            }
            _ => return Err(ENOSYS),
        };
        self.spawn(params)
    }

    fn spawn(&mut self, req: Clone) -> Result<usize> {
        let Clone {
            flags,
            signal,
            stack,
            pidfd,
            parent_tid,
            child_tid,
            tls,
        } = req;
        let shared = flags & VM != 0;
        let thread = flags & THREAD != 0;
        if signal > 64
            || flags & !ALLOWED != 0
            || flags & PIDFD != 0
                && (flags & DETACHED != 0 || flags & PARENT_SETTID != 0 && parent_tid == pidfd)
            || flags & SIGHAND != 0 && !shared
            || thread && flags & SIGHAND == 0
            || flags & PARENT != 0 && self.tasks[self.current].tgid == 1
        {
            return Err(EINVAL);
        }
        if flags & SETTLS != 0 && tls >= 1 << 47 {
            return Err(EPERM);
        }
        let slot = self
            .tasks
            .iter()
            .position(|t| t.state == State::Free)
            .ok_or(EAGAIN)?;
        let caller = &self.tasks[self.current];
        if caller.id.uid != 0
            && self
                .tasks
                .iter()
                .filter(|t| t.state != State::Free && t.id.uid == caller.id.uid)
                .count() as u64
                >= caller.limits[6][0]
        {
            return Err(EAGAIN);
        }
        let pid = self.next_pid;
        let next_pid = pid
            .checked_add(1)
            .filter(|n| *n <= i32::MAX as usize)
            .ok_or(EAGAIN)?;
        let reserved = if flags & PIDFD != 0 {
            Some(self.reserve_pidfd(pidfd)?)
        } else {
            None
        };
        let parent = &mut self.tasks[self.current];
        if stack != 0 {
            parent.space.check_write(&mut self.mem, stack - 1, 1)?;
        }
        if flags & PARENT_SETTID != 0 {
            parent.space.check_write(&mut self.mem, parent_tid, 4)?;
        }
        if flags & CHILD_SETTID != 0 {
            parent.space.check_write(&mut self.mem, child_tid, 4)?;
        }
        let mut space = if shared {
            parent.space.share(&mut self.mem)
        } else {
            parent.space.fork(&mut self.mem)?
        };
        let tid = (pid as u32).to_le_bytes();
        let init = (|| {
            if flags & CHILD_SETTID != 0 {
                space.write(&mut self.mem, child_tid, &tid)?;
            }
            if flags & PARENT_SETTID != 0 {
                parent.space.write(&mut self.mem, parent_tid, &tid)?;
            }
            if let Some(p) = &reserved {
                p.write(parent, &mut self.mem)?;
            }
            self.files.fork_view(parent.files_id, flags & FILES != 0)
        })();
        let files_id = match init {
            Ok(key) => key,
            Err(err) => {
                space.destroy(&mut self.mem);
                return Err(err);
            }
        };
        self.next_pid = next_pid;
        let (schedule, priority, counter) = parent.schedule.fork(parent.priority);
        let child = Task {
            schedule,
            pid,
            tgid: if thread { parent.tgid } else { pid },
            ppid: if flags & (THREAD | PARENT) != 0 {
                parent.ppid
            } else {
                parent.tgid
            },
            exit_signal: if thread {
                0
            } else if flags & PARENT != 0 {
                parent.exit_signal
            } else {
                signal
            },
            clear_tid: if flags & CHILD_CLEARTID != 0 {
                child_tid
            } else {
                0
            },
            exe: parent.exe,
            no_new_privs: parent.no_new_privs,
            creator: if flags & (PARENT | THREAD) != 0 {
                parent.creator
            } else {
                parent.pid
            },
            exe_name: parent.exe_name,
            id: parent.id,
            nondumpable: parent.nondumpable,
            subreaper: thread && parent.subreaper,
            seccomp: parent.seccomp,
            landlock: parent.landlock,
            io_priority: parent.io_priority.fork(pid, flags & CLONE_IO != 0),
            mempolicy: parent.mempolicy,
            personality: parent.personality,
            cpu: crate::debug::Cpu {
                rseq: parent.cpu.rseq.fork(shared),
                fs_base: if flags & SETTLS != 0 {
                    tls
                } else {
                    parent.cpu.fs_base
                },
                gs_base: parent.cpu.gs_base,
                ldt: parent.cpu.ldt,
                ..crate::debug::Cpu::default()
            },
            signals: parent.signals.fork(shared && flags & VFORK_FLAG == 0),
            keys: parent.keys.fork(thread),
            session: parent.session,
            priority,
            has_tty: parent.has_tty,
            channel: parent.channel,
            limits: parent.limits,
            root: parent.root,
            start_ticks: self.ticks,
            fork_no_exec: true,
            fpu: parent.fpu,
            group: parent.group,
            state: State::Ready,
            counter,
            name: parent.name,
            frame: Frame {
                rax: 0,
                rsp: if stack == 0 { parent.frame.rsp } else { stack },
                flags: parent.frame.flags & !0x3000,
                ..parent.frame
            },
            space,
            files_id,
            fs_id: if flags & FS != 0 { parent.fs_id } else { pid },
            sighand_id: if flags & SIGHAND != 0 {
                parent.sighand_id
            } else {
                pid
            },
            undo_id: if flags & SYSVSEM != 0 {
                parent.undo_id
            } else {
                pid
            },
            cwd: parent.cwd,
            ..Task::default()
        };
        if flags & VFORK_FLAG != 0 {
            parent.state = State::Vfork(pid);
        }
        self.tasks[slot] = child;
        if let Some(p) = reserved {
            p.install(self, pid, thread);
        }
        Ok(pid)
    }
    pub(super) fn release_vfork(&mut self, pid: usize) {
        for task in &mut self.tasks {
            if task.state == State::Vfork(pid) {
                task.state = State::Ready;
            }
        }
    }
    pub fn resize_break(&mut self, end: usize) -> Result<usize> {
        let space = &mut self.tasks[self.current].space;
        let previous = space.brk;
        let root = space.root();
        let result = space.resize(&mut self.mem, end)?;
        if result != previous {
            for t in &mut self.tasks {
                if t.space.root() == root {
                    t.space.brk = result;
                }
            }
        }
        Ok(result)
    }
    pub fn publish_fs(&mut self) {
        let task = &self.tasks[self.current];
        let (key, cwd, root, mask) = (task.fs_id, task.cwd, task.root, task.id.mask);
        for t in &mut self.tasks {
            if t.fs_id == key {
                t.cwd = cwd;
                t.root = root;
                t.id.mask = mask;
            }
        }
    }
}
