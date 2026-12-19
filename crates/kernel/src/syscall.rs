use crate::process::{Kernel, State};
use core::fmt::{self, Write};
use shared::abi::*;

pub struct Text {
    bytes: [u8; 4096],
    len: usize,
}
impl Text {
    pub const fn new() -> Self {
        Self {
            bytes: [0; 4096],
            len: 0,
        }
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}
impl Write for Text {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        self.bytes
            .get_mut(self.len..end)
            .ok_or(fmt::Error)?
            .copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}
impl Kernel<'_> {
    pub fn dispatch(&mut self) {
        let i = self.current;
        let f = &self.tasks[i].frame;
        let op = f.rax;
        let args = [f.rdi, f.rsi, f.rdx, f.r10, f.r8, f.r9];
        if op == SIGRETURN {
            if self.tasks[i].restore().is_err() {
                self.tasks[i].fault_signal(11, 0);
                return;
            }
            if cfg!(feature = "coverage") {
                self.calls[op / 64] |= 1 << (op % 64);
            }
            return;
        }
        let result = loop {
            self.tasks[i].space.missing.set(None);
            let result = self.syscall(op, args);
            if result == Err(EFAULT)
                && let Some(va) = self.tasks[i].space.missing.take()
                && self.page_in(va).is_ok()
            {
                continue;
            }
            break result;
        };
        if cfg!(feature = "coverage")
            && op < COVERAGE_WORDS * 64
            && !matches!(self.tasks[i].state, State::Wait(_) | State::Io)
            && (result.is_ok() || (matches!(op, PAUSE | SIGSUSPEND) && result == Err(EINTR))
                // Accepted cancellation queues the original completion event.
                || (op == IO_CANCEL && result == Err(EINPROGRESS)))
        {
            self.calls[op / 64] |= 1 << (op % 64);
        }
        if cfg!(feature = "trace") && op != READ && op != WRITE {
            crate::arch::log(format_args!(
                "{}: {} {args:x?} {result:?}\n",
                self.tasks[i].pid, op
            ));
        }
        if result.is_ok() && matches!(op, CHDIR | FCHDIR | CHROOT | UMASK) {
            self.publish_fs();
        }
        self.refresh_event_edges();
        let t = &mut self.tasks[i];
        if matches!(t.state, State::Wait(_) | State::Io) {
            // No bytes were consumed. Retry the two-byte SYSCALL on wakeup.
            t.frame.rip = t.frame.rip.wrapping_sub(2);
        } else {
            t.socket_wait = None;
            t.frame.rax = result.unwrap_or_else(|e| e as usize);
        }
    }
    fn syscall(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        let [a, b, c, d, e, _] = args;
        let i = self.current;
        match op {
            GETPRIORITY | SETPRIORITY => self.priority(op, a, b, c),
            SCHED_SETPARAM
            | SCHED_GETPARAM
            | SCHED_SETSCHEDULER
            | SCHED_GETSCHEDULER
            | SCHED_GET_PRIORITY_MAX
            | SCHED_GET_PRIORITY_MIN
            | SCHED_RR_GET_INTERVAL
            | SCHED_SETATTR
            | SCHED_GETATTR => self.sched_call(op, a, b, c, d),
            SCHED_SETAFFINITY | SCHED_GETAFFINITY | GETCPU => self.affinity(op, a, b, c),
            SYSLOG => self.syslog(a, b, c),
            SYSINFO => self.sysinfo(a),
            GETRANDOM => self.getrandom(a, b, c),
            ADJTIMEX => self.adjtimex(a),
            SWAPON | SWAPOFF => self.swap_control(op, a),
            REBOOT => self.reboot(a, b, c),
            MIGRATE_PAGES
            | MBIND
            | SET_MEMPOLICY
            | GET_MEMPOLICY
            | MOVE_PAGES
            | SET_MEMPOLICY_HOME_NODE => self.numa(op, args),
            OPEN_TREE | MOVE_MOUNT | FSOPEN | FSCONFIG | FSMOUNT | FSPICK | MOUNT_SETATTR
            | OPEN_TREE_ATTR => self.mount_call(op, args),
            PROCESS_VM_READV | PROCESS_VM_WRITEV => self.process_vm(op, args),
            PROCESS_MADVISE => self.process_madvise(a, b, c, d, e),
            IOPRIO_SET | IOPRIO_GET => self.ioprio(op, a, b, c),
            LANDLOCK_CREATE_RULESET | LANDLOCK_ADD_RULE | LANDLOCK_RESTRICT_SELF => {
                self.landlock_call(op, args)
            }
            ADD_KEY | REQUEST_KEY | KEYCTL => self.key_call(op, args),
            PERSONALITY => self.tasks[i].set_personality(a as u32),
            RESTART_SYSCALL => self.restart_syscall(),
            SECCOMP => self.seccomp(a, b, c),
            MEMFD_SECRET => self.memfd_secret(a),
            MEMFD_CREATE => self.memfd_create(a, b),
            IO_URING_SETUP | IO_URING_ENTER | IO_URING_REGISTER => self.uring_call(op, args),
            KCMP => self.kcmp(a, b, c, d, e),
            IO_SETUP | IO_DESTROY | IO_GETEVENTS | IO_SUBMIT | IO_CANCEL | IO_PGETEVENTS => {
                self.aio_call(op, args)
            }
            RSEQ => self.rseq(a, b, c, d),
            MEMBARRIER => self.membarrier(a, b, c),
            STATMOUNT | LISTMOUNT => self.mount_query(op, a, b, c, d),
            SCHED_YIELD => {
                self.tasks[i].counter = 0;
                Ok(0)
            }
            VHANGUP => {
                self.tasks[i]
                    .id
                    .require(crate::system::caps::SYS_TTY_CONFIG)?;
                if self.tasks[i].has_tty {
                    let ch = self.tasks[i].channel;
                    let session = self.tasks[i].session;
                    for t in &mut self.tasks {
                        if t.has_tty && t.channel == ch && t.session == session {
                            t.has_tty = false;
                        }
                    }
                }
                Ok(0)
            }
            MREMAP | MSYNC | MINCORE | MADVISE | MLOCK | MUNLOCK | MLOCKALL | MUNLOCKALL
            | MLOCK2 | MSEAL | MMAP | MUNMAP | MPROTECT => self.mapping(op, args),
            SHMGET | SHMAT | SHMCTL | SEMGET | SEMOP | SEMTIMEDOP | SEMCTL | SHMDT | MSGGET
            | MSGSND | MSGRCV | MSGCTL => self.ipc(op, args),
            CREATE_MODULE | INIT_MODULE | DELETE_MODULE | GET_KERNEL_SYMS => {
                self.module(op, a, b, c, d)
            }
            SENDMMSG | RECVMMSG | SENDMSG | RECVMSG | ACCEPT4 | SOCKET | BIND | CONNECT
            | LISTEN | ACCEPT | GETSOCKNAME | GETPEERNAME | SOCKETPAIR | SENDTO | RECVFROM
            | SHUTDOWN | SETSOCKOPT | GETSOCKOPT => self.socket_call(op, args),
            NETINFO => self.netinfo(a, b),
            GRAPHICS => self.graphics([a, b, c, d, e]),
            SELECT => self.select([a, b, c, d, e]),
            USELIB => self.uselib(a),
            TIMER_CREATE | TIMER_SETTIME | TIMER_GETTIME | TIMER_GETOVERRUN | TIMER_DELETE => {
                self.posix_timer(op, a, b, c, d)
            }
            SETITIMER | GETITIMER => self.interval(op, a, b, c),
            PRLIMIT64 => self.prlimit(a, b, c, d),
            KILL | TKILL | TGKILL | ALARM | PAUSE | SIGACTION | SIGPROCMASK | SIGPENDING
            | SIGSUSPEND | SIGALTSTACK | SIGTIMEDWAIT | SIGQUEUEINFO | TGSIGQUEUEINFO => {
                self.signals(op, a, b, c, d)
            }
            SETXATTR | LSETXATTR | FSETXATTR | GETXATTR | LGETXATTR | FGETXATTR | LISTXATTR
            | LLISTXATTR | FLISTXATTR | REMOVEXATTR | LREMOVEXATTR | FREMOVEXATTR | SETXATTRAT
            | GETXATTRAT | LISTXATTRAT | REMOVEXATTRAT | GETDENTS | LCHOWN | GETDENTS64
            | OPENAT | MKDIRAT | MKNODAT | FCHOWNAT | NEWFSTATAT | UNLINKAT | RENAMEAT | LINKAT
            | SYMLINKAT | READLINKAT | FCHMODAT | FACCESSAT | UTIMES | FUTIMESAT | UTIMENSAT
            | RENAMEAT2 | STATX | OPENAT2 | FACCESSAT2 | FCHMODAT2 | FILE_GETATTR
            | FILE_SETATTR => self.at_call(op, args),
            USERFAULTFD | PERF_EVENT_OPEN | PIDFD_OPEN | PIDFD_GETFD | PIDFD_SEND_SIGNAL
            | MQ_OPEN | MQ_UNLINK | MQ_TIMEDSEND | MQ_TIMEDRECEIVE | MQ_NOTIFY | MQ_GETSETATTR
            | POLL | EPOLL_CREATE | EPOLL_WAIT | EPOLL_CTL | PSELECT6 | PPOLL | EPOLL_PWAIT
            | EVENTFD | EVENTFD2 | EPOLL_CREATE1 | EPOLL_PWAIT2 | TIMERFD_CREATE | INOTIFY_INIT
            | INOTIFY_ADD_WATCH | INOTIFY_RM_WATCH | INOTIFY_INIT1 | TIMERFD_SETTIME | SIGNALFD
            | SIGNALFD4 | FANOTIFY_INIT | FANOTIFY_MARK | TIMERFD_GETTIME => {
                self.event_call(op, args)
            }
            FLOCK => self.flock(a, b),
            FUTEX | FUTEX_WAITV | FUTEX_WAIT | FUTEX_WAKE | FUTEX_REQUEUE => self.futex(op, args),
            SET_ROBUST_LIST | GET_ROBUST_LIST => self.robust(op, a, b, c),
            PRCTL => self.prctl(a, b, c, d, e),
            ARCH_PRCTL => self.arch_prctl(a, b),
            SET_TID_ADDRESS => {
                self.tasks[i].clear_tid = a;
                Ok(self.tasks[i].pid)
            }
            CLOCK_SETTIME | CLOCK_ADJTIME => self.wall_clock(op, a, b),
            CLOCK_GETTIME | CLOCK_GETRES | NANOSLEEP | CLOCK_NANOSLEEP => self.time_call(op, args),
            SENDFILE | SPLICE | TEE | VMSPLICE | COPY_FILE_RANGE => self.transfer(op, args),
            READV | WRITEV | PREAD64 | PWRITE64 | PREADV | PWRITEV | PREADV2 | PWRITEV2 => {
                self.vector_io(op, args)
            }
            PIPE2 => self.pipe(a, b),
            DUP3 => self.dup3(a, b, c),
            FDATASYNC => self.file_op(FSYNC, a, 0, 0),
            SETHOSTNAME | SETRLIMIT | GETRLIMIT | GETRUSAGE | GETTIMEOFDAY | SETTIMEOFDAY
            | GETGROUPS | SETGROUPS | SETDOMAINNAME => self.accounting(op, a, b),
            EXIT | EXIT_GROUP => {
                let status = ((a & 255) << 8) as i32;
                if op == EXIT_GROUP {
                    self.terminate_group(i, status)?;
                } else {
                    self.terminate(i, status)?;
                }
                Ok(0)
            }
            UNSHARE => self.unshare(a),
            CLOSE_RANGE => self.close_range(a as u32, b as u32, c as u32),
            FORK | VFORK | CLONE | CLONE3 => self.create_task(op, args),
            EXECVEAT => {
                let mut path = [0; MAX_PATH];
                let name = self.tasks[i].space.cstr(b, &mut path)?;
                self.exec(a, name, c, d, e)
            }
            PTRACE => self.ptrace(a, b, c, d),
            IOPL | IOPERM | MODIFY_LDT => self.cpu_control(op, a, b, c),
            READ => self.read(a, b, c),
            WRITE => self.write(a, b, c),
            SETUP => {
                if i != 0 || self.setup_done {
                    return Err(EPERM);
                }
                self.fs.setup()?;
                self.setup_done = true;
                Ok(0)
            }
            OPEN | SYS_CREAT | CHDIR | CHROOT | MKDIR | UNLINK | RMDIR | EXECVE | LINK
            | SYMLINK | READLINK | CHMOD | CHOWN | MKNOD | ACCESS | UTIME | MOUNT | UMOUNT
            | STAT | LSTAT | STATFS | TRUNCATE | RENAME => {
                let mut path = [0; MAX_PATH];
                let path = self.tasks[i].space.cstr(a, &mut path)?;
                match op {
                    OPEN => self.open(path, b, c),
                    SYS_CREAT => self.open(path, WRONLY | CREAT | TRUNC, b),
                    EXECVE => self.exec(AT_FDCWD, path, b, c, 0),
                    LSTAT => self.stat(Some(self.nofollow(path)?), 0, b),
                    READLINK => self.readlink(path, b, c),
                    STAT => self.stat(Some(self.resolve(path)?), 0, b),
                    UMOUNT => self.mount(path, None, b),
                    LINK | MOUNT | SYMLINK | RENAME => {
                        let mut other = [0; MAX_PATH];
                        let dest = self.tasks[i].space.cstr(b, &mut other)?;
                        if op == SYMLINK {
                            self.symlink(path, dest)
                        } else if op == RENAME {
                            self.rename(path, dest)
                        } else if op == LINK {
                            self.hard_link(path, dest)
                        } else {
                            let mut kind = [0; MAX_PATH];
                            if self.tasks[i].space.cstr(c, &mut kind)? != "ext2" {
                                return Err(ENODEV);
                            }
                            self.mount(path, Some(dest), d)
                        }
                    }
                    _ => self.path_op(op, path, b, c),
                }
            }
            FCHDIR | FCHMOD | FCHOWN | FTRUNCATE | FSTATFS | FSYNC => self.file_op(op, a, b, c),
            FSTAT => self.stat(None, a, b),
            FCNTL => self.fcntl(a, b, c),
            IOCTL => self.ioctl(a, b, c),
            CLOSE => self.close(i, a),
            LSEEK => self.seek(a, b, c),
            NAME_TO_HANDLE_AT | OPEN_BY_HANDLE_AT => self.handle_call(op, a, b, c, d, e),
            FADVISE64 | READAHEAD | CACHESTAT | SYNCFS | SYNC_FILE_RANGE => {
                self.cache_call(op, a, b, c, d)
            }
            FALLOCATE => self.fallocate(a, b, c, d),
            DUP => self.duplicate(a, None),
            DUP2 => self.duplicate(a, Some(b)),
            PIPE => self.pipe(a, 0),
            WAITID => self.waitid(a, b, c, d, e),
            WAIT4 => self.wait(a as i32 as isize as usize, b, c, d),
            GETPID => Ok(self.tasks[i].tgid),
            GETTID => Ok(self.tasks[i].pid),
            GETPPID => Ok(self.tasks[i].ppid),
            GETRESUID | GETRESGID | SETRESUID | SETRESGID => self.res_ids(op, a, b, c),
            CAPGET | CAPSET | SETFSUID | SETFSGID | UNAME | GETSID | GETPGID | SETPGID
            | GETPGRP | SETSID | SETUID | GETUID | TIME | TIMES | SETGID | GETGID | GETEUID
            | GETEGID | UMASK | SETREUID | SETREGID => self.system(op, a, b),
            TICKS => Ok(self.ticks),
            SLEEP => {
                self.tasks[i].state = State::Sleep(self.ticks.saturating_add(a));
                Ok(0)
            }
            ACCT => self.account(a),
            QUOTACTL | QUOTACTL_FD => self.quota_call(op, [a, b, c, d]),
            REMAP_FILE_PAGES => self.remap_file_pages(args),
            PKEY_MPROTECT | PKEY_ALLOC | PKEY_FREE => self.pkey_call(op, args),
            BRK => self.resize_break(a),
            GETCWD => {
                let mut buf = [0; MAX_PATH];
                let n = self.cwd(&mut buf)? + 1;
                if n > b {
                    return Err(ERANGE);
                }
                self.tasks[i].space.write(&mut self.mem, a, &buf[..n])?;
                Ok(n)
            }
            TASKS | MEMINFO => self.report(op, a, b),
            SYNC => {
                self.flush_maps()?;
                self.fs.sync()?;
                Ok(0)
            }
            POWEROFF if i == 0 => {
                self.terminate(0, 0)?;
                Ok(0)
            }
            _ => Err(ENOSYS),
        }
    }
    fn report(&mut self, op: usize, addr: usize, count: usize) -> Result<usize> {
        let mut out = Text {
            bytes: [0; 4096],
            len: 0,
        };
        if op == TASKS {
            writeln!(out, "  PID  PPID STATE   TICKS  CMD").map_err(|_| EIO)?;
            for t in &self.tasks {
                if t.state == State::Free {
                    continue;
                }
                let name = core::str::from_utf8(&t.name)
                    .unwrap_or("?")
                    .trim_end_matches('\0');
                writeln!(
                    out,
                    "{:5} {:5} {:6} {:6}  {}",
                    t.pid,
                    t.ppid,
                    t.state.name(),
                    t.ticks,
                    name
                )
                .map_err(|_| EIO)?;
            }
        } else {
            writeln!(
                out,
                "{} KiB free | {} COW copies",
                self.mem.free_pages() * 4,
                self.mem.copies
            )
            .map_err(|_| EIO)?;
        }
        if op == MEMINFO {
            writeln!(
                out,
                "swap: {} pages out, {} in",
                self.mem.swap.outs, self.mem.swap.ins
            )
            .map_err(|_| EIO)?;
        }
        let n = count.min(out.len);
        self.tasks[self.current]
            .space
            .write(&mut self.mem, addr, &out.bytes[..n])?;
        Ok(n)
    }
}
