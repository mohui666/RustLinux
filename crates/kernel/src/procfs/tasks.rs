//! Per-task procfs offsets. Descriptor nodes are resolved against the
//! target's current descriptor table, with a separate PID lifetime check.
use super::*;
use crate::system::caps;
use crate::vfs::Name;

pub(super) const TASK: &[&str] = &[
    "stat",
    "status",
    "cmdline",
    "statm",
    "exe",
    "cwd",
    "root",
    "maps",
    "fd",
    "fdinfo",
    "comm",
    "limits",
    "auxv",
    "environ",
    "mounts",
    "mountinfo",
    "personality",
    "task",
];
pub(super) const FD_DIR: u16 = 9;
pub(super) const INFO_DIR: u16 = 10;
pub(super) const COMM: u16 = 11;
pub(super) const LIMITS: u16 = 12;
const AUXV: u16 = 13;
const ENVIRON: u16 = 14;
const MOUNTS: u16 = 15;
const MOUNTINFO: u16 = 16;
const PERSONA: u16 = 17;
pub(super) const TASK_DIR: u16 = 18;
const FD_LINK: u16 = TASK_DIR + 1;
const FD_INFO: u16 = FD_LINK + FD_COUNT as u16;
const THREAD: u16 = FD_INFO + FD_COUNT as u16;
pub(super) const PID_STEP: u16 = THREAD + FD_LINK;
const _: () = assert!(TASK.len() == TASK_DIR as usize);
const _: () = assert!(PROCESS as usize + crate::process::SLOTS * PID_STEP as usize <= 1 << 16);

// The task/<tid> directory has its own inode and parent, and exposes
// per-thread files. Descriptor children reuse the actual thread's fd table.
pub(super) fn thread_id(index: usize) -> u16 {
    task_id(index) + THREAD
}
pub(super) fn part(n: u16) -> u16 {
    ((n - PROCESS) % PID_STEP) % THREAD
}
pub(super) fn is_thread(n: u16) -> bool {
    n >= PROCESS && (n - PROCESS) % PID_STEP >= THREAD
}
pub(super) fn task_dir(n: u16) -> bool {
    n >= PROCESS && part(n) == TASK_DIR
}
pub(super) fn task_names(n: u16) -> &'static [&'static str] {
    if is_thread(n) {
        &TASK[..usize::from(TASK_DIR) - 1]
    } else {
        TASK
    }
}
pub(super) fn number(name: &str) -> Result<usize> {
    if name.starts_with('+') || (name.starts_with('0') && name.len() > 1) {
        return Err(ENOENT);
    }
    name.parse().map_err(|_| ENOENT)
}
pub(super) fn fd_dir(n: u16) -> bool {
    n >= PROCESS && matches!(part(n), FD_DIR | INFO_DIR)
}
pub(super) fn link(n: u16) -> bool {
    n >= PROCESS && (matches!(part(n), 5..=7) || (FD_LINK..FD_INFO).contains(&part(n)))
}
fn descriptor(n: u16, fd: usize) -> u16 {
    task_id(task_index(n)) + if part(n) == FD_DIR { FD_LINK } else { FD_INFO } + fd as u16
}

impl Kernel<'_> {
    pub(super) fn proc_access(&self, n: u16, target: &Task) -> Result<()> {
        if matches!(part(n), 0..=2 | 4 | COMM | LIMITS | TASK_DIR)
            || (matches!(part(n), MOUNTS | MOUNTINFO)
                && self.tasks[self.current].root == target.root)
            || self.inspect_task(target)
        {
            return Ok(());
        }
        Err(EACCES)
    }
    pub(crate) fn inspect_task(&self, target: &Task) -> bool {
        let caller = &self.tasks[self.current];
        if caller.root != target.root {
            return false;
        }
        if target.tgid == caller.tgid {
            return true;
        }
        if !caller.can_trace_domain(target) {
            return false;
        }
        let same_uid = [target.id.uid, target.id.euid, target.id.saved_uid] == [caller.id.fsuid; 3];
        let same_gid = [target.id.gid, target.id.egid, target.id.saved_gid] == [caller.id.fsgid; 3];
        caller.id.has(caps::SYS_PTRACE)
            || (!target.nondumpable
                && same_uid
                && same_gid
                && target.id.caps.permitted & !caller.id.caps.effective == 0)
    }
    pub(super) fn proc_descriptor(&self, n: u16, part: &str) -> Result<u16> {
        self.proc_id(n)?;
        let fd = number(part)?;
        if self.files.views[self.tasks[task_index(n)].files_id]
            .fds
            .get(fd)
            .copied()
            .flatten()
            .is_none()
        {
            return Err(ENOENT);
        }
        Ok(descriptor(n, fd))
    }
    pub(super) fn proc_descriptors(
        &self,
        n: u16,
        out: &mut [u8; 4096],
        pos: &mut usize,
    ) -> Result<()> {
        self.proc_id(n)?;
        let task = &self.tasks[task_index(n)];
        for (fd, entry) in self.files.views[task.files_id].fds.iter().enumerate() {
            if entry.is_some() {
                let mut value = Text::new();
                write!(value, "{fd}").map_err(|_| EIO)?;
                directory_entry(out, pos, descriptor(n, fd), value.as_bytes())?;
            }
        }
        Ok(())
    }
    pub fn proc_readlink(&self, n: u16, out: &mut [u8]) -> Result<usize> {
        self.proc_id(n)?;
        if matches!(n, SELF | THREAD_SELF) {
            let mut text = Text::new();
            let t = &self.tasks[self.current];
            write!(text, "{}", t.tgid).map_err(|_| EIO)?;
            if n == THREAD_SELF {
                write!(text, "/task/{}", t.pid).map_err(|_| EIO)?;
            }
            let bytes = text.as_bytes();
            let size = bytes.len().min(out.len());
            out[..size].copy_from_slice(&bytes[..size]);
            return Ok(size);
        }
        if n >= PROCESS && (FD_LINK..FD_INFO).contains(&part(n)) {
            let mut text = Text::new();
            if self.proc_fd_label(task_index(n), usize::from(part(n) - FD_LINK), &mut text)? {
                let bytes = text.as_bytes();
                let size = bytes.len().min(out.len());
                out[..size].copy_from_slice(&bytes[..size]);
                return Ok(size);
            }
        }
        let (node, name) = self.proc_link(n)?;
        self.display_name(node, &name, out)
    }
    pub fn proc_link(&self, n: u16) -> Result<(u16, Name)> {
        if !link(n) {
            return Err(EINVAL);
        }
        self.proc_id(n)?;
        let i = task_index(n);
        let target = &self.tasks[i];
        if matches!(target.state, State::Zombie(_)) {
            return Err(ENOENT);
        }
        let (node, name) = match part(n) {
            5 => (target.exe, target.exe_name),
            6 => (target.cwd, Name::EMPTY),
            7 => (target.root, Name::EMPTY),
            offset => {
                let (_, _, node, name) = self.proc_fd_info(i, usize::from(offset - FD_LINK))?;
                (node.ok_or(ENOENT)?, name)
            }
        };
        if node == 0 {
            return Err(ENOENT);
        }
        if link(node) {
            return Err(ELOOP);
        }
        if self.fs.is_dir(node)? {
            self.in_root(node)?;
        } else if name.parent != 0 {
            self.in_root(name.parent)?;
        } else if !crate::vfs::memfd(node) {
            return Err(ENOENT);
        }
        Ok((node, name))
    }
    pub(super) fn proc_data(
        &self,
        node: u16,
        offset: usize,
        dst: &mut [u8],
    ) -> Result<Option<usize>> {
        let i = task_index(node);
        let t = &self.tasks[i];
        let count = match part(node) {
            3 | 8 | AUXV | ENVIRON
                if t.space.root() == 0 || matches!(t.state, State::Zombie(_)) =>
            {
                0
            }
            kind @ (3 | AUXV | ENVIRON) => {
                let (base, size) = match kind {
                    AUXV => t.space.auxv,
                    ENVIRON => t.space.environ,
                    _ => t.space.cmdline,
                };
                let count = dst.len().min(size.saturating_sub(offset));
                if count != 0 {
                    t.space.read(base + offset, &mut dst[..count])?;
                }
                count
            }
            8 => self.proc_maps(t, offset, dst),
            PERSONA => {
                let mut text = Window::new(dst, offset);
                writeln!(text, "{:08x}", t.personality).map_err(|_| EIO)?;
                text.used
            }
            kind @ (MOUNTS | MOUNTINFO) => {
                let mut text = Window::new(dst, offset);
                self.proc_mounts(kind == MOUNTINFO, &mut text)?;
                text.used
            }
            index if index >= FD_INFO => {
                let fd = usize::from(index - FD_INFO);
                let (pos, flags, node, _) = self.proc_fd_info(i, fd)?;
                let mut text = Window::new(dst, offset);
                write!(text, "pos:\t{pos}\nflags:\t0{flags:o}\n").map_err(|_| EIO)?;
                if let Some(n) = node {
                    if let Some(id) = self.fs.mount_id(self.fs.dev(n)) {
                        writeln!(text, "mnt_id:\t{id}").map_err(|_| EIO)?;
                    }
                    writeln!(text, "ino:\t{}", crate::vfs::inode(n)).map_err(|_| EIO)?;
                }
                self.proc_locks(Some((i, fd)), &mut text).map_err(|_| EIO)?;
                self.proc_event_info(i, fd, &mut text).map_err(|_| EIO)?;
                text.used
            }
            _ => return Ok(None),
        };
        Ok(Some(count))
    }
}
