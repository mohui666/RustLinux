//! Read-only process, memory, and network information. No snapshots go to
//! the disk. An open descriptor pins the PID it observed, not just its slot.
mod cpu;
mod limits;
mod status;
pub(crate) use status::{comm, tty};
mod tasks;
use crate::{
    process::{Kernel, State, Task},
    syscall::Text,
};
use core::fmt::Write;
use shared::{
    abi::*,
    fs::{DIR, FILE, LINK_MODE, Meta},
};
use tasks::*;

pub const ENTRY: usize = 16;
// Reserve the upper half of the inode space for task and fd entries.
pub const ROOT: u16 = 0x8001;
const NET: u16 = ROOT + 1;
pub const SELF: u16 = ROOT + 11;
pub const THREAD_SELF: u16 = ROOT + 12;
const LOCKS: u16 = ROOT + 13;
pub const MOUNT_LINK: u16 = ROOT + 14;
pub const MOUNT_TARGET: &[u8] = b"self/mounts";
const PROCESS: u16 = ROOT + 255;
const TOP: &[(&str, u16)] = &[
    ("net", NET),
    ("version", ROOT + 2),
    ("uptime", ROOT + 3),
    ("meminfo", ROOT + 4),
    ("loadavg", ROOT + 5),
    ("stat", ROOT + 6),
    ("modules", ROOT + 7),
    ("filesystems", ROOT + 8),
    ("cpuinfo", ROOT + 9),
    ("interrupts", ROOT + 10),
    ("locks", LOCKS),
    ("mounts", MOUNT_LINK),
];
const NETWORK: &[&str] = &["dev", "tcp", "udp", "arp", "route", "sockstat"];
const NET_BASE: u16 = ROOT + 32;
pub fn virtual_node(node: u16) -> bool {
    node >= ROOT
}
pub fn is_dir(n: u16) -> bool {
    n == ROOT || n == NET || (n >= PROCESS && matches!(part(n), 0 | FD_DIR | INFO_DIR | TASK_DIR))
}
pub fn is_link(n: u16) -> bool {
    matches!(n, SELF | THREAD_SELF | MOUNT_LINK) || link(n)
}
pub fn meta(n: u16) -> Meta {
    Meta {
        mode: if is_dir(n) {
            DIR | 0o555
        } else if is_link(n) {
            LINK_MODE | 0o777
        } else {
            FILE | 0o444
        },
        links: if is_dir(n) { 2 } else { 1 },
        ..Meta::default()
    }
}
fn task_id(i: usize) -> u16 {
    PROCESS + i as u16 * PID_STEP
}
fn task_index(n: u16) -> usize {
    ((n - PROCESS) / PID_STEP) as usize
}
fn state(t: &Task) -> char {
    match t.state {
        State::Ready => 'R',
        State::Stopped(_) => 'T',
        State::Zombie(_) => 'Z',
        _ => 'S',
    }
}
fn label(t: &Task) -> &str {
    core::str::from_utf8(&t.name)
        .unwrap_or("?")
        .trim_end_matches('\0')
}
// Lock tables can exceed one page. Copy only the requested byte range
// while formatting, including reads that start in the middle of a line.
struct Window<'a> {
    dst: &'a mut [u8],
    skip: usize,
    used: usize,
}
impl<'a> Window<'a> {
    fn new(dst: &'a mut [u8], skip: usize) -> Self {
        Self { dst, skip, used: 0 }
    }
}
impl Write for Window<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let skip = self.skip.min(s.len());
        self.skip -= skip;
        let bytes = &s.as_bytes()[skip..];
        let count = bytes.len().min(self.dst.len() - self.used);
        self.dst[self.used..self.used + count].copy_from_slice(&bytes[..count]);
        self.used += count;
        Ok(())
    }
}
fn directory_entry(out: &mut [u8; 4096], at: &mut usize, ino: u16, name: &[u8]) -> Result<()> {
    let dst = out.get_mut(*at..*at + ENTRY).ok_or(EIO)?;
    dst[..2].copy_from_slice(&ino.to_le_bytes());
    if name.len() > ENTRY - 2 {
        return Err(ENAMETOOLONG);
    }
    dst[2..2 + name.len()].copy_from_slice(name);
    *at += ENTRY;
    Ok(())
}
impl Kernel<'_> {
    fn leader_id(&self, i: usize) -> Result<u16> {
        let tgid = self.tasks[i].tgid;
        self.tasks
            .iter()
            .position(|t| t.state != State::Free && t.pid == tgid)
            .map(task_id)
            .ok_or(ENOENT)
    }
    pub fn proc_self(&self, n: u16) -> Result<u16> {
        if n == THREAD_SELF {
            Ok(thread_id(self.current))
        } else {
            self.leader_id(self.current)
        }
    }
    pub fn proc_id(&self, n: u16) -> Result<usize> {
        if n < PROCESS {
            return Ok(0);
        }
        let task = self
            .tasks
            .get(task_index(n))
            .filter(|t| t.state != State::Free)
            .ok_or(ENOENT)?;
        self.proc_access(n, task)?;
        Ok(task.pid)
    }
    pub fn proc_step(&self, n: u16, part: &str) -> Result<u16> {
        if part == "." {
            return Ok(n);
        }
        if part == ".." {
            if n == self.tasks[self.current].root {
                return Ok(n);
            }
            return Ok(if n == ROOT {
                shared::fs::ROOT
            } else if fd_dir(n) || task_dir(n) {
                n - tasks::part(n)
            } else if is_thread(n) {
                self.leader_id(task_index(n))? + TASK_DIR
            } else {
                ROOT
            });
        }
        if n == ROOT {
            if part == "self" {
                return Ok(SELF);
            }
            if part == "thread-self" {
                return Ok(THREAD_SELF);
            }
            if let Some((_, node)) = TOP.iter().find(|(name, _)| *name == part) {
                return Ok(*node);
            }
            let pid = number(part)?;
            return self
                .tasks
                .iter()
                .position(|t| t.state != State::Free && t.pid == pid)
                .map(task_id)
                .ok_or(ENOENT);
        }
        if fd_dir(n) {
            return self.proc_descriptor(n, part);
        }
        if task_dir(n) {
            self.proc_id(n)?;
            let group = self.tasks[task_index(n)].tgid;
            let tid = number(part)?;
            return self
                .tasks
                .iter()
                .position(|t| t.state != State::Free && t.tgid == group && t.pid == tid)
                .map(thread_id)
                .ok_or(ENOENT);
        }
        let (names, base) = if n == NET {
            (NETWORK, NET_BASE)
        } else {
            self.proc_id(n)?;
            (task_names(n), n + 1)
        };
        names
            .iter()
            .position(|&name| name == part)
            .map(|index| base + index as u16)
            .ok_or(ENOENT)
    }
    pub fn proc_name(&self, n: u16, out: &mut Text) -> Result<()> {
        match n {
            ROOT => out.write_str("proc"),
            NET => out.write_str("net"),
            _ if fd_dir(n) || task_dir(n) => out.write_str(TASK[usize::from(part(n) - 1)]),
            _ => write!(out, "{}", self.proc_id(n)?),
        }
        .map_err(|_| EIO)
    }
    pub fn proc_dir(&self, n: u16, pid: usize, out: &mut [u8; 4096]) -> Result<usize> {
        if self.proc_id(n)? != pid {
            return Err(ENOENT);
        }
        if !is_dir(n) {
            return Err(ENOTDIR);
        }
        let mut pos = 0;
        directory_entry(out, &mut pos, n, b".")?;
        directory_entry(out, &mut pos, self.proc_step(n, "..")?, b"..")?;
        if n == ROOT {
            for &(name, id) in TOP {
                directory_entry(out, &mut pos, id, name.as_bytes())?;
            }
            directory_entry(out, &mut pos, SELF, b"self")?;
            directory_entry(out, &mut pos, THREAD_SELF, b"thread-self")?;
        }
        if n == ROOT || task_dir(n) {
            let group = if n == ROOT {
                None
            } else {
                Some(self.tasks[task_index(n)].tgid)
            };
            for (i, t) in self
                .tasks
                .iter()
                .enumerate()
                .filter(|(_, t)| t.state != State::Free && t.tgid == group.unwrap_or(t.pid))
            {
                let mut value = Text::new();
                write!(value, "{}", t.pid).map_err(|_| EIO)?;
                let node = if group.is_some() {
                    thread_id(i)
                } else {
                    task_id(i)
                };
                directory_entry(out, &mut pos, node, value.as_bytes())?;
            }
        } else if fd_dir(n) {
            self.proc_descriptors(n, out, &mut pos)?;
        } else {
            let (names, base) = if n == NET {
                (NETWORK, NET_BASE)
            } else {
                (task_names(n), n + 1)
            };
            for (i, name) in names.iter().enumerate() {
                directory_entry(out, &mut pos, base + i as u16, name.as_bytes())?;
            }
        }
        Ok(pos)
    }
    pub fn proc_read(&self, node: u16, pid: usize, offset: usize, dst: &mut [u8]) -> Result<usize> {
        if self.proc_id(node)? != pid {
            return Err(ENOENT);
        }
        if is_dir(node) {
            return Err(EISDIR);
        }
        if node == LOCKS {
            let mut out = Window::new(dst, offset);
            self.proc_locks(None, &mut out).map_err(|_| EIO)?;
            return Ok(out.used);
        }
        if node >= PROCESS
            && let Some(count) = self.proc_data(node, offset, dst)?
        {
            return Ok(count);
        }
        let mut text = Text::new();
        self.proc_text(node, &mut text).map_err(|_| EIO)?;
        let bytes = text.as_bytes();
        let rest = bytes.get(offset..).unwrap_or_default();
        let n = dst.len().min(rest.len());
        dst[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }
    fn proc_text(&self, n: u16, out: &mut Text) -> core::fmt::Result {
        if n >= PROCESS {
            return self.task_text(n, out);
        }
        let ticks = self.ticks;
        let [total, free, shared] = self.mem.usage();
        let [swap, avail] = self.mem.swap.usage();
        let active = self.tasks.iter().filter(|t| t.state != State::Free);
        let busy = active.clone().filter(|t| t.state == State::Ready).count();
        match n - ROOT {
            2 => writeln!(out, "RustLinux {ABI_RELEASE} x86_64"),
            3 => writeln!(
                out,
                "{}.{:02} {}.{:02}",
                ticks / HZ,
                ticks % HZ,
                self.idle_ticks / HZ,
                self.idle_ticks % HZ
            ),
            4 => writeln!(
                out,
                "MemTotal: {} kB\nMemFree: {} kB\nMemShared: {} kB\nSwapTotal: {} kB\nSwapFree: {} kB",
                total / 1024,
                free / 1024,
                shared / 1024,
                swap / 1024,
                avail / 1024
            ),
            5 => {
                for v in self.machine.load {
                    write!(out, "{}.{:02} ", v / 65536, v % 65536 * 100 / 65536)?;
                }
                writeln!(out, "{busy}/{} {}", active.count(), self.last_pid())
            }
            6 => writeln!(
                out,
                "cpu  {} 0 {} {}\nswap {} {}\nintr {ticks}\nprocesses {}",
                ticks - self.idle_ticks - self.kernel_ticks,
                self.kernel_ticks,
                self.idle_ticks,
                self.mem.swap.ins,
                self.mem.swap.outs,
                self.last_pid()
            ),
            7 => self.modules.list(out),
            8 => out.write_str("ext2\nnodev\tproc\n"),
            9 => cpu::render(out),
            10 => writeln!(out, " 0: {ticks} timer"),
            _ => self.network_info(n - NET_BASE, out),
        }
    }
    fn network_info(&self, index: u16, out: &mut Text) -> core::fmt::Result {
        let stack = &self.net.stack;
        let cfg = stack.config();
        let stats = stack.stats();
        match index {
            0 => {
                writeln!(out, "Interface    RX packets    TX packets")?;
                writeln!(
                    out,
                    "       lo: {:>12} {:>12}",
                    stats.loopback, stats.loopback
                )?;
                if !cfg.address.is_unspecified() {
                    writeln!(out, "     eth0: {:>12} {:>12}", stats.rx, stats.tx)?;
                }
            }
            1 | 2 => {
                let proto = if index == 1 {
                    rustnet::Protocol::Tcp
                } else {
                    rustnet::Protocol::Udp
                };
                writeln!(out, "local_address remote_address state tx_queue rx_queue")?;
                for conn in stack.connections().filter(|c| c.protocol == proto) {
                    let peer = conn.peer.unwrap_or(rustnet::Endpoint::ANY);
                    writeln!(
                        out,
                        "{}:{} {}:{} {:?} {} {}",
                        conn.local.ip,
                        conn.local.port,
                        peer.ip,
                        peer.port,
                        conn.state,
                        conn.unacked,
                        conn.available
                    )?;
                }
            }
            3 => {
                writeln!(out, "IP address  HW address          Device")?;
                for (ip, [a, b, c, d, e, f]) in stack.neighbors() {
                    writeln!(
                        out,
                        "{ip}  {a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}  eth0"
                    )?;
                }
            }
            4 => {
                writeln!(
                    out,
                    "Iface Destination Gateway Mask\nlo 127.0.0.0 0.0.0.0 255.0.0.0"
                )?;
                if !cfg.address.is_unspecified() {
                    writeln!(
                        out,
                        "eth0 {} 0.0.0.0 {}\neth0 0.0.0.0 {} 0.0.0.0",
                        cfg.address & cfg.mask(),
                        cfg.mask(),
                        cfg.gateway
                    )?;
                }
            }
            5 => writeln!(
                out,
                "sockets: used {}\nTCP: packets {} retransmit {}\nUDP: packets {}",
                stack.connections().count(),
                stats.tcp,
                stats.retransmits,
                stats.udp
            )?,
            _ => return Err(core::fmt::Error),
        }
        Ok(())
    }
}
