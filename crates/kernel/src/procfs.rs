//! Read-only process, memory, and network information. No snapshots go to
//! the disk. An open descriptor pins the PID it observed, not just its slot.
use crate::{
    process::{Kernel, State, Task},
    syscall::Text,
};
use core::fmt::Write;
use shared::{
    abi::*,
    fs::{DIR, FILE, Meta},
};

pub const ENTRY: usize = 16;
pub const ROOT: u16 = 0xe001;
const NET: u16 = 0xe002;
const PROCESS: u16 = 0xe100;
const PID_STEP: u16 = 8;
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
];
const NETWORK: &[&str] = &["dev", "tcp", "udp", "arp", "route", "sockstat"];
const TASK: &[&str] = &["stat", "status", "cmdline", "statm"];
const NET_BASE: u16 = ROOT + 32;
pub fn virtual_node(node: u16) -> bool {
    node >= ROOT
}
pub fn is_dir(n: u16) -> bool {
    n == ROOT || n == NET || (n >= PROCESS && (n - PROCESS).is_multiple_of(PID_STEP))
}
pub fn meta(n: u16) -> Meta {
    Meta {
        mode: if is_dir(n) { DIR | 0o555 } else { FILE | 0o444 },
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
fn directory_entry(out: &mut [u8; 4096], at: &mut usize, ino: u16, name: &[u8]) -> Result<()> {
    let dst = out.get_mut(*at..*at + ENTRY).ok_or(EIO)?;
    dst[..2].copy_from_slice(&(ino & 0x1fff).to_le_bytes());
    if name.len() > ENTRY - 2 {
        return Err(ENAMETOOLONG);
    }
    dst[2..2 + name.len()].copy_from_slice(name);
    *at += ENTRY;
    Ok(())
}
impl Kernel<'_> {
    pub fn proc_id(&self, n: u16) -> Result<usize> {
        if n < PROCESS {
            return Ok(0);
        }
        let task = self
            .tasks
            .get(task_index(n))
            .filter(|t| t.state != State::Free)
            .ok_or(ENOENT)?;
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
            return Ok(if n == ROOT { shared::fs::ROOT } else { ROOT });
        }
        if n == ROOT {
            if part == "self" {
                return Ok(task_id(self.current));
            }
            if let Some((_, node)) = TOP.iter().find(|(name, _)| *name == part) {
                return Ok(*node);
            }
            let pid = part.parse::<usize>().map_err(|_| ENOENT)?;
            return self
                .tasks
                .iter()
                .position(|t| t.state != State::Free && t.pid == pid)
                .map(task_id)
                .ok_or(ENOENT);
        }
        let (names, base) = if n == NET {
            (NETWORK, NET_BASE)
        } else {
            self.proc_id(n)?;
            (TASK, n + 1)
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
            _ => write!(out, "{}", self.proc_id(n)?),
        }
        .map_err(|_| EIO)
    }
    fn proc_dir(&self, n: u16, out: &mut [u8; 4096]) -> Result<usize> {
        let mut pos = 0;
        directory_entry(out, &mut pos, n, b".")?;
        directory_entry(out, &mut pos, self.proc_step(n, "..")?, b"..")?;
        if n == ROOT {
            for &(name, id) in TOP {
                directory_entry(out, &mut pos, id, name.as_bytes())?;
            }
            directory_entry(out, &mut pos, task_id(self.current), b"self")?;
            for (i, t) in self
                .tasks
                .iter()
                .enumerate()
                .filter(|(_, t)| t.state != State::Free)
            {
                let mut value = Text::new();
                write!(value, "{}", t.pid).map_err(|_| EIO)?;
                directory_entry(out, &mut pos, task_id(i), value.as_bytes())?;
            }
        } else {
            let (names, base) = if n == NET {
                (NETWORK, NET_BASE)
            } else {
                (TASK, n + 1)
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
        let mut raw = [0u8; 4096];
        let mut text = Text::new();
        let bytes = if is_dir(node) {
            let n = self.proc_dir(node, &mut raw)?;
            &raw[..n]
        } else {
            self.proc_text(node, &mut text).map_err(|_| EIO)?;
            text.as_bytes()
        };
        let rest = bytes.get(offset..).unwrap_or_default();
        let n = dst.len().min(rest.len());
        dst[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }
    fn proc_text(&self, n: u16, out: &mut Text) -> core::fmt::Result {
        if n >= PROCESS {
            let t = &self.tasks[task_index(n)];
            let name = label(t);
            let state = state(t);
            let [resident, swapped, shared] = t.space.pages(&self.mem);
            return match (n - PROCESS) % PID_STEP {
                1 => writeln!(
                    out,
                    "{} ({name}) {state} {} {} {} 0 0 0 0 0 0 0 {} {} {} {} {} {} 0 0 0 {} {}",
                    t.pid,
                    t.ppid,
                    t.group,
                    t.session,
                    t.ticks,
                    t.system_ticks,
                    t.child_ticks,
                    t.child_system,
                    t.priority,
                    15 - t.priority as i32,
                    (resident + swapped) * PAGE,
                    resident
                ),
                2 => writeln!(
                    out,
                    "Name:\t{name}\nState:\t{state} ({})\nPid:\t{}\nPPid:\t{}\nUid:\t{}\t{}\nGid:\t{}\t{}\nVmRSS:\t{} kB\nVmSwap:\t{} kB",
                    t.state.name(),
                    t.pid,
                    t.ppid,
                    t.id.uid,
                    t.id.euid,
                    t.id.gid,
                    t.id.egid,
                    resident * 4,
                    swapped * 4
                ),
                3 => write!(out, "{name}\0"),
                4 => writeln!(out, "{} {resident} {shared} 0 0 0 0", resident + swapped),
                _ => Err(core::fmt::Error),
            };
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
            9 => out.write_str("processor\t: 0\narchitecture\t: x86_64\n"),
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
