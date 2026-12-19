//! Black-box tests against the guest serial console. Nothing here implements
//! a shell command or reads a PID from the kernel's in-memory task table.
use std::{
    fs,
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream, UdpSocket},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

use shared::abi::{ABI_RELEASE, COVERAGE_WORDS, NATIVE_CALLS};
fn out(file: &str) -> String {
    format!("{}/{file}", tools::IMAGES)
}
const PROMPT: &str = "> \x1b[0m";
fn unstyle(text: &str) -> String {
    let mut output = String::new();
    let mut s = text;
    while let Some((prefix, suffix)) = s.split_once("\x1b[") {
        output.push_str(prefix);
        s = match suffix.find(|c: char| c.is_ascii_alphabetic()) {
            Some(i) => &suffix[i + 1..],
            None => suffix,
        };
    }
    output.push_str(s);
    output
}
const TIMEOUT: Duration = Duration::from_secs(12);
struct Guest {
    qemu: Child,
    input: ChildStdin,
    output: Receiver<u8>,
    log: fs::File,
}
// Defer formatting long diagnostic strings until a check actually fails.
macro_rules! ensure {
    ($ok:expr, $message:expr $(,)?) => {
        if $ok {
            Ok::<(), io::Error>(())
        } else {
            Err(io::Error::other($message.to_string()))
        }
    };
}

impl Guest {
    fn boot(number: usize) -> io::Result<Self> {
        Self::with_network(number, None)
    }
    fn with_network(number: usize, forward: Option<u16>) -> io::Result<Self> {
        let log = fs::File::create(out(&format!("boot-{number}.log")))?;
        let mut command = Command::new("./scripts/qemu.sh");
        command.arg("--root").arg(out("test-root.img"));
        command
            .env_remove("RUSTLINUX_FORWARD")
            .env("RUSTLINUX_NET", if number == 2 { "none" } else { "user" });
        if let Some(port) = forward {
            command.env(
                "RUSTLINUX_FORWARD",
                format!("hostfwd=tcp:127.0.0.1:{port}-:9090"),
            );
        }
        let mut qemu = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let input = qemu
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing stdin"))?;
        let mut serial = qemu
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing stdout"))?;
        let (tx, output) = mpsc::channel();
        thread::spawn(move || {
            let mut bytes = [0; 1024];
            loop {
                match serial.read(&mut bytes) {
                    Ok(0) => break,
                    Ok(n) => {
                        for &b in &bytes[..n] {
                            if tx.send(b).is_err() {
                                return;
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("serial: {e}");
                        break;
                    }
                }
            }
        });
        let mut g = Self {
            qemu,
            input,
            output,
            log,
        };
        let banner = g.until(PROMPT)?;
        ensure!(
            banner.contains("root: ext2 on vda | init: /bin/sh (pid 1, ring 3)"),
            "missing init",
        )?;
        Ok(g)
    }
    fn until(&mut self, suffix: &str) -> io::Result<String> {
        let deadline = Instant::now() + TIMEOUT;
        let mut text = Vec::new();
        while !text.ends_with(suffix.as_bytes()) {
            let left = deadline.saturating_duration_since(Instant::now());
            let b = self.output.recv_timeout(left).map_err(|e| {
                io::Error::other(format!(
                    "waiting for {suffix:?}: {e}; received {:?}",
                    String::from_utf8_lossy(&text)
                ))
            })?;
            if b != b'\r' {
                text.push(b);
            }
            ensure!(
                !left.is_zero() && text.len() < 64 * 1024,
                "runaway serial output",
            )?;
        }
        self.log.write_all(&text)?;
        let response = String::from_utf8_lossy(&text);
        ensure!(
            !response.contains("PANIC")
                && !response.contains("trap ")
                && !response.contains("user panic"),
            response,
        )?;
        Ok(response.into_owned())
    }
    fn command(&mut self, cmd: &str) -> io::Result<String> {
        writeln!(self.input, "{cmd}")?;
        let reply = unstyle(&self.until(PROMPT)?);
        let output = reply
            .strip_prefix(cmd)
            .and_then(|s| s.strip_prefix('\n'))
            .and_then(|s| s.rsplit_once("\x1b]0;"))
            .map(|(s, _)| s)
            .ok_or_else(|| io::Error::other(format!("bad echo or prompt: {reply:?}")))?;
        Ok(output.to_owned())
    }
    fn verify_output(&mut self, cmd: &str, want: &str) -> io::Result<()> {
        let output = self.command(cmd)?;
        ensure!(
            output == want,
            format!("{cmd:?}: expected {want:?}, got {output:?}"),
        )
    }
    fn edit(&mut self, keys: &[u8], want: &str) -> io::Result<()> {
        self.input.write_all(keys)?;
        self.input.write_all(b"\n")?;
        let mut text = self.until(PROMPT)?;
        if keys.contains(&12) {
            text = self.until(PROMPT)?;
        }
        let rendered = unstyle(&text);
        let response = rendered.split_once("\x1b]0;").map_or("", |p| p.0);
        ensure!(
            response.ends_with(&format!("\n{want}\n")),
            format!("editing: {response:?}")
        )
    }
    fn interrupt(&mut self) -> io::Result<()> {
        writeln!(self.input, "sleep 30")?;
        self.until("30\x1b[0m\n")?;
        thread::sleep(Duration::from_millis(100));
        self.input.write_all(&[3])?;
        let out = self.until(PROMPT)?;
        ensure!(out.contains("signal 2"), "Ctrl-C failed")
    }
    fn shutdown(mut self) -> io::Result<()> {
        writeln!(self.input, "shutdown")?;
        self.finish()
    }
    fn finish(mut self) -> io::Result<()> {
        self.until("sync complete | power off\n")?;
        let deadline = Instant::now() + TIMEOUT;
        loop {
            if let Some(s) = self.qemu.try_wait()? {
                return ensure!(s.success(), "QEMU failed");
            }
            ensure!(Instant::now() < deadline, "QEMU failed to power off")?;
            thread::sleep(Duration::from_millis(20));
        }
    }
}
impl Drop for Guest {
    fn drop(&mut self) {
        if !matches!(self.qemu.try_wait(), Ok(Some(_))) {
            if let Err(e) = self.qemu.kill() {
                eprintln!("stopping QEMU: {e}");
            }
            if let Err(e) = self.qemu.wait() {
                eprintln!("reaping QEMU: {e}");
            }
        }
    }
}
fn local_network(g: &mut Guest) -> io::Result<()> {
    g.verify_output(
        "nettest",
        concat!(
            "socketpair dup select peek shutdown ok\n",
            "udp loopback sockopt nonblock ok\n",
            "tcp listen accept read write eof ok\n"
        ),
    )?;
    let reply = g.command("ping 127.0.0.1")?;
    ensure!(reply.starts_with("16 bytes from 127.0.0.1: "), reply)
}
fn network(g: &mut Guest, port: u16) -> io::Result<()> {
    local_network(g)?;
    let report = g.command("ifconfig")?;
    ensure!(
        report.contains("eth0  10.0.2.15/24") && report.contains("virtio-net 52:54:00:12:34:56"),
        report
    )?;
    let reply = g.command("ping 10.0.2.2")?;
    ensure!(reply.starts_with("16 bytes from 10.0.2.2: "), reply)?;
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    udp.set_read_timeout(Some(TIMEOUT))?;
    writeln!(
        g.input,
        "udp 10.0.2.2 {} guest-udp",
        udp.local_addr()?.port()
    )?;
    let mut packet = [0; 32];
    let (len, addr) = udp.recv_from(&mut packet)?;
    ensure!(&packet[..len] == b"guest-udp", "udp bytes")?;
    udp.send_to(b"host-udp", addr)?;
    let reply = g.until(PROMPT)?;
    ensure!(reply.contains("\nhost-udp\n"), reply)?;
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    tcp.set_nonblocking(true)?;
    writeln!(
        g.input,
        "tcp 10.0.2.2 {} guest-tcp",
        tcp.local_addr()?.port()
    )?;
    let deadline = Instant::now() + TIMEOUT;
    let mut stream = loop {
        match tcp.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(10))
            }
            Err(e) => return Err(e),
        }
    };
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    stream.read_exact(&mut packet[..9])?;
    ensure!(&packet[..9] == b"guest-tcp", "tcp bytes")?;
    stream.write_all(b"host-tcp")?;
    stream.shutdown(Shutdown::Write)?;
    let reply = g.until(PROMPT)?;
    ensure!(reply.contains("\nhost-tcp\n"), reply)?;

    writeln!(g.input, "tcpecho 9090")?;
    g.until("listening on 9090\n")?;
    let mut peer = TcpStream::connect((Ipv4Addr::LOCALHOST, port))?;
    peer.set_read_timeout(Some(TIMEOUT))?;
    peer.set_write_timeout(Some(TIMEOUT))?;
    let data: Vec<u8> = (0..32771u32).map(|i| i.wrapping_mul(37) as u8).collect();
    peer.write_all(&data)?;
    peer.shutdown(Shutdown::Write)?;
    let mut received = Vec::new();
    peer.take(32772).read_to_end(&mut received)?;
    ensure!(
        received == data,
        format!("tcp byte mismatch: {} bytes", received.len())
    )?;
    let reply = g.until(PROMPT)?;
    ensure!(reply.contains("echoed 32771 bytes"), reply)?;
    let report = g.command("netstat")?;
    ensure!(report.contains("arp   10.0.2.2"), report)?;
    println!("ok: UNIX, UDP, TCP, loopback, VirtIO, ARP, ICMP, host-to-guest and guest-to-host");
    Ok(())
}
fn coverage() -> io::Result<()> {
    let mut success = [0u64; COVERAGE_WORDS];
    for boot in 1..=3 {
        let log = fs::read_to_string(out(&format!("boot-{boot}.log")))?;
        let mask = log
            .lines()
            .find_map(|s| s.strip_prefix("syscalls "))
            .ok_or_else(|| io::Error::other("missing syscall coverage"))?;
        ensure!(
            mask.len() == COVERAGE_WORDS * 16 && mask.is_ascii(),
            "malformed coverage"
        )?;
        for (slot, word) in success.iter_mut().zip(mask.as_bytes().rchunks(16)) {
            let s = std::str::from_utf8(word).map_err(io::Error::other)?;
            *slot |= u64::from_str_radix(s, 16).map_err(io::Error::other)?;
        }
    }
    let missing: Vec<_> = NATIVE_CALLS
        .iter()
        .filter(|&&(nr, _)| success[nr / 64] & (1 << (nr % 64)) == 0)
        .collect();
    ensure!(
        missing.is_empty(),
        format!("untested native syscalls: {missing:?}")
    )?;
    println!(
        "ok: {} native x86-64 syscall numbers exercised (success or expected EINTR)",
        NATIVE_CALLS.len()
    );
    Ok(())
}
// The tools run inside the guest against a separate filesystem, never the
// mounted root. Check their output and the exit status in the same shell.
fn ext2_fixture() -> io::Result<Vec<u8>> {
    use shared::fs::{FILE, Fs, RAM_SIZE, ROOT};
    let mut img = vec![0; RAM_SIZE];
    let disk_error = |e| io::Error::other(format!("ext2 test fixture ({e})"));
    let mut volume = Fs::format(&mut img).map_err(disk_error)?;
    let ino = volume
        .create(ROOT, "sample", FILE | 0o644)
        .map_err(disk_error)?;
    volume
        .write(ino, 0, b"RustLinux ext2 image\n")
        .map_err(disk_error)?;
    volume
        .set_xattr(ino, b"user.rustlinux", Some(b"ext2-persist"), 0)
        .map_err(disk_error)?;
    Ok(img)
}
fn check_ext2_tools(g: &mut Guest) -> io::Result<()> {
    let output =
        g.command("/bin/busybox sh -c '/bin/e2fsck -fn /tmp/volume.img && echo fsck-ok'")?;
    ensure!(
        output.ends_with("fsck-ok\n")
            && (1..=5).all(|p| output.contains(&format!("Pass {p}:")))
            && !output.contains("missing mtab")
            && !output.contains("ext2fs_check_if_mount"),
        format!("e2fsck failed: {output}")
    )?;
    for (op, expected) in [
        ("cat", "RustLinux ext2 image\n"),
        ("ea_list", "user.rustlinux (12) = \"ext2-persist\"\n"),
    ] {
        let output = g.command(&format!("/bin/debugfs -R '{op} /sample' /tmp/volume.img"))?;
        ensure!(
            output.ends_with(expected),
            format!("debugfs {op}: {output}")
        )?;
    }
    g.verify_output("rm /tmp/volume.img", "")?;
    println!("ok: dynamic e2fsck (five passes, exit 0) and debugfs (file and xattr)");
    Ok(())
}
fn prepare_test_disk(probe: bool, alpine: Option<&std::path::Path>, e2fs: bool) -> io::Result<()> {
    use shared::fs::{FILE, Fs, ROOT};
    if !probe && alpine.is_none() {
        fs::copy(out("root.img"), out("test-root.img"))?;
        return Ok(());
    }
    let mut disk = fs::read(out("root.img"))?;
    let disk_error =
        |errno| io::Error::other(format!("test program installation failed ({errno})"));
    let mut volume = Fs::mount(&mut disk).map_err(disk_error)?;
    let mut insert = |path: &str, bytes: Vec<u8>| -> io::Result<()> {
        let ino = volume
            .create(ROOT, path, FILE | 0o755)
            .map_err(disk_error)?;
        let size = volume.write(ino, 0, &bytes).map_err(disk_error)?;
        ensure!(size == bytes.len(), format!("short write of {path}"))
    };
    if probe {
        for (name, kind) in [("linux-probe", 2), ("linux-pie", 3)] {
            let bytes = fs::read(out(name))?;
            ensure!(
                bytes.get(16..20) == Some(&[kind, 0, 62, 0]),
                format!("wrong ELF type for {name}")
            )?;
            insert(&format!("/bin/{name}"), bytes)?;
        }
    }
    if let Some(path) = alpine {
        for (src, dst) in [
            ("busybox.static", "/bin/busybox.static"),
            ("busybox", "/bin/busybox"),
            ("ld-musl-x86_64.so.1", "/lib/ld-musl-x86_64.so.1"),
        ] {
            insert(dst, fs::read(path.join(src))?)?;
        }
        if e2fs {
            for name in ["e2fsck", "debugfs"] {
                insert(&format!("/bin/{name}"), fs::read(path.join(name))?)?;
            }
            for name in [
                "libblkid.so.1",
                "libcom_err.so.2",
                "libe2p.so.2",
                "libeconf.so.0",
                "libext2fs.so.2",
                "libss.so.2",
                "libuuid.so.1",
            ] {
                insert(&format!("/lib/{name}"), fs::read(path.join(name))?)?;
            }
            insert("/tmp/volume.img", ext2_fixture()?)?;
        }
    }
    fs::write(out("test-root.img"), disk)
}
fn main() -> io::Result<()> {
    let probe = std::env::args().any(|s| s == "--linux-probe");
    let alpine = std::env::var_os("RUSTLINUX_ALPINE").map(std::path::PathBuf::from);
    let e2fs = alpine
        .as_ref()
        .is_some_and(|dir| dir.join("e2fsck").is_file());
    prepare_test_disk(probe, alpine.as_deref(), e2fs)?;
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?
        .local_addr()?
        .port();
    let mut g = Guest::with_network(1, Some(port))?;
    network(&mut g, port)?;
    if std::env::args().any(|s| s == "--network") {
        return g.shutdown();
    }

    if probe {
        for name in ["linux-probe", "linux-pie"] {
            g.verify_output(
                &format!("{name} alpha beta"),
                "linux-std ok: argv, environment, clocks, heap, files, directories, Unix sockets, threads, TCP, UDP\n",
            )?;
        }
        println!("ok: unmodified Linux Rust std programs (ET_EXEC, static PIE)");
    }
    if alpine.is_some() {
        g.verify_output("/bin/busybox.static echo static-ok", "static-ok\n")?;
        g.verify_output("/bin/busybox echo dynamic-ok", "dynamic-ok\n")?;
        g.verify_output(
            "/bin/busybox sh -c 'echo hello | /bin/busybox wc -c'",
            "6\n",
        )?;
        g.verify_output("/bin/busybox uname -m", "x86_64\n")?;
        println!("ok: Alpine BusyBox, static PIE and dynamic PIE with musl PT_INTERP");
        if e2fs {
            check_ext2_tools(&mut g)?;
        }
    }
    g.verify_output(
        "check",
        concat!(
            "ok  fork / COW / waitpid / timer preemption\n",
            "ok  user pointer checks / dup shared offset\n",
            "ok  pipe EOF / failed exec preserves process\n"
        ),
    )?;
    println!("ok: ring 3, COW, preemption, waitpid, syscall pointers, dup, pipe EOF");
    g.verify_output(
        "abitest",
        concat!(
            "ok  signal return / mask / alarm / pause\n",
            "ok  credentials / permissions / process group / times\n",
            "ok  fcntl / fstat / double indirect / termios\n",
            "ok  unknown and non-native syscall rejection\n"
        ),
    )?;
    g.verify_output(
        "kerneltest",
        concat!(
            "ok  VirtIO entropy / getrandom / random devices / zero\n",
            "ok  readdir / rename / truncate / metadata / statfs / fsync\n",
            "ok  uname / domain / sysinfo / syslog / swap / clock / reboot policy\n",
            "ok  interval timer / signal mask / delayed delivery\n",
            "ok  priority / clone / ptrace / wait4 / vhangup / yield\n",
            "ok  I/O bitmap / privilege / local descriptors\n",
            "ok  mmap / shared file / COW / mprotect / munmap\n",
            "ok  atomic semop / SEM_UNDO / message queue / shared memory\n",
            "ok  module symbols / relocation / init / cleanup\n",
            "ok  directory-relative operations / metadata / getdents64\n",
            "ok  signal frames / masks / limits\n",
            "ok  poll / eventfd / epoll / timerfd\n",
            "ok  wait status / waitid / child signals\n",
            "ok  clone / shared sighand / directed signals / clear_tid\n",
            "ok  execveat / script interpreter / descriptor exec\n",
            "ok  sendfile / splice / tee / vmsplice / copy_file_range\n",
            "ok  prctl / thread name / no_new_privs\n",
            "ok  flock / POSIX record locks / OFD locks\n",
            "ok  futex / waitv / bitsets / requeue / robust exit\n",
            "ok  POSIX timers / absolute time / overrun\n",
            "ok  scheduling policies and preemption\n",
            "ok  wall clock / nanosecond adjustment\n",
            "ok  inotify / poll / rename pairs / overflow\n",
            "ok  lazy memory / remap / lock / seal / advice\n",
            "ok  temporary inodes / timestamps / exchange\n",
            "ok  mounts / mount IDs / read-only state\n",
            "ok  signalfd / poll\n",
            "ok  unshare / close_range / timed System V wait\n",
            "ok  vectored positioned I/O\n",
            "ok  filesystem IDs / capabilities\n",
            "ok  native TLS / clocks / vector IO / descriptor flags\n"
        ),
    )?;
    g.verify_output(
        "cat /proc/version",
        &format!("RustLinux {ABI_RELEASE} x86_64\n"),
    )?;
    g.verify_output("cat /proc/filesystems", "ext2\nnodev\tproc\n")?;
    g.verify_output("cat /proc/modules", "")?;
    let shell = g.command("cat /proc/1/status")?;
    ensure!(
        shell.contains("Name:\tsh\n") && shell.contains("Pid:\t1\n"),
        shell
    )?;
    let this = g.command("cat /proc/self/status")?;
    ensure!(
        this.contains("Name:\tcat\n") && this.contains("PPid:\t1\n"),
        this
    )?;
    let mem = g.command("cat /proc/meminfo")?;
    ensure!(mem.contains("MemFree:") && mem.contains("SwapTotal:"), mem)?;
    let routes = g.command("cat /proc/net/route")?;
    ensure!(routes.contains("eth0 0.0.0.0 10.0.2.2"), routes)?;
    g.verify_output("cd /proc/net", "")?;
    g.verify_output("pwd", "/proc/net\n")?;
    g.verify_output("ls", "dev  tcp  udp  arp  route  sockstat\n")?;
    g.verify_output("cd /", "")?;
    g.verify_output("echo oops > /proc/version", "echo: read-only filesystem\n")?;
    println!("ok: procfs process, memory, module, network and read-only checks");
    g.edit(b"ec\talpha", "alpha")?;
    g.edit(b"echo ac\x1b[Db", "abc")?;
    g.edit(b"\x1b[A\x1b[D\x1b[3~!", "ab!")?;
    g.edit(b"echo one two\x17three", "one three")?;
    g.edit(b"echo keep\x01\x05 input", "keep input")?;
    g.edit(b"echo cleared\x0c", "cleared")?;
    g.edit(
        b"cat /et\tmo\t",
        &format!("RustLinux {ABI_RELEASE}  |  x86_64  |  type help to begin"),
    )?;
    g.edit(
        format!("echo {}", "a".repeat(180)).as_bytes(),
        &"a".repeat(180),
    )?;
    g.verify_output("ls /proc/net > /tmp/list", "")?;
    g.verify_output("wc /tmp/list", "1 6 36\n")?;
    g.verify_output("rm /tmp/list", "")?;
    println!("ok: history, line editing, completion, redraw and plain-text redirect");
    g.verify_output("umask", "022\n")?;
    g.verify_output("uname", &format!("RustLinux {ABI_RELEASE} x86_64\n"))?;
    g.verify_output("hostname rust12", "")?;
    g.verify_output("hostname", "rust12\n")?;
    g.verify_output(
        "systest",
        concat!(
            "ok  sigsuspend / groups / limits / rusage / timeval\n",
            "ok  select / pty\n",
            "ok  symlink / lstat / readlink / uselib\n"
        ),
    )?;
    g.verify_output("ln -s /tmp/cycle /tmp/cycle", "")?;
    g.verify_output("cat /tmp/cycle", "cat: too many symbolic links\n")?;
    g.verify_output("rm /tmp/cycle", "")?;
    g.verify_output("ln -s /etc/motd /home/banner", "")?;
    let before = g.command("free")?;
    g.verify_output("swaptest", "ok  8448 private pages verified\n")?;
    let after = g.command("free")?;
    ensure!(
        before.split_whitespace().next() == after.split_whitespace().next(),
        "swap leaked frames"
    )?;
    ensure!(
        after.contains("swap: ") && !after.contains("swap: 0 pages") && !after.contains(", 0 in"),
        after
    )?;
    println!(
        "ok: signals, time, limits, pty, select, library, links, {}",
        after.lines().last().unwrap_or("")
    );

    g.verify_output("chroot / /bin/pwd", "/\n")?;
    g.verify_output("mknod /tmp/null c 1 3", "")?;
    g.verify_output("echo discard > /tmp/null", "")?;
    g.verify_output("mount /dev/ram /mnt", "")?;
    g.verify_output("echo ram > /mnt/a", "")?;
    g.verify_output("umount /mnt", "")?;
    g.verify_output("mount /dev/ram /mnt ro", "")?;
    g.verify_output("cat /mnt/a", "ram\n")?;
    g.verify_output("touch /mnt/b", "touch: read-only filesystem\n")?;
    g.verify_output("umount /mnt", "")?;
    g.verify_output("cd /home", "")?;
    g.verify_output("mkdir demo", "")?;
    g.verify_output("cd demo", "")?;
    g.verify_output("pwd", "/home/demo\n")?;
    g.verify_output("echo 'hello world' > a", "")?;
    g.verify_output("echo again >> a", "")?;
    g.verify_output("wc < a", "2 3 18\n")?;
    g.verify_output("ln a hard", "")?;
    g.verify_output("cp a hard", "cp: invalid argument\n")?;
    g.verify_output("rm a", "")?;
    g.verify_output("cat hard", "hello world\nagain\n")?;
    g.verify_output("cp hard copy", "")?;
    g.verify_output("rmdir /home/demo", "rmdir: busy\n")?;
    g.verify_output("cd ..", "")?;
    g.verify_output("rmdir demo", "rmdir: directory not empty\n")?;
    g.verify_output("no-such-cmd", "no-such-cmd: not found\n")?;
    g.verify_output("cat missing", "cat: not found\n")?;
    g.verify_output("echo 'broken", "sh: invalid argument\n")?;
    g.verify_output("echo payload > temporary", "")?;
    g.verify_output("mv temporary '笔记草稿 RustLinux.txt'", "")?;
    g.verify_output("cat '笔记草稿 RustLinux.txt'", "payload\n")?;
    println!("ok: directories, quoting, redirection, hard links, file errors");
    // Cross the 4096-byte pipe and the direct block boundary on disk.
    g.verify_output("yes abcdefg | head -n 6400 > long", "")?;
    g.verify_output("cat long | cat | wc", "6400 6400 51200\n")?;
    g.verify_output("cat long | head -n 1", "abcdefg\n")?;
    let sleep = g.command("sleep 60 &")?;
    let pid = sleep
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| io::Error::other("background pid"))?;
    let ps = g.command("ps")?;
    ensure!(
        ps.lines()
            .any(|s| s.split_whitespace().next() == Some(pid) && s.ends_with("sleep")),
        "missing background task",
    )?;
    g.verify_output(&format!("kill {pid}"), "")?;
    g.interrupt()?;
    println!("ok: multi-stage pipeline, backpressure, background task, kill and Ctrl-C");
    let before = g.command("free")?;
    for _ in 0..72 {
        g.verify_output("echo reaped", "reaped\n")?;
    }
    let after = g.command("free")?;
    ensure!(
        before.split_whitespace().next() == after.split_whitespace().next(),
        "frame leak",
    )?;
    g.verify_output("kerneltest xattr-create", "")?;
    g.verify_output("sync", "")?;
    g.shutdown()?;
    println!("ok: 72 successive execs without losing free frames; clean shutdown");
    let mut g = Guest::boot(2)?;
    g.verify_output("kerneltest xattr-verify", "ok  ext2 user xattr persisted\n")?;
    println!("ok: ext2 user attributes persisted across reboot");
    local_network(&mut g)?;
    ensure!(
        !g.command("netstat")?.contains("eth0"),
        "offline adapter present"
    )?;
    g.verify_output("cat '/home/笔记草稿 RustLinux.txt'", "payload\n")?;
    g.verify_output("rm '/home/笔记草稿 RustLinux.txt'", "")?;
    let routes = g.command("cat /proc/net/route")?;
    ensure!(
        !routes.contains("eth0") && routes.contains("lo 127."),
        routes
    )?;
    g.verify_output("readlink /home/banner", "/etc/motd\n")?;
    g.verify_output(
        "cat /home/banner",
        &format!("RustLinux {ABI_RELEASE}  |  x86_64  |  type help to begin\n"),
    )?;
    g.verify_output("rm /home/banner", "")?;
    g.verify_output("cat /home/long", &"abcdefg\n".repeat(6400))?;
    g.verify_output("cat /home/demo/copy", "hello world\nagain\n")?;
    g.verify_output("wc /home/long", "6400 6400 51200\n")?;
    g.verify_output("rm /home/demo/copy /home/demo/hard", "")?;
    g.verify_output("rmdir /home/demo", "")?;
    g.verify_output("echo shorter > /home/long", "")?;
    g.verify_output("cat /home/long", "shorter\n")?;
    g.shutdown()?;
    let mut g = Guest::boot(3)?;
    g.verify_output("ls /home", "long\n")?;
    g.verify_output("cat /home/long", "shorter\n")?;
    g.shutdown()?;
    if std::env::args().any(|s| s == "--coverage") {
        coverage()?;
    }
    println!("ok: 3 independent QEMU boots, persisted bytes, truncate and unlink");
    Ok(())
}
