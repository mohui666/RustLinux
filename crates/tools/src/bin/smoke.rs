//! Black-box tests against the guest serial console. Nothing here implements
//! a shell command or reads a PID from the kernel's in-memory task table.
use std::{
    fs,
    io::{self, Read, Write},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

use tools::newer;
fn out(file: &str) -> String {
    let dir = tools::output_dir();
    format!("{dir}/{file}")
}
fn login() -> &'static str {
    if newer() { "# " } else { "[/usr/root]# " }
}
const PROMPT: &str = " $ ";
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
        let log = fs::File::create(out(&format!("boot-{number}.log")))?;
        let mut command = if number == 0 {
            Command::new("./scripts/legacy.sh")
        } else {
            let mut cmd = Command::new("./scripts/qemu.sh");
            cmd.args([
                "-drive",
                &format!("file={},if=ide,index=1,format=raw", out("test-root.img")),
            ]);
            cmd
        };
        let mut qemu = command
            .env("RUSTLINUX_FLOPPY", out("test-fd.img"))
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
        if number == 0 {
            let banner = g.until(login())?;
            ensure!(
                banner.contains(" Ok.") && banner.contains("i386 a.out"),
                "rc or login missing"
            )?;
            return Ok(g);
        }
        let banner = g.until(PROMPT)?;
        ensure!(
            banner.contains("init: /bin/sh (pid 1, ring 3)"),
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
        let reply = self.until(PROMPT)?;
        let output = reply
            .strip_prefix(cmd)
            .and_then(|s| s.strip_prefix('\n'))
            .and_then(|s| s.rsplit_once("rl:"))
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
    fn interrupt(&mut self) -> io::Result<()> {
        writeln!(self.input, "sleep 30")?;
        self.until("sleep 30\n")?;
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
fn legacy() -> io::Result<()> {
    let mut g = Guest::boot(0)?;
    let checks: &[(&str, &str)] = if newer() {
        &[
            ("ls /bin", "mkswap"),
            ("cat /etc/rc | grep update", "/etc/update &"),
            ("echo linux012 > /tmp/sample", ""),
            ("ln -s sample /tmp/sym", ""),
            ("ls -l /tmp", "sym -> sample"),
            ("cat /tmp/sym", "linux012"),
            ("rm /tmp/sym", ""),
            ("sed s/linux/Rust/ /tmp/sample", "Rust012"),
            ("cat &", "[1]"),
            ("jobs", "Stopped"),
        ]
    } else {
        &[
            ("ls -l /bin", "205828"),
            ("./a.out", "Hello, world!"),
            ("df", "/dev/fd1"),
            ("cp hello.c /tmp/source", ""),
            ("ln /tmp/source /tmp/copy", ""),
            ("sed s/world/Rust/ /tmp/copy", "Hello, Rust!"),
            ("du /usr/root", "/usr/root/"),
            ("cat /etc/rc | grep update", "/etc/update &"),
            ("echo legacy > /tmp/proof", ""),
            ("cat /tmp/proof", "legacy"),
            (r"echo '#'\!'/bin/sh' > /tmp/script", ""),
            ("echo 'echo script-ok' >> /tmp/script", ""),
            ("chmod 755 /tmp/script", ""),
            ("/tmp/script", "script-ok"),
            ("exit", "restarting"),
        ]
    };
    for &(cmd, want) in checks {
        writeln!(g.input, "{cmd}")?;
        let output = g.until(login())?;
        if cmd == "cat &" {
            thread::sleep(Duration::from_millis(120));
        }
        let body = output
            .split_once('\n')
            .ok_or_else(|| io::Error::other("missing echo"))?
            .1;
        ensure!(body.contains(want) && !body.contains("ENOSYS"), output)?;
    }
    if newer() {
        writeln!(g.input, "fg")?;
        g.until("cat\n")?;
        writeln!(g.input, "job-control")?;
        g.until("job-control\njob-control\n")?;
        g.input.write_all(&[26])?;
        let stop = g.until(login())?;
        ensure!(stop.contains("Stopped"), stop)?;
        writeln!(g.input, "fg")?;
        g.until("cat\n")?;
        g.input.write_all(&[3])?;
        g.until(login())?;
        writeln!(g.input, "exit")?;
        ensure!(g.until(login())?.contains("restarting"), "no respawn")?;
    }
    writeln!(g.input, "exit 99")?;
    g.finish()?;
    if newer() {
        println!(
            "ok: 0.12 floppy login, symlinks, pipelines, jobs, fg, Ctrl-Z, Ctrl-C and respawn"
        );
    } else {
        println!(
            "ok: dual floppy boot, i386 login, a.out, ls/cp/ln/sed/du/df/cat/grep, shebang and respawn"
        );
    }
    Ok(())
}
fn coverage() -> io::Result<()> {
    let mut success = 0u128;
    let mut stubs = 0u128;
    for boot in 1..=3 {
        let log = fs::read_to_string(out(&format!("boot-{boot}.log")))?;
        for pair in log.lines().filter_map(|s| s.strip_prefix("syscalls ")) {
            let (a, b) = pair
                .split_once(' ')
                .ok_or_else(|| io::Error::other("missing coverage mask"))?;
            success |= u128::from_str_radix(a, 16).map_err(io::Error::other)?;
            stubs |= u128::from_str_radix(b, 16).map_err(io::Error::other)?;
        }
    }
    let expected = [17, 26, 31, 32, 35, 38, 44, 51, 52, 53, 56, 58, 62]
        .iter()
        .fold(0u128, |n, i| n | (1u128 << i));
    let total = if newer() { 87 } else { 72 };
    let missing: Vec<_> = (0..total)
        .filter(|i| (success | stubs) & (1u128 << i) == 0)
        .collect();
    println!(
        "{} dispatched with success or interrupted pause; {} ENOSYS; missing {missing:?}",
        success.count_ones(),
        stubs.count_ones()
    );
    ensure!(
        stubs == expected && success == (1u128 << total) - 1 - expected,
        "syscall coverage mismatch"
    )
}
fn main() -> io::Result<()> {
    fs::copy(out("floppy.img"), out("test-fd.img"))?;
    if std::env::args().any(|s| s == "--legacy") {
        return legacy();
    }
    fs::copy(out("root.img"), out("test-root.img"))?;
    let mut g = Guest::boot(1)?;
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
        "test011",
        concat!(
            "ok  signal return / mask / alarm / pause\n",
            "ok  credentials / permissions / process group / times\n",
            "ok  fcntl / fstat / double indirect / termios\n",
            "ok  13 historical ENOSYS entries\n"
        ),
    )?;
    g.verify_output("umask", "022\n")?;
    if newer() {
        g.verify_output("uname", "RustLinux 0.12 x86_64\n")?;
        g.verify_output("hostname rust12", "")?;
        g.verify_output("hostname", "rust12\n")?;
        g.verify_output(
            "test012",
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
        g.verify_output("swaptest", "ok  1152 private pages verified\n")?;
        let after = g.command("free")?;
        ensure!(
            before.split_whitespace().next() == after.split_whitespace().next(),
            "swap leaked frames"
        )?;
        ensure!(
            after.contains("swap: ")
                && !after.contains("swap: 0 pages")
                && !after.contains(", 0 in"),
            after
        )?;
        println!(
            "ok: 0.12 signals, time, limits, pty, select, library, links, {}",
            after.lines().last().unwrap_or("")
        );
    } else {
        g.verify_output("uname", "RustLinux 0.11 x86_64\n")?;
    }
    g.verify_output("chroot / /bin/pwd", "/\n")?;
    g.verify_output("mknod /tmp/null c 1 3", "")?;
    g.verify_output("echo discard > /tmp/null", "")?;
    g.verify_output("mount /dev/ram /mnt", "")?;
    g.verify_output("echo ram > /mnt/a", "")?;
    g.verify_output("umount /dev/ram", "")?;
    g.verify_output("mount /dev/ram /mnt ro", "")?;
    g.verify_output("cat /mnt/a", "ram\n")?;
    g.verify_output("touch /mnt/b", "touch: read-only filesystem\n")?;
    g.verify_output("umount /dev/ram", "")?;
    g.verify_output("mount /dev/fd0 /mnt", "")?;
    g.verify_output("cat /mnt/hello", "RustLinux floppy drive A\n")?;
    g.verify_output("echo disk > /mnt/proof", "")?;
    g.verify_output("umount /dev/fd0", "")?;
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
    g.verify_output("touch 123456789012345", "touch: name too long\n")?;
    println!("ok: directories, quoting, redirection, hard links, file errors");
    // Cross the 4096-byte pipe and the seventh direct zone on disk.
    g.verify_output("yes abcdefg | head -n 1500 > long", "")?;
    g.verify_output("cat long | cat | wc", "1500 1500 12000\n")?;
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
    g.verify_output("sync", "")?;
    g.shutdown()?;
    println!("ok: 72 successive execs without losing free frames; clean shutdown");
    let mut g = Guest::boot(2)?;
    if newer() {
        g.verify_output("readlink /home/banner", "/etc/motd\n")?;
        g.verify_output(
            "cat /home/banner",
            "RustLinux 0.12  |  x86_64  |  type help to begin\n",
        )?;
        g.verify_output("rm /home/banner", "")?;
    }
    g.verify_output("mount /dev/fd0 /mnt", "")?;
    g.verify_output("cat /mnt/proof", "disk\n")?;
    g.verify_output("umount /dev/fd0", "")?;
    g.verify_output("cat /home/long", &"abcdefg\n".repeat(1500))?;
    g.verify_output("cat /home/demo/copy", "hello world\nagain\n")?;
    g.verify_output("wc /home/long", "1500 1500 12000\n")?;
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
