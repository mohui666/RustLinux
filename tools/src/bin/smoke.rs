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

const DRIVE: &str = "target/test-root.img";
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
        let log = fs::File::create(format!("target/boot-{number}.log"))?;
        let mut qemu = Command::new("./scripts/qemu.sh")
            .args(["-drive", &format!("file={DRIVE},if=ide,index=1,format=raw")])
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
fn main() -> io::Result<()> {
    fs::copy("target/root.img", DRIVE)?;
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
    println!("ok: 3 independent QEMU boots, persisted bytes, truncate and unlink");
    Ok(())
}
