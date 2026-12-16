use shared::{abi::*, fs::*};
use std::{env, fs, process::ExitCode};

fn populate(fs: &mut Fs<'_>, sh: &[u8], commands: &[u8]) -> Result<()> {
    for dir in ["/bin", "/etc", "/tmp", "/home"] {
        fs.create(ROOT, dir, DIR | 0o755)?;
    }
    for (path, bytes) in [("/bin/sh", sh), ("/bin/box", commands)] {
        let n = fs.create(ROOT, path, FILE | 0o755)?;
        if fs.write(n, 0, bytes)? != bytes.len() {
            return Err(ENOSPC);
        }
    }
    for name in [
        "echo", "cat", "ls", "pwd", "mkdir", "rmdir", "rm", "ln", "cp", "touch", "ps", "sleep",
        "kill", "wc", "uname", "uptime", "free", "sync", "check", "yes", "head", "stat",
    ] {
        fs.link(ROOT, "/bin/box", &format!("/bin/{name}"))?;
    }
    let motd = fs.create(ROOT, "/etc/motd", FILE | 0o644)?;
    fs.write(
        motd,
        0,
        b"RustLinux 0.1  |  x86_64  |  type help to begin\n",
    )?;
    Ok(())
}
fn run() -> std::io::Result<()> {
    let argv: Vec<_> = env::args_os().collect();
    if argv.len() != 4 {
        return Err(std::io::Error::other(
            "usage: mkroot <sh> <box> <output.img>",
        ));
    }
    let mut disk = vec![0u8; SIZE];
    let shell = fs::read(&argv[1])?;
    let commands = fs::read(&argv[2])?;
    Fs::format(&mut disk)
        .and_then(|mut f| populate(&mut f, &shell, &commands))
        .map_err(|e| std::io::Error::other(format!("Minix error {e}")))?;
    fs::write(&argv[3], disk)
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mkroot: {e}");
            ExitCode::FAILURE
        }
    }
}
