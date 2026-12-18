use shared::{abi::*, fs::*};
use std::{env, fs, process::ExitCode};

use tools::newer;
fn populate(fs: &mut Fs<'_>, sh: &[u8], commands: &[u8]) -> Result<()> {
    for dir in ["/bin", "/etc", "/tmp", "/home", "/dev", "/mnt"] {
        fs.create(ROOT, dir, DIR | 0o755)?;
    }
    for (name, kind, device) in [
        ("tty0", CHAR, 0x400),
        ("tty", CHAR, 0x500),
        ("tty1", CHAR, 0x401),
        ("tty2", CHAR, 0x402),
        ("null", CHAR, 0x103),
        ("port", CHAR, 0x104),
        ("ram", BLK, 0x101),
        ("hdb", BLK, 0x305),
        ("fd0", BLK, 0x21c),
    ] {
        let n = fs.create(
            ROOT,
            &format!("/dev/{name}"),
            kind | if name == "null" { 0o666 } else { 0o600 },
        )?;
        let mut m = fs.meta(n)?;
        m.device = device;
        fs.update(n, m)?;
    }
    for (path, bytes) in [("/bin/sh", sh), ("/bin/box", commands)] {
        let n = fs.create(ROOT, path, FILE | 0o755)?;
        if fs.write(n, 0, bytes)? != bytes.len() {
            return Err(ENOSPC);
        }
    }
    for name in [
        "echo", "cat", "ls", "pwd", "mkdir", "rmdir", "rm", "ln", "cp", "touch", "ps", "sleep",
        "kill", "wc", "uname", "uptime", "free", "sync", "check", "yes", "head", "stat", "mount",
        "umount", "chmod", "chown", "date", "id", "mknod", "chroot", "env", "test011",
    ] {
        fs.link(ROOT, "/bin/box", &format!("/bin/{name}"))?;
    }
    if newer() {
        for name in ["hostname", "readlink", "test012", "swaptest", "groups"] {
            fs.link(ROOT, "/bin/box", &format!("/bin/{name}"))?;
        }
        tools::terminals(fs)?;
    }
    let motd = fs.create(ROOT, "/etc/motd", FILE | 0o644)?;
    fs.write(
        motd,
        0,
        if newer() {
            b"RustLinux 0.12  |  x86_64  |  type help to begin\n"
        } else {
            b"RustLinux 0.11  |  x86_64  |  type help to begin\n"
        },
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
    let mut fd = vec![0u8; 1440 * BLOCK];
    Fs::format(&mut fd)
        .and_then(|mut volume| {
            let n = volume.create(ROOT, "hello", FILE | 0o644)?;
            volume.write(n, 0, b"RustLinux floppy drive A\n")?;
            Ok(())
        })
        .map_err(|e| std::io::Error::other(format!("floppy {e}")))?;
    fs::write(
        std::path::Path::new(&argv[3]).with_file_name("floppy.img"),
        fd,
    )?;
    if newer() {
        use std::io::Write;
        let mut swap = fs::File::create(std::path::Path::new(&argv[3]).with_file_name("swap.img"))?;
        let mut map = [0u8; PAGE];
        map[..SWAP_SLOTS / 8].fill(0xff);
        map[0] &= !1;
        map[PAGE - 10..].copy_from_slice(b"SWAP-SPACE");
        swap.write_all(&map)?;
        swap.set_len((SWAP_SLOTS * PAGE) as u64)?;
    }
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
