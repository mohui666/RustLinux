use shared::{abi::*, fs::*};
use std::{env, fs, process::ExitCode};

fn populate(fs: &mut Fs<'_>, sh: &[u8], commands: &[u8]) -> Result<()> {
    for dir in [
        "/bin", "/lib", "/etc", "/tmp", "/home", "/dev", "/mnt", "/proc",
    ] {
        fs.create(ROOT, dir, DIR | 0o755)?;
    }
    for (name, kind, device) in [
        ("tty0", CHAR, 0x400),
        ("tty", CHAR, 0x500),
        ("tty1", CHAR, 0x401),
        ("tty2", CHAR, 0x402),
        ("null", CHAR, 0x103),
        ("zero", CHAR, 0x105),
        ("random", CHAR, 0x108),
        ("urandom", CHAR, 0x109),
        ("port", CHAR, 0x104),
        ("ram", BLK, 0x101),
        ("vda", BLK, 0xfe00),
        ("vdb", BLK, 0xfe10),
        ("vdc", BLK, 0xfe20),
    ] {
        let n = fs.create(
            ROOT,
            &format!("/dev/{name}"),
            kind | match name {
                "null" | "zero" => 0o666,
                "random" | "urandom" => 0o444,
                "vdc" => 0o444,
                _ => 0o600,
            },
        )?;
        let mut m = fs.meta(n)?;
        m.device = device;
        fs.update(n, m)?;
    }
    // procfs resolves the calling process when either link is followed.
    for (path, target) in [
        ("/dev/fd", "/proc/self/fd"),
        ("/etc/mtab", "/proc/self/mounts"),
    ] {
        let link = fs.create(ROOT, path, LINK_MODE | 0o777)?;
        if fs.write(link, 0, target.as_bytes())? != target.len() {
            return Err(ENOSPC);
        }
    }
    for (path, bytes) in [("/bin/sh", sh), ("/bin/box", commands)] {
        let n = fs.create(ROOT, path, FILE | 0o755)?;
        if fs.write(n, 0, bytes)? != bytes.len() {
            return Err(ENOSPC);
        }
    }
    for name in [
        "echo",
        "cat",
        "ls",
        "pwd",
        "mkdir",
        "rmdir",
        "rm",
        "ln",
        "cp",
        "mv",
        "truncate",
        "df",
        "touch",
        "ps",
        "sleep",
        "kill",
        "wc",
        "uname",
        "uptime",
        "free",
        "sync",
        "check",
        "yes",
        "head",
        "stat",
        "mount",
        "umount",
        "chmod",
        "chown",
        "date",
        "id",
        "mknod",
        "chroot",
        "env",
        "abitest",
        "hostname",
        "readlink",
        "systest",
        "swaptest",
        "groups",
        "netstat",
        "ifconfig",
        "ping",
        "tcp",
        "udp",
        "tcpecho",
        "nettest",
        "kerneltest",
        "mediatest",
        "guitest",
        "swapon",
        "swapoff",
        "domainname",
        "dmesg",
    ] {
        fs.link(ROOT, "/bin/box", &format!("/bin/{name}"))?;
    }
    tools::terminals(fs)?;
    let motd = fs.create(ROOT, "/etc/motd", FILE | 0o644)?;
    fs.write(
        motd,
        0,
        format!("RustLinux {ABI_RELEASE}  |  x86_64  |  type help to begin\n").as_bytes(),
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
    // Use an independent generation seed for each newly formatted volume.
    use std::hash::{BuildHasher, RandomState};
    let generation = RandomState::new().hash_one("ext2") as u32 & 0x7fff_ffff;
    Fs::format_seeded(&mut disk, generation)
        .and_then(|mut f| populate(&mut f, &shell, &commands))
        .map_err(|e| std::io::Error::other(format!("ext2 error {e}")))?;
    use std::io::Write;
    let mut swap = fs::File::create(std::path::Path::new(&argv[3]).with_file_name("swap.img"))?;
    let mut map = [0u8; PAGE];
    map[..SWAP_SLOTS / 8].fill(0xff);
    map[0] &= !1;
    map[PAGE - 10..].copy_from_slice(b"SWAP-SPACE");
    swap.write_all(&map)?;
    swap.set_len((SWAP_SLOTS * PAGE) as u64)?;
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
