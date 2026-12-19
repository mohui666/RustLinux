//! Unmodified x86-64 GNU programs. Retain PT_INTERP and glibc's own
//! multiarch library search paths, even when testing alongside musl.
use super::{ABI_RELEASE, Guest, fs, io};
use std::path::Path;

pub(super) fn install(
    path: &Path,
    mut insert: impl FnMut(&str, Vec<u8>) -> io::Result<()>,
) -> io::Result<()> {
    let loader = "ld-linux-x86-64.so.2";
    insert(&format!("/lib64/{loader}"), fs::read(path.join(loader))?)?;
    for lib in [
        "libc.so.6",
        "libselinux.so.1",
        "libcap.so.2",
        "libpcre2-8.so.0",
        "libacl.so.1",
        "libattr.so.1",
    ] {
        insert(
            &format!("/lib/x86_64-linux-gnu/{lib}"),
            fs::read(path.join(lib))?,
        )?;
    }
    for name in ["hello", "dash", "ls", "cat", "cp", "wc", "stat"] {
        insert(&format!("/usr/bin/{name}"), fs::read(path.join(name))?)?;
    }
    Ok(())
}
pub(super) fn check(g: &mut Guest) -> io::Result<()> {
    g.edit(b"hell\t", "Hello, world!")?;
    g.verify_output("hello", "Hello, world!\n")?;
    g.verify_output(
        "dash -c 'PATH=/usr/bin /bin/sh -c hello'",
        "Hello, world!\n",
    )?;
    g.verify_output(
        "dash -c 'PATH=/tmp /bin/sh -c hello; echo $?'",
        "hello: not found\n127\n",
    )?;
    g.verify_output(
        "dash -c 'cd /usr/bin; PATH=:/bin /bin/sh -c hello'",
        "Hello, world!\n",
    )?;
    // GNU wc probes a stack frame larger than 256 KiB on this path.
    g.verify_output("/usr/bin/dash -c 'echo Test | /usr/bin/wc -c'", "5\n")?;
    g.verify_output("echo Hi | /usr/bin/wc -c", "3\n")?;
    g.verify_output("/usr/bin/ls -1 /etc/motd", "/etc/motd\n")?;
    g.verify_output("/usr/bin/cp /etc/motd /tmp/glibc-copy", "")?;
    let contents = format!("RustLinux {ABI_RELEASE}  |  x86_64  |  type help to begin\n");
    g.verify_output("/usr/bin/cat /tmp/glibc-copy", &contents)?;
    g.verify_output(
        "/usr/bin/stat -c %s /tmp/glibc-copy",
        &format!("{}\n", contents.len()),
    )?;
    g.verify_output("rm /tmp/glibc-copy", "")?;
    println!("ok: glibc dynamic loader, GNU Hello, dash pipeline and GNU coreutils");
    Ok(())
}
