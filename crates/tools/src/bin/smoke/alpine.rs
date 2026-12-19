//! Optional unmodified native Linux programs and their runtime libraries.
//! Mount them into a fresh testing image only. No network downloads.
use super::{Guest, fs, io};
use std::path::PathBuf;

pub(super) struct Fixtures(Option<PathBuf>);

impl Fixtures {
    pub fn from_env() -> Self {
        Self(std::env::var_os("RUSTLINUX_ALPINE").map(PathBuf::from))
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_none()
    }
    fn has(&self, name: &str) -> bool {
        self.0.as_ref().is_some_and(|dir| dir.join(name).is_file())
    }
    pub fn has_python(&self) -> bool {
        self.has("python/python3.12")
    }
    pub fn install(
        &self,
        mut insert: impl FnMut(&str, Vec<u8>) -> io::Result<()>,
    ) -> io::Result<()> {
        let Some(path) = &self.0 else { return Ok(()) };
        for (src, dst) in [
            ("busybox.static", "/bin/busybox.static"),
            ("busybox", "/bin/busybox"),
            ("ld-musl-x86_64.so.1", "/lib/ld-musl-x86_64.so.1"),
        ] {
            insert(dst, fs::read(path.join(src))?)?;
        }
        if self.has_python() {
            let python = path.join("python");
            for (file, target) in [
                ("python3.12", "/usr/bin/python3"),
                ("libpython3.12.so.1.0", "/lib/libpython3.12.so.1.0"),
                ("python312.zip", "/usr/lib/python312.zip"),
            ] {
                insert(target, fs::read(python.join(file))?)?;
            }
            insert(
                "/lib/libsqlite3.so.0",
                fs::read(path.join("libsqlite3.so.0"))?,
            )?;
            for module in [
                "_json",
                "math",
                "select",
                "_socket",
                "array",
                "_datetime",
                "_sqlite3",
                "fcntl",
                "_posixsubprocess",
            ] {
                let file = format!("{module}.cpython-312-x86_64-linux-musl.so");
                insert(
                    &format!("/usr/lib/python3.12/lib-dynload/{file}"),
                    fs::read(python.join("extensions").join(&file))?,
                )?;
            }
            insert("/tmp/runtime.py", include_bytes!("runtime.py").to_vec())?;
        }
        if self.has("e2fsck") {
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
        if self.has("sqlite3") || self.has("lua5.4") {
            for lib in ["libreadline.so.8", "libncursesw.so.6"] {
                insert(&format!("/lib/{lib}"), fs::read(path.join(lib))?)?;
            }
        }
        if self.has("sqlite3") {
            insert("/bin/sqlite3", fs::read(path.join("sqlite3"))?)?;
            insert(
                "/tmp/test.sql",
                b"PRAGMA journal_mode=WAL;
CREATE TABLE a(v INTEGER PRIMARY KEY);
BEGIN IMMEDIATE;
WITH RECURSIVE series(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM series WHERE n<1000)
  INSERT INTO a SELECT n FROM series;
COMMIT;
BEGIN;
DELETE FROM a WHERE v>1;
ROLLBACK;
SELECT count(*), sum(v) FROM a;
PRAGMA integrity_check;
"
                .to_vec(),
            )?;
        }
        if self.has("lua5.4") {
            insert("/bin/lua", fs::read(path.join("lua5.4"))?)?;
            insert(
                "/lib/liblua-5.4.so.0",
                fs::read(path.join("liblua-5.4.so.0"))?,
            )?;
        }
        if self.has("jq") {
            insert("/bin/jq", fs::read(path.join("jq"))?)?;
            for lib in ["libjq.so.1", "libonig.so.5"] {
                insert(&format!("/lib/{lib}"), fs::read(path.join(lib))?)?;
            }
        }
        Ok(())
    }
    pub fn check(&self, g: &mut Guest) -> io::Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        g.verify_output("/bin/busybox.static echo static-ok", "static-ok\n")?;
        g.verify_output("/bin/busybox echo dynamic-ok", "dynamic-ok\n")?;
        g.verify_output(
            "/bin/busybox sh -c 'echo hello | /bin/busybox wc -c'",
            "6\n",
        )?;
        g.verify_output("/bin/busybox uname -m", "x86_64\n")?;
        println!("ok: Alpine BusyBox, static PIE and dynamic PIE with musl PT_INTERP");
        if self.has_python() {
            g.verify_output(
                "python3 -B /tmp/runtime.py",
                "python thread socket json sqlite subprocess ok\n",
            )?;
            g.verify_output("rm /tmp/runtime.py", "")?;
            println!("ok: CPython thread, selector, socket, JSON, SQLite and subprocess");
        }
        if self.has("e2fsck") {
            check_ext2_tools(g)?;
        }
        if self.has("sqlite3") {
            g.verify_output(
                "sqlite3 -batch -list -noheader /tmp/test.db < /tmp/test.sql",
                "wal\n1000|500500\nok\n",
            )?;
            g.verify_output("rm /tmp/test.sql", "")?;
            println!("ok: SQLite WAL, 1000 inserts, commit, rollback and integrity check");
        }
        if self.has("lua5.4") {
            g.verify_output(
                "lua -e 'local n=0 for i=1,1000 do n=n+i end print(n)'",
                "500500\n",
            )?;
            println!("ok: Lua interpreter");
        }
        if self.has("jq") {
            g.verify_output("jq -nM '[range(1;101)]|add'", "5050\n")?;
            println!("ok: jq filter");
        }
        Ok(())
    }
    pub fn after_reboot(&self, g: &mut Guest) -> io::Result<()> {
        if self.has("sqlite3") {
            g.verify_output(
                "sqlite3 -list /tmp/test.db 'select count(*),sum(v) from a;'",
                "1000|500500\n",
            )?;
            g.verify_output(
                "sqlite3 -list /tmp/test.db 'pragma integrity_check;'",
                "ok\n",
            )?;
            g.verify_output("rm /tmp/test.db", "")?;
            println!("ok: SQLite rows and integrity after reboot");
        }
        Ok(())
    }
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
