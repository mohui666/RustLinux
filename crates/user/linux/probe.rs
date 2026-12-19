//! Built directly for the stock Linux target. No RustLinux crates, linker
//! script, custom startup code, or target-specific conditional paths.
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::{FileExt, MetadataExt, symlink};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant, SystemTime};

fn main() -> io::Result<()> {
    assert_eq!(env::args().skip(1).collect::<Vec<_>>(), ["alpha", "beta"]);
    assert!(std::process::id() > 0);
    assert!(env::var_os("PATH").is_some());
    let start = Instant::now();
    std::thread::sleep(Duration::from_millis(1));
    assert!(start.elapsed() >= Duration::from_millis(1));
    assert!(SystemTime::now() > SystemTime::UNIX_EPOCH);
    let dir = env::temp_dir().join(format!("musl-{}", std::process::id()));
    fs::create_dir(&dir)?;
    let original = dir.join("data");
    let renamed = dir.join("renamed");
    let link = dir.join("link");
    let mut file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&original)?;
    let bytes: Vec<_> = (0..100_003).map(|v| (v % 251) as u8).collect();
    file.write_all(&bytes)?;
    file.sync_all()?;
    file.write_all_at(b"test", 4094)?;
    let mut block = [0; 4];
    file.read_exact_at(&mut block, 4094)?;
    assert_eq!(&block, b"test");
    assert_eq!(file.stream_position()?, bytes.len() as u64);
    fs::rename(&original, &renamed)?;
    symlink("renamed", &link)?;
    assert_eq!(fs::metadata(&link)?.ino(), file.metadata()?.ino());
    assert!(fs::symlink_metadata(&link)?.is_symlink());
    let entries = fs::read_dir(&dir)?.collect::<io::Result<Vec<_>>>()?;
    assert_eq!(entries.len(), 2);
    let mut loaded = Vec::new();
    File::open(&link)?.read_to_end(&mut loaded)?;
    assert_eq!(&loaded[4098..], &bytes[4098..]);
    fs::remove_file(&link)?;
    fs::remove_file(&renamed)?;
    assert_eq!(file.metadata()?.len(), bytes.len() as u64);
    drop(file);
    fs::remove_dir(&dir)?;
    let (mut a, mut b) = UnixStream::pair()?;
    a.write_all(b"ping")?;
    b.read_exact(&mut block)?;
    assert_eq!(&block, b"ping");
    println!("linux-std ok: argv, environment, clocks, heap, files, directories, Unix sockets");
    Ok(())
}
