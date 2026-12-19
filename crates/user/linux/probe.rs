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
    threads()?;
    println!(
        "linux-std ok: argv, environment, clocks, heap, files, directories, Unix sockets, threads"
    );
    Ok(())
}

fn threads() -> io::Result<()> {
    use std::cell::Cell;
    use std::sync::{Arc, Barrier, Condvar, Mutex};
    use std::thread;
    thread_local! {static SLOT:Cell<usize> = const { Cell::new(0) };}
    let pid = std::process::id();
    let start = Arc::new(Barrier::new(4));
    let state = Arc::new((Mutex::new((false, 0usize)), Condvar::new()));
    let mut workers = Vec::new();
    for id in 1..=3 {
        let state = Arc::clone(&state);
        let start = Arc::clone(&start);
        workers.push(thread::Builder::new().name(format!("worker-{id}")).spawn(
            move || -> io::Result<usize> {
                SLOT.set(id);
                assert_eq!(std::process::id(), pid);
                start.wait();
                let (lock, condition) = &*state;
                let mut guard = condition
                    .wait_while(
                        lock.lock()
                            .map_err(|_| io::Error::other("worker lock poisoned"))?,
                        |s| !s.0,
                    )
                    .map_err(|_| io::Error::other("condition lock poisoned"))?;
                guard.1 += 1;
                condition.notify_all();
                drop(guard);
                thread::yield_now();
                Ok(SLOT.get())
            },
        )?);
    }
    start.wait();
    assert_eq!(SLOT.get(), 0);
    let (mutex, cond) = &*state;
    let mut state = mutex
        .lock()
        .map_err(|_| io::Error::other("main lock poisoned"))?;
    state.0 = true;
    cond.notify_all();
    let (state, result) = cond
        .wait_timeout_while(state, Duration::from_secs(2), |x| x.1 != 3)
        .map_err(|_| io::Error::other("condition lock poisoned"))?;
    assert!(!result.timed_out());
    assert_eq!(state.1, 3);
    drop(state);
    let slots = workers
        .into_iter()
        .map(|handle| {
            handle
                .join()
                .map_err(|_| io::Error::other("worker panicked"))?
        })
        .collect::<io::Result<Vec<_>>>()?;
    assert_eq!(slots, [1, 2, 3]);
    Ok(())
}
