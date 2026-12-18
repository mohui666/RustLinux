use shared::{abi::*, fs::*, sched::*};

#[test]
fn schedule_uses_last_slot_and_replenishes_sleepers() {
    let active = Budget {
        runnable: true,
        counter: 0,
        priority: 15,
    };
    let mut t = [
        active,
        active,
        Budget {
            runnable: false,
            counter: 12,
            priority: 15,
        },
    ];
    assert_eq!(choose(&mut t), Some(1));
    assert_eq!(t[2].counter, 21);
    t[1].counter = 14;
    assert_eq!(choose(&mut t), Some(0));
    for task in &mut t {
        task.runnable = false;
    }
    assert_eq!(choose(&mut t), None);
}

#[test]
fn remount_sparse_and_indirect() -> Result<()> {
    let mut disk = vec![0; SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let dir = fs.create(ROOT, "/work", DIR | 0o755)?;
    let file = fs.create(dir, "x", FILE | 0o644)?;
    fs.write(file, 7 * BLOCK - 3, b"abcdefg")?;
    fs.write(file, MAX_FILE - 1, b"!")?;
    assert_eq!(fs.write(file, MAX_FILE, b"!"), Err(EFBIG));
    let fs = Fs::mount(&mut disk)?;
    assert_eq!(fs.lookup(dir, "../work/./x")?, file);
    let mut buf = [1; 10];
    fs.read(file, 7 * BLOCK - 5, &mut buf)?;
    assert_eq!(&buf, b"\0\0abcdefg\0");
    assert_eq!(fs.read(file, MAX_FILE - 1, &mut buf)?, 1);
    assert_eq!(buf[0], b'!');
    Ok(())
}

#[test]
fn links_directories_and_reuse() -> Result<()> {
    let mut disk = vec![0; SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let a = fs.create(ROOT, "a", DIR)?;
    let b = fs.create(a, "b", DIR)?;
    let mut path = [0; MAX_PATH];
    assert_eq!(fs.cwd(b, &mut path)?, 4);
    assert_eq!(&path[..4], b"/a/b");
    let n = fs.create(b, "first", FILE)?;
    fs.write(n, 0, b"payload")?;
    fs.link(b, "first", "second")?;
    assert_eq!(fs.unlink(a, "b", Remove::Directory), Err(ENOTEMPTY));
    assert_eq!(fs.create(a, "123456789012345", FILE), Err(ENAMETOOLONG));
    fs.unlink(b, "first", Remove::File)?;
    fs.reclaim(n)?;
    assert_eq!(fs.lookup(b, "second")?, n);
    fs.unlink(b, "second", Remove::File)?;
    assert_eq!(fs.len(n)?, 7);
    fs.reclaim(n)?;
    assert_eq!(fs.create(b, "new", FILE)?, n);
    assert_eq!(fs.len(n)?, 0);
    Ok(())
}

#[test]
fn bad_disk_and_retry_flush() -> Result<()> {
    let mut disk = vec![0; SIZE];
    assert!(Fs::mount(&mut disk).is_err());
    let mut fs = Fs::format(&mut disk)?;
    assert_eq!(fs.flush(|_, _| Err(EIO)), Err(EIO));
    let mut count = 0;
    fs.flush(|_, _| {
        count += 1;
        Ok(())
    })?;
    assert_eq!(count, BLOCKS);
    fs.flush(|_, _| Err(EIO))?;
    Ok(())
}

#[test]
fn shell_quotes_redirects_and_pipelines() -> Result<()> {
    use shared::shell::*;
    let mut scratch = [0; LINE];
    let p = parse(br#"echo "red > green" '|'|wc >> /tmp/out &"#, &mut scratch)?;
    assert_eq!(p.count, 2);
    assert_eq!(&p.stages[0].args[..3], &["echo", "red > green", "|"]);
    assert!(p.stages[1].append && p.background);
    assert_eq!(p.stages[1].output, Some("/tmp/out"));
    for bad in [
        "cat |", "| echo", "cat <", "echo 'x", "&", "a & b", "echo >|",
    ] {
        assert!(parse(bad.as_bytes(), &mut scratch).is_err());
    }
    Ok(())
}
