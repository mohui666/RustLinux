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
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let dir = fs.create(ROOT, "/work", DIR | 0o755)?;
    let file = fs.create(dir, "x", FILE | 0o644)?;
    fs.write(file, 12 * BLOCK - 3, b"abcdefg")?;
    fs.write(file, MAX_FILE - 1, b"!")?;
    assert_eq!(fs.write(file, MAX_FILE, b"!"), Err(EFBIG));
    let fs = Fs::mount(&mut disk)?;
    assert_eq!(fs.lookup(dir, "../work/./x")?, file);
    let mut buf = [1; 10];
    fs.read(file, 12 * BLOCK - 5, &mut buf)?;
    assert_eq!(&buf, b"\0\0abcdefg\0");
    assert_eq!(fs.read(file, MAX_FILE - 1, &mut buf)?, 1);
    assert_eq!(buf[0], b'!');
    Ok(())
}

#[test]
fn links_directories_and_reuse() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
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
    assert_eq!(fs.create(a, &"a".repeat(NAME + 1), FILE), Err(ENAMETOOLONG));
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

#[test]
fn rename_preserves_open_inodes_and_reparents_subtrees() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let a = fs.create(ROOT, "a", DIR)?;
    let b = fs.create(ROOT, "b", DIR)?;
    let sub = fs.create(a, "sub", DIR)?;
    let first = fs.create(sub, "one", FILE)?;
    let second = fs.create(sub, "two", FILE)?;
    fs.write(second, 0, b"old")?;
    assert_eq!(fs.rename(ROOT, "a", sub, "impossible"), Err(EINVAL));
    assert_eq!(fs.rename(ROOT, "b", a, "sub"), Err(ENOTEMPTY));
    assert_eq!(fs.rename(a, "sub", b, "moved")?, None);
    assert_eq!(fs.lookup(sub, "..")?, b);
    assert_eq!(fs.meta(a)?.links, 2);
    assert_eq!(fs.meta(b)?.links, 3);
    assert_eq!(fs.rename(sub, "one", sub, "two")?, Some(second));
    assert_eq!(fs.lookup(sub, "two")?, first);
    assert_eq!(fs.meta(second)?.links, 0);
    let mut out = [0; 3];
    assert_eq!(fs.read(second, 0, &mut out)?, 3);
    assert_eq!(&out, b"old");
    fs.reclaim(second)?;
    fs.link(sub, "two", "same")?;
    fs.rename(sub, "two", sub, "same")?;
    assert_eq!(fs.meta(first)?.links, 2);
    let empty = fs.create(ROOT, "empty", DIR)?;
    assert_eq!(fs.rename(ROOT, "a", ROOT, "empty")?, Some(empty));
    fs.reclaim(empty)?;
    let fs = Fs::mount(&mut disk)?;
    assert_eq!(fs.lookup(ROOT, "b/moved/two")?, first);
    assert_eq!(fs.lookup(ROOT, "empty")?, a);
    assert_eq!(fs.meta(ROOT)?.links, 4);
    Ok(())
}
#[test]
fn truncate_frees_indirect_zones_and_zeroes_tail() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let n = fs.create(ROOT, "reserve", FILE)?;
    let initial = fs.counts();
    let double = 12 + BLOCK / 4;
    for index in [0, 11, 12, double - 1, double, double + BLOCK / 4] {
        fs.write(n, index * BLOCK, &[0x71; BLOCK])?;
    }
    assert_eq!(fs.allocated(n)?, 10);
    fs.resize(n, double * BLOCK + 33)?;
    assert_eq!(fs.allocated(n)?, 8);
    fs.resize(n, double * BLOCK + 80)?;
    let mut buf = [0u8; 80];
    assert_eq!(fs.read(n, double * BLOCK, &mut buf)?, 80);
    assert_eq!(buf[..33], [0x71; 33]);
    assert_eq!(buf[33..], [0; 47]);
    fs.resize(n, 12 * BLOCK)?;
    assert_eq!(fs.allocated(n)?, 2);
    fs.resize(n, MAX_FILE)?;
    assert_eq!(fs.allocated(n)?, 2);
    fs.truncate(n)?;
    assert_eq!(fs.counts(), initial);
    Ok(())
}

#[test]
fn ext2_long_names_variable_records_and_persistent_times() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let name = "界".repeat(85);
    let n = fs.create(ROOT, &name, FILE | 0o644)?;
    let mut m = fs.meta(n)?;
    m.time = 1700000100;
    m.accessed = 1700000200;
    m.changed = 1700000300;
    fs.update(n, m)?;
    for i in 0..160 {
        fs.create(ROOT, &format!("文档 {i:03} 测试.txt"), FILE)?;
    }
    assert!(fs.len(ROOT)? > BLOCK);
    for i in (0..160).step_by(2) {
        let f = fs.unlink(ROOT, &format!("文档 {i:03} 测试.txt"), Remove::File)?;
        fs.reclaim(f)?;
    }
    let new = "🦀".repeat(63);
    fs.rename(ROOT, "文档 001 测试.txt", ROOT, &new)?;
    let fs = Fs::mount(&mut disk)?;
    assert_eq!(fs.lookup(ROOT, &name)?, n);
    let m = fs.meta(n)?;
    assert_eq!(
        [m.time, m.accessed, m.changed],
        [1700000100, 1700000200, 1700000300]
    );
    let mut pos = 0;
    let mut names = std::collections::BTreeSet::new();
    while let Some((next, ino, label)) = fs.next_entry(ROOT, pos)? {
        assert!(next > pos);
        assert!(names.insert(label));
        assert_eq!(fs.lookup(ROOT, label)?, ino);
        pos = next;
    }
    assert_eq!(names.len(), 83);
    assert!(names.contains(new.as_str()));
    assert!(!names.contains("文档 001 测试.txt"));
    Ok(())
}

#[test]
fn ext2_rejects_malformed_metadata_and_directory_records() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    Fs::format(&mut disk)?;
    assert_eq!(&disk[SUPER + 56..SUPER + 58], &[0x53, 0xef]);
    let root = TABLE + 128;
    let start = u32::from_le_bytes(disk[root + 40..root + 44].try_into().unwrap()) as usize * BLOCK;
    for (at, value) in [
        (start + 4, 0u16),
        (start + 4, 13),
        (start + 4, BLOCK as u16 + 4),
        (start + 6, 100),
        (root + 40, 1),
        (SUPER + 12, 0),
        (SUPER + 96, 2),
        (SUPER + 56, 0),
    ] {
        let keep = disk[at..at + 2].to_vec();
        disk[at..at + 2].copy_from_slice(&value.to_le_bytes());
        let copy = disk.clone();
        assert!(Fs::mount(&mut disk).is_err());
        assert_eq!(copy, disk);
        disk[at..at + 2].copy_from_slice(&keep);
    }
    assert!(Fs::mount(&mut disk[..BLOCK]).is_err());
    Ok(())
}

#[test]
fn ext2_enospc_unwinds_indirect_blocks_and_directory_creation() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let n = fs.create(ROOT, "large", FILE)?;
    let m = fs.create(ROOT, "sparse", FILE)?;
    let initial = fs.counts();
    let mut pos = 0;
    while fs.counts()[1] > 1 {
        fs.write(n, pos, &[7; BLOCK])?;
        pos += BLOCK;
    }
    assert_eq!(fs.write(m, MAX_FILE - 1, b"x"), Err(ENOSPC));
    assert_eq!(fs.counts()[1], 1);
    assert_eq!(fs.allocated(m)?, 0);
    fs.write(m, 0, b"last")?;
    let full = fs.counts();
    assert_eq!(full[1], 0);
    assert_eq!(fs.create(ROOT, "no room", DIR), Err(ENOSPC));
    assert_eq!(fs.counts(), full);
    fs.truncate(n)?;
    fs.truncate(m)?;
    assert_eq!(fs.counts(), initial);
    Fs::mount(&mut disk)?;
    Ok(())
}

#[test]
fn ext2_inline_and_external_symlinks() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let before = fs.counts();
    for size in [4, 59, 60, 255, 511] {
        let n = fs.create(ROOT, "link", LINK_MODE | 0o777)?;
        let data = vec![b'x'; size];
        assert_eq!(fs.write(n, 0, &data)?, size);
        assert_eq!(fs.allocated(n)?, usize::from(size >= 60));
        let mut buf = vec![0; size];
        assert_eq!(fs.read(n, 0, &mut buf)?, size);
        assert_eq!(buf, data);
        fs.unlink(ROOT, "link", Remove::File)?;
        fs.reclaim(n)?;
        assert_eq!(fs.counts(), before);
    }
    Ok(())
}

#[test]
fn root_reads_allocated_blocks_and_preserves_large_files() -> Result<()> {
    assert_eq!(SIZE, 128 << 20);
    let mut disk = vec![0; SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let file = fs.create(ROOT, "/data", FILE | 0o644)?;
    let size = (18 << 20) + 78;
    let bytes: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    assert_eq!(fs.write(file, 0, &bytes)?, size);
    let used = BLOCKS - fs.counts()[1];
    let mut loaded = vec![0; SIZE];
    let mut reads = 0;
    let mut fresh = Fs::load_root(&mut loaded, |block, buf| {
        buf.copy_from_slice(&disk[block * BLOCK..(block + 1) * BLOCK]);
        reads += 1;
        Ok(())
    })?;
    assert_eq!(reads, used);
    assert!(reads < BLOCKS / 4);
    let mut dest = vec![0; size];
    assert_eq!(fresh.read(file, 0, &mut dest)?, size);
    assert_eq!(bytes, dest);
    fresh.write(file, BLOCK - 1, b"ok")?;
    let mut writes = 0;
    fresh.flush(|_, _| {
        writes += 1;
        Ok(())
    })?;
    assert_eq!(writes, 2);
    Ok(())
}
