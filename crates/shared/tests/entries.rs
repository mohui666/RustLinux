use shared::{abi::*, fs::*};

#[test]
fn anonymous_files_are_reclaimed_or_published() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let initial = fs.counts();
    let f = fs.tmpfile(FILE | 0o600)?;
    assert_eq!(fs.meta(f)?.links, 0);
    fs.write(f, 0, b"discard")?;
    fs.set_xattr(f, b"user.marker", Some(b"temp"), 0)?;
    fs.reclaim(f)?;
    assert_eq!(fs.counts(), initial);
    let f = fs.tmpfile(FILE | 0o640)?;
    fs.write(f, 0, b"published")?;
    fs.link_inode(f, ROOT, "visible")?;
    fs.reclaim(f)?;
    let fs = Fs::mount(&mut disk)?;
    assert_eq!(fs.lookup(ROOT, "visible")?, f);
    assert_eq!(fs.meta(f)?.links, 1);
    let mut data = [0; 9];
    assert_eq!(fs.read(f, 0, &mut data)?, 9);
    assert_eq!(&data, b"published");
    Ok(())
}

#[test]
fn exchange_preserves_parents_and_supports_different_types() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let a = fs.create(ROOT, "a", DIR)?;
    let b = fs.create(ROOT, "b", DIR)?;
    let sub = fs.create(a, "tree", DIR)?;
    let child = fs.create(sub, "child", FILE)?;
    let file = fs.create(b, "file", FILE)?;
    let free = fs.counts();
    fs.exchange(a, "tree", b, "file")?;
    assert_eq!(fs.lookup(a, "tree")?, file);
    assert_eq!(fs.lookup(b, "file")?, sub);
    assert_eq!(fs.lookup(sub, "..")?, b);
    assert_eq!(fs.meta(a)?.links, 2);
    assert_eq!(fs.meta(b)?.links, 3);
    assert_eq!(fs.exchange(ROOT, "b", sub, "child"), Err(EINVAL));
    assert_eq!(fs.exchange(sub, "child", ROOT, "b"), Err(EINVAL));
    assert_eq!(fs.exchange(a, "tree", b, "none"), Err(ENOENT));
    assert_eq!(fs.lookup(ROOT, "b/file/child")?, child);
    assert_eq!(fs.counts(), free);
    let fs = Fs::mount(&mut disk)?;
    assert_eq!(fs.lookup(ROOT, "b/file/..")?, b);
    assert_eq!(fs.lookup(ROOT, "a/tree")?, file);
    Ok(())
}

#[test]
fn exchange_needs_no_free_data_blocks() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let a = fs.create(ROOT, "short", FILE)?;
    let b = fs.create(ROOT, "a much longer name", FILE)?;
    let mut size = 0;
    while fs.counts()[1] > 1 {
        fs.write(a, size, &[0x55; BLOCK])?;
        size += BLOCK;
    }
    fs.write(b, 0, b"z")?;
    assert_eq!(fs.counts()[1], 0);
    fs.exchange(ROOT, "short", ROOT, "a much longer name")?;
    assert_eq!(fs.lookup(ROOT, "short")?, b);
    assert_eq!(fs.lookup(ROOT, "a much longer name")?, a);
    assert_eq!(fs.counts()[1], 0);
    Ok(())
}
