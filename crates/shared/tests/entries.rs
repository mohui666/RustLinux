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

#[test]
fn owner_ids_use_linux_ext2_high_words_and_survive_remount() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let n = fs.create(ROOT, "owner", FILE | 0o640)?;
    let mut m = fs.meta(n)?;
    m.uid = 0x1234_5678;
    m.gid = 0x9abc_def0;
    fs.update(n, m)?;
    fs.set_xattr(n, b"user.note", Some(b"kept"), 0)?;
    let mut inode = [0; 128];
    let offset = TABLE + (usize::from(n) - 1) * inode.len();
    assert_eq!(fs.raw_read(offset, &mut inode)?, inode.len());
    assert_eq!(&inode[2..4], &[0x78, 0x56]);
    assert_eq!(&inode[24..26], &[0xf0, 0xde]);
    assert_eq!(&inode[120..124], &[0x34, 0x12, 0xbc, 0x9a]);
    let mut fs = Fs::mount(&mut disk)?;
    let mut saved = fs.meta(n)?;
    assert_eq!((saved.uid, saved.gid), (m.uid, m.gid));
    assert_eq!(fs.get_xattr(n, b"user.note")?, b"kept");
    saved.uid = 8;
    saved.gid = 9;
    fs.update(n, saved)?;
    fs.raw_read(offset, &mut inode)?;
    assert_eq!(&inode[120..124], &[0; 4]);
    let mut fs = Fs::mount(&mut disk)?;
    assert_eq!((fs.meta(n)?.uid, fs.meta(n)?.gid), (8, 9));
    fs.unlink(ROOT, "owner", Remove::File)?;
    fs.reclaim(n)?;
    let new = fs.create(ROOT, "new", FILE | 0o600)?;
    assert_eq!(new, n);
    assert_eq!((fs.meta(new)?.uid, fs.meta(new)?.gid), (0, 0));
    Ok(())
}

#[test]
fn inode_generations_survive_unlink_reuse_and_remount() -> Result<()> {
    let mut first = vec![0; RAM_SIZE];
    let mut second = vec![0; RAM_SIZE];
    let mut a = Fs::format_seeded(&mut first, 123)?;
    let mut b = Fs::format_seeded(&mut second, 456)?;
    let n = a.create(ROOT, "original", FILE | 0o600)?;
    let m = b.create(ROOT, "second", FILE | 0o600)?;
    assert_eq!(m, n);
    let key = a.file_handle(n)?;
    assert_eq!(b.decode_handle(key), Err(ESTALE));
    assert_eq!(a.decode_handle([key[0], key[1] + 1]), Err(ESTALE));
    assert_eq!(a.decode_handle([u32::MAX, key[1]]), Err(ESTALE));
    a.link_inode(n, ROOT, "hard")?;
    a.unlink(ROOT, "original", Remove::File)?;
    assert_eq!(a.decode_handle(key)?, n);
    assert_eq!(a.aliases(n).next().ok_or(ENOENT)??, (ROOT, "hard"));
    a.rename(ROOT, "hard", ROOT, "moved")?;
    let mut a = Fs::mount(&mut first)?;
    assert_eq!(a.decode_handle(key)?, n);
    assert_eq!(a.aliases(n).next().ok_or(ENOENT)??, (ROOT, "moved"));
    let mut bytes = [0u8; 4];
    a.raw_read(TABLE + (usize::from(n) - 1) * 128 + 100, &mut bytes)?;
    assert_eq!(u32::from_le_bytes(bytes), key[1]);
    a.unlink(ROOT, "moved", Remove::File)?;
    assert_eq!(a.decode_handle(key), Err(ESTALE));
    a.reclaim(n)?;
    let mut a = Fs::mount(&mut first)?;
    assert_eq!(a.decode_handle(key), Err(ESTALE));
    let fresh = a.create(ROOT, "replacement", FILE | 0o600)?;
    assert_eq!(fresh, n);
    let new_key = a.file_handle(fresh)?;
    assert_ne!(new_key, key);
    let a = Fs::mount(&mut first)?;
    assert_eq!(a.decode_handle(key), Err(ESTALE));
    assert_eq!(a.decode_handle(new_key)?, fresh);
    Ok(())
}

#[test]
fn inode_flags_have_a_dedicated_ext2_word_and_clear_on_reuse() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let n = fs.create(ROOT, "flags", FILE | 0o600)?;
    fs.set_xattr(n, b"user.stamp", Some(b"original"), 0)?;
    let handle = fs.file_handle(n)?;
    let mut m = fs.meta(n)?;
    assert_eq!(m.flags, 0);
    m.flags = NO_ATIME | NO_DUMP | APPEND_ONLY;
    fs.update(n, m)?;
    let offset = TABLE + (usize::from(n) - 1) * 128 + 32;
    let mut word = [0; 4];
    assert_eq!(fs.raw_read(offset, &mut word)?, 4);
    assert_eq!(word, [0xe0, 0, 0, 0]);
    let mut fs = Fs::mount(&mut disk)?;
    assert_eq!(fs.meta(n)?.flags, m.flags);
    assert_eq!(fs.decode_handle(handle)?, n);
    assert_eq!(fs.get_xattr(n, b"user.stamp")?, b"original");
    fs.unlink(ROOT, "flags", Remove::File)?;
    fs.reclaim(n)?;
    let reused = fs.create(ROOT, "new", FILE | 0o600)?;
    assert_eq!(reused, n);
    assert_eq!(fs.meta(reused)?.flags, 0);
    Ok(())
}
