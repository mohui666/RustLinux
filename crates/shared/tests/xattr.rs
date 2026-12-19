use shared::{abi::*, fs::*};

const SLOT: usize = 104;
const INODE_BYTES: usize = 128;

fn inode(n: u16) -> usize {
    TABLE + (usize::from(n) - 1) * INODE_BYTES
}
fn word(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
}
fn put(data: &mut [u8], at: usize, v: u32) {
    data[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn user_attributes_survive_links_truncate_and_remount() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let initial = fs.counts();
    let f = fs.create(ROOT, "a", FILE | 0o644)?;
    fs.link(ROOT, "a", "b")?;
    fs.set_xattr(f, b"user.long", Some(b"binary\0\xff"), 1)?;
    fs.set_xattr(f, b"user.z", Some(b""), 1)?;
    fs.set_xattr(f, b"user.a", Some(b"first"), 1)?;
    fs.set_xattr(f, b"user.a", Some(b"adjusted"), 2)?;
    assert_eq!(fs.allocated(f)?, 1);
    fs.write(f, 0, b"contents")?;
    fs.truncate(f)?;
    assert_eq!(fs.allocated(f)?, 1);
    let expected = b"user.a\0user.z\0user.long\0";
    let mut out = [0; 256];
    assert_eq!(fs.list_xattrs(f, &mut [])?, expected.len());
    assert_eq!(fs.list_xattrs(f, &mut out[..3]), Err(ERANGE));
    assert_eq!(fs.list_xattrs(f, &mut out)?, expected.len());
    assert_eq!(&out[..expected.len()], expected);
    assert_eq!(word(&disk, SUPER + 76), 1);
    assert_eq!(word(&disk, SUPER + 92) & 8, 8);
    let addr = word(&disk, inode(f) + SLOT) as usize * BLOCK;
    assert_eq!(word(&disk, addr), 0xea02_0000);
    assert_eq!(word(&disk, addr + 4), 1);
    assert_eq!(word(&disk, addr + 8), 1);
    let mut fs = Fs::mount(&mut disk)?;
    let alias = fs.lookup(ROOT, "b")?;
    assert_eq!(fs.get_xattr(alias, b"user.a")?, b"adjusted");
    assert_eq!(fs.get_xattr(alias, b"user.z")?, b"");
    assert_eq!(fs.get_xattr(alias, b"user.long")?, b"binary\0\xff");
    fs.unlink(ROOT, "a", Remove::File)?;
    fs.reclaim(f)?;
    assert_eq!(fs.get_xattr(alias, b"user.a")?, b"adjusted");
    fs.unlink(ROOT, "b", Remove::File)?;
    fs.reclaim(alias)?;
    assert_eq!(fs.counts(), initial);
    Fs::mount(&mut disk)?;
    Ok(())
}

#[test]
fn failed_updates_do_not_change_the_old_block() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let f = fs.create(ROOT, "sample", FILE)?;
    let before = fs.counts();
    let value = [0x56; BLOCK - 56];
    fs.set_xattr(f, b"user.a", Some(&value), 1)?;
    let occupied = fs.counts();
    assert_eq!(fs.set_xattr(f, b"user.a", Some(b""), 1), Err(EEXIST));
    assert_eq!(fs.set_xattr(f, b"user.b", Some(b"z"), 2), Err(ENODATA));
    assert_eq!(fs.set_xattr(f, b"user.a", Some(b"x"), 3), Err(EINVAL));
    assert_eq!(fs.set_xattr(f, b"user.b", None, 0), Err(ENODATA));
    assert_eq!(fs.set_xattr(f, b"user.b", Some(b""), 0), Err(ENOSPC));
    assert_eq!(
        fs.set_xattr(f, b"user.a", Some(&[0; BLOCK]), 2),
        Err(ENOSPC)
    );
    assert_eq!(
        fs.set_xattr(f, b"user.a", Some(&[0; BLOCK + 1]), 2),
        Err(ERANGE)
    );
    assert_eq!(fs.set_xattr(f, b"user.", Some(b"x"), 0), Err(EINVAL));
    assert_eq!(
        fs.set_xattr(f, b"security.x", Some(b"x"), 0),
        Err(EOPNOTSUPP)
    );
    assert_eq!(fs.get_xattr(f, b"user.a")?, &value);
    assert_eq!(fs.counts(), occupied);
    fs.set_xattr(f, b"user.a", None, 0)?;
    assert_eq!(fs.counts(), before);
    assert_eq!(fs.get_xattr(f, b"user.a"), Err(ENODATA));
    Fs::mount(&mut disk)?;
    Ok(())
}

#[test]
fn shared_external_block_is_copied_before_modification() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let a = fs.create(ROOT, "a", FILE)?;
    let b = fs.create(ROOT, "b", FILE)?;
    let free = fs.counts()[1];
    fs.set_xattr(a, b"user.tag", Some(b"original"), 0)?;
    // Linux can deduplicate matching attribute blocks across inodes.
    let block = word(&disk, inode(a) + SLOT);
    put(&mut disk, inode(b) + SLOT, block);
    put(&mut disk, inode(b) + 28, (BLOCK / 512) as u32);
    put(&mut disk, block as usize * BLOCK + 4, 2);
    let mut fs = Fs::mount(&mut disk)?;
    assert_eq!(fs.get_xattr(b, b"user.tag")?, b"original");
    fs.set_xattr(b, b"user.tag", Some(b"new"), 2)?;
    assert_eq!(fs.counts()[1], free - 2);
    let mut fs = Fs::mount(&mut disk)?;
    assert_eq!(fs.get_xattr(a, b"user.tag")?, b"original");
    assert_eq!(fs.get_xattr(b, b"user.tag")?, b"new");
    for n in [a, b] {
        fs.set_xattr(n, b"user.tag", None, 0)?;
    }
    assert_eq!(fs.counts()[1], free);
    Ok(())
}

#[test]
fn malformed_attribute_metadata_fails_mount_without_writes() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    fs.set_xattr(ROOT, b"user.test", Some(b"data"), 0)?;
    let block = word(&disk, inode(ROOT) + SLOT) as usize * BLOCK;
    for (at, bad) in [
        (block, 0),
        (block + 4, 2),
        (block + 8, 3),
        (block + 32, 0x0020_0104),
        (block + 36, 8),
        (block + 40, u32::MAX),
        (inode(ROOT) + SLOT, 1),
    ] {
        let old = word(&disk, at);
        put(&mut disk, at, bad);
        let copy = disk.clone();
        assert!(Fs::mount(&mut disk).is_err());
        assert_eq!(copy, disk);
        put(&mut disk, at, old);
    }
    Fs::mount(&mut disk)?;
    Ok(())
}

#[test]
fn full_volume_keeps_revision_and_allocation_counts() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let file = fs.create(ROOT, "large", FILE)?;
    let last = fs.create(ROOT, "last", FILE)?;
    let mut pos = 0;
    while fs.counts()[1] > 1 {
        fs.write(file, pos, &[7; BLOCK])?;
        pos += BLOCK;
    }
    fs.write(last, 0, b"x")?;
    let before = fs.counts();
    assert_eq!(before[1], 0);
    assert_eq!(fs.set_xattr(last, b"user.a", Some(b"x"), 0), Err(ENOSPC));
    assert_eq!(fs.counts(), before);
    assert_eq!(fs.get_xattr(last, b"user.a"), Err(ENODATA));
    assert_eq!(word(&disk, SUPER + 76), 0);
    assert_eq!(word(&disk, SUPER + 92), 0);
    Fs::mount(&mut disk)?;
    Ok(())
}

fn acl_bytes(entries: &[(u16, u16, u32)]) -> Vec<u8> {
    let mut value = 2u32.to_le_bytes().to_vec();
    for &(tag, perm, id) in entries {
        value.extend(tag.to_le_bytes());
        value.extend(perm.to_le_bytes());
        value.extend(id.to_le_bytes());
    }
    value
}

#[test]
fn acl_disk_layout_mode_and_group_precedence() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let f = fs.create(ROOT, "acl", FILE | 0o2600)?;
    let x = u32::MAX;
    let entries = [
        (1, 6, x),
        (2, 0, 70001),
        (4, 4, x),
        (8, 2, 80001),
        (16, 6, x),
        (32, 7, x),
    ];
    let value = acl_bytes(&entries);
    fs.set_acl(f, acl::ACCESS, acl::Acl::from_xattr(&value)?, false)?;
    assert_eq!(fs.mode(f)?, FILE | 0o667);
    let block = word(&disk, inode(f) + SLOT) as usize * BLOCK;
    assert_eq!(&disk[block + 32..block + 34], &[0, 2]);
    assert_eq!(word(&disk, block + 40), 36);
    let at = block + BLOCK - 36;
    let words = [
        1, 0x60001, 2, 70001, 0x40004, 0x20008, 80001, 0x60010, 0x70020,
    ];
    for (i, expected) in words.into_iter().enumerate() {
        assert_eq!(word(&disk, at + 4 * i), expected);
    }
    let mut fs = Fs::mount(&mut disk)?;
    let acl = fs.access_acl(f)?.unwrap();
    let meta = fs.meta(f)?;
    // Neither matched groups nor a named user may fall through to OTHER.
    assert!(!acl.allows(meta, 70001, 4, |_| true)?);
    assert!(!acl.allows(meta, 12, 6, |_| true)?);
    assert!(acl.allows(meta, 12, 2, |gid| gid == 80001)?);
    assert!(acl.allows(meta, 12, 6, |_| false)?);
    fs.set_xattr(f, b"user.example", Some(b"other"), 0)?;
    let small = acl_bytes(&[entries[0], entries[2], entries[5]]);
    fs.set_acl(f, acl::ACCESS, acl::Acl::from_xattr(&small)?, true)?;
    assert_eq!(fs.mode(f)?, FILE | 0o647);
    assert!(fs.access_acl(f)?.is_none());
    assert_eq!(fs.get_xattr(f, b"user.example")?, b"other");
    Ok(())
}

#[test]
fn acl_inheritance_rollback_and_validation() -> Result<()> {
    let x = u32::MAX;
    let mut entries = vec![(1, 7, x)];
    entries.extend((0..300).map(|id| (2, 4, id)));
    entries.extend([(4, 5, x), (16, 5, x), (32, 0, x)]);
    let value = acl_bytes(&entries);
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    fs.set_acl(ROOT, acl::DEFAULT, acl::Acl::from_xattr(&value)?, true)?;
    let counts = fs.counts();
    // One ACL fits but a subdirectory must store two copies.
    assert_eq!(fs.create(ROOT, "child", DIR | 0o777), Err(ENOSPC));
    assert_eq!(fs.counts(), counts);
    assert_eq!(fs.lookup(ROOT, "child"), Err(ENOENT));
    let f = fs.create_masked(ROOT, "file", FILE | 0o666, 0o077)?;
    assert_eq!(fs.mode(f)?, FILE | 0o640);
    let mut out = [0; BLOCK];
    let len = fs.get_acl_xattr(f, acl::ACCESS, &mut out)?;
    assert_eq!(len, value.len());
    assert!(matches!(
        acl::Acl::from_xattr(&value[..len - 1]),
        Err(EINVAL)
    ));
    let block = word(&disk, inode(ROOT) + SLOT) as usize * BLOCK;
    let at = block + BLOCK - word(&disk, block + 40) as usize;
    put(&mut disk, at, 2);
    assert!(matches!(Fs::mount(&mut disk), Err(EIO)));
    Ok(())
}

#[test]
fn file_capability_words_and_mutation_revoke() -> Result<()> {
    use file_caps::{FileCaps, KEY};
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let file = fs.create(ROOT, "binary", FILE | 0o755)?;
    let caps = FileCaps {
        permitted: 1 << 34 | 1 << 13,
        inheritable: 1 << 37 | 1,
        effective: true,
    };
    let value = caps.xattr();
    fs.set_xattr(file, KEY, Some(&value), 1)?;
    let block = word(&disk, inode(file) + SLOT) as usize * BLOCK;
    assert_eq!(&disk[block + 32..block + 34], &[10, 6]);
    assert_eq!(&disk[block + 48..block + 58], b"capability");
    for (i, part) in [0x0200_0001, 1 << 13, 1, 4, 32].into_iter().enumerate() {
        assert_eq!(word(&disk, block + BLOCK - 20 + i * 4), part);
    }
    let mut fs = Fs::mount(&mut disk)?;
    assert_eq!(fs.file_caps(file)?, Some(caps));
    let mut invalid = value;
    invalid[0] |= 2;
    assert_eq!(fs.set_xattr(file, KEY, Some(&invalid), 0), Err(EINVAL));
    assert_eq!(fs.file_caps(file)?, Some(caps));
    fs.set_xattr(file, b"user.tag", Some(b"keep"), 1)?;
    fs.write(file, 0, b"")?;
    assert_eq!(fs.file_caps(file)?, Some(caps));
    fs.write(file, 0, b"content")?;
    assert!(fs.file_caps(file)?.is_none());
    fs.set_xattr(file, KEY, Some(&value), 1)?;
    fs.change_range(file, 0..3, sparse::RangeOp::Punch)?;
    assert!(fs.file_caps(file)?.is_none());
    fs.set_xattr(file, KEY, Some(&value), 1)?;
    fs.resize(file, 3)?;
    assert!(fs.file_caps(file)?.is_none());
    assert_eq!(fs.get_xattr(file, b"user.tag")?, b"keep");
    Fs::mount(&mut disk)?;
    Ok(())
}
