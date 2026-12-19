use shared::{
    abi::*,
    fs::{quota::Record, sparse::RangeOp, *},
};

fn blank(fs: &mut Fs<'_>, kind: usize) -> Result<u16> {
    let file = fs.create(ROOT, ["aquota.user", "aquota.group"][kind], FILE | 0o600)?;
    let mut buf = [0; 2048];
    let magic = [0xd9c0_1f11u32, 0xd9c0_1927][kind];
    for (part, n) in buf
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([magic, 1, 60, 30, 0, 2])
    {
        *part = n.to_le_bytes();
    }
    fs.write(file, 0, &buf)?;
    Ok(file)
}

#[test]
fn owner_transfer_and_dual_limits_roll_back_before_publication() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let user = blank(&mut fs, 0)?;
    let group = blank(&mut fs, 1)?;
    fs.enable_quota(0, user)?;
    fs.enable_quota(1, group)?;
    let ids = [70007, 80008];
    fs.quota_set(1, ids[1], Record([8, 0, 0, 1, 0, 0, 0, 0]), 5)?;
    let f = fs.create_owned(ROOT, "f", FILE | 0o600, 0, ids)?;
    let initial = fs.counts();
    assert_eq!(fs.create_owned(ROOT, "extra", DIR, 0, ids), Err(EDQUOT));
    assert_eq!(fs.lookup(ROOT, "extra"), Err(ENOENT));
    // A failed create must not leave a live mode or link count in the
    // unallocated inode slot, even before the next allocator reuses it.
    let mut unused = [0; 28];
    fs.raw_read(TABLE + usize::from(f) * 128, &mut unused)?;
    assert_eq!(unused, [0; 28]);
    assert_eq!(
        fs.change_range(f, 0..3 * BLOCK, RangeOp::Allocate),
        Err(EDQUOT)
    );
    assert_eq!(fs.write(f, (12 + BLOCK / 4) * BLOCK, b"x"), Err(EDQUOT));
    assert_eq!(fs.counts(), initial);
    assert_eq!(fs.allocated(f)?, 0);
    fs.set_xattr(f, b"user.test", Some(b"hello"), 0)?;
    assert_eq!(fs.write(f, 0, &[0xab; BLOCK + 1])?, BLOCK);
    fs.quota_set(0, 99, Record([4, 0, 0, 0, 0, 0, 0, 0]), 1)?;
    let mut meta = fs.meta(f)?;
    meta.uid = 99;
    assert_eq!(fs.update(f, meta), Err(EDQUOT));
    assert_eq!(fs.meta(f)?.uid, ids[0]);
    fs.truncate(f)?;
    fs.update(f, meta)?;
    assert_eq!(fs.quota_get(0, ids[0], false)?.1.0, [0; 8]);
    assert_eq!(fs.quota_get(0, 99, false)?.1.0[2], BLOCK as u64);
    fs.unlink(ROOT, "f", Remove::File)?;
    fs.reclaim(f)?;
    assert_eq!(
        fs.quota_get(1, ids[1], false)?.1.0,
        [8, 0, 0, 1, 0, 0, 0, 0]
    );
    Fs::mount(&mut disk)?;
    Ok(())
}

#[test]
fn soft_limit_expires_and_recovers_after_punch() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let q = blank(&mut fs, 0)?;
    fs.enable_quota(0, q)?;
    fs.quota_set(0, 42, Record([0, 4, 0, 0, 0, 0, 0, 0]), 1)?;
    fs.quota_context(100, false);
    let f = fs.tmpfile_owned(FILE, [42, 0])?;
    fs.change_range(f, 0..BLOCK * 2, RangeOp::Allocate)?;
    assert_eq!(fs.quota_get(0, 42, false)?.1.0[6], 160);
    fs.quota_context(161, false);
    assert_eq!(fs.write(f, 2 * BLOCK, b"x"), Err(EDQUOT));
    fs.quota_context(161, true);
    fs.write(f, 2 * BLOCK, b"x")?;
    fs.change_range(f, 0..2 * BLOCK, RangeOp::Punch)?;
    assert_eq!(fs.quota_get(0, 42, false)?.1.0[6], 0);
    fs.reclaim(f)?;
    Ok(())
}

#[test]
fn vfsv1_full_leaves_free_lists_and_sparse_ids_survive_remount() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let q = blank(&mut fs, 0)?;
    fs.enable_quota(0, q)?;
    let entry = Record([9, 0, 0, 3, 0, 0, 0, 0]);
    for id in (0..31).chain([256, 0xff00_0010, 0xffff_fffe]) {
        fs.quota_set(0, id, entry, 5)?;
    }
    for id in (0..17).chain([256]) {
        fs.quota_set(0, id, Record::default(), 5)?;
    }
    let mut fs = Fs::mount(&mut disk)?;
    fs.enable_quota(0, q)?;
    assert_eq!(fs.quota_get(0, 0, true)?.0, 17);
    assert_eq!(fs.quota_get(0, 31, true)?.0, 0xff00_0010);
    let before = fs.counts();
    fs.quota_set(0, 256, entry, 5)?;
    assert_eq!(fs.counts(), before);
    fs.disable_quota(0)?;
    fs.write(q, 1024, &1u32.to_le_bytes())?;
    assert_eq!(fs.enable_quota(0, q), Err(EIO));
    Ok(())
}
