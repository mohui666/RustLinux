use shared::{
    abi::*,
    fs::{sparse::RangeOp, *},
};

const INDIRECT: usize = 12;
const DOUBLE: usize = INDIRECT + BLOCK / 4;

#[test]
fn seeks_and_punches_cross_both_indirect_levels() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let file = fs.create(ROOT, "sparse", FILE | 0o600)?;
    fs.set_xattr(file, b"user.marker", Some(b"keep"), 0)?;
    let free = fs.counts();
    let attr_blocks = fs.allocated(file)?;
    for boundary in [INDIRECT, DOUBLE, DOUBLE + BLOCK / 4] {
        let p = boundary * BLOCK;
        let first = p - BLOCK;
        let end = p + 2 * BLOCK;
        fs.resize(file, end + 1)?;
        assert_eq!(fs.seek_sparse(file, 0, true), Err(ENXIO));
        assert_eq!(fs.seek_sparse(file, first + 9, false)?, first + 9);
        fs.change_range(file, first..end, RangeOp::Allocate)?;
        assert_eq!(fs.seek_sparse(file, 0, true)?, first);
        assert_eq!(fs.seek_sparse(file, p + 2, true)?, p + 2);
        assert_eq!(fs.seek_sparse(file, p - 3, false)?, end);
        assert_eq!(fs.seek_sparse(file, end, true), Err(ENXIO));
        assert_eq!(fs.seek_sparse(file, end + 1, false), Err(ENXIO));
        fs.write(file, p - 4, b"abcdefgh")?;
        fs.change_range(file, p..p + BLOCK, RangeOp::Punch)?;
        assert_eq!(fs.seek_sparse(file, first, false)?, p);
        assert_eq!(fs.seek_sparse(file, p, true)?, p + BLOCK);
        let mut data = [0; 8];
        assert_eq!(fs.read(file, p - 4, &mut data)?, data.len());
        assert_eq!(&data, b"abcd\0\0\0\0");
        fs.change_range(file, first..end, RangeOp::Punch)?;
        assert_eq!(fs.len(file)?, end + 1);
        assert_eq!(fs.allocated(file)?, attr_blocks);
        assert_eq!(fs.counts(), free);
    }
    let fs = Fs::mount(&mut disk)?;
    assert_eq!(fs.get_xattr(file, b"user.marker")?, b"keep");
    assert_eq!(fs.seek_sparse(file, 0, true), Err(ENXIO));
    Ok(())
}

#[test]
fn partial_holes_preserve_edges_and_zero_range_allocates() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let file = fs.create(ROOT, "sparse", FILE | 0o600)?;
    fs.write(file, BLOCK - 3, b"abc")?;
    fs.write(file, 2 * BLOCK, b"xyz")?;
    fs.change_range(file, BLOCK - 2..2 * BLOCK + 2, RangeOp::Punch)?;
    assert_eq!(fs.allocated(file)?, 2);
    assert_eq!(fs.seek_sparse(file, 0, false)?, BLOCK);
    assert_eq!(fs.seek_sparse(file, 2 * BLOCK, false)?, 2 * BLOCK + 3);
    let mut data = vec![1; BLOCK + 6];
    assert_eq!(fs.read(file, BLOCK - 3, &mut data)?, data.len());
    assert_eq!(data[0], b'a');
    assert_eq!(data[BLOCK + 5], b'z');
    assert!(data[1..BLOCK + 5].iter().all(|&b| b == 0));
    fs.change_range(file, BLOCK - 3..2 * BLOCK + 1, RangeOp::Zero)?;
    assert_eq!(fs.allocated(file)?, 3);
    assert_eq!(fs.seek_sparse(file, 0, false)?, 2 * BLOCK + 3);
    fs.read(file, BLOCK - 3, &mut data)?;
    assert!(data[..BLOCK + 5].iter().all(|&b| b == 0));
    assert_eq!(data[BLOCK + 5], b'z');
    fs.change_range(file, 0..3 * BLOCK, RangeOp::Allocate)?;
    assert_eq!(fs.len(file)?, 3 * BLOCK);
    fs.read(file, BLOCK - 3, &mut data)?;
    assert_eq!(data[BLOCK + 5], b'z');
    Ok(())
}

#[test]
fn insufficient_blocks_leave_data_size_and_counts_unchanged() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let file = fs.create(ROOT, "sparse", FILE | 0o600)?;
    let filler = fs.create(ROOT, "full", FILE | 0o600)?;
    let first = (DOUBLE - 1) * BLOCK;
    fs.write(file, first, b"untouched")?;
    // The next block needs a double-indirect root, a child table and
    // a data block. Keep only two free blocks, then retry with all three.
    let mut offset = 0;
    while fs.counts()[1] > 2 {
        fs.write(filler, offset, b"x")?;
        offset += BLOCK;
    }
    let counts = fs.counts();
    assert_eq!(counts[1], 2);
    let used = fs.allocated(file)?;
    assert_eq!(
        fs.change_range(file, first..first + 2 * BLOCK, RangeOp::Zero),
        Err(ENOSPC)
    );
    assert_eq!(fs.counts(), counts);
    assert_eq!(fs.allocated(file)?, used);
    assert_eq!(fs.len(file)?, first + 9);
    let mut data = [0; 9];
    fs.read(file, first, &mut data)?;
    assert_eq!(&data, b"untouched");
    fs.resize(filler, offset - BLOCK)?;
    fs.change_range(file, first..first + 2 * BLOCK, RangeOp::Allocate)?;
    assert_eq!(fs.counts()[1], 0);
    assert_eq!(fs.allocated(file)?, used + 3);
    fs.change_range(file, first..first + 2 * BLOCK, RangeOp::Punch)?;
    assert_eq!(fs.allocated(file)?, 0);
    fs.validate()
}
