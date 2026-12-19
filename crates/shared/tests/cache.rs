use shared::{abi::*, fs::*};
#[test]
fn sparse_writeback_only_clears_successfully_submitted_data() -> Result<()> {
    let mut disk = vec![0; RAM_SIZE];
    let mut fs = Fs::format(&mut disk)?;
    let n = fs.create(ROOT, "test", FILE | 0o600)?;
    let other = fs.create(ROOT, "other", FILE | 0o600)?;
    fs.write(n, 0, b"a")?;
    fs.write(n, 12 * BLOCK, b"b")?;
    fs.write(n, 14 * BLOCK, b"c")?;
    fs.write(other, 0, b"z")?;
    assert!(fs.cached_block(n, 1)?.is_none());
    let mut bytes = vec![];
    let result = fs.flush_data(n, 1..15, |_, data| {
        bytes.push(data[0]);
        if data[0] == b'c' { Err(EIO) } else { Ok(()) }
    });
    assert_eq!(result, Err(EIO));
    assert_eq!(bytes, b"bc");
    assert!(fs.cached_block(n, 0)?.ok_or(EIO)?.1);
    assert!(!fs.cached_block(n, 12)?.ok_or(EIO)?.1);
    assert!(fs.cached_block(n, 14)?.ok_or(EIO)?.1);
    assert!(fs.cached_block(other, 0)?.ok_or(EIO)?.1);
    fs.flush_data(n, 1..usize::MAX, |_, data| {
        bytes.push(data[0]);
        Ok(())
    })?;
    assert_eq!(bytes, b"bcc");
    assert!(!fs.cached_block(n, 14)?.ok_or(EIO)?.1);
    Ok(())
}
