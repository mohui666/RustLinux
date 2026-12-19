//! Host-side metadata shared by the image builders and QEMU checks.
use shared::{abi::*, fs::*};
pub const IMAGES: &str = "target/images";

/// Write a fresh raw disk with sparse zero runs. Truncate first so data
/// from an older, fuller test image cannot reappear through a hole.
pub fn write_image(path: impl AsRef<std::path::Path>, image: &[u8]) -> std::io::Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    let mut file = std::fs::File::create(path)?;
    file.set_len(image.len() as u64)?;
    let mut next = 0;
    for (i, chunk) in image.chunks(BLOCK).enumerate() {
        if chunk.iter().all(|&b| b == 0) {
            continue;
        }
        let offset = i * BLOCK;
        if next != offset {
            file.seek(SeekFrom::Start(offset as u64))?;
        }
        file.write_all(chunk)?;
        next = offset + chunk.len();
    }
    Ok(())
}

/// Populate virtual consoles, serial ports and pseudoterminals.
pub fn terminals(fs: &mut Fs<'_>) -> Result<()> {
    for (prefix, start, count, base) in [
        ("tty", 1, 8, 1),
        ("hvc", 1, 2, 64),
        ("ptyp", 0, 4, 128),
        ("ttyp", 0, 4, 192),
    ] {
        for offset in 0..count {
            let path = format!("/dev/{prefix}{}", start + offset);
            match fs.lookup(ROOT, &path) {
                Ok(_) => continue,
                Err(ENOENT) => {}
                Err(e) => return Err(e),
            }
            let n = fs.create(ROOT, &path, CHAR | 0o600)?;
            let mut m = fs.meta(n)?;
            m.device = 0x400 + base + offset;
            fs.update(n, m)?;
        }
    }
    Ok(())
}
