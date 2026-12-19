//! Host-side metadata shared by the image builders and QEMU checks.
use shared::{abi::*, fs::*};
pub const IMAGES: &str = "target/images";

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
