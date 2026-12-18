//! Build a working copy of the historical Minix disk, leaving the source intact.
use shared::{abi::*, fs::*};
use std::{fs, io};
fn install(bytes: &mut [u8], init: &[u8]) -> Result<()> {
    let mut vol = Fs::mount(bytes)?;
    tools::terminals(&mut vol)?;
    let n = vol.create(ROOT, "/etc/rustinit", FILE | 0o755)?;
    if vol.write(n, 0, init)? != init.len() {
        return Err(ENOSPC);
    }
    Ok(())
}
fn main() -> io::Result<()> {
    let out = std::path::Path::new(tools::IMAGES);
    let mut disk = fs::read("target/reference/root012")?;
    let init = fs::read(out.join("rustinit"))?;
    install(&mut disk, &init).map_err(|e| io::Error::other(format!("Minix: {e}")))?;
    fs::write(out.join("legacy.img"), disk)
}
