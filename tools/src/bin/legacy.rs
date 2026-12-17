//! Build a working copy of the historical Minix disk, leaving the source intact.
use shared::{abi::*, fs::*};
use std::{fs, io};
fn install(bytes: &mut [u8], init: &[u8], sed: &[u8]) -> Result<()> {
    let mut vol = Fs::mount(bytes)?;
    // The archived sed has 58 empty blocks including executable code.
    // Install the separate binary from the same 0.11 archive in its place.
    let tool = vol.lookup(ROOT, "/usr/bin/sed")?;
    vol.truncate(tool)?;
    if vol.write(tool, 0, sed)? != sed.len() {
        return Err(ENOSPC);
    }
    let n = vol.create(ROOT, "/etc/rustinit", FILE | 0o755)?;
    if vol.write(n, 0, init)? != init.len() {
        return Err(ENOSPC);
    }
    Ok(())
}
fn main() -> io::Result<()> {
    let mut disk = fs::read("target/reference/rootimage")?;
    let init = fs::read("target/x86_64-unknown-none/release/init")?;
    let sed = fs::read("target/reference/sed")?;
    install(&mut disk, &init, &sed).map_err(|e| io::Error::other(format!("Minix: {e}")))?;
    fs::write("target/legacy.img", disk)
}
