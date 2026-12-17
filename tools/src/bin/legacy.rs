//! Build a working copy of the historical Minix disk, leaving the source intact.
use shared::{abi::*, fs::*};
use std::{fs, io};
fn install(bytes: &mut [u8], init: &[u8], sed: Option<&[u8]>) -> Result<()> {
    let mut vol = Fs::mount(bytes)?;
    // The archived sed has 58 empty blocks including executable code.
    // Install the separate binary from the same 0.11 archive in its place.
    if let Some(sed) = sed {
        let tool = vol.lookup(ROOT, "/usr/bin/sed")?;
        vol.truncate(tool)?;
        if vol.write(tool, 0, sed)? != sed.len() {
            return Err(ENOSPC);
        }
    } else {
        tools::terminals(&mut vol)?;
    }
    let n = vol.create(ROOT, "/etc/rustinit", FILE | 0o755)?;
    if vol.write(n, 0, init)? != init.len() {
        return Err(ENOSPC);
    }
    Ok(())
}
fn main() -> io::Result<()> {
    let newer = tools::newer();
    let out = std::path::PathBuf::from(tools::output_dir());
    let mut disk = fs::read(if newer {
        "target/reference/root012"
    } else {
        "target/reference/rootimage"
    })?;
    let init = fs::read(out.join("rustinit"))?;
    let sed = if newer {
        None
    } else {
        Some(fs::read("target/reference/sed")?)
    };
    install(&mut disk, &init, sed.as_deref())
        .map_err(|e| io::Error::other(format!("Minix: {e}")))?;
    fs::write(out.join("legacy.img"), disk)
}
