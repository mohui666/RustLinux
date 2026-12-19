//! Pack the wide character ranges used by the graphics console.
//! Font data is separate from the ext2 volume and the kernel text.
use std::{env, fs, io};

fn main() -> io::Result<()> {
    let dest = env::args_os()
        .nth(1)
        .ok_or_else(|| io::Error::other("usage: mkfont <output>"))?;
    let mut bytes = Vec::with_capacity(0x7100 * 32);
    for range in [0x3000..0xa000, 0xff00..0x10000] {
        bytes.extend_from_slice(&glyphs::BIN_BYTES[range.start * 32..range.end * 32]);
    }
    fs::write(dest, bytes)
}
