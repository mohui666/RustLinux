//! Static ELF64 images. Prepare an independent address space, then commit
//! only after every segment, argument and stack page has been installed.
use crate::{
    arch::Frame,
    memory::{Access, Memory, STACK, Space},
};
use shared::{abi::*, fs::Fs};

pub struct Args {
    data: [[u8; MAX_PATH]; MAX_ARGS],
    argc: usize,
}
impl Args {
    pub fn shell() -> Self {
        let mut a = Self {
            data: [[0; MAX_PATH]; MAX_ARGS],
            argc: 1,
        };
        a.data[0][..2].copy_from_slice(b"sh");
        a
    }
    pub fn copy(space: &Space, ptr: usize) -> Result<Self> {
        let mut a = Self {
            data: [[0; MAX_PATH]; MAX_ARGS],
            argc: 0,
        };
        for i in 0..=MAX_ARGS {
            let mut raw = [0u8; 8];
            space.read(ptr.checked_add(8 * i).ok_or(EFAULT)?, &mut raw)?;
            let va = usize::from_le_bytes(raw);
            if va == 0 {
                return Ok(a);
            }
            if i == MAX_ARGS {
                return Err(E2BIG);
            }
            space.cstr(va, &mut a.data[i])?;
            a.argc += 1;
        }
        Err(E2BIG)
    }
    fn install(&self, space: &mut Space, frame: &mut Frame) -> Result<()> {
        let argv = USER_END - 4096;
        for i in 0..self.argc {
            let p = argv + 256 + MAX_PATH * i;
            space.initialize(argv + i * 8, &p.to_le_bytes())?;
            space.initialize(p, &self.data[i])?;
        }
        frame.rdi = self.argc;
        frame.rsi = argv;
        frame.rsp = argv - 8;
        Ok(())
    }
}
fn u64_at(h: &[u8], i: usize) -> Result<usize> {
    Ok(usize::from_le_bytes(
        h[i..i + 8].try_into().map_err(|_| ENOEXEC)?,
    ))
}

fn load(fs: &Fs<'_>, n: u16, mem: &mut Memory, space: &mut Space, args: &Args) -> Result<Frame> {
    let mut header = [0u8; 64];
    if fs.read(n, 0, &mut header)? != header.len()
        || &header[..7] != b"\x7fELF\x02\x01\x01"
        || header[16..20] != [2, 0, 62, 0]
        || header[54..56] != [56, 0]
    {
        return Err(ENOEXEC);
    }
    let rip = u64_at(&header, 24)?;
    let mut ph = u64_at(&header, 32)?;
    let count = u16::from_le_bytes([header[56], header[57]]);
    if count > 16 {
        return Err(ENOEXEC);
    }
    let mut valid_entry = false;
    for _ in 0..count {
        let mut h = [0u8; 56];
        if fs.read(n, ph, &mut h)? != h.len() {
            return Err(ENOEXEC);
        }
        ph += h.len();
        if h[..4] != [1, 0, 0, 0] {
            continue;
        }
        let flags = h[4];
        let offset = u64_at(&h, 8)?;
        let base = u64_at(&h, 16)?;
        let size = u64_at(&h, 32)?;
        let memory = u64_at(&h, 40)?;
        let end = base.checked_add(memory).ok_or(ENOEXEC)?;
        if size > memory
            || offset.checked_add(size).ok_or(ENOEXEC)? > fs.len(n)?
            || base < USER_BASE
            || end > STACK - PAGE
        {
            return Err(ENOEXEC);
        }
        let access = match flags & 7 {
            4 => Access::Read,
            5 => Access::Code,
            6 => Access::Data,
            _ => return Err(ENOEXEC),
        };
        if matches!(access, Access::Code) && (base..end).contains(&rip) {
            valid_entry = true;
        }
        for va in (base / PAGE * PAGE..end).step_by(PAGE) {
            space.map(mem, va, access)?;
        }
        space.heap = space.heap.max(end.next_multiple_of(PAGE));
        let mut buf = [0u8; PAGE];
        for start in (0..size).step_by(PAGE) {
            let bytes = (size - start).min(PAGE);
            if fs.read(n, offset + start, &mut buf[..bytes])? != bytes {
                return Err(ENOEXEC);
            }
            space.initialize(base + start, &buf[..bytes])?;
        }
    }
    if !valid_entry {
        return Err(ENOEXEC);
    }
    space.brk = space.heap;
    for va in (STACK..USER_END).step_by(PAGE) {
        space.map(mem, va, Access::Data)?;
    }
    let mut frame = Frame {
        rip,
        cs: 0x23,
        ss: 0x1b,
        flags: 0x202,
        ..Frame::default()
    };
    args.install(space, &mut frame)?;
    Ok(frame)
}
pub fn image(fs: &Fs<'_>, n: u16, mem: &mut Memory, args: &Args) -> Result<(Space, Frame)> {
    if fs.is_dir(n)? || fs.mode(n)? & 0o111 == 0 {
        return Err(EACCES);
    }
    let mut space = Space::new(mem)?;
    match load(fs, n, mem, &mut space, args) {
        Ok(frame) => Ok((space, frame)),
        Err(e) => {
            space.destroy(mem);
            Err(e)
        }
    }
}
