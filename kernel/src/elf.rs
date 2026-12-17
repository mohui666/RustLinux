//! Prepare static ELF64 or demand-paged i386 ZMAGIC programs. Commit the
//! new image only after validating the executable and building its stack.
use crate::{
    arch::Frame,
    memory::{Access, Memory, STACK, Space},
};
use shared::{abi::*, fs::Fs};

const WORDS: usize = 256;
const BYTES: usize = 120 * 1024;
pub struct Args {
    data: [u8; BYTES],
    offsets: [usize; WORDS],
    used: usize,
    argc: usize,
    total: usize,
}
impl Args {
    fn empty() -> Self {
        Self {
            data: [0; BYTES],
            offsets: [0; WORDS],
            used: 0,
            argc: 0,
            total: 0,
        }
    }
    pub fn shell() -> Self {
        let mut a = Self::empty();
        for arg in [
            "sh",
            "HOME=/root",
            "PATH=/bin:/usr/bin:/etc",
            "TERM=console",
            "PS1=linux011# ",
        ] {
            a.offsets[a.total] = a.used;
            a.data[a.used..a.used + arg.len()].copy_from_slice(arg.as_bytes());
            a.used += arg.len() + 1;
            a.total += 1;
        }
        a.argc = 1;
        a
    }
    pub fn copy(space: &Space, argv: usize, env: usize) -> Result<Self> {
        let mut a = Self::empty();
        let width = if space.compat { 4 } else { 8 };
        for (j, ptr) in [argv, env].into_iter().enumerate() {
            if ptr == 0 {
                continue;
            }
            for i in 0..=WORDS {
                let mut raw = [0; 8];
                space.read(ptr.checked_add(width * i).ok_or(EFAULT)?, &mut raw[..width])?;
                let va = usize::from_le_bytes(raw);
                if va == 0 {
                    break;
                }
                if a.total == WORDS {
                    return Err(E2BIG);
                }
                a.offsets[a.total] = a.used;
                let len = space.cstr(va, &mut a.data[a.used..])?.len();
                a.used += len + 1;
                a.total += 1;
            }
            if j == 0 {
                a.argc = a.total;
            }
        }
        Ok(a)
    }
    pub fn script(&mut self, exe: &str, opt: Option<&str>, script: &str) -> Result<()> {
        let count = 2 + usize::from(opt.is_some());
        let drop = usize::from(self.argc > 0);
        if self.total + count - drop > WORDS {
            return Err(E2BIG);
        }
        self.offsets.copy_within(drop..self.total, count);
        self.argc += count - drop;
        self.total += count - drop;
        for (i, arg) in [Some(exe), opt, Some(script)]
            .into_iter()
            .flatten()
            .enumerate()
        {
            if self.used + arg.len() >= BYTES {
                return Err(E2BIG);
            }
            self.offsets[i] = self.used;
            self.data[self.used..self.used + arg.len()].copy_from_slice(arg.as_bytes());
            self.used += arg.len() + 1;
        }
        Ok(())
    }
    fn install(&self, space: &mut Space, frame: &mut Frame) -> Result<()> {
        let top = if space.compat {
            crate::memory::COMPAT_STACK
        } else {
            USER_END
        };
        let w = if space.compat { 4 } else { 8 };
        let data = (top - self.used) & !15;
        let argv = (data - (self.total + 2) * w) & !15;
        let env = argv + (self.argc + 1) * w;
        space.initialize(data, &self.data[..self.used])?;
        for i in 0..self.total {
            let p = data + self.offsets[i];
            space.initialize(
                argv + (i + usize::from(i >= self.argc)) * w,
                &p.to_le_bytes()[..w],
            )?;
        }
        if space.compat {
            frame.rsp = argv - 12;
            for (i, val) in [self.argc, argv, env].into_iter().enumerate() {
                space.initialize(frame.rsp + i * 4, &val.to_le_bytes()[..4])?;
            }
        } else {
            frame.rdi = self.argc;
            frame.rsi = argv;
            frame.rdx = env;
            frame.rsp = argv - 8;
        }
        Ok(())
    }
}
fn aout(
    fs: &Fs<'_>,
    n: u16,
    mem: &mut Memory,
    space: &mut Space,
    args: &Args,
    h: &[u8],
) -> Result<Frame> {
    use crate::memory::COMPAT_STACK;
    let word = |i: usize| u32::from_le_bytes([h[i], h[i + 1], h[i + 2], h[i + 3]]) as usize;
    let (text, data, bss, rip) = (word(4), word(8), word(12), word(20));
    let end = text + data;
    if rip >= text
        || !text.is_multiple_of(PAGE)
        || end + bss > 0x3000000
        || word(24) | word(28) != 0
        || fs.len(n)? < 1024 + end + word(16)
    {
        return Err(ENOEXEC);
    }
    space.compat = true;
    space.heap = end.next_multiple_of(PAGE);
    space.brk = (end + bss).max(space.heap);
    space.text = text;
    space.file_end = end;
    let start = (COMPAT_STACK - args.used - 2 * PAGE) / PAGE * PAGE;
    for va in (start..COMPAT_STACK).step_by(PAGE) {
        space.map(mem, va, Access::Data)?;
    }
    let mut frame = Frame {
        rip,
        cs: 0x3b,
        ss: 0x43,
        flags: 0x202,
        ..Frame::default()
    };
    args.install(space, &mut frame)?;
    Ok(frame)
}
fn u64_at(h: &[u8], i: usize) -> Result<usize> {
    Ok(usize::from_le_bytes(
        h[i..i + 8].try_into().map_err(|_| ENOEXEC)?,
    ))
}

fn load(fs: &Fs<'_>, n: u16, mem: &mut Memory, space: &mut Space, args: &Args) -> Result<Frame> {
    let mut header = [0u8; 64];
    if fs.read(n, 0, &mut header)? != header.len() {
        return Err(ENOEXEC);
    }
    if header[..4] == [0x0b, 1, 0, 0] {
        return aout(fs, n, mem, space, args, &header);
    }
    if &header[..7] != b"\x7fELF\x02\x01\x01"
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
