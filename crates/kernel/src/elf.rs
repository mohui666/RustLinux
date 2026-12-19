//! Native ELF64 programs and interpreters. Build the stack and both sets of
//! mappings in a fresh address space before replacing the caller's image.
use crate::vfs::{Name, Vfs};
use crate::{
    arch::Frame,
    memory::{Access, Memory, STACK, Space, user_range},
};
use shared::{abi::*, fs::FILE};

const WORDS: usize = 256;
pub struct Startup<'a> {
    pub stack_limit: u64,
    pub path: &'a str,
    pub id: crate::system::Credentials,
    pub secure: bool,
    pub random: [u8; 16],
    pub vdso_seed: u32,
    pub layout_seed: u32,
}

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
            "PS1=linux# ",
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
        let width = 8;
        for (j, ptr) in [argv, env].into_iter().enumerate() {
            for i in 0..=WORDS {
                if ptr == 0 {
                    break;
                }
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
                // Linux exposes an empty string as argv[0] for an empty argv.
                if a.total == 0 {
                    a.total = 1;
                    a.used = 1;
                }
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
    fn install(
        &self,
        space: &mut Space,
        frame: &mut Frame,
        mem: &mut Memory,
        start: &Startup<'_>,
        image: Auxiliary,
    ) -> Result<()> {
        let entropy = space.choose_layout(start.layout_seed) - 16;
        let filename = entropy - start.path.len() - 1;
        let data = filename - self.used;
        let id = start.id;
        let aux = [
            (3usize, image.phdr),
            (4, 56),
            (5, image.count),
            (6, PAGE),
            (7, image.base),
            (8, 0),
            (9, image.entry),
            (11, id.uid as usize),
            (12, id.euid as usize),
            (13, id.gid as usize),
            (14, id.egid as usize),
            (16, core::arch::x86_64::__cpuid(1).edx as usize),
            (17, HZ),
            (23, usize::from(start.secure)),
            (25, entropy),
            (26, 2),  // AT_HWCAP2: HWCAP2_FSGSBASE
            (27, 28), // AT_RSEQ_FEATURE_SIZE
            (28, 32), // AT_RSEQ_ALIGN
            (31, filename),
            (33, space.map_vdso(mem, start.vdso_seed)?), // AT_SYSINFO_EHDR
            (51, crate::signal::minimum_stack()),        // AT_MINSIGSTKSZ
            (0, 0),
        ];
        let stack = (data - (self.total + 3 + 2 * aux.len()) * 8) & !15;
        space.stack(mem, stack, start.stack_limit)?;
        space.initialize(entropy, &start.random)?;
        space.initialize(filename, start.path.as_bytes())?;
        // Script expansion can reorder strings. Materialize them in argv
        // order so /proc/pid/cmdline excludes every environment string.
        space.initialize(stack, &self.argc.to_le_bytes())?;
        let argv = stack + 8;
        let mut pos = data;
        space.cmdline = (data, 0);
        for i in 0..self.total {
            let input = &self.data[self.offsets[i]..self.used];
            let len = input.iter().position(|&b| b == 0).ok_or(EINVAL)? + 1;
            space.initialize(pos, &input[..len])?;
            space.initialize(
                argv + (i + usize::from(i >= self.argc)) * 8,
                &pos.to_le_bytes(),
            )?;
            pos += len;
            if i < self.argc {
                space.cmdline.1 += len;
            }
        }
        let mut ptr = argv + (self.total + 2) * 8;
        let envp = data + space.cmdline.1;
        space.environ = (envp, pos - envp);
        space.auxv = (ptr, aux.len() * 16);
        for (k, v) in aux {
            space.initialize(ptr, &k.to_le_bytes())?;
            space.initialize(ptr + 8, &v.to_le_bytes())?;
            ptr += 16;
        }
        frame.rsp = stack;
        Ok(())
    }
}
fn u64_at(h: &[u8], i: usize) -> Result<usize> {
    Ok(usize::from_le_bytes(
        h[i..i + 8].try_into().map_err(|_| ENOEXEC)?,
    ))
}

const PT_LOAD: u8 = 1;
const PT_INTERP: u8 = 3;
const PROGRAM_HEADER: usize = 56;

pub struct Program {
    node: u16,
    entry: usize,
    bias: usize,
    phoff: usize,
    count: usize,
    interp: Option<(usize, usize)>,
}

struct Auxiliary {
    phdr: usize,
    count: usize,
    base: usize,
    entry: usize,
}

impl Program {
    pub fn parse(fs: &Vfs<'_>, node: u16, seed: u32, loader: bool) -> Result<Self> {
        let mode = fs.meta(node)?.mode;
        if mode & 0o170000 != FILE || mode & 0o111 == 0 {
            return Err(EACCES);
        }
        let mut h = [0; 64];
        if fs.read(node, 0, &mut h)? != h.len()
            || &h[..7] != b"\x7fELF\x02\x01\x01"
            || !matches!(h[16], 2 | 3)
            || h[17..20] != [0, 62, 0]
            || h[20..24] != [1, 0, 0, 0]
            || h[52..56] != [64, 0, 56, 0]
        {
            return Err(ENOEXEC);
        }
        let count = u16::from_le_bytes([h[56], h[57]]) as usize;
        let phoff = u64_at(&h, 32)?;
        let len = fs.len(node)?;
        if !(1..=128).contains(&count)
            || phoff.checked_add(PROGRAM_HEADER * count).ok_or(ENOEXEC)? > len
        {
            return Err(ENOEXEC);
        }
        let mut p = Self {
            node,
            entry: u64_at(&h, 24)?,
            bias: 0,
            phoff,
            count,
            interp: None,
        };
        let mut align = PAGE;
        for i in 0..count {
            let ph = p.header(fs, i)?;
            if ph[1..4] != [0; 3] {
                continue;
            }
            match ph[0] {
                PT_INTERP => {
                    if loader || p.interp.is_some() {
                        return Err(EINVAL);
                    }
                    let at = u64_at(&ph, 8)?;
                    let size = u64_at(&ph, 32)?;
                    if !(2..=MAX_PATH).contains(&size) || at.checked_add(size).ok_or(ENOEXEC)? > len
                    {
                        return Err(ENOEXEC);
                    }
                    p.interp = Some((at, size));
                }
                PT_LOAD => {
                    let a = u64_at(&ph, 48)?;
                    let offset = u64_at(&ph, 8)?;
                    let base = u64_at(&ph, 16)?;
                    if offset % PAGE != base % PAGE
                        || a > 1 && (!a.is_power_of_two() || base % a != offset % a)
                    {
                        return Err(ENOEXEC);
                    }
                    align = align.max(a);
                }
                _ => {}
            }
        }
        if h[16] == 3 {
            // Use independent randomness for the interpreter and program.
            // The entropy exported through AT_RANDOM is a different sample.
            let origin = if loader {
                0x7f00_0000_0000
            } else {
                0x5555_0000_0000
            };
            p.bias = (origin + ((seed as usize & 0xff_ffff) * PAGE)) & !(align - 1);
            p.entry = p.entry.checked_add(p.bias).ok_or(ENOEXEC)?;
        }
        Ok(p)
    }
    fn header(&self, fs: &Vfs<'_>, index: usize) -> Result<[u8; PROGRAM_HEADER]> {
        let mut h = [0; PROGRAM_HEADER];
        if fs.read(self.node, self.phoff + index * PROGRAM_HEADER, &mut h)? != h.len() {
            return Err(ENOEXEC);
        }
        Ok(h)
    }
    pub fn interpreter<'a>(
        &self,
        fs: &Vfs<'_>,
        buf: &'a mut [u8; MAX_PATH],
    ) -> Result<Option<&'a str>> {
        let Some((offset, size)) = self.interp else {
            return Ok(None);
        };
        if fs.read(self.node, offset, &mut buf[..size])? != size
            || buf[size - 1] != 0
            || buf[..size - 1].contains(&0)
        {
            return Err(ENOEXEC);
        }
        Ok(Some(
            core::str::from_utf8(&buf[..size - 1]).map_err(|_| ENOEXEC)?,
        ))
    }
    fn map(
        &self,
        fs: &Vfs<'_>,
        mem: &mut Memory,
        space: &mut Space,
        loader: bool,
    ) -> Result<usize> {
        let mut executable = false;
        let mut phdr = None;
        let len = fs.len(self.node)?;
        let phend = self.phoff + self.count * PROGRAM_HEADER;
        for i in 0..self.count {
            let h = self.header(fs, i)?;
            if h[..4] != [PT_LOAD, 0, 0, 0] {
                continue;
            }
            let offset = u64_at(&h, 8)?;
            let base = u64_at(&h, 16)?.checked_add(self.bias).ok_or(ENOEXEC)?;
            let size = u64_at(&h, 32)?;
            let memory = u64_at(&h, 40)?;
            let end = base.checked_add(memory).ok_or(ENOEXEC)?;
            if size > memory
                || offset.checked_add(size).ok_or(ENOEXEC)? > len
                || memory > 0 && !user_range(base, end)
                || end > STACK - PAGE
            {
                return Err(ENOEXEC);
            }
            if memory == 0 {
                continue;
            }
            if offset <= self.phoff && phend <= offset + size {
                phdr = Some(base + (self.phoff - offset));
            }
            let access = match h[4] & 7 {
                4 => Access::Read,
                5 => Access::Code,
                6 => Access::Data,
                _ => return Err(ENOEXEC),
            };
            let code = matches!(access, Access::Code);
            executable |= code && (base..end).contains(&self.entry);
            let page = base / PAGE * PAGE;
            for va in (page..end).step_by(PAGE) {
                space.map(mem, va, access)?;
            }
            if loader {
                space.loader.record(base, offset, size);
            } else {
                space.image.record(base, offset, size);
                space.heap = space.heap.max(end.next_multiple_of(PAGE));
                let layout = &mut space.layout;
                if layout[0] == 0 || base < layout[0] {
                    layout[0] = base;
                }
                if code {
                    layout[1] = layout[1].max(base + size);
                }
                layout[2] = layout[2].max(base);
                layout[3] = layout[3].max(base + size);
            }
            if size == 0 {
                continue;
            }
            // PT_LOAD maps a complete initial file page even when p_vaddr
            // is unaligned. The zeroed tail supplies the segment's BSS.
            let prefix = base - page;
            let mut buf = [0; PAGE];
            for pos in (0..size + prefix).step_by(PAGE) {
                let bytes = (size + prefix - pos).min(PAGE);
                if fs.read(self.node, offset - prefix + pos, &mut buf[..bytes])? != bytes {
                    return Err(ENOEXEC);
                }
                space.initialize(page + pos, &buf[..bytes])?;
            }
        }
        if !executable {
            return Err(ENOEXEC);
        }
        phdr.ok_or(ENOEXEC)
    }
}

pub fn image(
    fs: &Vfs<'_>,
    program: &Program,
    loader: Option<(Program, Name)>,
    mem: &mut Memory,
    args: &Args,
    start: &Startup<'_>,
) -> Result<(Space, Frame)> {
    if program.interp.is_some() != loader.is_some() {
        return Err(ENOEXEC);
    }
    let mut space = Space::new(mem)?;
    let result = (|| {
        let phdr = program.map(fs, mem, &mut space, false)?;
        let mut aux = Auxiliary {
            phdr,
            count: program.count,
            base: 0,
            entry: program.entry,
        };
        let mut rip = program.entry;
        if let Some((interpreter, name)) = loader {
            interpreter
                .map(fs, mem, &mut space, true)
                .map_err(|err| if err == ENOEXEC { ELIBBAD } else { err })?;
            space.interp = interpreter.node;
            space.interp_name = name;
            aux.base = interpreter.bias;
            rip = interpreter.entry;
        }
        space.brk = space.heap;
        let mut frame = Frame {
            rip,
            cs: 0x23,
            ss: 0x1b,
            flags: 0x202,
            ..Frame::default()
        };
        args.install(&mut space, &mut frame, mem, start, aux)?;
        Ok(frame)
    })();
    match result {
        Ok(frame) => Ok((space, frame)),
        Err(err) => {
            space.destroy(mem);
            Err(err)
        }
    }
}
