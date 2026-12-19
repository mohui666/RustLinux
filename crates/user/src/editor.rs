//! UTF-8-aware interactive line editing. Keep a bounded session history
//! and ask the running kernel for completion candidates.
use shared::shell::LINE;
use user::*;

const CAP: usize = 32;
#[derive(Clone, Copy)]
struct Line {
    raw: [u8; LINE],
    len: usize,
}
impl Line {
    const EMPTY: Self = Self {
        raw: [0; LINE],
        len: 0,
    };
    fn bytes(&self) -> &[u8] {
        &self.raw[..self.len]
    }
    fn insert(&mut self, at: usize, data: &[u8]) -> bool {
        if data.len() > LINE - self.len {
            return false;
        }
        self.raw.copy_within(at..self.len, at + data.len());
        self.raw[at..at + data.len()].copy_from_slice(data);
        self.len += data.len();
        true
    }
    fn remove(&mut self, start: usize, end: usize) {
        self.raw.copy_within(end..self.len, start);
        self.len -= end - start;
    }
    fn prev(&self, pos: usize) -> usize {
        let mut i = pos.saturating_sub(1);
        while i > 0 && self.raw[i] & 0xc0 == 0x80 {
            i -= 1;
        }
        i
    }
    fn next(&self, pos: usize) -> usize {
        let mut i = (pos + 1).min(self.len);
        while i < self.len && self.raw[i] & 0xc0 == 0x80 {
            i += 1;
        }
        i
    }
}
pub struct History {
    lines: [Line; CAP],
    size: usize,
}
impl History {
    pub fn new() -> Self {
        Self {
            lines: [Line::EMPTY; CAP],
            size: 0,
        }
    }
    fn push(&mut self, line: Line) {
        if line.bytes().trim_ascii().is_empty()
            || (self.size != 0 && self.lines[self.size - 1].bytes() == line.bytes())
        {
            return;
        }
        if self.size == CAP {
            self.lines.rotate_left(1);
            self.size -= 1;
        }
        self.lines[self.size] = line;
        self.size += 1;
    }
    pub fn show(&self) -> Result<()> {
        for (i, line) in self.lines[..self.size].iter().enumerate() {
            print!("\x1b[90m{:>3}\x1b[0m  ", i + 1);
            write(1, line.bytes())?;
            print!("\n");
        }
        Ok(())
    }
}
fn key() -> Result<u8> {
    let mut byte = [0];
    if read(0, &mut byte)? == 0 {
        return Ok(4);
    }
    Ok(byte[0])
}
fn escape() -> Result<u8> {
    if !matches!(key()?, b'[' | b'O') {
        return Ok(0);
    }
    Ok(match key()? {
        b'A' => 16,
        b'B' => 14,
        b'C' => 6,
        b'D' => 2,
        b'H' => 1,
        b'F' => 5,
        b'3' if key()? == b'~' => 4,
        _ => 0,
    })
}
fn complete(line: &mut Line, pos: usize) -> Result<usize> {
    let prefix = core::str::from_utf8(&line.bytes()[..pos]).map_err(|_| EINVAL)?;
    let word = prefix
        .rsplit([' ', '\t', '|', '<', '>'])
        .next()
        .unwrap_or("");
    let before = prefix[..prefix.len() - word.len()].trim_end();
    let executable = (before.is_empty() || before.ends_with('|')) && !word.contains('/');
    let (base, stem) = match word.rsplit_once('/') {
        Some(("", s)) => ("/", s),
        Some(pair) => pair,
        None => (".", word),
    };
    let mut candidate = [0; shared::fs::NAME];
    let mut common = 0;
    let mut matches = 0;
    let mut consider = |name: &str| {
        if !name.starts_with(stem)
            || matches!(name, "." | "..")
            || (stem.is_empty() && name.starts_with('.'))
        {
            return;
        }
        if matches == 1 && candidate[..common] == *name.as_bytes() {
            return;
        }
        if matches == 0 {
            common = name.len();
            candidate[..common].copy_from_slice(name.as_bytes());
        } else {
            common = candidate[..common]
                .iter()
                .zip(name.as_bytes())
                .take_while(|(a, b)| a == b)
                .count();
            common = name.floor_char_boundary(common);
        }
        matches += 1;
    };
    if executable {
        for name in [
            "cd", "help", "wait", "exit", "shutdown", "umask", "fg", "bg", "clear", "history",
        ] {
            consider(name);
        }
    }
    let mut scan = |dir: &str| -> Result<()> {
        let fd = open(dir, RDONLY | DIRECTORY)?;
        let mut entries = Directory::default();
        let result = loop {
            match entries.next_name(fd) {
                Ok(Some(name)) if executable => {
                    if !name.starts_with(stem) {
                        continue;
                    }
                    let path = cstring(name)?;
                    let mut st = Stat::default();
                    if syscall5(
                        NEWFSTATAT,
                        fd,
                        path.as_ptr() as usize,
                        (&raw mut st) as usize,
                        0,
                        0,
                    ) == 0
                        && (st.mode & 0xf000) == u32::from(shared::fs::FILE)
                        && syscall(FACCESSAT, fd, path.as_ptr() as usize, 1) == 0
                    {
                        consider(name);
                    }
                }
                Ok(Some(name)) => consider(name),
                Ok(None) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        close(fd)?;
        result
    };
    if executable {
        for dir in crate::search_path() {
            // A missing or unreadable PATH entry doesn't hide later entries.
            let _ = scan(dir);
        }
    } else {
        scan(base)?;
    }
    if matches == 0 || common < stem.len() {
        return Ok(pos);
    }
    let mut extra = [0; LINE];
    let mut size = 0;
    for &b in &candidate[stem.len()..common] {
        if b" \t\\'\"|<>&".contains(&b) {
            extra[size] = b'\\';
            size += 1;
        }
        extra[size] = b;
        size += 1;
    }
    if matches == 1 && pos == line.len && executable {
        extra[size] = b' ';
        size += 1;
    } else if matches == 1 && pos == line.len {
        let n = base.len() + 1 + common;
        if n < MAX_PATH {
            let mut path = [0; MAX_PATH];
            path[..base.len()].copy_from_slice(base.as_bytes());
            path[base.len()] = b'/';
            path[base.len() + 1..n].copy_from_slice(&candidate[..common]);
            let mut st = Stat::default();
            let is_dir = syscall(STAT, path.as_ptr() as usize, (&raw mut st) as usize, 0) == 0
                && (st.mode & 0xf000) == u32::from(shared::fs::DIR);
            extra[size] = if is_dir { b'/' } else { b' ' };
            size += 1;
        }
    }
    Ok(if line.insert(pos, &extra[..size]) {
        pos + size
    } else {
        pos
    })
}
fn paint(line: &Line, pos: usize, width: usize) -> Result<()> {
    // The prompt saves its end. A long command scrolls horizontally.
    let mut first = pos.saturating_sub(width - 1);
    while first < line.len && line.raw[first] & 0xc0 == 0x80 {
        first += 1;
    }
    let mut end = (first + width).min(line.len);
    while end < line.len && end > first && line.raw[end] & 0xc0 == 0x80 {
        end -= 1;
    }
    let split = line
        .bytes()
        .iter()
        .position(u8::is_ascii_whitespace)
        .unwrap_or(line.len)
        .clamp(first, end);
    print!("\x1b[u\x1b[K\x1b[96m");
    write(1, &line.raw[first..split])?;
    print!("\x1b[0m");
    write(1, &line.raw[split..end])?;
    if pos < end {
        let cols = core::str::from_utf8(&line.raw[pos..end])
            .map_or(end - pos, |s| s.chars().map(shared::shell::columns).sum());
        print!("\x1b[{cols}D");
    }
    Ok(())
}
pub fn read_line(
    out: &mut [u8; LINE],
    history: &mut History,
    dir: &str,
    ok: bool,
) -> Result<usize> {
    let width = super::prompt(dir, ok);
    let mut line = Line::EMPTY;
    let mut draft = Line::EMPTY;
    let mut pos = 0;
    let mut index = history.size;
    loop {
        let byte = match key()? {
            27 => escape()?,
            b => b,
        };
        match byte {
            13 | 10 => {
                if pos != line.len {
                    paint(&line, line.len, width)?;
                }
                print!("\x1b[0m\n");
                history.push(line);
                out[..line.len].copy_from_slice(line.bytes());
                return Ok(line.len);
            }
            3 => {
                print!("\x1b[0m^C\n");
                return Ok(0);
            }
            4 if line.len == 0 => {
                print!("exit\n");
                out[..4].copy_from_slice(b"exit");
                return Ok(4);
            }
            4 => line.remove(pos, line.next(pos)),
            8 | 127 => {
                let old = pos;
                pos = line.prev(pos);
                line.remove(pos, old);
            }
            1 => pos = 0,
            5 => pos = line.len,
            2 => pos = line.prev(pos),
            6 => pos = line.next(pos),
            11 => line.len = pos,
            12 => {
                print!("\x1b[2J\x1b[H");
                super::prompt(dir, ok);
            }
            21 => {
                line.remove(0, pos);
                pos = 0;
            }
            23 => {
                let end = pos;
                while pos > 0 && line.raw[pos - 1].is_ascii_whitespace() {
                    pos -= 1;
                }
                while pos > 0 && !line.raw[pos - 1].is_ascii_whitespace() {
                    pos -= 1;
                }
                line.remove(pos, end);
            }
            9 => {
                if let Ok(new) = complete(&mut line, pos) {
                    pos = new;
                }
            }
            14 | 16 => {
                if index == history.size {
                    draft = line;
                }
                index = if byte == 16 {
                    index.saturating_sub(1)
                } else {
                    (index + 1).min(history.size)
                };
                line = if index < history.size {
                    history.lines[index]
                } else {
                    draft
                };
                pos = line.len;
            }
            32..=126 | 128..=255 if line.len < LINE => {
                let append = pos == line.len && line.len + 1 < width;
                let cmd = !line.bytes().iter().any(u8::is_ascii_whitespace);
                line.insert(pos, &[byte]);
                pos += 1;
                if append {
                    if pos == 1 {
                        print!("\x1b[96m");
                    }
                    if byte.is_ascii_whitespace() && cmd {
                        print!("\x1b[0m");
                    }
                    write(1, &[byte])?;
                    continue;
                }
            }
            _ => continue,
        }
        paint(&line, pos, width)?;
    }
}
