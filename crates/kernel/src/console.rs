//! ANSI terminal and VirtIO keyboard input.
pub const COL: usize = 80;
pub const ROW: usize = 25;
pub const SIZE: usize = COL * ROW;
pub struct Console {
    page: usize,
    cells: [u32; SIZE],
    utf8: [u8; 4],
    pending: usize,
    visible: bool,
    alt: bool,
    pub cad: bool,
    pub redraw: bool,
    pub switch: Option<usize>,
    x: usize,
    y: usize,
    attr: u8,
    top: usize,
    bottom: usize,
    reverse: bool,
    esc: u8,
    title: [u8; 48],
    osc: [u8; 50],
    osc_len: usize,
    args: [usize; 8],
    arg: usize,
    saved: (usize, usize),
    shift: bool,
    ctrl: bool,
    caps: bool,
    extra: [u8; 2],
}
impl Console {
    pub fn new(page: usize) -> Self {
        Self {
            cells: [0x720; SIZE],
            utf8: [0; 4],
            pending: 0,
            page,
            visible: page == 0,
            alt: false,
            cad: false,
            redraw: false,
            switch: None,
            x: 0,
            y: 0,
            attr: 7,
            top: 0,
            bottom: ROW,
            reverse: false,
            esc: 0,
            title: [0; 48],
            osc: [0; 50],
            osc_len: 0,
            args: [0; 8],
            arg: 0,
            saved: (0, 0),
            shift: false,
            ctrl: false,
            caps: false,
            extra: [0; 2],
        }
    }
    fn fill(&mut self, start: usize, end: usize) {
        let blank = (self.attribute() as u32) << 8 | 32;
        self.cells[start..end.min(SIZE)].fill(blank);
    }
    fn attribute(&self) -> u8 {
        if self.reverse {
            self.attr.rotate_left(4)
        } else {
            self.attr
        }
    }
    fn shift_cells(&mut self, start: usize, end: usize, distance: isize) {
        if start >= end || end > SIZE {
            return;
        }
        let count = distance.unsigned_abs().min(end - start);
        if distance > 0 {
            self.cells.copy_within(start..end - count, start + count);
            self.fill(start, start + count);
        } else {
            self.cells.copy_within(start + count..end, start);
            self.fill(end - count, end);
        }
    }
    fn newline(&mut self) {
        if self.y + 1 == self.bottom {
            self.shift_cells(self.top * COL, self.bottom * COL, -(COL as isize));
        } else {
            self.y = (self.y + 1).min(ROW - 1);
        }
    }
    fn csi(&mut self, b: u8) {
        let a = self.args[0];
        let n = a.max(1);
        self.x = self.x.min(COL - 1);
        let pos = self.y * COL + self.x;
        match b {
            b'H' | b'f' => {
                self.y = n - 1;
                self.x = self.args[1].saturating_sub(1);
            }
            b'A' => self.y = self.y.saturating_sub(n),
            b'B' | b'e' => self.y += n,
            b'C' | b'a' => self.x += n,
            b'D' => self.x = self.x.saturating_sub(n),
            b'G' | b'\x60' => self.x = n - 1,
            b'd' => self.y = n - 1,
            b'J' => match a {
                1 => self.fill(0, pos + 1),
                2 => self.fill(0, SIZE),
                _ => self.fill(pos, SIZE),
            },
            b'K' => match a {
                1 => self.fill(self.y * COL, pos + 1),
                2 => self.fill(self.y * COL, (self.y + 1) * COL),
                _ => self.fill(pos, (self.y + 1) * COL),
            },
            b'E' | b'F' => {
                self.x = 0;
                self.y = if b == b'E' {
                    self.y + n
                } else {
                    self.y.saturating_sub(n)
                };
            }
            b'r' => {
                let bottom = match self.args[1] {
                    0 => ROW,
                    v => v.min(ROW),
                };
                if n <= bottom {
                    self.top = n - 1;
                    self.bottom = bottom;
                    self.x = 0;
                    self.y = 0;
                }
            }
            b'L' | b'M' if self.y >= self.top && self.y < self.bottom => {
                let lines = if b == b'L' { n as isize } else { -(n as isize) };
                self.shift_cells(self.y * COL, self.bottom * COL, lines * COL as isize);
            }
            b'@' | b'P' => self.shift_cells(
                pos,
                (self.y + 1) * COL,
                if b == b'@' { n as isize } else { -(n as isize) },
            ),
            b'X' => self.fill(pos, (pos + n).min((self.y + 1) * COL)),
            b's' => self.saved = (self.x, self.y),
            b'u' => (self.x, self.y) = self.saved,
            b'm' => {
                for &v in &self.args[..=self.arg] {
                    let color = [0, 4, 2, 6, 1, 5, 3, 7][v % 10 % 8];
                    self.attr = match v {
                        0 => {
                            self.reverse = false;
                            7
                        }
                        1 => self.attr | 8,
                        4 => self.attr | 1,
                        7 | 27 => {
                            self.reverse = v == 7;
                            self.attr
                        }
                        22 => self.attr & !8,
                        39 => (self.attr & 0xf8) | 7,
                        49 => self.attr & 15,
                        30..=37 => (self.attr & 0xf8) | color,
                        90..=97 => (self.attr & 0xf0) | 8 | color,
                        100..=107 => (self.attr & 15) | ((color | 8) << 4),
                        40..=47 => (self.attr & 15) | (color << 4),
                        _ => self.attr,
                    };
                }
            }
            _ => {}
        }
        self.x = self.x.min(COL - 1);
        self.y = self.y.min(ROW - 1);
    }
    fn input(&mut self, b: u8) {
        if b < 128 || b & 0xc0 != 0x80 {
            self.pending = 0;
        }
        self.utf8[self.pending] = b;
        self.pending += 1;
        let c = match core::str::from_utf8(&self.utf8[..self.pending]) {
            Ok(s) => s.chars().next().unwrap_or('?'),
            Err(e) if e.error_len().is_none() && self.pending < 4 => return,
            Err(_) => '?',
        };
        self.pending = 0;
        let width = shared::shell::columns(c);
        if self.x + width > COL {
            self.newline();
            self.x = 0;
        }
        let style = u32::from(self.attribute()) << 8;
        let at = self.y * COL + self.x;
        if width == 2 {
            let cell = (c as u32) << 16 | style;
            self.cells[at] = cell;
            self.cells[at + 1] = cell | 1;
        } else {
            self.cells[at] = style
                | if c.is_ascii() {
                    c as u32
                } else {
                    u32::from(b'?')
                };
        }
        self.x += width;
    }
    pub fn output(&mut self, buf: &[u8]) {
        for &b in buf {
            if self.esc == 3 {
                if b == 7 || b == 27 {
                    if self.osc_len >= 2 && (&self.osc[..2] == b"0;" || &self.osc[..2] == b"2;") {
                        self.title.fill(0);
                        self.title[..self.osc_len - 2].copy_from_slice(&self.osc[2..self.osc_len]);
                    }
                    self.esc = u8::from(b == 27);
                } else if self.osc_len < self.osc.len() && b >= 32 {
                    self.osc[self.osc_len] = b;
                    self.osc_len += 1;
                }
                continue;
            }
            if self.esc == 1 {
                self.esc = 0;
                match b {
                    b']' => {
                        self.esc = 3;
                        self.osc_len = 0;
                    }
                    b'[' => {
                        self.esc = 2;
                        self.args.fill(0);
                        self.arg = 0;
                    }
                    b'D' => self.newline(),
                    b'E' => {
                        self.x = 0;
                        self.newline();
                    }
                    b'M' if self.y == self.top => {
                        self.shift_cells(self.top * COL, self.bottom * COL, COL as isize)
                    }
                    b'M' => self.y = self.y.saturating_sub(1),
                    b'7' => self.saved = (self.x, self.y),
                    b'8' => (self.x, self.y) = self.saved,
                    _ => {}
                }
                continue;
            }
            if self.esc == 2 {
                match b {
                    b'0'..=b'9' => {
                        let a = &mut self.args[self.arg];
                        *a = (*a * 10 + (b - b'0') as usize).min(9999);
                    }
                    b';' => self.arg = (self.arg + 1).min(7),
                    b'?' => {}
                    _ => {
                        self.csi(b);
                        self.esc = 0;
                    }
                }
                continue;
            }
            match b {
                27 => self.esc = 1,
                8 => self.x = self.x.saturating_sub(1),
                13 => self.x = 0,
                10 => {
                    self.x = 0;
                    self.newline();
                }
                9 => self.x = ((self.x + 8) & !7).min(COL),
                32..=255 => self.input(b),
                _ => {}
            }
        }
        if self.visible {
            self.cursor();
        }
    }
    pub fn show(&mut self) {
        self.visible = true;
        self.cursor();
    }
    pub fn hide(&mut self) {
        self.visible = false;
    }
    fn cursor(&self) {
        crate::display::present(
            self.page,
            &self.cells,
            self.y * COL + self.x.min(COL - 1),
            &self.title,
        );
    }
    pub fn key(&mut self, keyboard: &mut crate::input::Input) -> Option<u8> {
        if self.extra[0] != 0 {
            let [a, b] = self.extra;
            self.extra = [b, 0];
            return Some(a);
        }
        while let Some((code, down)) = keyboard.event() {
            if down && let Some(consume) = crate::display::uncover() {
                self.redraw = true;
                if consume {
                    return None;
                }
            }
            match code {
                56 | 100 => self.alt = down,
                42 | 54 => self.shift = down,
                29 | 97 => self.ctrl = down,
                _ if !down => continue,
                111 if self.alt && self.ctrl => {
                    self.cad = true;
                    return None;
                }
                59..=66 if self.alt => {
                    self.switch = Some((code - 59) as usize);
                    return None;
                }
                58 => self.caps = !self.caps,
                103 | 105 | 106 | 108 => {
                    self.extra = [
                        b'[',
                        match code {
                            103 => b'A',
                            108 => b'B',
                            105 => b'D',
                            _ => b'C',
                        },
                    ];
                    return Some(27);
                }
                57 => return Some(32),
                1..=53 => {
                    let lower =
                        b"\0\x1b1234567890-=\x7f\tqwertyuiop[]\r\0asdfghjkl;'\x60\0\\zxcvbnm,./";
                    let upper =
                        b"\0\x1b!@#$%^&*()_+\x7f\tQWERTYUIOP{}\r\0ASDFGHJKL:\"~\0|ZXCVBNM<>?";
                    let index = code as usize;
                    let b = *lower.get(index)?;
                    let ch = if self.shift ^ (self.caps && b.is_ascii_alphabetic()) {
                        *upper.get(index)?
                    } else {
                        b
                    };
                    return Some(if self.ctrl { ch & 31 } else { ch });
                }
                _ => {}
            }
        }
        None
    }
}
