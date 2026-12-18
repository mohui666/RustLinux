//! VGA 80x25 terminal and translated PS/2 set-1 keyboard.
use crate::arch::{in8, out8};
const COL: usize = 80;
const ROW: usize = 25;
const SIZE: usize = COL * ROW;
pub struct Console {
    page: usize,
    visible: bool,
    alt: bool,
    pub switch: Option<usize>,
    x: usize,
    y: usize,
    attr: u8,
    top: usize,
    bottom: usize,
    reverse: bool,
    esc: u8,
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
        let c = Self {
            page,
            visible: page == 0,
            alt: false,
            switch: None,
            x: 0,
            y: 0,
            attr: 7,
            top: 0,
            bottom: ROW,
            reverse: false,
            esc: 0,
            args: [0; 8],
            arg: 0,
            saved: (0, 0),
            shift: false,
            ctrl: false,
            caps: false,
            extra: [0; 2],
        };
        if page < 8 {
            c.fill(0, SIZE);
        }
        c
    }
    fn cell(&self, i: usize) -> *mut u16 {
        (0xb8000 + 4096 * self.page + 2 * i) as *mut u16
    }
    fn fill(&self, start: usize, end: usize) {
        for i in start..end.min(SIZE) {
            // SAFETY: indices are clamped to the PC text framebuffer.
            unsafe {
                self.cell(i)
                    .write_volatile((self.attribute() as u16) << 8 | 32);
            }
        }
    }
    fn attribute(&self) -> u8 {
        if self.reverse {
            self.attr.rotate_left(4)
        } else {
            self.attr
        }
    }
    // Move overlapping VGA cells in the direction that preserves the source.
    fn shift_cells(&self, start: usize, end: usize, distance: isize) {
        if start >= end || end > SIZE {
            return;
        }
        let count = distance.unsigned_abs().min(end - start);
        for step in 0..end - start - count {
            let src = if distance > 0 {
                end - count - 1 - step
            } else {
                start + count + step
            };
            let dst = if distance > 0 {
                src + count
            } else {
                src - count
            };
            // SAFETY: the clipped interval and count bound both VGA indices.
            unsafe {
                self.cell(dst)
                    .write_volatile(self.cell(src).read_volatile());
            }
        }
        if distance > 0 {
            self.fill(start, start + count);
        } else {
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
    pub fn output(&mut self, buf: &[u8]) {
        for &b in buf {
            if self.esc == 1 {
                self.esc = 0;
                match b {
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
                32..=255 => {
                    if self.x >= COL {
                        self.newline();
                        self.x = 0;
                    }
                    // SAFETY: scroll constrains y and the column was wrapped above.
                    unsafe {
                        self.cell(self.y * COL + self.x)
                            .write_volatile((self.attribute() as u16) << 8 | u16::from(b));
                    }
                    self.x += 1;
                }
                _ => {}
            }
        }
        if self.visible {
            self.cursor();
        }
    }
    pub fn show(&mut self) {
        self.visible = true;
        out8(0x3d4, 12);
        out8(0x3d5, (self.page * 8) as u8);
        out8(0x3d4, 13);
        out8(0x3d5, 0);
        self.cursor();
    }
    pub fn hide(&mut self) {
        self.visible = false;
    }
    fn cursor(&self) {
        let p = self.page * 2048 + self.y * COL + self.x.min(79);
        out8(0x3d4, 14);
        out8(0x3d5, (p >> 8) as u8);
        out8(0x3d4, 15);
        out8(0x3d5, p as u8);
    }
    pub fn key(&mut self) -> Option<u8> {
        if self.extra[0] != 0 {
            let [a, b] = self.extra;
            self.extra = [b, 0];
            return Some(a);
        }
        while in8(0x64) & 1 != 0 {
            let code = in8(0x60);
            match code {
                56 => self.alt = true,
                184 => self.alt = false,
                59..=66 if shared::abi::V012 && self.alt => {
                    self.switch = Some((code - 59) as usize);
                    return None;
                }
                42 | 54 => self.shift = true,
                170 | 182 => self.shift = false,
                29 => self.ctrl = true,
                157 => self.ctrl = false,
                58 => self.caps = !self.caps,
                72 | 75 | 77 | 80 => {
                    self.extra = [
                        b'[',
                        match code {
                            72 => b'A',
                            80 => b'B',
                            75 => b'D',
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
