//! UEFI GOP linear framebuffer. Compare cells to limit MMIO writes.
pub mod app;
use crate::{
    arch,
    console::{COL, ROW, SIZE},
    handoff::{Boot, HANDOFF, Screen},
};
use noto_sans_mono_bitmap::{
    FontWeight::Regular,
    RasterHeight::{self, Size20, Size24},
    get_raster,
};
// VGA-independent ANSI order used by the terminal's 4-bit color index.
const PALETTE: [u32; 16] = [
    0x191a26, 0x82aaff, 0xa6da95, 0x77d5f5, 0xff809f, 0xc9a3ff, 0xf3c799, 0xc7d2f8, 0x707da3,
    0x91b5ff, 0xb2ebac, 0x84e6e6, 0xff91ab, 0xd2b4ff, 0xffd69d, 0xf2f5ff,
];
const PANEL: u32 = 0x242534;
const TITLE: u32 = 0xc6cadf;
const CURSOR: u32 = 0xc0caf5;
struct Display {
    app: app::Client,
    base: usize,
    screen: Screen,
    ox: usize,
    oy: usize,
    w: usize,
    h: usize,
    font: RasterHeight,
    page: usize,
    cursor: usize,
    title: [u8; 48],
    pointer: Pointer,
    zoom: bool,
    hidden: bool,
    confirming: bool,
    shadow: [u32; SIZE],
}
static mut VIDEO: Option<Display> = None;

pub fn init() {
    // SAFETY: the UEFI loader populated this page before kernel entry.
    let screen = unsafe { (*(HANDOFF as *const Boot)).screen };
    let (width, height, stride) = (
        screen.width as usize,
        screen.height as usize,
        screen.stride as usize,
    );
    if screen.base == 0
        || screen.base & 3 != 0
        || screen.format > 1
        || width < 800
        || height < 600
        || width > stride
        || stride > 8192
        || height > 4320
    {
        return;
    }
    let bytes = stride * height * 4;
    let mask = (1 << 21) - 1;
    let count = ((screen.base & mask) + bytes).div_ceil(1 << 21);
    if count > 64 || bytes > screen.len || screen.base.checked_add(bytes).is_none() {
        return;
    }
    let base = arch::device_window(384, screen.base);
    for i in 1..count {
        arch::device_window(384 + i, (screen.base & !mask) + (i << 21));
    }
    let (w, h, font) = if width >= 1040 && height >= 750 {
        (12, 25, Size24)
    } else if width >= 900 {
        (10, 20, Size20)
    } else {
        (9, 20, Size20)
    };
    let video = Display {
        app: app::Client::default(),
        title: [0; 48],
        pointer: Pointer::default(),
        zoom: false,
        hidden: false,
        confirming: false,
        base,
        screen,
        ox: (width - COL * w) / 2,
        oy: (height - ROW * h) / 2 + 20,
        w,
        h,
        font,
        page: usize::MAX,
        cursor: SIZE,
        shadow: [0; SIZE],
    };
    // SAFETY: installed once at boot, before console creation.
    unsafe {
        core::ptr::addr_of_mut!(VIDEO).write(Some(video));
    }
}
pub fn present(page: usize, cells: &[u32; SIZE], cursor: usize, title: &[u8; 48]) {
    // SAFETY: VT output is serialized on the boot CPU, with interrupts off.
    let Some(v) = (unsafe { &mut *core::ptr::addr_of_mut!(VIDEO) }) else {
        return;
    };
    if v.hidden || v.confirming || v.app.pid != 0 {
        return;
    }
    v.erase_pointer();
    if v.page != page {
        if v.page == usize::MAX {
            v.desktop();
        }
        v.header(page, title);
        v.title = *title;
        v.page = page;
        v.shadow.fill(0);
    } else if v.title != *title {
        v.title = *title;
        v.header(page, title);
    }
    for (i, &cell) in cells.iter().enumerate() {
        if cell == v.shadow[i] && i != cursor && i != v.cursor {
            continue;
        }
        let x = v.ox + i % COL * v.w;
        let y = v.oy + i / COL * v.h;
        let (fg, bg) = if i == cursor {
            (PALETTE[0], CURSOR)
        } else {
            (
                PALETTE[((cell >> 8) & 15) as usize],
                if (cell >> 12) & 15 == 0 {
                    v.surface(x, y)
                } else {
                    PALETTE[((cell >> 12) & 15) as usize]
                },
            )
        };
        v.rect(x, y, v.w, v.h, bg);
        let byte = cell as u8;
        if cell >> 16 != 0 {
            v.ideograph(x, y, (cell >> 16) as u16, byte, fg);
        } else if byte == b'>' && matches!((cell >> 8) & 15, 10 | 12) {
            for j in 0..11usize {
                v.rect(x + 7 - j.abs_diff(5), y + (v.h - 11) / 2 + j, 3, 1, fg);
            }
        } else if byte != b' ' {
            v.glyph(x, y, byte, fg, bg, v.font);
        }
        v.shadow[i] = cell;
    }
    v.cursor = cursor;
    v.draw_pointer();
}
fn blend(a: u32, b: u32, alpha: u8) -> u32 {
    let n = u32::from(alpha);
    let mix = |mask| ((a & mask) * n + (b & mask) * (256 - n)) >> 8 & mask;
    mix(0xff00ff) | mix(0xff00)
}
impl Display {
    fn pixel(&self, x: usize, y: usize, rgb: u32) {
        if x >= self.screen.width as usize || y >= self.screen.height as usize {
            return;
        }
        let color = if self.screen.format == 0 {
            rgb.swap_bytes() >> 8
        } else {
            rgb
        };
        let p = self.base + (y * self.screen.stride as usize + x) * 4;
        // SAFETY: geometry, mapping size and pixel bounds were checked above.
        unsafe {
            (p as *mut u32).write_volatile(color);
        }
    }
    fn rect(&self, x: usize, y: usize, w: usize, h: usize, color: u32) {
        for row in y..y + h {
            for col in x..x + w {
                self.pixel(col, row, color);
            }
        }
    }
    fn glyph(&self, x: usize, y: usize, byte: u8, fg: u32, bg: u32, font: RasterHeight) {
        let c = if byte.is_ascii_graphic() {
            byte as char
        } else {
            '?'
        };
        if let Some(g) = get_raster(c, Regular, font) {
            for (r, line) in g.rows().enumerate() {
                for (i, &a) in line.iter().enumerate() {
                    if a != 0 {
                        self.pixel(x + i, y + r, blend(fg, bg, a));
                    }
                }
            }
        }
    }
    fn ideograph(&self, x: usize, y: usize, code: u16, half: u8, fg: u32) {
        let w = if half >= 2 { 9 } else { self.w };
        let h = if half >= 2 { 20 } else { self.h };
        let Some(n) = (match code {
            0x3000..=0x9fff => Some(code - 0x3000),
            0xff00..=0xffff => Some(0x7000 + (code - 0xff00)),
            _ => None,
        }) else {
            return;
        };
        let base = crate::handoff::CJK + usize::from(n) * 32 + usize::from(half % 2 == 1);
        for row in 0..16 {
            // SAFETY: the loader installed 0x7100 glyphs, each with 16 two-byte rows.
            let bits = unsafe { ((base + row * 2) as *const u8).read() };
            for i in 0..8 {
                if bits & (0x80 >> i) != 0 {
                    self.pixel(
                        x + if half % 2 == 1 { i } else { w - 8 + i },
                        y + (h - 16) / 2 + row,
                        fg,
                    );
                }
            }
        }
    }
    fn label(&self, x: usize, y: usize, label: &str, fg: u32, bg: u32) {
        let mut left = x;
        for c in label.chars() {
            if shared::shell::columns(c) == 2 {
                self.ideograph(left, y, c as u16, 2, fg);
                self.ideograph(left + 9, y, c as u16, 3, fg);
                left += 18;
            } else {
                if c != ' ' {
                    self.glyph(left, y, c as u8, fg, bg, Size20);
                }
                left += 9;
            }
        }
    }
    // Soft folds in the desktop background. Coordinates are normalized
    // using integer arithmetic so drawing cannot disturb task FPU state.
    fn wallpaper(&self, x: usize, y: usize) -> u32 {
        let u = (x * 1024 / self.screen.width as usize) as i32;
        let v = (y * 768 / self.screen.height as usize) as i32;
        let tint = |a, b, t: i32| blend(b, a, t.clamp(0, 255) as u8);
        let mut c = tint(0x5365b7, 0x191839, v / 3);
        c = tint(c, 0xb987e4, 205 - v / 2 + (u - 600) / 5);
        let arc = v - 625 + u * 3 / 4 - (u - 460) * (u - 460) / 1700;
        if arc > 0 {
            c = tint(
                tint(c, 0x8dcced, 210 - u / 6),
                tint(0xb6d4ff, 0x4657ad, arc * 2),
                arc * 11,
            );
            c = tint(c, 0x242161, arc / 2);
        } else {
            c = tint(c, 0x8dcced, 210 + arc * 2 - u / 6);
        }
        let d = v - 90 - u / 2 + (u - 460) * (u - 460) / 1850;
        if d >= 0 {
            let ribbon = tint(0xa693f3, 0x554796, d / 2 + 80);
            c = tint(c, ribbon, (170 - d / 2).min(d * 8));
        }
        let ridge = v - 380 - (u - 120) / 3 + (u - 280) * (u - 280) / 1600;
        if ridge >= 0 {
            c = tint(c, tint(0x8174cd, 0x364883, ridge * 2), ridge * 15);
            c = tint(c, 0x122a55, ridge / 2);
            c = tint(c, 0x587dc5, 140 - u / 3 + ridge / 6);
        }
        let bottom = v - 735 + (u - 720) * (u - 720) / 1350;
        if bottom >= 0 {
            c = tint(c, tint(0x475ba6, 0x1c265e, bottom), bottom * 9);
            c = tint(c, 0x2d578f, 200 - u / 2 + bottom);
        }
        c
    }
    fn surface(&self, x: usize, y: usize) -> u32 {
        let u = x.saturating_sub(self.ox) * 255 / (COL * self.w);
        let v = y.saturating_sub(self.oy) * 255 / (ROW * self.h);
        blend(
            blend(0x201d30, 0x171927, v.min(255) as u8),
            0x1b1e2e,
            u.min(255) as u8,
        )
    }
    fn bounds(&self) -> (usize, usize, usize, usize) {
        if self.zoom {
            return (
                0,
                0,
                self.screen.width as usize,
                self.screen.height as usize,
            );
        }
        let pad = 32.min(self.ox - 8);
        let x = self.ox - pad;
        let y = self.oy - 60;
        (
            x,
            y,
            self.screen.width as usize - x,
            self.screen.height as usize - y,
        )
    }
    fn desktop(&self) {
        let (l, t, r, b) = self.bounds();
        for y in 0..self.screen.height as usize {
            for x in 0..self.screen.width as usize {
                let dx = x.abs_diff(x.clamp(l + 16, r - 17));
                let dy = y.abs_diff(y.clamp(t + 16, b - 17));
                let q = dx * dx + dy * dy;
                let color = if self.hidden {
                    self.wallpaper(x, y)
                } else if q < 225 || self.zoom {
                    if y < t + 40 {
                        PANEL
                    } else {
                        self.surface(x, y)
                    }
                } else if q < 256 {
                    if y < t + 16 { 0x68687d } else { 0x4c5066 }
                } else {
                    let background = self.wallpaper(x, y);
                    let dist = (dx * dx + dy * dy).saturating_sub(256);
                    let depth = 60 + 57 * y.saturating_sub(t).min(128) / 128;
                    let shadow = (depth * 1024 / (dist + 1024)) as u8;
                    blend(0x080921, background, shadow)
                };
                self.pixel(x, y, color);
            }
        }
        if !self.hidden {
            self.rect(l + 1, t + 40, r - l - 2, 1, 0x303140);
        }
    }
    fn dot(&self, x: usize, y: usize, color: u32) {
        for j in 0..15usize {
            for i in 0..15usize {
                let q = i.abs_diff(7).pow(2) + j.abs_diff(7).pow(2);
                if q < 49 {
                    self.pixel(
                        x + i - 7,
                        y + j - 7,
                        blend(color, PANEL, ((49 - q) * 19).min(255) as u8),
                    );
                }
            }
        }
    }
    fn header(&self, page: usize, title: &[u8; 48]) {
        let (l, t, r, _) = self.bounds();
        self.rect(l + 17, t + 3, r - l - 34, 35, PANEL);
        for (i, color) in [0xff6059, 0xffbd44, 0x29ca41].into_iter().enumerate() {
            self.dot(l + 22 + i * 21, t + 20, color);
        }
        let len = title.iter().position(|&x| x == 0).unwrap_or(title.len());
        let label = core::str::from_utf8(&title[..len])
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or("RustLinux");
        let x =
            (l + r) / 2 - (label.chars().map(shared::shell::columns).sum::<usize>() * 9 + 28) / 2;
        self.rect(x, t + 13, 8, 3, 0x97d4f8);
        self.rect(x, t + 15, 18, 12, 0x6bb4eb);
        self.rect(x + 1, t + 15, 16, 2, 0xa5daf5);
        self.label(x + 27, t + 10, label, TITLE, PANEL);
        if page != 0 {
            self.label(r - 82, t + 10, "tty", 0x9299b4, PANEL);
            self.glyph(r - 49, t + 10, b'1' + page as u8, TITLE, PANEL, Size20);
        }
    }
}
#[derive(Default)]
struct Pointer {
    target: [usize; 2],
    x: usize,
    y: usize,
    shown: bool,
    backup: [[u32; 14]; 20],
}
pub enum Action {
    PowerOff,
    Redraw,
}
/// Wake on local keyboard input. A key dismissing a power dialog stays out of the shell.
pub fn uncover() -> Option<bool> {
    // SAFETY: keyboard and pointer events are dispatched serially by the TTY poll.
    let v = unsafe { (&mut *core::ptr::addr_of_mut!(VIDEO)).as_mut() }?;
    if !v.hidden && !v.confirming {
        return None;
    }
    v.page = usize::MAX;
    v.hidden = false;
    Some(core::mem::take(&mut v.confirming))
}
pub fn pointer(kind: u16, code: u16, value: u32) -> Option<Action> {
    // SAFETY: all pointer events are dispatched synchronously in the TTY poll.
    let v = unsafe { (&mut *core::ptr::addr_of_mut!(VIDEO)).as_mut() }?;
    match (kind, code, value) {
        (3, 0 | 1, _) => {
            let dim = [v.screen.width, v.screen.height][code as usize] as usize;
            v.pointer.target[code as usize] = value.min(32767) as usize * (dim - 1) / 32767;
        }
        (0, 0, _) => {
            v.erase_pointer();
            v.pointer.shown = true;
            [v.pointer.x, v.pointer.y] = v.pointer.target;
            v.draw_pointer();
            if v.app.pid != 0 {
                v.app.push(shared::gui::Event::Motion {
                    x: v.pointer.x as u16,
                    y: v.pointer.y as u16,
                });
            }
        }
        (1, 0x110..=0x117, _) if v.app.pid != 0 => {
            let [x, y] = v.pointer.target.map(|n| n as u16);
            v.app.push(shared::gui::Event::Button {
                x,
                y,
                button: code,
                down: value != 0,
            });
        }
        (2, 8, _) if v.app.pid != 0 => v.app.push(shared::gui::Event::Wheel(value as i16)),
        (1, 0x110, 1) => {
            let [x, y] = v.pointer.target;
            v.erase_pointer();
            let action = v.click(x, y);
            v.draw_pointer();
            return action;
        }
        _ => {}
    }
    None
}
impl Display {
    fn erase_pointer(&self) {
        if !self.pointer.shown {
            return;
        }
        for (dy, line) in self.pointer.backup.iter().enumerate() {
            for (dx, &value) in line.iter().enumerate() {
                self.pixel(self.pointer.x + dx, self.pointer.y + dy, value);
            }
        }
    }
    fn draw_pointer(&mut self) {
        if !self.pointer.shown {
            return;
        }
        for j in 0..20usize {
            for i in 0..14usize {
                let (x, y) = (self.pointer.x + i, self.pointer.y + j);
                if x >= self.screen.width as usize || y >= self.screen.height as usize {
                    continue;
                }
                let addr = self.base + 4 * (y * self.screen.stride as usize + x);
                // SAFETY: this is a valid visible pixel of the checked mapping.
                let raw = unsafe { (addr as *const u32).read_volatile() };
                self.pointer.backup[j][i] = if self.screen.format == 0 {
                    raw.swap_bytes() >> 8
                } else {
                    raw
                };
                let shaft = j.div_ceil(2);
                let outer = (j < 15 && i <= j && (j < 12 || !(5..=8).contains(&i)))
                    || (j >= 8 && i.abs_diff(shaft) <= 2);
                let inside = (j > 1 && j < 13 && i > 0 && i < j && (j < 11 || i < 4))
                    || ((8..19).contains(&j) && i.abs_diff(shaft) <= 1);
                if outer {
                    self.pixel(x, y, if inside { 0x13141d } else { 0xffffff });
                }
            }
        }
    }
    fn click(&mut self, x: usize, y: usize) -> Option<Action> {
        let (l, t, r, b) = self.bounds();
        let (cx, cy) = ((l + r) / 2, (t + b) / 2);
        if self.confirming {
            if (cy + 4..cy + 40).contains(&y) && (cx + 6..cx + 140).contains(&x) {
                return Some(Action::PowerOff);
            }
            self.confirming = false;
        } else if self.hidden {
            self.hidden = false;
        } else if y.abs_diff(t + 20) <= 10 && x.abs_diff(l + 22) <= 9 {
            self.confirming = true;
            self.rect(cx - 166, cy - 58, 332, 116, 0x59607a);
            self.rect(cx - 165, cy - 57, 330, 114, PANEL);
            self.label(
                cx - 100,
                cy - 38,
                "Shut down RustLinux?",
                PALETTE[15],
                PANEL,
            );
            self.rect(cx - 140, cy + 4, 134, 36, 0x36394d);
            self.label(cx - 103, cy + 12, "Cancel", TITLE, 0x36394d);
            self.rect(cx + 6, cy + 4, 134, 36, 0xff8998);
            self.label(cx + 28, cy + 12, "Shut down", PALETTE[0], 0xff8998);
            return None;
        } else if y.abs_diff(t + 20) <= 10 && x.abs_diff(l + 43) <= 9 {
            self.hidden = true;
            self.desktop();
            self.rect(cx - 152, b - 56, 304, 40, PANEL);
            self.label(
                cx - 130,
                b - 46,
                "RustLinux  /  Click to open",
                TITLE,
                PANEL,
            );
            return None;
        } else if y.abs_diff(t + 20) <= 10 && x.abs_diff(l + 64) <= 9 {
            self.zoom = !self.zoom;
        } else {
            return None;
        }
        self.page = usize::MAX;
        Some(Action::Redraw)
    }
}
