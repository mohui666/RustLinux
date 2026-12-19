//! One foreground client at a time. Applications never receive a physical
//! address. All transfers pass through the caller's checked page tables.
use super::{Display, VIDEO};
use crate::{input::Input, memory::Space, process::Kernel};
use shared::{
    abi::*,
    gui::{self, Event},
};
const CAPACITY: usize = 512;
pub(super) struct Client {
    pub pid: usize,
    events: [usize; CAPACITY],
    first: usize,
    len: usize,
}
impl Default for Client {
    fn default() -> Self {
        Self {
            pid: 0,
            events: [0; CAPACITY],
            first: 0,
            len: 0,
        }
    }
}
impl Client {
    pub fn push(&mut self, e: Event) {
        let i = (self.first + self.len) % CAPACITY;
        let last = (i + CAPACITY - 1) % CAPACITY;
        // Motion samples are replaceable. Preserve transitions and keystrokes.
        if matches!(e, Event::Motion { .. }) && self.len > 0 && self.events[last] as u8 == 1 {
            self.events[last] = e.encode();
        } else if self.len < CAPACITY {
            self.events[i] = e.encode();
            self.len += 1;
        }
    }
    fn pop(&mut self) -> usize {
        if self.len == 0 {
            return 0;
        }
        let e = self.events[self.first];
        self.first = (self.first + 1) % CAPACITY;
        self.len -= 1;
        e
    }
}
pub fn input(keyboard: &mut Input) -> bool {
    // SAFETY: input dispatch runs on the sole CPU with interrupts masked.
    let Some(v) = (unsafe { &mut *core::ptr::addr_of_mut!(VIDEO) }) else {
        return false;
    };
    if v.app.pid == 0 {
        return false;
    }
    while v.app.len < CAPACITY
        && let Some((code, down)) = keyboard.event()
    {
        v.app.push(Event::Key { code, down });
    }
    while v.app.len < CAPACITY
        && let Some(byte) = crate::hvc::receive(0)
    {
        v.app.push(Event::Text(byte));
    }
    true
}
fn wide(code: usize) -> Result<&'static [u8; 32]> {
    let index = match code {
        0x3000..=0x9fff => code - 0x3000,
        0xff00..=0xffff => 0x7000 + code - 0xff00,
        _ => return Err(EINVAL),
    };
    // SAFETY: the loader owns exactly 0x7100 immutable glyphs in this range.
    Ok(unsafe { &*((crate::handoff::CJK + index * 32) as *const [u8; 32]) })
}
impl Display {
    fn blit(
        &mut self,
        space: &Space,
        pos: usize,
        size: usize,
        src: usize,
        len: usize,
    ) -> Result<usize> {
        let [x, y] = gui::unpack(pos).map(usize::from);
        let [w, h] = gui::unpack(size).map(usize::from);
        if w == 0
            || h == 0
            || len != w * h
            || x + w > self.screen.width as usize
            || y + h > self.screen.height as usize
            || src.checked_add(len * 4).is_none()
        {
            return Err(EINVAL);
        }
        self.erase_pointer();
        let result = (|| {
            let mut row = [0u8; 4096];
            for j in 0..h {
                for left in (0..w).step_by(1024) {
                    let n = (w - left).min(1024);
                    let buf = &mut row[..4 * n];
                    space.read(src + 4 * (w * j + left), buf)?;
                    let addr = self.base + 4 * ((y + j) * self.screen.stride as usize + x + left);
                    for (i, bytes) in buf.as_chunks::<4>().0.iter().enumerate() {
                        let rgb = u32::from_le_bytes(*bytes) & 0xffffff;
                        let value = if self.screen.format == 0 {
                            rgb.swap_bytes() >> 8
                        } else {
                            rgb
                        };
                        // SAFETY: geometry was checked against GOP and each row is
                        // clipped to the visible area. Pixels require volatile writes.
                        unsafe {
                            (addr as *mut u32).add(i).write_volatile(value);
                        }
                    }
                }
            }
            Ok(0)
        })();
        self.draw_pointer();
        result
    }
}

impl Kernel<'_> {
    pub fn release_screen(&mut self, i: usize) {
        // SAFETY: exec, exit and graphics requests are serialized on one core.
        let Some(v) = (unsafe { &mut *core::ptr::addr_of_mut!(VIDEO) }) else {
            return;
        };
        if v.app.pid != 0 && v.app.pid == self.tasks[i].pid {
            v.app.pid = 0;
            v.page = usize::MAX;
            self.redraw_terminal();
        }
    }
    pub fn graphics(&mut self, [op, b, c, d, e]: [usize; 5]) -> Result<usize> {
        let i = self.current;
        let t = &mut self.tasks[i];
        // SAFETY: the kernel serializes access, and no video reference escapes this call.
        let v = unsafe { (&mut *core::ptr::addr_of_mut!(VIDEO)).as_mut() }.ok_or(ENODEV)?;
        if op == gui::ACQUIRE {
            if v.app.pid != 0 {
                return Err(EBUSY);
            }
            if !t.has_tty || t.channel != self.active || self.terminals[self.active].pgrp != t.group
            {
                return Err(EACCES);
            }
            v.hidden = false;
            v.confirming = false;
            v.app = Client {
                pid: t.pid,
                ..Client::default()
            };
            return Ok(gui::pair(v.screen.width as u16, v.screen.height as u16));
        }
        if t.pid != v.app.pid {
            return Err(EPERM);
        }
        match op {
            gui::NEXT => Ok(v.app.pop()),
            gui::BLIT => v.blit(&t.space, b, c, d, e),
            gui::GLYPH => {
                t.space.write(&mut self.mem, c, wide(b)?)?;
                Ok(0)
            }
            gui::RELEASE => {
                self.release_screen(i);
                Ok(0)
            }
            _ => Err(EINVAL),
        }
    }
}
