//! Exclusive full-screen drawing and local input for a foreground program.
use super::*;
pub use shared::gui::Event;
use shared::gui::{self, pair};

#[derive(Debug)]
pub struct Screen {
    pub width: u16,
    pub height: u16,
    active: bool,
}
impl Screen {
    pub fn acquire() -> Result<Self> {
        let [width, height] = gui::unpack(cvt(syscall(GRAPHICS, gui::ACQUIRE, 0, 0))?);
        Ok(Self {
            width,
            height,
            active: true,
        })
    }
    pub fn poll(&self) -> Result<Option<Event>> {
        Ok(Event::decode(cvt(syscall(GRAPHICS, gui::NEXT, 0, 0))?))
    }
    /// Copy a tightly packed rectangle of 0x00RRGGBB pixels to the framebuffer.
    pub fn blit(&self, x: u16, y: u16, width: u16, height: u16, pixels: &[u32]) -> Result<()> {
        if pixels.len() != width as usize * height as usize {
            return Err(EINVAL);
        }
        cvt(syscall5(
            GRAPHICS,
            gui::BLIT,
            pair(x, y),
            pair(width, height),
            pixels.as_ptr() as usize,
            pixels.len(),
        ))?;
        Ok(())
    }
    /// Wide glyph fallback. Each row stores the leftmost pixel in the high bit.
    pub fn glyph(&self, code: char) -> Result<[u8; 32]> {
        let mut bytes = [0; 32];
        cvt(syscall(
            GRAPHICS,
            gui::GLYPH,
            code as usize,
            bytes.as_mut_ptr() as usize,
        ))?;
        Ok(bytes)
    }
    pub fn release(mut self) -> Result<()> {
        cvt(syscall(GRAPHICS, gui::RELEASE, 0, 0))?;
        self.active = false;
        Ok(())
    }
}
impl Drop for Screen {
    fn drop(&mut self) {
        if self.active {
            // The kernel reclaims ownership on process exit as a last resort.
            syscall(GRAPHICS, gui::RELEASE, 0, 0);
        }
    }
}
