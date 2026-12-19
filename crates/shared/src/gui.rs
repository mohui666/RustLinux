//! Native graphics ABI. Screen coordinates are physical pixels.
//! Events use the low 56 bits so a successful syscall never looks like errno.
pub const ACQUIRE: usize = 1;
pub const RELEASE: usize = 2;
pub const NEXT: usize = 3;
pub const BLIT: usize = 4;
pub const GLYPH: usize = 5;

pub const fn pair(x: u16, y: u16) -> usize {
    x as usize | (y as usize) << 16
}
pub const fn unpack(value: usize) -> [u16; 2] {
    [value as u16, (value >> 16) as u16]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Motion {
        x: u16,
        y: u16,
    },
    Button {
        x: u16,
        y: u16,
        button: u16,
        down: bool,
    },
    Wheel(i16),
    Key {
        code: u16,
        down: bool,
    },
    Text(u8),
}
impl Event {
    pub fn encode(self) -> usize {
        match self {
            Self::Motion { x, y } => 1 | pair(x, y) << 8,
            Self::Button { x, y, button, down } => {
                2 | (down as usize) | pair(x, y) << 8 | (button as usize) << 40
            }
            Self::Wheel(n) => 4 | (n as u16 as usize) << 8,
            Self::Key { code, down } => (if down { 6 } else { 5 }) | (code as usize) << 8,
            Self::Text(byte) => 7 | (byte as usize) << 8,
        }
    }
    pub fn decode(value: usize) -> Option<Self> {
        let [x, y] = unpack(value >> 8);
        Some(match value as u8 {
            1 => Self::Motion { x, y },
            2 | 3 => Self::Button {
                x,
                y,
                button: (value >> 40) as u16,
                down: value & 1 == 1,
            },
            4 => Self::Wheel(x as i16),
            5 | 6 => Self::Key {
                code: x,
                down: value as u8 == 6,
            },
            7 => Self::Text(x as u8),
            _ => return None,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn event_roundtrip() {
        for event in [
            Event::Motion { x: u16::MAX, y: 0 },
            Event::Wheel(-12),
            Event::Wheel(120),
            Event::Button {
                x: 300,
                y: 420,
                button: 0x110,
                down: true,
            },
            Event::Button {
                x: 0,
                y: 1,
                button: u16::MAX,
                down: false,
            },
            Event::Key {
                code: 100,
                down: true,
            },
            Event::Key {
                code: 56,
                down: false,
            },
            Event::Text(0xff),
        ] {
            assert!((event.encode() as isize) > 0);
            assert_eq!(Event::decode(event.encode()), Some(event));
        }
        assert_eq!(Event::decode(0), None);
    }
}
