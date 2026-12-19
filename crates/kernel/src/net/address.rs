//! Linux sockaddr_un carries an explicit byte count. Abstract names can
//! contain any bytes, including trailing NULs. RustNet names are nonempty,
//! zero-free keys, so keep the original bytes in this network namespace.
//! Closed bindings stop resolving immediately. A queued datagram or accepted
//! stream may still need the old sender's address after the binding closes.
use super::*;

pub(super) const ADDRESS_SIZE: usize = 111;
// Each local socket can reference its own and its peer's address, eight
// queued senders and a pending peer. Key zero denotes an unnamed endpoint.
pub(super) const SENDERS: usize = 8;
pub(super) const KEYS: usize = 1 + UNIX_SOCKETS * (SENDERS + 3);
const _: () = assert!(KEYS <= 256);

pub(super) fn index(key: Name) -> u8 {
    key.path().first().copied().unwrap_or(0)
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Path {
    bytes: [u8; 108],
    len: u8,
}
impl Path {
    const EMPTY: Self = Self {
        bytes: [0; 108],
        len: 0,
    };

    fn from(bytes: &[u8]) -> Self {
        let mut name = Self::EMPTY;
        let len = if bytes.first() == Some(&0) {
            bytes.len()
        } else {
            bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len())
        };
        name.bytes[..len].copy_from_slice(&bytes[..len]);
        name.len = len as u8;
        name
    }
    fn abstract_name(self) -> bool {
        self.len > 0 && self.bytes[0] == 0
    }
    fn encode(&self, out: &mut [u8; ADDRESS_SIZE]) -> usize {
        out[..2].copy_from_slice(&(AF_UNIX as u16).to_le_bytes());
        let end = 2 + usize::from(self.len);
        out[2..end].copy_from_slice(&self.bytes[..end - 2]);
        if self.len == 0 || self.abstract_name() {
            return end;
        }
        // A pathname occupying all 108 input bytes still acquires a NUL
        // when read back. The caller can truncate the returned address.
        out[end] = 0;
        end + 1
    }
}

#[derive(Clone, Copy)]
struct Binding {
    path: Path,
    kind: Kind,
    owner: Option<Handle>,
}
pub(super) struct Namespace {
    entries: [Binding; KEYS],
    serial: u32,
}
impl Namespace {
    pub(super) fn new(seed: u32) -> Self {
        Self {
            entries: [Binding {
                path: Path::EMPTY,
                kind: Kind::Stream,
                owner: None,
            }; KEYS],
            serial: seed,
        }
    }
    fn find(&self, path: Path, kind: Kind) -> Option<usize> {
        self.entries.iter().position(|e| {
            e.owner.is_some() && e.path == path && (!path.abstract_name() || e.kind == kind)
        })
    }
    fn automatic(&mut self, kind: Kind) -> Result<Path> {
        // Linux autobind uses five lowercase hexadecimal digits. At most
        // UNIX_SOCKETS generated names can be bound simultaneously.
        for _ in 0..=UNIX_SOCKETS {
            let mut bytes = [0u8; 6];
            let mut id = self.serial;
            self.serial = self.serial.wrapping_add(1);
            for b in bytes[1..].iter_mut().rev() {
                *b = b"0123456789abcdef"[(id & 15) as usize];
                id >>= 4;
            }
            let path = Path::from(&bytes);
            if self.find(path, kind).is_none() {
                return Ok(path);
            }
        }
        Err(EADDRINUSE)
    }
    pub(super) fn activate(&mut self, key: Name, owner: Handle) {
        self.entries[usize::from(index(key))].owner = Some(owner);
    }
    pub(super) fn close(&mut self, h: Handle) {
        if let Some(entry) = self.entries.iter_mut().find(|e| e.owner == Some(h)) {
            entry.owner = None;
        }
    }
    pub(super) fn owner(&self, key: Name) -> Option<Handle> {
        self.entries[usize::from(index(key))].owner
    }
    pub(super) fn encode(&self, key: Name, out: &mut [u8; ADDRESS_SIZE]) -> usize {
        self.entries[usize::from(index(key))].path.encode(out)
    }
}

impl Network {
    pub(super) fn local_address(&mut self, h: Handle, bytes: &[u8], bind: bool) -> Result<Name> {
        let kind = self.unix.kind(h).map_err(errno)?;
        let mut path = Path::from(bytes);
        if path.len == 0 {
            if !bind {
                return Err(EINVAL);
            }
            path = self.names.automatic(kind)?;
        }
        let found = self.names.find(path, kind);
        let id = if bind {
            if self.unix.name(h).map_err(errno)? != Name::UNNAMED {
                return Err(EINVAL);
            }
            if found.is_some() {
                return Err(EADDRINUSE);
            }
            let used = self.tracker.used_names(&self.unix);
            let slot = (1..KEYS).find(|&i| !used[i]).ok_or(ENOBUFS)?;
            self.names.entries[slot] = Binding {
                path,
                kind,
                owner: None,
            };
            slot
        } else {
            found.ok_or(ECONNREFUSED)?
        };
        Name::new(&[id as u8]).map_err(errno)
    }
}
