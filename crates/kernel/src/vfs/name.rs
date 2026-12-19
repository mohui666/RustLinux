//! Track the selected directory entry, including which hard link was used.
//! Directory names are reconstructed from their live parent chain.
use super::*;

#[derive(Clone, Copy, PartialEq)]
pub struct Name {
    pub parent: u16,
    bytes: [u8; NAME],
    len: u8,
    deleted: bool,
}
impl Default for Name {
    fn default() -> Self {
        Self::EMPTY
    }
}
impl Name {
    pub const EMPTY: Self = Self {
        parent: 0,
        bytes: [0; NAME],
        len: 0,
        deleted: false,
    };
    pub fn new(parent: u16, name: &str) -> Result<Self> {
        let len = u8::try_from(name.len()).map_err(|_| ENAMETOOLONG)?;
        let mut value = Self {
            parent,
            len,
            ..Self::EMPTY
        };
        value.bytes[..name.len()].copy_from_slice(name.as_bytes());
        Ok(value)
    }
    pub fn memory(label: &[u8]) -> Result<Self> {
        let len = u8::try_from(label.len()).map_err(|_| EINVAL)?;
        let mut value = Self {
            len,
            deleted: true,
            ..Self::EMPTY
        };
        value.bytes[..label.len()].copy_from_slice(label);
        Ok(value)
    }
    pub fn anonymous(parent: u16, node: u16) -> Self {
        let mut name = Self {
            parent,
            deleted: true,
            ..Self::EMPTY
        };
        let mut number = node & MASK;
        let mut pos = 1;
        name.bytes[0] = b'#';
        loop {
            name.bytes[pos] = b'0' + (number % 10) as u8;
            pos += 1;
            number /= 10;
            if number == 0 {
                break;
            }
        }
        name.bytes[1..pos].reverse();
        name.len = pos as u8;
        name
    }
    pub fn is_deleted(&self) -> bool {
        self.deleted
    }
    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
    pub fn as_str(&self) -> Result<&str> {
        core::str::from_utf8(self.bytes()).map_err(|_| EIO)
    }
    fn matches(&self, dir: u16, name: &str) -> bool {
        !self.deleted && self.parent == dir && self.bytes() == name.as_bytes()
    }
}

impl Kernel<'_> {
    pub fn file_name(&self, start: u16, path: &str, node: u16) -> Result<Name> {
        let mut out = Name::EMPTY;
        let id = self.tasks[self.current].id;
        if let Location::Found(n, name) = self.locate(start, path, 0, 0, id, &mut [0; MAX_PATH])?
            && n == node
        {
            out = name;
        }
        Ok(out)
    }
    fn tracked_names(&mut self) -> impl Iterator<Item = &mut Name> {
        let fds = self.files.names.iter_mut();
        let programs = self
            .tasks
            .iter_mut()
            .flat_map(|task| [&mut task.exe_name, &mut task.space.interp_name]);
        fds.chain(programs).chain(self.mem.mapping_names())
    }
    pub(super) fn exchange_names(&mut self, from: Name, to: Name) {
        // Visit each stored name only once, even if both inodes are open.
        for entry in self.tracked_names() {
            if *entry == from {
                *entry = to;
            } else if *entry == to {
                *entry = from;
            }
        }
    }
    pub(super) fn update_names(&mut self, dir: u16, name: &str, replacement: Option<Name>) {
        for entry in self
            .tracked_names()
            .filter(|entry| entry.matches(dir, name))
        {
            if let Some(new) = replacement {
                *entry = new;
            } else {
                entry.deleted = true;
            }
        }
    }
    pub fn display_name(&self, node: u16, name: &Name, out: &mut [u8]) -> Result<usize> {
        if self.fs.is_dir(node)? {
            return self.dir_path(node, out);
        }
        let mut len = if memfd(node) && name.deleted {
            *out.first_mut().ok_or(ENAMETOOLONG)? = b'/';
            1
        } else if name.parent == 0 {
            return Err(ENOENT);
        } else {
            self.dir_path(name.parent, out)?
        };
        let mark: &[u8] = if name.deleted { b" (deleted)" } else { b"" };
        let slash: &[u8] = if len == 1 { b"" } else { b"/" };
        for part in [slash, name.bytes(), mark] {
            out.get_mut(len..len + part.len())
                .ok_or(ENAMETOOLONG)?
                .copy_from_slice(part);
            len += part.len();
        }
        Ok(len)
    }
}
