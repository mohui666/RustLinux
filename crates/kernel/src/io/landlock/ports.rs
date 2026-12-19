//! TCP rules refer to the requested host-order port number. In particular
//! port zero permits ephemeral binds, not binds to arbitrary explicit ports.
use super::*;

const BIND_TCP: u16 = 1;
const CONNECT_TCP: u16 = 2;
pub(super) const VALID_NET: u64 = (BIND_TCP | CONNECT_TCP) as u64;

#[derive(Clone, Copy, Default)]
pub(super) struct Port {
    number: u16,
    allowed: u16,
}

impl Kernel<'_> {
    pub(super) fn landlock_add_port(&mut self, slot: usize, ptr: usize) -> Result<usize> {
        let mut data = [0; 16];
        self.tasks[self.current].space.read(ptr, &mut data)?;
        let words = data.as_chunks::<8>().0;
        let allowed = u64::from_le_bytes(words[0]);
        let port = u16::try_from(u64::from_le_bytes(words[1]));
        if allowed == 0 {
            return Err(ENOMSG);
        }
        let set = &mut self.files.rules.0[slot];
        if allowed & !u64::from(set.net) != 0 {
            return Err(EINVAL);
        }
        let number = port.map_err(|_| EINVAL)?;
        let entry = set
            .ports
            .iter_mut()
            .find(|p| p.allowed == 0 || p.number == number)
            .ok_or(ENOMEM)?;
        entry.number = number;
        entry.allowed |= allowed as u16;
        Ok(0)
    }

    pub(crate) fn landlock_tcp(&self, port: u16, bind: bool) -> Result<()> {
        let op = if bind { BIND_TCP } else { CONNECT_TCP };
        for slot in slots(self.tasks[self.current].landlock) {
            let set = &self.files.rules.0[slot];
            if set.net & op != 0
                && !set
                    .ports
                    .iter()
                    .any(|p| p.number == port && p.allowed & op != 0)
            {
                return Err(EACCES);
            }
        }
        Ok(())
    }

    // Unix pathname binds create a name in the containing directory.
    // Abstract and unnamed sockets have no filesystem parent.
    pub(crate) fn landlock_unix_bind(&self, bytes: &[u8]) -> Result<()> {
        let mask = self.tasks[self.current].landlock;
        if bytes.first().is_none_or(|&b| b == 0)
            || !slots(mask).any(|i| self.files.rules.0[i].handled & MAKE_SOCK != 0)
        {
            return Ok(());
        }
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        let path = core::str::from_utf8(&bytes[..end]).map_err(|_| EACCES)?;
        let task = &self.tasks[self.current];
        let parent = match path.rsplit_once('/') {
            Some(("", _)) => task.root,
            Some((dir, _)) => self.resolve(dir)?,
            None => task.cwd,
        };
        self.in_root(parent)?;
        self.landlock_access(parent, None, MAKE_SOCK)
    }
}
