//! Keep mount attributes in the mount_setattr layout. Legacy mount(2),
//! statfs(2) and statmount(2) assign different bits to the time policy.
use super::*;
use core::fmt::{self, Display};

const RO: u64 = 1;
const NOSUID: u64 = 2;
const NODEV: u64 = 4;
const NOEXEC: u64 = 8;
const ATIME: u64 = 0x70;
const NOATIME: u64 = 0x10;
const STRICT: u64 = 0x20;
const NODIRATIME: u64 = 0x80;
const IDMAP: u64 = 1 << 20;
const NOSYMFOLLOW: u64 = 1 << 21;
const BASIC: u64 = RO | NOSUID | NODEV | NOEXEC;
const KNOWN: u64 = BASIC | ATIME | NODIRATIME | NOSYMFOLLOW;
const PRIVATE: u64 = 1 << 18;

#[derive(Clone, Copy)]
pub struct MountFlags(u64);

pub enum MountChange {
    Superblock(bool),
    Attributes { set: u64, clear: u64 },
}

impl MountChange {
    pub fn parse(set: u64, clear: u64, propagation: u64) -> Result<Option<Self>> {
        // ATIME is one enum, not three independent set/clear bits.
        if (set | clear) & !(KNOWN | IDMAP) != 0
            || clear & ATIME != 0 && clear & ATIME != ATIME
            || set & ATIME != 0 && clear & ATIME == 0
            || !matches!(set & ATIME, 0 | NOATIME | STRICT)
        {
            return Err(EINVAL);
        }
        if (set | clear) & IDMAP != 0 || !matches!(propagation, 0 | PRIVATE) {
            return Err(EOPNOTSUPP);
        }
        Ok(((set | clear | propagation) != 0).then_some(Self::Attributes { set, clear }))
    }
    pub(super) fn apply(self, flags: MountFlags, sb: bool) -> (MountFlags, bool) {
        match self {
            Self::Superblock(ro) => (flags, ro),
            Self::Attributes { set, clear } => (MountFlags((flags.0 & !clear) | set), sb),
        }
    }
}

impl MountFlags {
    pub(super) const DEFAULT: Self = Self(STRICT);
    pub fn new(bits: u64) -> Result<Self> {
        if bits & !KNOWN != 0 || !matches!(bits & ATIME, 0 | NOATIME | STRICT) {
            return Err(EINVAL);
        }
        Ok(Self(bits))
    }
    pub(super) fn legacy(flags: usize) -> Result<Self> {
        const MS_NOSYMFOLLOW: usize = 256;
        const MS_NOATIME: usize = 1024;
        const MS_NODIRATIME: usize = 2048;
        const MS_SILENT: usize = 1 << 15;
        const MS_RELATIME: usize = 1 << 21;
        const MS_STRICTATIME: usize = 1 << 24;
        if flags
            & !(BASIC as usize
                | MS_NOSYMFOLLOW
                | MS_NOATIME
                | MS_NODIRATIME
                | MS_SILENT
                | MS_RELATIME
                | MS_STRICTATIME)
            != 0
        {
            return Err(EOPNOTSUPP);
        }
        let mut bits = flags as u64 & BASIC;
        if flags & MS_NOSYMFOLLOW != 0 {
            bits |= NOSYMFOLLOW;
        }
        if flags & MS_NODIRATIME != 0 {
            bits |= NODIRATIME;
        }
        if flags & MS_STRICTATIME != 0 {
            bits |= STRICT;
        } else if flags & MS_NOATIME != 0 {
            bits |= NOATIME;
        }
        Self::new(bits)
    }
    pub fn bits(self) -> u64 {
        self.0
    }
    pub(super) fn with_superblock(self, ro: bool) -> Self {
        Self(self.0 | u64::from(ro))
    }
    pub fn readonly(self) -> bool {
        self.0 & RO != 0
    }
    pub fn noexec(self) -> bool {
        self.0 & NOEXEC != 0
    }
    pub fn nosuid(self) -> bool {
        self.0 & NOSUID != 0
    }
    pub fn nodev(self) -> bool {
        self.0 & NODEV != 0
    }
    pub(super) fn nosymfollow(self) -> bool {
        self.0 & NOSYMFOLLOW != 0
    }
    pub fn statfs(self) -> usize {
        let mut bits = (self.0 & BASIC) as usize | 0x20; // ST_VALID
        bits |= match self.0 & ATIME {
            NOATIME => 0x400,
            STRICT => 0,
            _ => 0x1000,
        };
        if self.0 & NODIRATIME != 0 {
            bits |= 0x800;
        }
        if self.nosymfollow() {
            bits |= 0x2000;
        }
        bits
    }
}

impl Display for MountFlags {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(if self.readonly() { "ro" } else { "rw" })?;
        for (bit, name) in [
            (NOSUID, "nosuid"),
            (NODEV, "nodev"),
            (NOEXEC, "noexec"),
            (NOATIME, "noatime"),
            (NODIRATIME, "nodiratime"),
        ] {
            if self.0 & bit != 0 {
                write!(out, ",{name}")?;
            }
        }
        if self.0 & ATIME == 0 {
            out.write_str(",relatime")?;
        }
        if self.nosymfollow() {
            out.write_str(",nosymfollow")?;
        }
        Ok(())
    }
}

impl Vfs<'_> {
    pub fn options(&self, node: u16) -> MountFlags {
        let (flags, sb) = self.mount_flags(node);
        flags.with_superblock(sb)
    }

    pub fn access_time(&mut self, node: u16, now: u32) -> Result<()> {
        let flags = self.options(node);
        if flags.readonly() || flags.0 & NOATIME != 0 || self.quota_file(node) {
            return Ok(());
        }
        let mut m = self.meta(node)?;
        if m.flags & NO_ATIME != 0
            || m.accessed == now
            || (m.mode & 0xf000 == DIR && flags.0 & NODIRATIME != 0)
        {
            return Ok(());
        }
        if flags.0 & ATIME == 0
            && m.time < m.accessed
            && m.changed < m.accessed
            && now.saturating_sub(m.accessed) < 86400
        {
            return Ok(());
        }
        m.accessed = now;
        self.update(node, m)
    }
}
