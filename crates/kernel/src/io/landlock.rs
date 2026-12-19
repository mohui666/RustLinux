//! Landlock ABI 6. Rules grant rights within one layer; all
//! installed layers must independently allow the operation. Open descriptions
//! own mutable rulesets, while restrict_self installs an immutable snapshot.
mod device;
mod ports;
use super::*;
use crate::vfs::{Name, memfd};
pub(super) use device::OpenRights;
use shared::fs::LINK_MODE;

const EXEC: u16 = 1;
const WRITE_FILE: u16 = 1 << 1;
const READ_FILE: u16 = 1 << 2;
const READ_DIR: u16 = 1 << 3;
const REMOVE_DIR: u16 = 1 << 4;
const REMOVE_FILE: u16 = 1 << 5;
const MAKE_CHAR: u16 = 1 << 6;
const MAKE_DIR: u16 = 1 << 7;
const MAKE_REG: u16 = 1 << 8;
const MAKE_SOCK: u16 = 1 << 9;
const MAKE_FIFO: u16 = 1 << 10;
const MAKE_BLOCK: u16 = 1 << 11;
const MAKE_SYM: u16 = 1 << 12;
const REFER: u16 = 1 << 13;
const RESIZE: u16 = 1 << 14;
const IOCTL_DEV: u16 = 1 << 15;
const VALID: u16 = u16::MAX;
const FILE_RIGHTS: u16 = EXEC | WRITE_FILE | READ_FILE | RESIZE | IOCTL_DEV;
const ABSTRACT_UNIX: u8 = 1;
const SIGNAL_SCOPE: u8 = 2;
const MAX_LAYERS: u32 = 16;
const SETS: usize = u64::BITS as usize;
const RULES: usize = 32;

#[derive(Clone, Copy, Default)]
struct Rule {
    node: u16,
    allowed: u16,
    generation: u32,
    mount: u32,
}
impl Rule {
    fn matches(&self, other: &Self) -> bool {
        self.node == other.node && self.generation == other.generation && self.mount == other.mount
    }
}

#[derive(Clone, Copy, Default)]
struct Set {
    handled: u16,
    net: u16,
    scoped: u8,
    ports: [ports::Port; RULES],
    entries: [Rule; RULES],
}
pub(super) struct Rules([Set; SETS]);
impl Rules {
    pub(super) fn new() -> Self {
        Self([Set::default(); SETS])
    }
}

fn slots(mut mask: u64) -> impl Iterator<Item = usize> {
    core::iter::from_fn(move || {
        if mask == 0 {
            return None;
        }
        let n = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        Some(n)
    })
}

fn make(mode: u16) -> Result<u16> {
    match mode & 0xf000 {
        FILE => Ok(MAKE_REG),
        DIR => Ok(MAKE_DIR),
        CHAR => Ok(MAKE_CHAR),
        BLK => Ok(MAKE_BLOCK),
        LINK_MODE => Ok(MAKE_SYM),
        0xc000 => Ok(MAKE_SOCK),
        0x1000 => Ok(MAKE_FIFO),
        _ => Err(EACCES),
    }
}
fn remove(mode: u16) -> u16 {
    if mode & 0xf000 == DIR {
        REMOVE_DIR
    } else {
        REMOVE_FILE
    }
}
// An unlinked dentry may outlive its last parent. Once that parent has
// been recycled, its inode number no longer proves membership in a tree.
fn linked_parent(name: &Name) -> u16 {
    if name.is_deleted() { 0 } else { name.parent }
}

fn open_rights(flags: usize) -> u16 {
    match flags & 3 {
        RDONLY => READ_FILE,
        WRONLY => WRITE_FILE,
        _ => READ_FILE | WRITE_FILE,
    }
}

impl Kernel<'_> {
    // Descriptors may be in transit or registered in a ring, so scan all
    // live open descriptions. A layer stays live until its last task exits.
    fn landlock_slot(&self) -> Result<usize> {
        let mut busy = 0u64;
        for task in self.tasks.iter().filter(|t| t.state != State::Free) {
            busy |= task.landlock;
        }
        for (index, file) in self
            .files
            .table
            .iter()
            .enumerate()
            .filter(|(_, f)| f.refs != 0)
        {
            match file.kind {
                Kind::Ruleset(slot) => busy |= 1u64 << slot,
                // The creating task may exit while a child or registered
                // file still owns the original Unix socket description.
                Kind::Socket(crate::net::Socket::Unix(_)) => busy |= self.files.unix_domains[index],
                _ => {}
            }
        }
        slots(!busy).next().ok_or(ENOMEM)
    }

    fn landlock_key(&self, node: u16) -> Result<Rule> {
        // Neither a reused ext2 inode, a remounted volume nor a reused
        // procfs task slot should inherit an old grant.
        let generation = if procfs::virtual_node(node) {
            u32::try_from(self.proc_id(node)?).map_err(|_| ESTALE)?
        } else {
            let (fs, index) = self.fs.split(node);
            fs.file_handle(index)?[1]
        };
        let mount = self.fs.mount_id(self.fs.dev(node)).ok_or(ESTALE)?;
        Ok(Rule {
            node,
            allowed: 0,
            generation,
            mount: mount as u32,
        })
    }

    fn landlock_create(&mut self, ptr: usize, len: usize, flags: u32) -> Result<usize> {
        if flags != 0 {
            return if flags == 1 && ptr == 0 && len == 0 {
                Ok(6)
            } else {
                Err(EINVAL)
            };
        }
        if ptr == 0 {
            return Err(EFAULT);
        }
        if len < 8 {
            return Err(EINVAL);
        }
        if len > PAGE {
            return Err(E2BIG);
        }
        let t = &self.tasks[self.current];
        let mut bytes = [0; PAGE];
        t.space.read(ptr, &mut bytes[..len])?;
        if len > 24 && bytes[24..len].iter().any(|&b| b != 0) {
            return Err(E2BIG);
        }
        let words = bytes.as_chunks::<8>().0;
        let handled = u64::from_le_bytes(words[0]);
        let net = u64::from_le_bytes(words[1]);
        let scoped = u64::from_le_bytes(words[2]);
        if handled | net | scoped == 0 {
            return Err(ENOMSG);
        }
        if handled & !u64::from(VALID) != 0
            || net & !ports::VALID_NET != 0
            || scoped & !u64::from(ABSTRACT_UNIX | SIGNAL_SCOPE) != 0
        {
            return Err(EINVAL);
        }
        let fd = self.free_fd()?;
        let index = self.files.available()?;
        let slot = self.landlock_slot()?;
        self.files.rules.0[slot] = Set {
            handled: handled as u16,
            net: net as u16,
            scoped: scoped as u8,
            ..Set::default()
        };
        self.files.table[index] = File {
            kind: Kind::Ruleset(slot as u8),
            flags: RDWR,
            refs: 1,
            ..File::default()
        };
        self.files.names[index] = Name::EMPTY;
        let view = &mut self.files.views[t.files_id];
        view.fds[fd] = Some(index);
        view.cloexec |= 1 << fd;
        Ok(fd)
    }

    fn landlock_set(&self, fd: usize) -> Result<usize> {
        match self.files.table[self.file(fd as u32 as usize)?].kind {
            Kind::Ruleset(n) => Ok(n as usize),
            _ => Err(EBADFD),
        }
    }

    fn landlock_add(&mut self, slot: usize, ptr: usize) -> Result<usize> {
        // struct landlock_path_beneath_attr is packed, including on amd64.
        let mut bytes = [0; 12];
        self.tasks[self.current].space.read(ptr, &mut bytes)?;
        let allowed = u64::from_le_bytes(bytes.as_chunks::<8>().0[0]);
        let fd = u32::from_le_bytes(bytes.as_chunks::<4>().0[2]) as usize;
        if allowed == 0 {
            return Err(ENOMSG);
        }
        if allowed & !u64::from(self.files.rules.0[slot].handled) != 0 {
            return Err(EINVAL);
        }
        let file = self.files.table[self.file(fd)?];
        let node = match file.kind {
            Kind::Disk(n) | Kind::Device(n, _) | Kind::Terminal(n, _) if !memfd(n) => n,
            _ => return Err(EBADFD),
        };
        let mut rule = self.landlock_key(node)?;
        if procfs::virtual_node(node) && file.proc_pid != rule.generation as usize {
            return Err(ENOENT);
        }
        rule.allowed = allowed as u16;
        if !self.fs.is_dir(node)? && rule.allowed & !FILE_RIGHTS != 0 {
            return Err(EINVAL);
        }
        let entries = &mut self.files.rules.0[slot].entries;
        let entry = entries
            .iter_mut()
            .find(|e| e.node == 0 || e.matches(&rule))
            .ok_or(ENOMEM)?;
        rule.allowed |= entry.allowed;
        *entry = rule;
        Ok(0)
    }

    pub fn landlock_call(&mut self, op: usize, [a, b, c, d, _, _]: [usize; 6]) -> Result<usize> {
        match op {
            LANDLOCK_CREATE_RULESET => self.landlock_create(a, b, c as u32),
            LANDLOCK_ADD_RULE => {
                if d as u32 != 0 {
                    return Err(EINVAL);
                }
                let slot = self.landlock_set(a)?;
                match b as u32 {
                    1 => self.landlock_add(slot, c),
                    2 => self.landlock_add_port(slot, c),
                    _ => Err(EINVAL),
                }
            }
            LANDLOCK_RESTRICT_SELF => {
                let task = &self.tasks[self.current];
                if !task.no_new_privs && !task.id.has(caps::SYS_ADMIN) {
                    return Err(EPERM);
                }
                if b as u32 != 0 {
                    return Err(EINVAL);
                }
                let src = self.landlock_set(a)?;
                if task.landlock.count_ones() >= MAX_LAYERS {
                    return Err(E2BIG);
                }
                let slot = self.landlock_slot()?;
                self.files.rules.0[slot] = self.files.rules.0[src];
                self.tasks[self.current].landlock |= 1u64 << slot;
                Ok(0)
            }
            _ => Err(ENOSYS),
        }
    }

    // Files inherit the grants of the dentry used for this open, never
    // of another hard link. Directories follow their live '..' chain.
    fn landlock_denied(
        &self,
        mut node: u16,
        mut parent: Option<u16>,
        rights: u16,
    ) -> Result<[u16; SETS]> {
        let mut pending = self.tasks[self.current].landlock;
        let mut missing = [0u16; SETS];
        if pending == 0 || memfd(node) {
            return Ok(missing);
        }
        for slot in slots(pending) {
            // Filesystem layers implicitly deny REFER. A network-only
            // layer has no effect on paths or changes to the mount tree.
            let handled = self.files.rules.0[slot].handled;
            if handled != 0 {
                missing[slot] = (handled | REFER) & rights;
            }
            if missing[slot] == 0 {
                pending &= !(1u64 << slot);
            }
        }
        // The bound includes both ext2 volumes and virtual directories.
        for _ in 0..(2 * shared::fs::INODES + 16) {
            if node == 0 || pending == 0 {
                return Ok(missing);
            }
            let key = self.landlock_key(node)?;
            for slot in slots(pending) {
                let set = &self.files.rules.0[slot];
                if let Some(rule) = set
                    .entries
                    .iter()
                    .take_while(|r| r.node != 0)
                    .find(|r| r.matches(&key))
                {
                    missing[slot] &= !rule.allowed;
                    if missing[slot] == 0 {
                        pending &= !(1u64 << slot);
                    }
                }
            }
            if pending == 0 {
                return Ok(missing);
            }
            node = match parent.take() {
                Some(d) => d,
                None => self.landlock_parent(node)?,
            };
        }
        Err(ELOOP)
    }

    fn landlock_access(&self, node: u16, parent: Option<u16>, rights: u16) -> Result<()> {
        if self.tasks[self.current].landlock != 0
            && self
                .landlock_denied(node, parent, rights)?
                .iter()
                .any(|&m| m != 0)
        {
            return Err(EACCES);
        }
        Ok(())
    }

    // Each install creates a unique immutable layer. The target must
    // share every ancestor layer which scoped this particular action.
    fn landlock_scoped(&self, target: u64, scope: u8) -> bool {
        slots(self.tasks[self.current].landlock & !target)
            .any(|i| self.files.rules.0[i].scoped & scope != 0)
    }

    pub(crate) fn landlock_signal(&self, target: &crate::process::Task) -> bool {
        self.tasks[self.current].tgid == target.tgid
            || !self.landlock_scoped(target.landlock, SIGNAL_SCOPE)
    }

    pub(crate) fn landlock_unix_peer(&self, peer: rustnet::Handle) -> Result<()> {
        if !self.landlock_scoped(0, ABSTRACT_UNIX) {
            return Ok(());
        }
        let receiver = self
            .files
            .table
            .iter()
            .position(|f| f.refs != 0 && f.kind == Kind::Socket(crate::net::Socket::Unix(peer)))
            .ok_or(ECONNREFUSED)?;
        if self.landlock_scoped(self.files.unix_domains[receiver], ABSTRACT_UNIX) {
            return Err(EPERM);
        }
        Ok(())
    }

    pub(crate) fn landlock_mount(&self) -> Result<()> {
        if slots(self.tasks[self.current].landlock).any(|i| self.files.rules.0[i].handled != 0) {
            Err(EPERM)
        } else {
            Ok(())
        }
    }
    pub(crate) fn landlock_exec(&self, node: u16, name: &Name) -> Result<()> {
        self.landlock_access(node, Some(linked_parent(name)), EXEC | READ_FILE)
    }
    pub(super) fn landlock_resize(&self, node: u16, name: &Name) -> Result<()> {
        self.landlock_access(node, Some(linked_parent(name)), RESIZE)
    }
    pub(super) fn landlock_new_file(&self, parent: u16, flags: usize) -> Result<()> {
        self.landlock_access(parent, None, open_rights(flags))
    }
    pub(crate) fn landlock_create_entry(&self, parent: u16, mode: u16) -> Result<()> {
        self.landlock_access(parent, None, make(mode)?)
    }
    pub(crate) fn landlock_remove_entry(&self, parent: u16, mode: u16) -> Result<()> {
        self.landlock_access(parent, None, remove(mode))
    }
    // A child may not inherit a new privilege when reparented, even
    // if another layer currently masks that right. Direct grants on the
    // child follow the inode and therefore cannot become new privileges.
    fn landlock_refer(&self, src: u16, dst: u16, node: u16) -> Result<()> {
        if src == dst {
            return Ok(());
        }
        let old = self.landlock_denied(src, None, VALID)?;
        let new = self.landlock_denied(dst, None, VALID)?;
        let scope = if self.fs.is_dir(node)? {
            VALID
        } else {
            FILE_RIGHTS
        };
        let child = self.landlock_denied(node, Some(0), scope)?;
        for i in slots(self.tasks[self.current].landlock) {
            if (old[i] | new[i]) & REFER != 0 || old[i] & child[i] & !new[i] != 0 {
                return Err(EXDEV);
            }
        }
        Ok(())
    }
    // Check the make/remove rights before REFER because EACCES takes
    // precedence over EXDEV.
    pub(crate) fn landlock_link(&self, src: u16, dst: u16, node: u16) -> Result<()> {
        if self.tasks[self.current].landlock == 0 {
            return Ok(());
        }
        self.landlock_create_entry(dst, self.fs.meta(node)?.mode)?;
        self.landlock_refer(src, dst, node)
    }
    pub(crate) fn landlock_rename(
        &self,
        src: u16,
        dst: u16,
        node: u16,
        other: Option<u16>,
        exchange: bool,
    ) -> Result<()> {
        if self.tasks[self.current].landlock == 0 {
            return Ok(());
        }
        let mode = self.fs.meta(node)?.mode;
        let mut from = remove(mode);
        let mut to = make(mode)?;
        if let Some(replaced) = other {
            let mode = self.fs.meta(replaced)?.mode;
            to |= remove(mode);
            if exchange {
                from |= make(mode)?;
            }
        }
        self.landlock_access(src, None, from)?;
        self.landlock_access(dst, None, to)?;
        if exchange {
            self.landlock_refer(dst, src, other.ok_or(ENOENT)?)?;
        }
        self.landlock_refer(src, dst, node)
    }
}
