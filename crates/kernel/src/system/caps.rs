//! Per-thread capability sets and Linux v3 capget/capset. On x86-64
//! the two halves of a set are interleaved with the other two sets.
use super::{Credentials, Kernel, State};
use core::sync::atomic::{AtomicBool, Ordering};
use shared::abi::*;

// Authorization is checked on copies of credentials throughout the VFS.
// There is one CPU and syscall dispatch cannot be preempted. Keep the
// transient grant bit only across one dispatch, never as an access input.
static GRANTED: AtomicBool = AtomicBool::new(false);
pub(crate) fn take_grant() -> bool {
    let used = GRANTED.load(Ordering::Relaxed);
    GRANTED.store(false, Ordering::Relaxed);
    used
}

const VERSION: u32 = 0x2008_0522;
const LAST_CAP: usize = 40;
const FULL: u64 = (1 << (LAST_CAP + 1)) - 1;
pub const CHOWN: u64 = 1;
pub const DAC_OVERRIDE: u64 = 1 << 1;
pub const DAC_READ_SEARCH: u64 = 1 << 2;
pub const FOWNER: u64 = 1 << 3;
pub const FSETID: u64 = 1 << 4;
pub const KILL: u64 = 1 << 5;
pub const SETGID: u64 = 1 << 6;
pub const SETUID: u64 = 1 << 7;
const SETPCAP: u64 = 1 << 8;
pub const LINUX_IMMUTABLE: u64 = 1 << 9;
pub const NET_BIND_SERVICE: u64 = 1 << 10;
pub const NET_RAW: u64 = 1 << 13;
pub const IPC_LOCK: u64 = 1 << 14;
pub const IPC_OWNER: u64 = 1 << 15;
pub const SYS_MODULE: u64 = 1 << 16;
pub const SYS_RAWIO: u64 = 1 << 17;
pub const SYS_CHROOT: u64 = 1 << 18;
pub const SYS_PTRACE: u64 = 1 << 19;
pub const SYS_PACCT: u64 = 1 << 20;
pub const SYS_ADMIN: u64 = 1 << 21;
pub const SYS_BOOT: u64 = 1 << 22;
pub const SYS_NICE: u64 = 1 << 23;
pub const SYS_RESOURCE: u64 = 1 << 24;
pub const SYS_TIME: u64 = 1 << 25;
pub const SYS_TTY_CONFIG: u64 = 1 << 26;
pub const MKNOD: u64 = 1 << 27;
pub const SETFCAP: u64 = 1 << 31;
const MAC_OVERRIDE: u64 = 1 << 32;
pub const SYSLOG: u64 = 1 << 34;
const FS_SET: u64 = CHOWN
    | DAC_OVERRIDE
    | DAC_READ_SEARCH
    | FOWNER
    | FSETID
    | LINUX_IMMUTABLE
    | MKNOD
    | MAC_OVERRIDE;

// Each securebit has a lock in the adjacent higher bit.
const NO_ROOT: u8 = 1;
const NO_SETUID_FIXUP: u8 = 4;
const KEEP_CAPS: u8 = 16;
const NO_AMBIENT_RAISE: u8 = 64;
const LOCKS: u8 = 0xaa;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Caps {
    pub effective: u64,
    pub permitted: u64,
    pub inheritable: u64,
    pub bounding: u64,
    pub ambient: u64,
    secure: u8,
}

impl Default for Caps {
    fn default() -> Self {
        Self {
            effective: FULL,
            permitted: FULL,
            inheritable: 0,
            bounding: FULL,
            ambient: 0,
            secure: 0,
        }
    }
}

fn cap(index: usize) -> Result<u64> {
    if index > LAST_CAP {
        return Err(EINVAL);
    }
    Ok(1 << index)
}

impl Caps {
    fn encode(self) -> [u8; 24] {
        let mut raw = [0u8; 24];
        let words = raw.as_chunks_mut::<4>().0;
        for (i, set) in [self.effective, self.permitted, self.inheritable]
            .into_iter()
            .enumerate()
        {
            words[i] = (set as u32).to_le_bytes();
            words[i + 3] = ((set >> 32) as u32).to_le_bytes();
        }
        raw
    }

    fn set(&mut self, raw: [u8; 24]) -> Result<()> {
        let words = raw.as_chunks::<4>().0;
        let [effective, permitted, inheritable] = [0, 1, 2].map(|i| {
            (u64::from(u32::from_le_bytes(words[i]))
                | (u64::from(u32::from_le_bytes(words[i + 3])) << 32))
                & FULL
        });
        let added = inheritable & !self.inheritable;
        if permitted & !self.permitted != 0
            || effective & !permitted != 0
            || added & !self.bounding != 0
            || self.effective & SETPCAP == 0 && added & !self.permitted != 0
        {
            return Err(EPERM);
        }
        self.permitted = permitted;
        self.effective = effective;
        self.inheritable = inheritable;
        self.ambient &= permitted & inheritable;
        Ok(())
    }

    pub fn control(
        &mut self,
        op: usize,
        arg: usize,
        a: usize,
        b: usize,
        c: usize,
    ) -> Result<usize> {
        match op {
            7 => return Ok(usize::from(self.secure & KEEP_CAPS != 0)),
            8 if arg <= 1 => {
                if self.secure & (KEEP_CAPS << 1) != 0 {
                    return Err(EPERM);
                }
                self.secure = (self.secure & !KEEP_CAPS) | (arg as u8 * KEEP_CAPS);
            }
            23 => return Ok(usize::from(self.bounding & cap(arg)? != 0)),
            24 => {
                if self.effective & SETPCAP == 0 {
                    return Err(EPERM);
                }
                self.bounding &= !cap(arg)?;
            }
            27 => return Ok(usize::from(self.secure)),
            28 => {
                let next = u8::try_from(arg).map_err(|_| EPERM)?;
                let locks = self.secure & LOCKS;
                if self.effective & SETPCAP == 0 || (next ^ self.secure) & (locks | locks >> 1) != 0
                {
                    return Err(EPERM);
                }
                self.secure = next;
            }
            47 if [arg, a, b, c] == [4, 0, 0, 0] => self.ambient = 0,
            47 if b == 0 && c == 0 => {
                let bit = cap(a)?;
                match arg {
                    1 => return Ok(usize::from(self.ambient & bit != 0)),
                    2 => {
                        if self.secure & NO_AMBIENT_RAISE != 0
                            || self.permitted & self.inheritable & bit == 0
                        {
                            return Err(EPERM);
                        }
                        self.ambient |= bit;
                    }
                    3 => self.ambient &= !bit,
                    _ => return Err(EINVAL),
                }
            }
            _ => return Err(EINVAL),
        }
        Ok(0)
    }

    pub(super) fn uid_change(&mut self, old: [u32; 3], new: [u32; 3]) {
        if self.secure & NO_SETUID_FIXUP != 0 {
            return;
        }
        if old.contains(&0) && !new.contains(&0) {
            if self.secure & KEEP_CAPS == 0 {
                self.permitted = 0;
                self.effective = 0;
            }
            self.ambient = 0;
        }
        if old[1] == 0 && new[1] != 0 {
            self.effective = 0;
        } else if old[1] != 0 && new[1] == 0 {
            self.effective = self.permitted;
        }
    }
}

impl Credentials {
    pub fn has(&self, mask: u64) -> bool {
        self.caps.effective & mask == mask
    }
    // A successful authorization counts as privilege use for acct(2).
    // Merely inspecting an effective set with has() does not.
    pub(super) fn authorize(&self, mask: u64) -> bool {
        if !self.has(mask) {
            return false;
        }
        GRANTED.store(true, Ordering::Relaxed);
        true
    }
    pub fn require(&self, mask: u64) -> Result<()> {
        if self.authorize(mask) {
            Ok(())
        } else {
            Err(EPERM)
        }
    }
    pub fn in_group(&self, gid: u32) -> bool {
        self.fsgid == gid || self.groups[..self.count].contains(&gid)
    }
    pub fn for_access(mut self) -> Self {
        self.fsuid = self.uid;
        self.fsgid = self.gid;
        if self.caps.secure & NO_SETUID_FIXUP == 0 {
            self.caps.effective = if self.uid == 0 {
                self.caps.permitted
            } else {
                0
            };
        }
        self
    }
    /// Derive the new capability sets and tell the loader whether this
    /// image requires secure execution (AT_SECURE).
    pub fn exec_caps(
        &mut self,
        limited: bool,
        changed: bool,
        file: Option<shared::fs::file_caps::FileCaps>,
    ) -> Result<bool> {
        let c = &mut self.caps;
        let mut effective = false;
        let mut permitted = 0;
        if let Some(caps) = file {
            let requested = caps.permitted & FULL;
            permitted = (c.bounding & requested) | (c.inheritable & caps.inheritable);
            effective = caps.effective;
            // Programs with the effective flag rely on the complete set.
            // Refuse execution if a bounding-set drop would silently lose it.
            if effective && requested & !permitted != 0 {
                return Err(EPERM);
            }
        }
        // With both setuid-root and file capabilities, an unprivileged
        // caller receives only the powers specified on the file.
        let setuid_caps = file.is_some() && self.uid != 0 && self.euid == 0;
        if c.secure & NO_ROOT == 0 && !setuid_caps {
            if self.euid == 0 || self.uid == 0 {
                permitted = c.bounding | c.inheritable;
            }
            effective |= self.euid == 0;
        }
        if limited {
            permitted &= c.permitted;
        }
        if changed || file.is_some() {
            c.ambient = 0;
        }
        c.permitted = permitted | c.ambient;
        c.effective = if effective { c.permitted } else { c.ambient };
        c.secure &= !KEEP_CAPS;
        self.saved_uid = self.euid;
        self.fsuid = self.euid;
        self.saved_gid = self.egid;
        self.fsgid = self.egid;
        Ok(changed
            || self.uid != self.euid
            || self.gid != self.egid
            || self.uid != 0 && (effective || c.permitted & !c.ambient != 0))
    }
}

impl Credentials {
    pub(super) fn fsid(&mut self, user: bool, arg: usize) -> usize {
        let id = self;
        let old = if user { id.fsuid } else { id.fsgid };
        let new = arg as u32;
        let allowed =
            id.triple(user).contains(&new) || id.authorize(if user { SETUID } else { SETGID });
        if new != u32::MAX && new != old && allowed {
            if user {
                id.fsuid = new;
                if id.caps.secure & NO_SETUID_FIXUP == 0 {
                    if old == 0 {
                        id.caps.effective &= !FS_SET;
                    }
                    if new == 0 {
                        id.caps.effective |= id.caps.permitted & FS_SET;
                    }
                }
            } else {
                id.fsgid = new;
            }
        }
        old as usize
    }
}

impl Kernel<'_> {
    pub(super) fn capability(&mut self, op: usize, header: usize, data: usize) -> Result<usize> {
        let i = self.current;
        let mut word = [0; 4];
        self.tasks[i].space.read(header, &mut word)?;
        let probe = op == CAPGET && data == 0;
        if u32::from_le_bytes(word) != VERSION {
            self.tasks[i]
                .space
                .write(&mut self.mem, header, &VERSION.to_le_bytes())?;
            if !probe {
                return Err(EINVAL);
            }
        }
        if probe {
            return Ok(0);
        }
        self.tasks[i]
            .space
            .read(header.checked_add(4).ok_or(EFAULT)?, &mut word)?;
        let pid = i32::from_le_bytes(word);
        let current = pid == 0 || pid as usize == self.tasks[i].pid;
        if op == CAPGET {
            if pid < 0 {
                return Err(EINVAL);
            }
            let id = if current {
                self.tasks[i].id
            } else {
                self.tasks
                    .iter()
                    .find(|t| t.state != State::Free && t.pid == pid as usize)
                    .ok_or(ESRCH)?
                    .id
            };
            self.tasks[i]
                .space
                .write(&mut self.mem, data, &id.caps.encode())?;
        } else {
            if !current {
                return Err(EPERM);
            }
            let mut raw = [0; 24];
            self.tasks[i].space.read(data, &mut raw)?;
            self.tasks[i].id.caps.set(raw)?;
        }
        Ok(0)
    }
}
