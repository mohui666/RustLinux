//! Native user keys and keyrings. Only serials cross the ABI. Internal
//! links are slot bitsets, and an unreachable slot is scrubbed before reuse.
mod access;
mod control;
mod storage;

use super::{Kernel, Task};
use crate::system::{Credentials, caps};
use shared::abi::*;
use storage::Blob;

const KEYS: usize = u64::BITS as usize;
const THREAD: i32 = -1;
const PROCESS: i32 = -2;
const SESSION: i32 = -3;
const UID: i32 = -4;
const UID_SESSION: i32 = -5;
const VIEW: u32 = 1;
const READ_KEY: u32 = 2;
const WRITE_KEY: u32 = 4;
const SEARCH: u32 = 8;
const LINK_KEY: u32 = 16;
const SETATTR: u32 = 32;
const DEFAULT: u32 = 0x3f01_0000;
const SESSION_PERMS: u32 = 0x3f03_0000;
const NAMED: u32 = 0x3f13_0000;
const UID_PERMS: u32 = 0x1f3f_0000;

fn bit(index: usize) -> u64 {
    1u64 << index
}
fn members(mut set: u64) -> impl Iterator<Item = usize> {
    core::iter::from_fn(move || {
        if set == 0 {
            return None;
        }
        let idx = set.trailing_zeros() as usize;
        set &= set - 1;
        Some(idx)
    })
}

#[derive(Default, Clone, Copy)]
pub struct Attached {
    thread: Option<usize>,
    process: Option<usize>,
    session: Option<usize>,
}
impl Attached {
    pub fn fork(self, thread: bool) -> Self {
        Self {
            thread: None,
            process: if thread { self.process } else { None },
            session: self.session,
        }
    }
    pub fn reset_exec(&mut self) {
        *self = self.fork(false);
    }
    fn roots(self) -> u64 {
        self.thread.map_or(0, bit) | self.process.map_or(0, bit) | self.session.map_or(0, bit)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Class {
    User,
    Ring,
    Thread,
    Process,
    Session,
    Named,
    Uid(u32),
    UidSession(u32),
}

struct Key {
    serial: u32,
    class: Class,
    uid: u32,
    gid: u32,
    perm: u32,
    label: Blob,
    data: Blob,
    links: u64,
    expires: usize,
    revoked: bool,
}
impl Key {
    const EMPTY: Self = Self {
        serial: 0,
        class: Class::User,
        uid: 0,
        gid: 0,
        perm: 0,
        label: Blob::EMPTY,
        data: Blob::EMPTY,
        links: 0,
        expires: 0,
        revoked: false,
    };
    fn ring(&self) -> bool {
        self.class != Class::User
    }
    fn valid(&self, now: usize) -> Result<()> {
        if self.revoked {
            return Err(EKEYREVOKED);
        }
        if self.expires != 0 && now >= self.expires {
            return Err(EKEYEXPIRED);
        }
        Ok(())
    }
    fn cost(&self) -> usize {
        self.label.len + 1 + self.data.len + self.links.count_ones() as usize * 4
    }
    fn allows(&self, id: &Credentials, possessed: bool, need: u32) -> bool {
        let mut rights = if self.uid == id.fsuid {
            self.perm >> 16
        } else if self.gid != u32::MAX && self.perm & 0x3f00 != 0 && id.in_group(self.gid) {
            self.perm >> 8
        } else {
            self.perm
        };
        if possessed {
            rights |= self.perm >> 24;
        }
        rights & need == need
    }
}

pub struct Store {
    live: u64,
    items: [Key; KEYS],
}
impl Store {
    pub const fn new() -> Self {
        Self {
            live: 0,
            items: [const { Key::EMPTY }; KEYS],
        }
    }
    fn special(&self, class: Class) -> Option<usize> {
        members(self.live).find(|&i| self.items[i].class == class)
    }
    fn quota(&self, uid: u32, extra: usize) -> Result<()> {
        if uid != 0 {
            let used: usize = members(self.live)
                .map(|i| &self.items[i])
                .filter(|k| k.uid == uid)
                .map(Key::cost)
                .sum();
            if used + extra > 20_000 {
                return Err(EDQUOT);
            }
        }
        Ok(())
    }
    fn closure(&self, mut level: u64) -> u64 {
        let mut seen = 0;
        while level != 0 {
            seen |= level;
            level = members(level).fold(0, |set, i| set | self.items[i].links) & !seen;
        }
        seen
    }
}

impl Kernel<'_> {
    fn new_key(&mut self, class: Class, label: &[u8]) -> Result<usize> {
        let index = members(!self.keys.live).next().ok_or(EDQUOT)?;
        let id = &self.tasks[self.current].id;
        let (uid, gid, perm) = match class {
            Class::Uid(uid) | Class::UidSession(uid) => (uid, u32::MAX, UID_PERMS),
            Class::Thread | Class::Process => (id.uid, id.gid, DEFAULT),
            Class::Session => (id.uid, id.gid, SESSION_PERMS),
            Class::Named => (id.uid, id.gid, NAMED),
            _ => (id.fsuid, id.fsgid, DEFAULT),
        };
        self.keys.quota(uid, label.len() + 1)?;
        let mut serial =
            u32::from_le_bytes(self.entropy.seed()?.as_chunks::<4>().0[0]) & i32::MAX as u32;
        serial = serial.max(3);
        while members(self.keys.live).any(|i| self.keys.items[i].serial == serial) {
            serial = if serial == i32::MAX as u32 {
                3
            } else {
                serial + 1
            };
        }
        let label = Blob::label(&mut self.mem, label)?;
        self.keys.items[index] = Key {
            serial,
            uid,
            gid,
            class,
            perm,
            label,
            ..Key::EMPTY
        };
        self.keys.live |= bit(index);
        Ok(index)
    }
    fn update_payload(&mut self, index: usize, ptr: usize, len: usize) -> Result<()> {
        let key = &mut self.keys.items[index];
        if key.ring() {
            return Err(EOPNOTSUPP);
        }
        if !(1..=32767).contains(&len) {
            return Err(EINVAL);
        }
        let (uid, extra) = (key.uid, len.saturating_sub(key.data.len));
        self.keys.quota(uid, extra)?;
        let data = Blob::import(&mut self.mem, &self.tasks[self.current].space, ptr, len)?;
        let key = &mut self.keys.items[index];
        core::mem::replace(&mut key.data, data).release(&mut self.mem);
        key.expires = 0;
        Ok(())
    }

    pub fn collect_keys(&mut self) {
        if self.keys.live == 0 {
            return;
        }
        let mut roots = 0;
        for task in self.tasks.iter().filter(|t| t.alive()) {
            roots |= task.keys.roots();
            let uid = task.id.uid;
            for class in [Class::Uid(uid), Class::UidSession(uid)] {
                if let Some(i) = self.keys.special(class) {
                    roots |= bit(i);
                }
            }
        }
        let retired = self.keys.live & !self.keys.closure(roots);
        self.keys.live &= !retired;
        for i in members(retired) {
            let key = core::mem::replace(&mut self.keys.items[i], Key::EMPTY);
            key.label.release(&mut self.mem);
            key.data.release(&mut self.mem);
        }
    }
}
