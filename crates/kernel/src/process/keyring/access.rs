//! Permission checks distinguish possession through a searchable keyring
//! path from ownership by filesystem uid or group.
use super::*;
use core::fmt::Write;

impl Store {
    fn roots(&self, t: &Task) -> [Option<usize>; 3] {
        [
            t.keys.thread,
            t.keys.process,
            t.keys
                .session
                .or_else(|| self.special(Class::UidSession(t.id.uid))),
        ]
    }

    fn walk(
        &self,
        t: &Task,
        root: usize,
        possessed: bool,
        now: usize,
        matches: impl Fn(usize, &Key) -> bool,
    ) -> Option<usize> {
        let mut level = bit(root);
        let mut seen = 0;
        while level != 0 {
            seen |= level;
            let mut next = 0;
            for i in members(level) {
                let key = &self.items[i];
                if key.valid(now).is_err() || !key.allows(&t.id, possessed, SEARCH) {
                    continue;
                }
                if matches(i, key) {
                    return Some(i);
                }
                next |= key.links;
            }
            level = next & !seen;
        }
        None
    }
    pub(super) fn possessed(&self, t: &Task, index: usize, now: usize) -> bool {
        self.roots(t)
            .into_iter()
            .flatten()
            .any(|root| self.walk(t, root, true, now, |i, _| i == index).is_some())
    }
    pub(super) fn find_key(
        &self,
        t: &Task,
        start: Option<(usize, bool)>,
        now: usize,
        ring: bool,
        label: &[u8],
    ) -> Result<usize> {
        let matches = |_: usize, k: &Key| k.ring() == ring && k.label.name() == label;
        let found = if let Some((root, pos)) = start {
            self.walk(t, root, pos, now, matches)
        } else {
            self.roots(t)
                .into_iter()
                .flatten()
                .find_map(|root| self.walk(t, root, true, now, matches))
        };
        found.ok_or(ENOKEY)
    }
    pub(super) fn child(&self, ring: usize, is_ring: bool, label: &[u8]) -> Option<usize> {
        members(self.items[ring].links).find(|&i| {
            let key = &self.items[i];
            key.ring() == is_ring && key.label.name() == label
        })
    }
    pub(super) fn link(&mut self, ring: usize, index: usize, exclusive: bool) -> Result<()> {
        let key = &self.items[index];
        if key.ring() {
            if self.closure(bit(index)) & bit(ring) != 0 {
                return Err(EDEADLK);
            }
            // There are no back edges. Bound the chain of subrings that
            // would have to be traversed below the new link.
            let mut level = bit(index);
            for _ in 0..6 {
                level = members(level).fold(0, |bits, i| bits | self.items[i].links);
            }
            if members(level).any(|i| self.items[i].ring()) {
                return Err(ELOOP);
            }
        }
        if let Some(old) = self.child(ring, key.ring(), key.label.name()) {
            if exclusive {
                return Err(EEXIST);
            }
            self.items[ring].links &= !bit(old);
        } else {
            self.quota(self.items[ring].uid, 4)?;
        }
        self.items[ring].links |= bit(index);
        Ok(())
    }
}

impl Kernel<'_> {
    fn uid_ring(&mut self, session: bool) -> Result<usize> {
        let uid = self.tasks[self.current].id.uid;
        let class = if session {
            Class::UidSession(uid)
        } else {
            Class::Uid(uid)
        };
        if let Some(i) = self.keys.special(class) {
            return Ok(i);
        }
        let mut name = crate::syscall::Text::new();
        let prefix = if session { "_uid_ses" } else { "_uid" };
        write!(name, "{prefix}.{uid}").map_err(|_| EINVAL)?;
        let user = if session {
            Some(self.uid_ring(false)?)
        } else {
            None
        };
        let index = self.new_key(class, name.as_bytes())?;
        if let Some(user) = user {
            self.keys.items[index].links = bit(user);
        }
        Ok(index)
    }
    pub(super) fn join_session(&mut self, name: Option<&[u8]>) -> Result<usize> {
        let ring = if let Some(name) = name {
            if name.starts_with(b".") {
                return Err(EPERM);
            }
            let t = &self.tasks[self.current];
            let found = members(self.keys.live).find(|&i| {
                let key = &self.keys.items[i];
                key.class == Class::Named
                    && key.label.name() == name
                    && key.valid(self.now()).is_ok()
                    && key.allows(&t.id, self.keys.possessed(t, i, self.now()), SEARCH)
            });
            match found {
                Some(i) => i,
                None => self.new_key(Class::Named, name)?,
            }
        } else {
            self.new_key(Class::Session, b"_ses")?
        };
        self.tasks[self.current].keys.session = Some(ring);
        Ok(ring)
    }
    fn resolve_key(&mut self, raw: usize, create: bool) -> Result<usize> {
        let t = &self.tasks[self.current];
        let id = raw as i32;
        match id {
            THREAD | PROCESS => {
                let existing = if id == THREAD {
                    t.keys.thread
                } else {
                    t.keys.process
                };
                if let Some(i) = existing {
                    return Ok(i);
                }
                if !create {
                    return Err(ENOKEY);
                }
                let group = t.tgid;
                if id == THREAD {
                    let i = self.new_key(Class::Thread, b"_tid")?;
                    self.tasks[self.current].keys.thread = Some(i);
                    Ok(i)
                } else {
                    let i = self.new_key(Class::Process, b"_pid")?;
                    for t in self
                        .tasks
                        .iter_mut()
                        .filter(|t| t.alive() && t.tgid == group)
                    {
                        t.keys.process = Some(i);
                    }
                    Ok(i)
                }
            }
            SESSION => match t.keys.session {
                Some(i) => Ok(i),
                None if create => self.join_session(None),
                None => self.uid_ring(true),
            },
            UID | UID_SESSION => self.uid_ring(id == UID_SESSION),
            -8 | -7 => Err(ENOKEY),
            ..=0 => Err(EINVAL),
            _ => members(self.keys.live)
                .find(|&i| self.keys.items[i].serial == id as u32)
                .ok_or(ENOKEY),
        }
    }
    pub(super) fn lookup_key(&mut self, id: usize, create: bool, need: u32) -> Result<usize> {
        let index = self.resolve_key(id, create)?;
        if need != 0 {
            let t = &self.tasks[self.current];
            let key = &self.keys.items[index];
            key.valid(self.now())?;
            let owned = (id as i32) < 0 || self.keys.possessed(t, index, self.now());
            if !(key.allows(&t.id, owned, need) || owned && need == READ_KEY) {
                return Err(EACCES);
            }
        }
        Ok(index)
    }
    pub(super) fn lookup_ring(&mut self, id: usize, create: bool, need: u32) -> Result<usize> {
        let index = self.lookup_key(id, create, need)?;
        if self.keys.items[index].ring() {
            Ok(index)
        } else {
            Err(ENOTDIR)
        }
    }
}
