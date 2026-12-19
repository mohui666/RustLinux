//! Linux add_key, request_key and keyctl for user payloads and keyrings.
//! No external request-key helper runs inside this kernel.
use super::*;
use crate::memory::Space;
use core::fmt::Write;

fn read_name<'a>(space: &Space, addr: usize, out: &'a mut [u8; PAGE]) -> Result<&'a [u8]> {
    // Descriptions are NUL-terminated byte strings. Never probe a page
    // following the NUL, even at the upper end of the user mapping.
    let mut pos = 0;
    while pos < PAGE {
        let p = addr.checked_add(pos).ok_or(EFAULT)?;
        let end = PAGE.min(pos + PAGE - p % PAGE);
        space.read(p, &mut out[pos..end])?;
        if let Some(len) = out[pos..end].iter().position(|&b| b == 0) {
            return Ok(&out[..pos + len]);
        }
        pos = end;
    }
    Err(ENAMETOOLONG)
}
fn is_ring(space: &Space, ptr: usize) -> Result<bool> {
    match space.cstr(ptr, &mut [0; 32])? {
        "user" => Ok(false),
        "keyring" => Ok(true),
        "" => Err(EINVAL),
        s if s.starts_with('.') => Err(EPERM),
        _ => Err(ENODEV),
    }
}

impl Kernel<'_> {
    fn add_key(&mut self, [kind, desc, ptr, len, dest, _]: [usize; 6]) -> Result<usize> {
        let t = &self.tasks[self.current];
        let ring = is_ring(&t.space, kind)?;
        if desc == 0 || ring && len != 0 || !ring && !(1..=32767).contains(&len) {
            return Err(EINVAL);
        }
        let mut name = [0; PAGE];
        let label = read_name(&t.space, desc, &mut name)?;
        if label.is_empty() {
            return Err(EINVAL);
        }
        if ring && label.starts_with(b".") {
            return Err(EPERM);
        }
        let parent = self.lookup_ring(dest, true, WRITE_KEY)?;
        if !ring
            && let Some(i) = self.keys.child(parent, false, label)
            && self.keys.items[i].valid(self.now()).is_ok()
        {
            let serial = self.keys.items[i].serial as usize;
            self.lookup_key(serial, false, WRITE_KEY)?;
            self.update_payload(i, ptr, len)?;
            return Ok(serial);
        }
        let i = self.new_key(if ring { Class::Ring } else { Class::User }, label)?;
        if !ring {
            self.update_payload(i, ptr, len)?;
        }
        self.keys.link(parent, i, false)?;
        Ok(self.keys.items[i].serial as usize)
    }

    fn search_key(
        &mut self,
        source: Option<usize>,
        kind: usize,
        desc: usize,
        dest: usize,
        info: usize,
    ) -> Result<usize> {
        let mut name = [0; PAGE];
        let space = &self.tasks[self.current].space;
        let ring = is_ring(space, kind)?;
        let label = read_name(space, desc, &mut name)?;
        if info != 0 {
            read_name(space, info, &mut [0; PAGE])?;
        }
        let start = if let Some(src) = source {
            let i = self.lookup_ring(src, false, SEARCH)?;
            Some((
                i,
                (src as i32) < 0
                    || self
                        .keys
                        .possessed(&self.tasks[self.current], i, self.now()),
            ))
        } else {
            None
        };
        let parent = if dest as i32 != 0 {
            Some(self.lookup_ring(dest, true, WRITE_KEY)?)
        } else {
            None
        };
        let found = self
            .keys
            .find_key(&self.tasks[self.current], start, self.now(), ring, label);
        if info != 0 && found == Err(ENOKEY) {
            return Err(EOPNOTSUPP);
        }
        let i = found?;
        let serial = self.keys.items[i].serial as usize;
        if let Some(parent) = parent {
            self.lookup_key(serial, false, LINK_KEY)?;
            self.keys.link(parent, i, false)?;
        }
        Ok(serial)
    }

    fn read_key(&mut self, id: usize, ptr: usize, len: usize, describe: bool) -> Result<usize> {
        let i = self.lookup_key(id, false, if describe { VIEW } else { READ_KEY })?;
        let key = &self.keys.items[i];
        let space = &mut self.tasks[self.current].space;
        if !describe && !key.ring() {
            if ptr != 0 && len >= key.data.len {
                key.data.export(&mut self.mem, space, ptr)?;
            }
            return Ok(key.data.len);
        }
        let mut data = [0; PAGE + 64];
        let used = if describe {
            let kind = if key.ring() { "keyring" } else { "user" };
            let mut text = crate::syscall::Text::new();
            write!(text, "{kind};{};{};{:08x};", key.uid, key.gid, key.perm)
                .map_err(|_| EOVERFLOW)?;
            let prefix = text.as_bytes();
            data[..prefix.len()].copy_from_slice(prefix);
            let end = prefix.len() + key.label.len;
            data[prefix.len()..end].copy_from_slice(key.label.name());
            end + 1
        } else {
            if ptr != 0 && !len.is_multiple_of(4) {
                return Err(EINVAL);
            }
            for (word, j) in data
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(members(key.links))
            {
                *word = self.keys.items[j].serial.to_le_bytes();
            }
            key.links.count_ones() as usize * 4
        };
        if ptr != 0 && len >= used {
            space.write(&mut self.mem, ptr, &data[..used])?;
        }
        Ok(used)
    }

    fn set_key_owner(&mut self, id: usize, uid: u32, gid: u32) -> Result<()> {
        let i = self.lookup_key(id, false, SETATTR)?;
        let actor = &self.tasks[self.current].id;
        let key = &self.keys.items[i];
        let uid = if uid == u32::MAX { key.uid } else { uid };
        let gid = if gid == u32::MAX { key.gid } else { gid };
        if (key.uid != uid || key.gid != gid && !actor.in_group(gid)) && !actor.has(caps::SYS_ADMIN)
        {
            return Err(EACCES);
        }
        if uid != key.uid {
            self.keys.quota(uid, key.cost())?;
        }
        self.keys.items[i].uid = uid;
        self.keys.items[i].gid = gid;
        Ok(())
    }
    fn invalidate_key(&mut self, index: usize) {
        for task in &mut self.tasks {
            let a = &mut task.keys;
            for slot in [&mut a.thread, &mut a.process, &mut a.session] {
                if *slot == Some(index) {
                    *slot = None;
                }
            }
        }
        for key in &mut self.keys.items {
            key.links &= !bit(index);
        }
        // Invalidate even a UID root, removing the final implicit reference.
        self.keys.items[index].class = Class::Ring;
    }

    fn keyctl(&mut self, [cmd, id, b, c, d, _]: [usize; 6]) -> Result<usize> {
        match cmd as u32 {
            0 => {
                let i = self.lookup_ring(id, b as i32 != 0, SEARCH)?;
                return Ok(self.keys.items[i].serial as usize);
            }
            1 => {
                let mut name = [0; PAGE];
                let label = if id == 0 {
                    None
                } else {
                    Some(read_name(&self.tasks[self.current].space, id, &mut name)?)
                };
                let i = self.join_session(label)?;
                return Ok(self.keys.items[i].serial as usize);
            }
            2 => {
                let i = self.lookup_key(id, false, WRITE_KEY)?;
                self.update_payload(i, b, c)?;
            }
            3 => {
                let i = match self.lookup_key(id, false, WRITE_KEY) {
                    Err(EACCES) => self.lookup_key(id, false, SETATTR)?,
                    other => other?,
                };
                let key = &mut self.keys.items[i];
                key.revoked = true;
                key.links = 0;
                core::mem::replace(&mut key.data, Blob::EMPTY).release(&mut self.mem);
            }
            4 => self.set_key_owner(id, b as u32, c as u32)?,
            5 => {
                let perms = b as u32;
                if perms & !0x3f3f_3f3f != 0 {
                    return Err(EINVAL);
                }
                let i = self.lookup_key(id, false, SETATTR)?;
                let actor = &self.tasks[self.current].id;
                if actor.fsuid != self.keys.items[i].uid && !actor.has(caps::SYS_ADMIN) {
                    return Err(EACCES);
                }
                self.keys.items[i].perm = perms;
            }
            6 | 11 => return self.read_key(id, b, c, cmd as u32 == 6),
            7 => {
                let ring = self.lookup_ring(id, true, WRITE_KEY)?;
                self.keys.items[ring].links = 0;
            }
            8 => {
                let ring = self.lookup_ring(b, true, WRITE_KEY)?;
                let key = self.lookup_key(id, true, LINK_KEY)?;
                self.keys.link(ring, key, false)?;
            }
            9 => {
                let ring = self.lookup_ring(b, false, WRITE_KEY)?;
                let key = self.lookup_key(id, false, 0)?;
                if self.keys.items[ring].links & bit(key) == 0 {
                    return Err(ENOENT);
                }
                self.keys.items[ring].links &= !bit(key);
            }
            10 => return self.search_key(Some(id), b, c, d, 0),
            15 => {
                let i = self.lookup_key(id, false, SETATTR)?;
                let secs = b as u32 as usize;
                self.keys.items[i].expires = if secs == 0 {
                    0
                } else {
                    self.now().saturating_add(secs)
                };
            }
            21 => {
                let i = self.lookup_key(id, false, SEARCH)?;
                self.invalidate_key(i);
            }
            30 => {
                if d & !1 != 0 {
                    return Err(EINVAL);
                }
                let key = self.lookup_key(id, false, LINK_KEY)?;
                let source = self.lookup_ring(b, false, WRITE_KEY)?;
                let dest = self.lookup_ring(c, false, WRITE_KEY)?;
                if self.keys.items[source].links & bit(key) == 0 {
                    return Err(ENOENT);
                }
                if source != dest {
                    self.keys.link(dest, key, d == 1)?;
                    self.keys.items[source].links &= !bit(key);
                }
            }
            _ => return Err(EOPNOTSUPP),
        }
        Ok(0)
    }

    pub fn key_call(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        self.collect_keys();
        let result = match op {
            ADD_KEY => self.add_key(args),
            REQUEST_KEY => self.search_key(None, args[0], args[1], args[3], args[2]),
            KEYCTL => self.keyctl(args),
            _ => Err(ENOSYS),
        };
        self.collect_keys();
        result
    }
}
