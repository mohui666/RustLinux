//! Registered files refer to opened descriptions and survive close or
//! numeric reuse. A ring cannot register another ring and form an fd cycle.
use super::*;

const FILES_ADD: u32 = 2;
const FILES_REMOVE: u32 = 3;
const EVENT_ADD: u32 = 4;
const EVENT_REMOVE: u32 = 5;
const FILES_UPDATE: u32 = 6;
const PROBE: u32 = 8;
const OPS: usize = 63;

impl Kernel<'_> {
    pub(super) fn register_uring(
        &mut self,
        slot: usize,
        op: u32,
        ptr: usize,
        count: usize,
    ) -> Result<usize> {
        let ring = &self.files.events.uring.rings[slot];
        if ring.pages.flags & SINGLE_ISSUER != 0 && ring.issuer != self.tasks[self.current].pid {
            return Err(EEXIST);
        }
        match op {
            PROBE => {
                if count > 256 {
                    return Err(EINVAL);
                }
                let n = count.min(OPS);
                let mut storage = [0u8; 16 + 8 * OPS];
                let buf = &mut storage[..16 + 8 * n];
                let space = &mut self.tasks[self.current].space;
                space.read(ptr, buf)?;
                if buf.iter().any(|b| *b != 0) {
                    return Err(EINVAL);
                }
                buf[0] = (OPS - 1) as u8;
                buf[1] = n as u8;
                for (op, entry) in buf[16..].as_chunks_mut::<8>().0.iter_mut().enumerate() {
                    entry[0] = op as u8;
                    entry[2] = u8::from(submit::supported(op));
                }
                space.write(&mut self.mem, ptr, buf)?;
            }
            EVENT_ADD => {
                if count != 1 {
                    return Err(EINVAL);
                }
                if ring.notifier.is_some() {
                    return Err(EBUSY);
                }
                let mut buf = [0; 4];
                self.tasks[self.current].space.read(ptr, &mut buf)?;
                let target = self.file(u32::from_le_bytes(buf) as usize)?;
                if !matches!(
                    self.files.events.objects[target],
                    Some(Event::Counter { .. })
                ) {
                    return Err(EINVAL);
                }
                self.files.retain(target);
                self.files.events.uring.rings[slot].notifier = Some(target);
            }
            EVENT_REMOVE | FILES_REMOVE if ptr != 0 || count != 0 => return Err(EINVAL),
            EVENT_REMOVE => {
                let old = self.files.events.uring.rings[slot]
                    .notifier
                    .take()
                    .ok_or(ENXIO)?;
                let _ = self.put_file(old, None);
            }
            FILES_REMOVE => {
                if ring.count == 0 {
                    return Err(ENXIO);
                }
                let ring = &mut self.files.events.uring.rings[slot];
                ring.count = 0;
                let old = core::mem::replace(&mut ring.fixed, [None; FIXED_FILES]);
                for index in old.into_iter().flatten() {
                    let _ = self.put_file(index, None);
                }
            }
            FILES_ADD | FILES_UPDATE => {
                return self.uring_files(slot, ptr, count, op == FILES_UPDATE);
            }
            _ => return Err(EOPNOTSUPP),
        }
        Ok(0)
    }

    fn uring_files(
        &mut self,
        slot: usize,
        ptr: usize,
        count: usize,
        update: bool,
    ) -> Result<usize> {
        if count == 0 {
            return Err(EINVAL);
        }
        if count > FIXED_FILES || (!update && count > self.fd_limit()) {
            return Err(EMFILE);
        }
        let ring = &self.files.events.uring.rings[slot];
        let space = &self.tasks[self.current].space;
        let (offset, source) = if update {
            if ring.count == 0 {
                return Err(ENXIO);
            }
            let mut header = [[0; 8]; 2];
            space.read(ptr, header.as_flattened_mut())?;
            let [offset, source] = header.map(usize::from_le_bytes);
            if offset > u32::MAX as usize || offset + count > ring.count {
                return Err(EINVAL);
            }
            (offset, source)
        } else {
            if ring.count != 0 {
                return Err(EBUSY);
            }
            (0, ptr)
        };
        let mut raw = [[0; 4]; FIXED_FILES];
        space.read(source, raw[..count].as_flattened_mut())?;
        let mut fixed = [None; FIXED_FILES];
        let mut done = 0;
        for (i, val) in raw[..count].iter().enumerate() {
            let fd = i32::from_le_bytes(*val);
            fixed[i] = match fd {
                -1 => None,
                -2 if update => ring.fixed[offset + i],
                _ => match self.file(fd as usize) {
                    Ok(idx) if !matches!(self.files.events.objects[idx], Some(Event::Uring(_))) => {
                        Some(idx)
                    }
                    _ if update && i != 0 => break,
                    _ => return Err(EBADF),
                },
            };
            done += 1;
        }
        // Hold all replacements before releasing any previous references.
        for &index in fixed[..done].iter().flatten() {
            self.files.retain(index);
        }
        for (i, &index) in fixed[..done].iter().enumerate() {
            let place = &mut self.files.events.uring.rings[slot].fixed[offset + i];
            if let Some(old) = core::mem::replace(place, index) {
                let _ = self.put_file(old, None);
            }
        }
        if update {
            Ok(done)
        } else {
            self.files.events.uring.rings[slot].count = done;
            Ok(0)
        }
    }
}
