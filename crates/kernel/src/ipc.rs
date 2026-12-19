//! System V IPC. IDs include a generation, even for key IPC_PRIVATE.
//! One CPU serializes each operation. Sleeping calls retry without applying
//! any partial semaphore vector, consuming a message or losing a wakeup.
use crate::{
    memory::Memory,
    process::{Kernel, State, Task},
    system::{Credentials, caps},
};
use shared::abi::*;
const SETS: usize = 8;
const SEMS: usize = 16;
const PAGES: usize = 16;
const MAX_MSG: usize = 1024;
const MSGS: usize = 16;
const CREATE: usize = 0o1000;
const EXCLUSIVE: usize = 0o2000;
const NOWAIT: usize = 0o4000;
const UNDO: usize = 0o10000;
const RMID: usize = 0;
const SET: usize = 1;
const IPC_STAT: usize = 2;

#[derive(Default, Clone, Copy)]
struct Perm {
    used: bool,
    generation: u16,
    key: i32,
    uid: u32,
    gid: u32,
    creator: u32,
    group: u32,
    mode: u16,
    created: u32,
}
impl Perm {
    fn access(&self, id: Credentials, rights: u16) -> Result<()> {
        let shift = if id.euid == self.uid || id.euid == self.creator {
            6
        } else if [self.group, self.gid]
            .iter()
            .any(|g| *g == id.egid || id.groups[..id.count].contains(g))
        {
            3
        } else {
            0
        };
        if id.has(caps::IPC_OWNER) || (self.mode >> shift) & rights == rights {
            Ok(())
        } else {
            Err(EACCES)
        }
    }
    fn owner(&self, id: Credentials) -> Result<()> {
        if id.euid == self.creator || id.euid == self.uid {
            Ok(())
        } else {
            id.require(caps::SYS_ADMIN)
        }
    }
    // ipc64_perm occupies 48 bytes in each of the three x86-64 descriptors.
    fn record<const LEN: usize>(&self) -> [u8; LEN] {
        let mut out = [0; LEN];
        out[..4].copy_from_slice(&self.key.to_le_bytes());
        for (dst, val) in out[4..].as_chunks_mut::<4>().0.iter_mut().zip([
            self.uid,
            self.gid,
            self.creator,
            self.group,
            u32::from(self.mode),
            u32::from(self.generation),
        ]) {
            dst.copy_from_slice(&val.to_le_bytes());
        }
        out
    }
    fn set(&mut self, t: &Task, addr: usize, now: u32) -> Result<()> {
        self.owner(t.id)?;
        let mut buf = [0u8; 24];
        t.space.read(addr, &mut buf)?;
        let w = buf.as_chunks::<4>().0;
        let uid = u32::from_le_bytes(w[1]);
        let gid = u32::from_le_bytes(w[2]);
        if uid == u32::MAX || gid == u32::MAX {
            return Err(EINVAL);
        }
        if !t.id.has(caps::SYS_ADMIN) && (uid != t.id.euid || gid != t.id.egid) {
            return Err(EPERM);
        }
        self.uid = uid;
        self.gid = gid;
        self.mode = u32::from_le_bytes(w[5]) as u16 & 0o777;
        self.created = now;
        Ok(())
    }
}
#[derive(Clone, Copy, Default)]
struct Object<T> {
    perm: Perm,
    data: T,
}
struct Table<T>([Object<T>; SETS]);
impl<T: Copy + Default> Default for Table<T> {
    fn default() -> Self {
        Self([Object::default(); SETS])
    }
}
impl<T: Copy + Default> Table<T> {
    fn lookup(&mut self, id: usize) -> Result<&mut Object<T>> {
        let obj = &mut self.0[id % SETS];
        if id / SETS != obj.perm.generation as usize || !obj.perm.used {
            Err(EIDRM)
        } else {
            Ok(obj)
        }
    }
    fn acquire(
        &mut self,
        key: usize,
        flags: usize,
        user: Credentials,
        now: u32,
        create: impl FnOnce() -> Result<T>,
    ) -> Result<usize> {
        if key as i32 != 0 {
            if let Some((idx, obj)) = self
                .0
                .iter()
                .enumerate()
                .find(|(_, o)| o.perm.used && o.perm.key == key as i32)
            {
                if flags & (CREATE | EXCLUSIVE) == CREATE | EXCLUSIVE {
                    return Err(EEXIST);
                }
                obj.perm
                    .access(user, ((flags | flags >> 3 | flags >> 6) & 7) as u16)?;
                return Ok(idx + SETS * obj.perm.generation as usize);
            }
            if flags & CREATE == 0 {
                return Err(ENOENT);
            }
        }
        let idx = self.0.iter().position(|o| !o.perm.used).ok_or(ENOSPC)?;
        let generation = self.0[idx].perm.generation.wrapping_add(1).max(1);
        let perm = Perm {
            used: true,
            generation,
            key: key as i32,
            uid: user.euid,
            gid: user.egid,
            creator: user.euid,
            group: user.egid,
            mode: flags as u16 & 0o777,
            created: now,
        };
        self.0[idx] = Object {
            perm,
            data: create()?,
        };
        Ok(idx + SETS * generation as usize)
    }
}
#[derive(Default, Clone, Copy)]
struct Sem {
    values: [u16; SEMS],
    pids: [u32; SEMS],
    count: usize,
    changed: u32,
}
#[derive(Default, Clone, Copy)]
struct Undo {
    set: usize,
    pid: usize,
    values: [i32; SEMS],
}
#[derive(Default, Clone, Copy)]
struct Queue {
    sent: u32,
    received: u32,
    sender: u32,
    receiver: u32,
}
struct Message {
    queue: usize,
    kind: isize,
    len: usize,
    order: u64,
    data: [u8; MAX_MSG],
}
impl Default for Message {
    fn default() -> Self {
        Self {
            queue: 0,
            kind: 0,
            len: 0,
            order: 0,
            data: [0; MAX_MSG],
        }
    }
}
#[derive(Default, Clone, Copy)]
struct Segment {
    frames: [usize; PAGES],
    size: usize,
    removed: bool,
    creator: u32,
    last: u32,
    attached: u32,
    detached: u32,
}
impl Segment {
    fn pages(&self) -> &[usize] {
        &self.frames[..self.size.div_ceil(PAGE)]
    }
}
#[derive(Default)]
pub struct Ipc {
    sem: Table<Sem>,
    queues: Table<Queue>,
    seg: Table<Segment>,
    messages: [Message; MSGS],
    undo: [Undo; 32],
    sequence: u64,
}
impl Ipc {
    pub fn collect(&mut self, mem: &mut Memory) {
        for obj in &mut self.seg.0 {
            if obj.perm.used && obj.data.removed && mem.references(obj.data.frames[0]) == 1 {
                mem.release_segment(obj.data.pages());
                obj.perm.used = false;
            }
        }
    }
    pub fn exit(&mut self, mem: &mut Memory, pid: usize) {
        for adj in self.undo.iter_mut().filter(|u| u.pid == pid) {
            if let Ok(s) = self.sem.lookup(adj.set) {
                for (v, delta) in s.data.values.iter_mut().zip(adj.values) {
                    *v = (i32::from(*v) + delta).clamp(0, 32767) as u16;
                }
            }
            *adj = Undo::default();
        }
        self.collect(mem);
    }
}
fn blocking(t: &mut Task, flags: usize, error: isize) -> Result<usize> {
    if flags & NOWAIT != 0 {
        return Err(error);
    }
    t.state = State::Io;
    Ok(0)
}
impl Kernel<'_> {
    pub fn ipc(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        let [id, b, c, d, ..] = args;
        let now = self.now() as u32;
        let t = &mut self.tasks[self.current];
        let ipc = &mut self.ipc;
        t.sem_wait = None;
        match op {
            SEMGET => {
                if b > SEMS {
                    return Err(EINVAL);
                }
                let id = ipc.sem.acquire(id, c, t.id, now, || {
                    if b == 0 {
                        Err(EINVAL)
                    } else {
                        Ok(Sem {
                            count: b,
                            ..Sem::default()
                        })
                    }
                })?;
                if ipc.sem.lookup(id)?.data.count < b {
                    return Err(EINVAL);
                }
                Ok(id)
            }
            MSGGET => ipc
                .queues
                .acquire(id, b, t.id, now, || Ok(Queue::default())),
            SHMGET => {
                let id = ipc.seg.acquire(id, c, t.id, now, || {
                    if !(1..=PAGE * PAGES).contains(&b) {
                        return Err(EINVAL);
                    }
                    let mut segment = Segment {
                        size: b,
                        creator: t.tgid as u32,
                        ..Segment::default()
                    };
                    self.mem
                        .create_segment(&mut segment.frames[..b.div_ceil(PAGE)])?;
                    Ok(segment)
                })?;
                if ipc.seg.lookup(id)?.data.size < b {
                    return Err(EINVAL);
                }
                Ok(id)
            }
            SEMOP | SEMTIMEDOP => {
                let deadline = if op == SEMTIMEDOP && d != 0 {
                    if let Some(end) = t.sem_until.take() {
                        Some(end)
                    } else {
                        let mut data = [0; 16];
                        t.space.read(d, &mut data)?;
                        Some(
                            crate::timer::monotonic_ns().saturating_add(crate::time::decode(data)?),
                        )
                    }
                } else {
                    None
                };
                self.semop(id, c, b, deadline)
            }
            SEMCTL => self.semctl(id, b, c, d),
            MSGSND | MSGRCV | MSGCTL => self.message(op, args),
            SHMAT | SHMDT | SHMCTL => self.segment(op, id, b, c),
            _ => Err(EINVAL),
        }
    }
    fn semop(&mut self, id: usize, count: usize, p: usize, deadline: Option<u64>) -> Result<usize> {
        let now = self.now() as u32;
        if count == 0 {
            return Err(EINVAL);
        }
        if count > SEMS {
            return Err(E2BIG);
        }
        let t = &mut self.tasks[self.current];
        let obj = self.ipc.sem.lookup(id)?;
        let mut ops = [0u8; SEMS * 6];
        t.space.read(p, &mut ops[..count * 6])?;
        let mut next = obj.data;
        let mut undo = [0i32; SEMS];
        for op in ops[..count * 6].as_chunks::<6>().0 {
            let index = u16::from_le_bytes([op[0], op[1]]) as usize;
            if index >= next.count {
                return Err(EFBIG);
            }
            let delta = i16::from_le_bytes([op[2], op[3]]) as i32;
            let flags = u16::from_le_bytes([op[4], op[5]]) as usize;
            obj.perm.access(t.id, if delta == 0 { 4 } else { 2 })?;
            let value = i32::from(next.values[index]) + delta;
            if value > 32767 {
                return Err(ERANGE);
            }
            if value < 0 || delta == 0 && value != 0 {
                if flags & NOWAIT == 0 {
                    if deadline.is_some_and(|end| crate::timer::monotonic_ns() >= end) {
                        return Err(EAGAIN);
                    }
                    t.sem_until = deadline;
                    t.sem_wait = Some((id, index, delta == 0));
                }
                return blocking(t, flags, EAGAIN);
            }
            if flags & UNDO != 0 {
                undo[index] -= delta;
            }
            next.values[index] = value as u16;
            next.pids[index] = t.tgid as u32;
        }
        if undo.iter().any(|&n| n != 0) {
            let entries = &mut self.ipc.undo;
            let index = entries
                .iter()
                .position(|u| u.pid == t.undo_id && u.set == id)
                .or_else(|| entries.iter().position(|u| u.pid == 0))
                .ok_or(ENOSPC)?;
            let mut adj = entries[index];
            adj.pid = t.undo_id;
            adj.set = id;
            for (val, delta) in adj.values.iter_mut().zip(undo) {
                *val += delta;
                if val.unsigned_abs() > 32767 {
                    return Err(ERANGE);
                }
            }
            entries[index] = adj;
        }
        next.changed = now;
        obj.data = next;
        Ok(0)
    }
    fn semctl(&mut self, id: usize, num: usize, cmd: usize, arg: usize) -> Result<usize> {
        let now = self.now() as u32;
        let t = &mut self.tasks[self.current];
        let o = self.ipc.sem.lookup(id)?;
        let s = &mut o.data;
        if matches!(cmd, 11 | 12 | 14..=16) && num >= s.count {
            return Err(EINVAL);
        }
        let mut record = o.perm.record::<104>();
        match cmd {
            RMID => {
                o.perm.owner(t.id)?;
                o.perm.used = false;
                for adj in self.ipc.undo.iter_mut().filter(|u| u.set == id) {
                    *adj = Undo::default();
                }
            }
            SET => o.perm.set(t, arg, now)?,
            IPC_STAT => {
                o.perm.access(t.id, 4)?;
                record[48..56].copy_from_slice(&u64::from(s.changed).to_le_bytes());
                record[64..72].copy_from_slice(&u64::from(o.perm.created).to_le_bytes());
                record[80..88].copy_from_slice(&s.count.to_le_bytes());
                t.space.write(&mut self.mem, arg, &record)?;
            }
            11..=15 => {
                o.perm.access(t.id, 4)?;
                match cmd {
                    11 => return Ok(s.pids[num] as usize),
                    12 => return Ok(s.values[num] as usize),
                    13 => {
                        let addr = arg;
                        for (dst, v) in record.as_chunks_mut::<2>().0.iter_mut().zip(s.values) {
                            dst.copy_from_slice(&v.to_le_bytes());
                        }
                        t.space.write(&mut self.mem, addr, &record[..2 * s.count])?;
                    }
                    _ => {
                        return Ok(self
                            .tasks
                            .iter()
                            .filter(|task| {
                                task.sem_wait == Some((id, num, cmd == 15))
                                    && task.state == State::Io
                            })
                            .count());
                    }
                }
            }
            16 | 17 => {
                o.perm.access(t.id, 2)?;
                let mut values = s.values;
                if cmd == 16 {
                    let value = arg as u32;
                    if value > 32767 {
                        return Err(ERANGE);
                    }
                    values[num] = value as u16;
                } else {
                    let address = arg;
                    t.space.read(address, &mut record[..s.count * 2])?;
                    for (v, word) in values
                        .iter_mut()
                        .take(s.count)
                        .zip(record.as_chunks::<2>().0)
                    {
                        *v = u16::from_le_bytes(*word);
                        if *v > 32767 {
                            return Err(ERANGE);
                        }
                    }
                }
                for adj in self.ipc.undo.iter_mut().filter(|u| u.set == id) {
                    if cmd == 16 {
                        adj.values[num] = 0;
                    } else {
                        adj.values.fill(0);
                    }
                }
                s.values = values;
                if cmd == 16 {
                    s.pids[num] = t.tgid as u32;
                } else {
                    s.pids[..s.count].fill(t.tgid as u32);
                }
                o.perm.created = now;
            }
            _ => return Err(EINVAL),
        }
        Ok(0)
    }
    fn message(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        let [id, p, b, d, e, _] = args;
        let now = self.now() as u32;
        let t = &mut self.tasks[self.current];
        let o = self.ipc.queues.lookup(id)?;
        let q = &mut o.data;
        let pool = &mut self.ipc.messages;
        match op {
            MSGSND => {
                let flags = d;
                o.perm.access(t.id, 2)?;
                if b > MAX_MSG {
                    return Err(EINVAL);
                }
                let mut word = [0; 8];
                t.space.read(p, &mut word)?;
                let kind = isize::from_le_bytes(word);
                if kind <= 0 {
                    return Err(EINVAL);
                }
                let Some(slot) = pool.iter_mut().find(|msg| msg.queue == 0) else {
                    return blocking(t, flags, EAGAIN);
                };
                t.space
                    .read(p.checked_add(8).ok_or(EFAULT)?, &mut slot.data[..b])?;
                self.ipc.sequence += 1;
                slot.kind = kind;
                slot.len = b;
                slot.queue = id;
                slot.order = self.ipc.sequence;
                q.sent = now;
                q.sender = t.tgid as u32;
            }
            MSGRCV => {
                o.perm.access(t.id, 4)?;
                let dest = p;
                let kind = d as isize;
                let flags = e;
                let msg = pool
                    .iter_mut()
                    .filter(|m| {
                        m.queue == id
                            && match kind {
                                0 => true,
                                k if k < 0 => m.kind as usize <= k.unsigned_abs(),
                                _ if flags & 0o20000 != 0 => m.kind != kind,
                                _ => m.kind == kind,
                            }
                    })
                    .min_by_key(|m| (if kind < 0 { m.kind } else { 0 }, m.order));
                let Some(msg) = msg else {
                    return blocking(t, flags, ENOMSG);
                };
                if msg.len > b && flags & 0o10000 == 0 {
                    return Err(E2BIG);
                }
                let n = msg.len.min(b);
                t.space.check_write(&mut self.mem, dest, n + 8)?;
                t.space
                    .write(&mut self.mem, dest, &msg.kind.to_le_bytes())?;
                t.space.write(&mut self.mem, dest + 8, &msg.data[..n])?;
                msg.queue = 0;
                q.received = now;
                q.receiver = t.tgid as u32;
                return Ok(n);
            }
            MSGCTL => match p {
                RMID => {
                    o.perm.owner(t.id)?;
                    o.perm.used = false;
                    for msg in pool.iter_mut().filter(|m| m.queue == id) {
                        msg.queue = 0;
                    }
                }
                SET => o.perm.set(t, b, now)?,
                IPC_STAT => {
                    o.perm.access(t.id, 4)?;
                    let mut r = o.perm.record::<120>();
                    let messages = pool.iter().filter(|m| m.queue == id);
                    let n = messages.clone().count();
                    let total = messages.map(|m| m.len).sum::<usize>();
                    for (slot, value) in r[48..].as_chunks_mut::<8>().0.iter_mut().zip([
                        q.sent as usize,
                        q.received as usize,
                        o.perm.created as usize,
                        total,
                        n,
                        MAX_MSG * MSGS,
                    ]) {
                        slot.copy_from_slice(&value.to_le_bytes());
                    }
                    r[96..100].copy_from_slice(&q.sender.to_le_bytes());
                    r[100..104].copy_from_slice(&q.receiver.to_le_bytes());
                    t.space.write(&mut self.mem, b, &r)?;
                }
                _ => return Err(EINVAL),
            },
            _ => return Err(EINVAL),
        }
        Ok(0)
    }
    fn segment(&mut self, op: usize, id: usize, b: usize, c: usize) -> Result<usize> {
        let now = self.now() as u32;
        let t = &mut self.tasks[self.current];
        if op == SHMDT {
            let p = id;
            let frame = t.space.segment_at(p)?;
            let obj = self
                .ipc
                .seg
                .0
                .iter_mut()
                .find(|o| o.perm.used && o.data.frames[0] == frame)
                .ok_or(EINVAL)?;
            t.space.detach(&mut self.mem, p, obj.data.pages())?;
            obj.data.last = t.tgid as u32;
            obj.data.detached = now;
            self.ipc.collect(&mut self.mem);
            return Ok(0);
        }
        let o = self.ipc.seg.lookup(id)?;
        let seg = &mut o.data;
        if op == SHMAT {
            let flags = c;
            let p = b;
            if seg.removed {
                return Err(EIDRM);
            }
            let readonly = flags & 0o10000 != 0;
            o.perm.access(t.id, if readonly { 4 } else { 6 })?;
            let hint = if flags & 0o20000 != 0 {
                p / PAGE * PAGE
            } else {
                p
            };
            let address = t.space.attach(&mut self.mem, hint, seg.pages(), readonly)?;
            seg.last = t.tgid as u32;
            seg.attached = now;
            return Ok(address);
        } else {
            let p = c;
            match b {
                RMID => {
                    o.perm.owner(t.id)?;
                    o.perm.key = 0;
                    seg.removed = true;
                    self.ipc.collect(&mut self.mem);
                }
                SET => o.perm.set(t, p, now)?,
                IPC_STAT => {
                    o.perm.access(t.id, 4)?;
                    let mut r = o.perm.record::<112>();
                    for (slot, value) in r[48..].as_chunks_mut::<8>().0.iter_mut().zip([
                        seg.size,
                        seg.attached as usize,
                        seg.detached as usize,
                        o.perm.created as usize,
                    ]) {
                        slot.copy_from_slice(&value.to_le_bytes());
                    }
                    let count = self.mem.references(seg.frames[0]) - 1;
                    r[80..84].copy_from_slice(&seg.creator.to_le_bytes());
                    r[84..88].copy_from_slice(&seg.last.to_le_bytes());
                    r[88..96].copy_from_slice(&count.to_le_bytes());
                    t.space.write(&mut self.mem, p, &r)?;
                }
                _ => return Err(EINVAL),
            }
        }
        Ok(0)
    }
}
