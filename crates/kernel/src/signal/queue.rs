//! Standard signals coalesce. Real-time signals retain their sender and
//! value in arrival order, with lower signal numbers taking priority.
use super::*;

#[derive(Default, Clone, Copy)]
pub(super) struct Info {
    pub(super) code: i32,
    pub(super) pid: u32,
    pub(super) uid: u32,
    pub(super) value: usize,
    pub(super) fault: bool,
}
impl Info {
    pub(super) fn bytes(self, sig: usize) -> [u8; 128] {
        let mut data = [0; 128];
        data[..4].copy_from_slice(&(sig as u32).to_le_bytes());
        data[8..12].copy_from_slice(&self.code.to_le_bytes());
        if self.fault {
            data[16..24].copy_from_slice(&self.value.to_le_bytes());
        } else {
            data[16..20].copy_from_slice(&self.pid.to_le_bytes());
            data[20..24].copy_from_slice(&self.uid.to_le_bytes());
            data[24..32].copy_from_slice(&self.value.to_le_bytes());
        }
        data
    }
}

#[derive(Default, Clone, Copy)]
pub(super) struct Pending {
    pub(super) bits: u64,
    standard: [Info; 31],
    rt: [(usize, Info); QUEUE_LEN],
    count: usize,
}

impl Pending {
    pub(super) fn clear(&mut self, sig: usize) {
        self.bits &= !bit(sig);
        if sig >= 32 {
            let mut keep = 0;
            for j in 0..self.count {
                if self.rt[j].0 != sig {
                    self.rt[keep] = self.rt[j];
                    keep += 1;
                }
            }
            self.count = keep;
        }
    }
    pub(super) fn push(&mut self, sig: usize, info: Info, limit: u64) -> Result<()> {
        if sig < 32 {
            if self.bits & bit(sig) == 0 || info.fault {
                self.standard[sig - 1] = info;
            }
        } else {
            if self.count >= QUEUE_LEN || self.count as u64 >= limit {
                return Err(EAGAIN);
            }
            self.rt[self.count] = (sig, info);
            self.count += 1;
        }
        self.bits |= bit(sig);
        Ok(())
    }
    pub(super) fn pop(&mut self, sig: usize) -> Info {
        self.bits &= !bit(sig);
        if sig < 32 {
            return self.standard[sig - 1];
        }
        if let Some(i) = self.rt[..self.count].iter().position(|q| q.0 == sig) {
            let info = self.rt[i].1;
            self.rt.copy_within(i + 1..self.count, i);
            self.count -= 1;
            if self.rt[..self.count].iter().any(|q| q.0 == sig) {
                self.bits |= bit(sig);
            }
            return info;
        }
        Info::default()
    }
}

impl Task {
    /// Used by the scheduler, TTY and child-status transitions.
    pub fn post(&mut self, sig: usize) {
        if !(1..=64).contains(&sig) {
            return;
        }
        // A kernel-origin signal always has a pending bit, even if user
        // queuing is at its limit and its sender record cannot be queued.
        if self
            .enqueue(
                sig,
                Info {
                    code: 128,
                    ..Info::default()
                },
            )
            .is_err()
        {
            self.signals.pending.bits |= bit(sig);
            self.wake_for_signal(sig);
        }
    }
    pub fn post_exit(&mut self, sig: usize, pid: usize, uid: u16, status: i32) {
        if sig != CHILD {
            self.post(sig);
            return;
        }
        if self.signals.actions[CHILD - 1].handler == 1 {
            return;
        }
        // Exit codes use the wait-status high byte. A fatal signal lives
        // in the low seven bits and is delivered unshifted in si_status.
        let signal = status & 0x7f;
        let (code, value) = if signal != 0 {
            (2, signal)
        } else {
            (1, status >> 8 & 255)
        };
        self.post_child(pid, uid, code, value as usize);
    }
    pub(super) fn post_child(&mut self, pid: usize, uid: u16, code: i32, value: usize) {
        let info = Info {
            pid: pid as u32,
            uid: uid.into(),
            code,
            value,
            fault: false,
        };
        // SIGCHLD uses a preallocated standard signal slot.
        if self.enqueue(CHILD, info).is_err() {
            self.post(CHILD);
        }
    }
    pub fn fault_signal(&mut self, sig: usize, addr: usize) {
        if !(1..=31).contains(&sig) {
            return;
        }
        let action = &mut self.signals.actions[sig - 1];
        if action.handler == 1 || self.signals.mask & bit(sig) != 0 {
            *action = Action::default();
            self.signals.mask &= !bit(sig);
        }
        let code = if sig == 11 && self.frame.vector == 14 && self.frame.error & 1 != 0 {
            2
        } else {
            1
        };
        let info = Info {
            code,
            value: addr,
            fault: true,
            ..Info::default()
        };
        // Standard synchronous faults use a fixed slot in Pending.
        if self.enqueue(sig, info).is_err() {
            self.post(9);
        }
    }
    fn job_control(&mut self, sig: usize) {
        if sig == 18 || sig == 9 {
            self.signals.pending.bits &= !STOP_MASK;
            if matches!(self.state, State::Stopped(_)) && (sig == 9 || !self.trace.attached) {
                self.signals.continued = sig == 18;
                self.state = State::Ready;
            }
        } else if (19..=22).contains(&sig) {
            self.signals.pending.clear(18);
        }
    }
    fn enqueue(&mut self, sig: usize, info: Info) -> Result<()> {
        if sig == 0 || matches!(self.state, State::Free | State::Zombie(_)) {
            return Ok(());
        }
        self.job_control(sig);
        if self.signals.actions[sig - 1].ignored(sig)
            && self.signals.mask & bit(sig) == 0
            && self.signals.wait_mask() & bit(sig) == 0
            && !self.trace.attached
        {
            return Ok(());
        }
        self.signals.pending.push(sig, info, self.limits[11][0])?;
        self.wake_for_signal(sig);
        Ok(())
    }
    fn wake_for_signal(&mut self, sig: usize) {
        // A parent parked in vfork must stay asleep until the caller
        // releases the shared address space, even with a pending signal.
        if !matches!(
            self.state,
            State::Ready | State::Io | State::Wait(_) | State::Sleep(_)
        ) {
            return;
        }
        if self.signals.wait_mask() & bit(sig) != 0 {
            if self.state == State::Io {
                self.state = State::Ready;
            }
            return;
        }
        if !self.pending_signal() {
            return;
        }
        if matches!(self.state, State::Wait(_) | State::Io) && !(19..=22).contains(&sig) {
            let restart = self.signals.actions[sig - 1].flags & RESTART != 0
                && matches!(
                    self.frame.rax,
                    READ | WRITE
                        | READV
                        | WRITEV
                        | ACCEPT
                        | ACCEPT4
                        | RECVFROM
                        | SENDTO
                        | SENDMSG
                        | RECVMSG
                        | WAIT4
                        | WAITID
                );
            if !restart {
                self.tty_wait = None;
                self.select_until = None;
                self.signals.wait = None;
                self.frame.rip = self.frame.rip.wrapping_add(2);
                self.frame.rax = self
                    .batch
                    .take()
                    .filter(|batch| batch.completed != 0)
                    .map_or(EINTR as usize, |batch| batch.completed);
                self.interrupt_wait();
            }
        }
        self.state = State::Ready;
    }
}
impl Kernel<'_> {
    pub(super) fn group_leader(&self, i: usize) -> usize {
        let t = &self.tasks[i];
        if t.tgid == t.pid {
            return i;
        }
        self.tasks
            .iter()
            .position(|p| p.pid == t.tgid && p.state != State::Free)
            .unwrap_or(i)
    }

    fn publish_pending(&mut self, leader: usize) {
        let tgid = self.tasks[leader].tgid;
        let bits = self.tasks[leader].signals.process.bits;
        for t in self
            .tasks
            .iter_mut()
            .filter(|t| t.tgid == tgid && t.state != State::Free)
        {
            t.signals.shared_bits = bits;
        }
    }

    pub(super) fn take_info(&mut self, i: usize, sig: usize) -> Info {
        if self.tasks[i].signals.pending.bits & bit(sig) != 0 {
            return self.tasks[i].signals.pending.pop(sig);
        }
        let leader = self.group_leader(i);
        let info = self.tasks[leader].signals.process.pop(sig);
        self.publish_pending(leader);
        info
    }

    // A process signal remains on the shared queue until one eligible
    // thread accepts it. A waiter may start after all threads blocked it.
    pub(super) fn post_process(&mut self, leader: usize, sig: usize, info: Info) -> Result<()> {
        if sig == 0 {
            return Ok(());
        }
        let tgid = self.tasks[leader].tgid;
        let mut first_live = None;
        let mut available = None;
        let mut waiting = None;
        let mut rt_count = self.tasks[leader].signals.process.count;
        for (idx, t) in self.tasks.iter().enumerate() {
            if t.tgid != tgid || matches!(t.state, State::Free | State::Zombie(_)) {
                continue;
            }
            rt_count += t.signals.pending.count;
            first_live.get_or_insert(idx);
            if t.signals.wait_mask() & bit(sig) != 0 {
                waiting.get_or_insert(idx);
            }
            if t.signals.mask & bit(sig) == 0
                && matches!(
                    t.state,
                    State::Ready | State::Io | State::Wait(_) | State::Sleep(_)
                )
            {
                available.get_or_insert(idx);
            }
        }
        let target = waiting.or(available).or(first_live).ok_or(ESRCH)?;
        let t = &self.tasks[target];
        if t.signals.actions[sig - 1].ignored(sig)
            && t.signals.mask & bit(sig) == 0
            && waiting.is_none()
            && !t.trace.attached
        {
            return Ok(());
        }
        let limit = t.limits[11][0];
        if sig >= 32 && rt_count as u64 >= limit {
            return Err(EAGAIN);
        }
        self.tasks[leader].signals.process.push(sig, info, limit)?;
        self.publish_pending(leader);
        self.tasks[target].wake_for_signal(sig);
        Ok(())
    }

    fn job_notification(&mut self, subject: usize, code: i32, sig: usize) {
        let t = &self.tasks[subject];
        let (ppid, pid, uid) = (t.ppid, t.pid, t.id.uid);
        for p in self
            .tasks
            .iter_mut()
            .filter(|p| p.tgid == ppid && p.state != State::Free)
        {
            if p.pid == ppid && p.signals.actions[CHILD - 1].flags & 1 == 0 {
                p.post_child(pid, uid, code, sig);
            }
            if matches!(p.state, State::Wait(_)) {
                p.state = State::Ready;
            }
        }
    }
    pub(super) fn stop_task(&mut self, i: usize, sig: usize, traced: bool) {
        let subject = if traced { i } else { self.group_leader(i) };
        let group = self.tasks[i].tgid;
        for j in 0..self.tasks.len() {
            let t = &mut self.tasks[j];
            if (traced && j != i)
                || t.tgid != group
                || matches!(t.state, State::Free | State::Zombie(_) | State::Vfork(_))
            {
                continue;
            }
            t.signals.continued = false;
            t.state = State::Stopped(if j == subject { sig } else { 0 });
            self.release_screen(j);
        }
        self.job_notification(subject, if traced { 4 } else { 5 }, sig);
    }

    fn group_job_control(&mut self, i: usize, sig: usize) {
        if !matches!(sig, 9 | 18..=22) {
            return;
        }
        let leader = self.group_leader(i);
        let tgid = self.tasks[i].tgid;
        let resumed = sig == 18
            && matches!(self.tasks[leader].state, State::Stopped(_))
            && !self.tasks[leader].trace.attached;
        let process = &mut self.tasks[leader].signals.process;
        if sig == 9 || sig == 18 {
            process.bits &= !STOP_MASK;
        } else {
            process.clear(18);
        }
        let bits = process.bits;
        for t in self
            .tasks
            .iter_mut()
            .filter(|t| t.tgid == tgid && t.state != State::Free)
        {
            t.signals.shared_bits = bits;
            t.job_control(sig);
        }
        if resumed {
            self.job_notification(leader, 6, 18);
        }
    }
    pub(super) fn send_signal(&mut self, op: usize, [a, b, c, d]: [usize; 4]) -> Result<usize> {
        let from = &self.tasks[self.current];
        let scoped = matches!(op, TGKILL | TGSIGQUEUEINFO);
        let (tid, sig, ptr) = if scoped { (b, c, d) } else { (a, b, c) };
        let directed = op == TKILL || scoped;
        if sig > 64
            || (directed && (tid as i32) <= 0)
            || (matches!(op, TGKILL | SIGQUEUEINFO | TGSIGQUEUEINFO) && (a as i32) <= 0)
        {
            return Err(EINVAL);
        }
        let target = a as i32;
        let gid = from.group;
        let tgid = from.tgid;
        let session = from.session;
        let sender = from.id;
        let mut info = Info {
            pid: tgid as u32,
            uid: sender.uid.into(),
            code: if directed { -6 } else { 0 },
            ..Info::default()
        };
        if matches!(op, SIGQUEUEINFO | TGSIGQUEUEINFO) {
            let mut data = [0; 128];
            from.space.read(ptr, &mut data)?;
            info.code = i32::from_le_bytes(data[8..12].try_into().map_err(|_| EINVAL)?);
            if (info.code >= 0 || info.code == -6) && a != tgid {
                return Err(EPERM);
            }
            info.value = usize::from_le_bytes(data[24..32].try_into().map_err(|_| EINVAL)?);
        }
        let mut result = Err(ESRCH);
        for i in 0..self.tasks.len() {
            let t = &self.tasks[i];
            if matches!(t.state, State::Free | State::Zombie(_)) {
                continue;
            }
            if directed {
                if t.pid != tid || scoped && t.tgid != a {
                    continue;
                }
            } else if t.pid != t.tgid
                || !match target {
                    0 => t.group == gid,
                    -1 => t.tgid != 1 && t.tgid != tgid,
                    x if x < 0 => t.group == x.unsigned_abs() as usize,
                    _ => t.tgid == target as usize,
                }
            {
                continue;
            }
            let allowed = t.tgid == tgid
                || sender.euid == 0
                || [sender.uid, sender.euid]
                    .iter()
                    .any(|u| *u == t.id.uid || *u == t.id.saved_uid)
                || (sig == 18 && t.session == session);
            if !allowed || (t.tgid == 1 && sig == 9) {
                if result.is_err() {
                    result = Err(EPERM);
                }
                continue;
            }
            self.group_job_control(i, sig);
            let sent = if directed {
                self.tasks[i].enqueue(sig, info)
            } else {
                self.post_process(i, sig, info)
            }
            .map(|()| 0);
            if result.is_err() {
                result = sent;
            }
        }
        result
    }
}
