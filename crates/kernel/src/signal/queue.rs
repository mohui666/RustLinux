//! Standard signals coalesce. Real-time signals retain their sender and
//! value in arrival order, with lower signal numbers taking priority.
use super::*;
const SIGSYS: usize = 31;

#[derive(Clone, Copy)]
enum Recipients {
    Thread { tid: usize, tgid: Option<usize> },
    Process(usize),
    Group(usize),
    Others,
}
impl Recipients {
    fn matches(self, candidate: &Task, caller: usize) -> bool {
        match self {
            Self::Thread { tid, tgid } => {
                candidate.pid == tid && tgid.is_none_or(|n| candidate.tgid == n)
            }
            Self::Process(pid) => candidate.pid == pid && candidate.pid == candidate.tgid,
            Self::Group(group) => candidate.group == group && candidate.pid == candidate.tgid,
            Self::Others => {
                candidate.pid == candidate.tgid && candidate.tgid != 1 && candidate.tgid != caller
            }
        }
    }
    fn directed(self) -> bool {
        matches!(self, Self::Thread { .. })
    }
}

#[derive(Default, Clone, Copy)]
pub(super) struct Info {
    pub(super) code: i32,
    pub(super) errno: i32,
    pub(super) pid: u32,
    pub(super) uid: u32,
    pub(super) value: usize,
    pub(super) fault: bool,
    pub(super) pkey: u32,
    pub(super) timer: bool,
    pub(super) child_time: [usize; 2],
}
impl Info {
    pub(super) fn bytes(self, sig: usize) -> [u8; 128] {
        let mut data = [0; 128];
        data[..4].copy_from_slice(&(sig as u32).to_le_bytes());
        data[4..8].copy_from_slice(&self.errno.to_le_bytes());
        data[8..12].copy_from_slice(&self.code.to_le_bytes());
        if self.fault {
            data[16..24].copy_from_slice(&self.value.to_le_bytes());
            if sig == 11 && self.code == 4 {
                data[32..36].copy_from_slice(&self.pkey.to_le_bytes());
            } else if sig == SIGSYS {
                data[24..28].copy_from_slice(&self.pid.to_le_bytes());
                data[28..32].copy_from_slice(&self.uid.to_le_bytes());
            }
        } else {
            data[16..20].copy_from_slice(&self.pid.to_le_bytes());
            data[20..24].copy_from_slice(&self.uid.to_le_bytes());
            data[24..32].copy_from_slice(&self.value.to_le_bytes());
            if sig == CHILD && (1..=6).contains(&self.code) {
                data[32..40].copy_from_slice(&self.child_time[0].to_le_bytes());
                data[40..48].copy_from_slice(&self.child_time[1].to_le_bytes());
            }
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
    fn charged(&self) -> usize {
        self.rt[..self.count]
            .iter()
            .filter(|(_, info)| !info.timer)
            .count()
    }
    pub(super) fn add_overrun(&mut self, sig: usize, id: u32, count: u64) -> bool {
        if self.bits & bit(sig) == 0 {
            return false;
        }
        let info = if sig < 32 {
            &mut self.standard[sig - 1]
        } else {
            let Some((_, info)) = self.rt[..self.count]
                .iter_mut()
                .find(|(s, info)| *s == sig && info.timer && info.pid == id)
            else {
                return false;
            };
            info
        };
        if !info.timer || info.pid != id {
            return false;
        }
        info.uid = u64::from(info.uid)
            .saturating_add(count)
            .min(i32::MAX as u64) as u32;
        true
    }
    pub(super) fn remove_timers(&mut self, id: Option<u32>) {
        let remove = |info: Info| info.timer && id.is_none_or(|n| n == info.pid);
        for (index, info) in self.standard.iter().enumerate() {
            if remove(*info) {
                self.bits &= !bit(index + 1);
            }
        }
        let mut kept = 0;
        let mut retained = 0;
        for index in 0..self.count {
            let (sig, info) = self.rt[index];
            if remove(info) {
                self.bits &= !bit(sig);
            } else {
                self.rt[kept] = (sig, info);
                kept += 1;
                retained |= bit(sig);
            }
        }
        self.bits |= retained;
        self.count = kept;
    }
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
            if self.count >= QUEUE_LEN || !info.timer && self.count as u64 >= limit {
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
    // Synchronous faults must be delivered even with a blocked or
    // ignored disposition. Replace any coalesced asynchronous instance.
    fn force_signal(&mut self, sig: usize, info: Info) {
        let action = &mut self.signals.actions[sig - 1];
        if action.handler == 1 || self.signals.mask & bit(sig) != 0 {
            *action = Action::default();
            self.signals.mask &= !bit(sig);
        }
        self.signals.pending.clear(sig);
        if self.enqueue(sig, info).is_err() {
            self.post(9);
        }
    }
    pub fn seccomp_trap(&mut self, data: u32, arch: u32) {
        // Reuse the two 32-bit payload words for si_syscall and si_arch.
        self.force_signal(
            SIGSYS,
            Info {
                code: 1,
                errno: data as i32,
                value: self.frame.rip,
                pid: self.frame.rax as u32,
                uid: arch,
                fault: true,
                ..Info::default()
            },
        );
    }
    pub fn fault_signal(&mut self, sig: usize, addr: usize) {
        if !(1..=31).contains(&sig) {
            return;
        }
        let protection = sig == 11 && self.frame.vector == 14;
        let code = if protection && self.frame.error & 32 != 0 {
            4 // SEGV_PKUERR
        } else if sig == 7 || (protection && self.frame.error & 1 != 0) {
            2
        } else {
            1
        };
        let info = Info {
            code,
            value: addr,
            pkey: if code == 4 { self.space.pkey(addr) } else { 0 },
            fault: true,
            ..Info::default()
        };
        self.force_signal(sig, info);
    }
    fn job_control(&mut self, sig: usize) {
        if sig == 18 || sig == 9 {
            self.signals.pending.bits &= !STOP_MASK;
            if matches!(self.state, State::Stopped(_)) && (sig == 9 || !self.trace.attached) {
                self.resume_wait();
                self.signals.continued = sig == 18;
                self.state = State::Ready;
            }
        } else if (19..=22).contains(&sig) {
            self.signals.pending.clear(18);
        }
    }
    pub(super) fn enqueue(&mut self, sig: usize, info: Info) -> Result<()> {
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
        let stopping = (19..=22).contains(&sig) && self.signals.actions[sig - 1].handler == 0;
        let retrying = self.state == State::Ready
            && (self.delay.is_some()
                || self.select_until.is_some()
                || self.futex.is_some()
                || self.socket_wait.is_some());
        if !stopping && (matches!(self.state, State::Wait(_) | State::Io) || retrying) {
            let restart = self.socket_wait.is_none()
                && self.signals.actions[sig - 1].flags & RESTART != 0
                && (matches!(
                    self.frame.rax,
                    FLOCK
                        | READ
                        | WRITE
                        | READV
                        | WRITEV
                        | PREADV2
                        | PWRITEV2
                        | MQ_TIMEDSEND
                        | MQ_TIMEDRECEIVE
                        | ACCEPT
                        | ACCEPT4
                        | CONNECT
                        | RECVFROM
                        | SENDTO
                        | SENDMSG
                        | RECVMSG
                        | WAIT4
                        | WAITID
                ) || self.frame.rax == FCNTL && matches!(self.frame.rsi, 7 | 38)
                    || self
                        .futex
                        .as_ref()
                        .is_some_and(|wait| self.frame.rax != FUTEX || wait.deadline.is_none()));
            if restart {
                // A signal handler may wait on another futex. Never
                // leave the old registration active across the handler.
                self.futex = None;
            } else {
                self.interrupt_blocked();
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

    pub(super) fn publish_pending(&mut self, leader: usize) {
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
        let leader = self.group_leader(i);
        let info = if self.tasks[i].signals.pending.bits & bit(sig) != 0 {
            self.tasks[i].signals.pending.pop(sig)
        } else {
            let info = self.tasks[leader].signals.process.pop(sig);
            self.publish_pending(leader);
            info
        };
        self.tasks[leader].signals.posix.delivered(info);
        info
    }

    // A timer reserves one realtime notification when it is created.
    // Count that reservation once, even while its signal is pending.
    pub(super) fn queued_resources(&self, uid: u32) -> u64 {
        self.tasks
            .iter()
            .filter(|t| t.alive() && t.id.uid == uid)
            .map(|task| {
                let s = &task.signals;
                (s.pending.charged() + s.process.charged() + s.posix.count()) as u64
            })
            .sum()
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
        for (idx, t) in self.tasks.iter().enumerate() {
            if t.tgid != tgid || matches!(t.state, State::Free | State::Zombie(_)) {
                continue;
            }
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
        self.tasks[leader].signals.process.push(sig, info, limit)?;
        self.publish_pending(leader);
        self.tasks[target].wake_for_signal(sig);
        Ok(())
    }

    /// PDEATHSIG applies to the process containing the requesting thread.
    /// The sender is the departing parent, including after reparenting.
    pub(crate) fn notify_parent_death(&mut self, exiting: usize, recipient: usize, sig: usize) {
        let leader = self.group_leader(recipient);
        let parent = &self.tasks[exiting];
        let info = Info {
            pid: parent.tgid as u32,
            uid: parent.id.uid,
            ..Info::default()
        };
        self.group_job_control(leader, sig);
        if self.post_process(leader, sig, info) == Err(EAGAIN) {
            self.tasks[recipient].post(sig);
        }
    }

    pub fn notify_mqueue(&mut self, tgid: usize, sig: usize, value: u64) {
        if !(1..=64).contains(&sig) {
            return;
        }
        let Some(leader) = self
            .tasks
            .iter()
            .position(|t| t.pid == tgid && t.tgid == tgid && t.state != State::Free)
        else {
            return;
        };
        let recipient = &self.tasks[leader];
        if sig >= 32 && self.queued_resources(recipient.id.uid) >= recipient.limits[11][0] {
            return;
        }
        let from = &self.tasks[self.current];
        let info = Info {
            code: -3, // SI_MESGQ
            pid: from.tgid as u32,
            uid: from.id.uid,
            value: value as usize,
            ..Info::default()
        };
        self.group_job_control(leader, sig);
        let _ = self.post_process(leader, sig, info);
    }

    pub fn notify_exit(&mut self, ppid: usize, sig: usize, pid: usize, uid: u32, status: i32) {
        // Wait status contains either an exit code in the high byte or
        // the fatal signal in the low seven bits.
        let (code, value) = if status & 0x7f == 0 {
            (1, status >> 8 & 255)
        } else if status & 0x80 == 0 {
            (2, status & 0x7f)
        } else {
            (3, status & 0x7f)
        };
        self.notify_child(ppid, sig, pid, uid, code, value as usize);
    }

    fn notify_child(
        &mut self,
        ppid: usize,
        sig: usize,
        pid: usize,
        uid: u32,
        code: i32,
        value: usize,
    ) {
        if !(1..=64).contains(&sig) {
            return;
        }
        let Some(parent) = self
            .tasks
            .iter()
            .position(|t| t.pid == ppid && t.state != State::Free)
        else {
            return;
        };
        let action = self.tasks[parent].signals.actions[sig - 1];
        if sig == CHILD && (action.handler == 1 || code >= 4 && action.flags & 1 != 0) {
            return;
        }
        let mut info = Info {
            pid: pid as u32,
            uid,
            code,
            value,
            ..Info::default()
        };
        if let Some(index) = self.tasks.iter().position(|t| t.pid == pid) {
            let [user, system, ..] = self.group_times(index);
            info.child_time = [user, system];
        }
        self.group_job_control(parent, sig);
        if self.post_process(parent, sig, info) == Err(EAGAIN) {
            // A nonstandard realtime clone exit notification still wakes
            // the parent when its realtime queue is already full.
            self.tasks[parent].post(sig);
        }
    }

    fn job_notification(&mut self, subject: usize, code: i32, sig: usize) {
        let t = &self.tasks[subject];
        let (ppid, pid, uid) = (t.ppid, t.pid, t.id.uid);
        self.notify_child(ppid, CHILD, pid, uid, code, sig);
        for p in self
            .tasks
            .iter_mut()
            .filter(|p| p.tgid == ppid && p.state != State::Free)
        {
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
            if !traced && matches!(t.state, State::Io | State::Ready) {
                t.stop_wait();
            }
            t.signals.continued = false;
            t.state = State::Stopped(if j == subject { sig } else { 0 });
            self.release_screen(j);
        }
        self.job_notification(subject, if traced { 4 } else { 5 }, sig);
    }

    pub(super) fn group_job_control(&mut self, i: usize, sig: usize) {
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
    pub fn pidfd_signal(
        &mut self,
        pid: usize,
        thread: bool,
        sig: usize,
        ptr: usize,
        flags: usize,
    ) -> Result<usize> {
        let sig = sig as u32 as usize;
        let flags = flags as u32;
        if sig > 64 || !matches!(flags, 0 | 1 | 2 | 4) {
            return Err(EINVAL);
        }
        let from = &self.tasks[self.current];
        let directed = flags == 1 || flags == 0 && thread;
        let mut info = Info {
            pid: from.tgid as u32,
            uid: from.id.uid,
            code: if directed { -6 } else { 0 },
            ..Info::default()
        };
        if ptr != 0 {
            let mut raw = [0; 128];
            from.space.read(ptr, &mut raw)?;
            let w = raw.as_chunks::<4>().0;
            if u32::from_le_bytes(w[0]) as usize != sig {
                return Err(EINVAL);
            }
            info.errno = i32::from_le_bytes(w[1]);
            info.code = i32::from_le_bytes(w[2]);
            if (info.code >= 0 || info.code == -6) && (from.pid != pid || flags == 4) {
                return Err(EPERM);
            }
            info.pid = u32::from_le_bytes(w[4]);
            info.uid = u32::from_le_bytes(w[5]);
            info.value = usize::from_le_bytes(raw.as_chunks::<8>().0[3]);
        }
        let target = if flags == 4 {
            // A pidfd for a process group leader identifies that PGID,
            // even if the leader itself has subsequently been reaped.
            Recipients::Group(pid)
        } else if directed {
            Recipients::Thread {
                tid: pid,
                tgid: None,
            }
        } else {
            let t = self
                .tasks
                .iter()
                .find(|t| t.pid == pid && t.state != State::Free)
                .ok_or(ESRCH)?;
            Recipients::Process(t.tgid)
        };
        self.route_signal(target, sig, info)
    }
    pub(super) fn send_signal(&mut self, op: usize, [a, b, c, d]: [usize; 4]) -> Result<usize> {
        let from = &self.tasks[self.current];
        let scoped = matches!(op, TGKILL | TGSIGQUEUEINFO);
        let (tid, sig, ptr) = if scoped { (b, c, d) } else { (a, b, c) };
        let directed = op == TKILL || scoped;
        let sig = sig as u32 as usize;
        if sig > 64
            || (directed && (tid as i32) <= 0)
            || (matches!(op, TGKILL | SIGQUEUEINFO | TGSIGQUEUEINFO) && (a as i32) <= 0)
        {
            return Err(EINVAL);
        }
        let target = if directed {
            Recipients::Thread {
                tid: tid as u32 as usize,
                tgid: scoped.then_some(a as u32 as usize),
            }
        } else {
            match a as i32 {
                0 => Recipients::Group(from.group),
                -1 => Recipients::Others,
                i32::MIN => return Err(ESRCH),
                x if x < 0 => Recipients::Group(x.unsigned_abs() as usize),
                pid => Recipients::Process(pid as usize),
            }
        };
        let mut info = Info {
            pid: from.tgid as u32,
            uid: from.id.uid,
            code: if directed { -6 } else { 0 },
            ..Info::default()
        };
        if matches!(op, SIGQUEUEINFO | TGSIGQUEUEINFO) {
            let mut data = [0; 128];
            from.space.read(ptr, &mut data)?;
            let words = data.as_chunks::<4>().0;
            info.errno = i32::from_le_bytes(words[1]);
            info.code = i32::from_le_bytes(words[2]);
            if (info.code >= 0 || info.code == -6) && a != from.tgid {
                return Err(EPERM);
            }
            info.value = usize::from_le_bytes(data.as_chunks::<8>().0[3]);
        }
        self.route_signal(target, sig, info)
    }
    fn route_signal(&mut self, target: Recipients, sig: usize, info: Info) -> Result<usize> {
        let from = &self.tasks[self.current];
        let directed = target.directed();
        let tgid = from.tgid;
        let sender = from.id;
        let session = from.session;
        let mut result = Err(ESRCH);
        for i in 0..self.tasks.len() {
            let t = &self.tasks[i];
            if t.state == State::Free || !target.matches(t, tgid) {
                continue;
            }
            let allowed = t.tgid == tgid
                || sender.has(crate::system::caps::KILL)
                || [sender.uid, sender.euid]
                    .iter()
                    .any(|u| *u == t.id.uid || *u == t.id.saved_uid)
                || (sig == 18 && t.session == session);
            if !allowed || !self.landlock_signal(t) || (t.tgid == 1 && sig == 9) {
                if result.is_err() {
                    result = Err(EPERM);
                }
                continue;
            }
            if sig == 0
                || matches!(t.state, State::Zombie(_))
                    && (directed || !self.tasks.iter().any(|m| m.tgid == t.tgid && m.alive()))
            {
                // A zombie still has a PID until it is reaped.
                result = Ok(0);
                continue;
            }
            if sig >= 32 && self.queued_resources(t.id.uid) >= t.limits[11][0] {
                if result.is_err() {
                    result = Err(EAGAIN);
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
