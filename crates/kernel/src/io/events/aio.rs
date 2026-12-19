//! Native Linux AIO. Regular files use the same positioned I/O path as
//! synchronous syscalls and can complete inline. POLL requests retain their
//! descriptions and complete later, on readiness or explicit cancellation.
mod ring;
mod submit;
use super::*;
use ready::ERR;
use ring::Ring;

const CONTEXTS: usize = 16;
const REQUESTS: usize = 128;

#[derive(Clone, Copy)]
struct Completion {
    data: u64,
    object: usize,
    notifier: Option<usize>,
}

#[derive(Clone, Copy)]
struct Pending {
    slot: usize,
    target: usize,
    submitter: usize,
    mask: u32,
    completion: Completion,
}

pub(super) struct Aio {
    contexts: [Ring; CONTEXTS],
    polls: [Option<Pending>; REQUESTS],
    active: usize,
}

impl Aio {
    pub(super) const fn new() -> Self {
        Self {
            contexts: [const { Ring::EMPTY }; CONTEXTS],
            polls: [None; REQUESTS],
            active: 0,
        }
    }
}

impl Kernel<'_> {
    pub fn aio_call(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        let [a, b, c, ..] = args;
        if op == IO_SETUP {
            let slots = &mut self.files.events.aio.contexts;
            let slot = slots.iter().position(|r| r.root == 0).ok_or(EAGAIN)?;
            slots[slot] = Ring::create(
                &mut self.tasks[self.current].space,
                &mut self.mem,
                slot,
                a as u32 as usize,
                b,
            )?;
            return Ok(0);
        }
        let space = &self.tasks[self.current].space;
        let slot = self
            .files
            .events
            .aio
            .contexts
            .iter()
            .position(|r| r.root != 0 && r.root == space.root() && r.base == a)
            .ok_or(EINVAL)?;
        let ring = &mut self.files.events.aio.contexts[slot];
        if op == IO_DESTROY {
            self.destroy_aio(self.current, slot)?;
            return Ok(0);
        }
        ring.sync(slot)?;
        match op {
            IO_SUBMIT => self.submit_aio(slot, b, c),
            IO_CANCEL => self.cancel_aio(slot, b),
            IO_GETEVENTS | IO_PGETEVENTS => self.get_aio(op, slot, args),
            _ => Err(ENOSYS),
        }
    }

    /// AIO state belongs to the mm. An exec or exit in a CLONE_VM peer
    /// must not destroy a context still in use by another task.
    pub fn release_aio(&mut self, task: usize) {
        let root = self.tasks[task].space.root();
        if root == 0 || self.mem.references(root) != 1 {
            return;
        }
        for slot in 0..CONTEXTS {
            if self.files.events.aio.contexts[slot].root == root {
                let _ = self.destroy_aio(task, slot);
            }
        }
    }

    fn destroy_aio(&mut self, task: usize, slot: usize) -> Result<()> {
        for pos in 0..REQUESTS {
            if self.files.events.aio.polls[pos].is_some_and(|p| p.slot == slot) {
                self.finish_poll(pos, 0);
            }
        }
        let ring = core::mem::replace(&mut self.files.events.aio.contexts[slot], Ring::EMPTY);
        ring.destroy(&mut self.tasks[task].space, &mut self.mem)
    }

    fn cancel_aio(&mut self, slot: usize, object: usize) -> Result<usize> {
        let mut key = [0; 4];
        self.tasks[self.current]
            .space
            .read(object.checked_add(8).ok_or(EFAULT)?, &mut key)?;
        if key != [0; 4] {
            return Err(EINVAL);
        }
        let pos = self
            .files
            .events
            .aio
            .polls
            .iter()
            .position(|p| p.is_some_and(|p| p.slot == slot && p.completion.object == object))
            .ok_or(EINVAL)?;
        // Modern Linux delivers cancellation through the ring. The third
        // io_cancel argument is unused even when it is not NULL.
        self.finish_poll(pos, 0);
        Err(EINPROGRESS)
    }

    fn finish_poll(&mut self, pos: usize, mask: u32) {
        let aio = &mut self.files.events.aio;
        let Some(p) = aio.polls[pos].take() else {
            return;
        };
        aio.active -= 1;
        aio.contexts[p.slot].pending -= 1;
        self.complete_aio(p.slot, p.completion, mask as isize);
        // An asynchronous release has no user fd or per-process lock
        // owner. A close error cannot undo an already visible completion.
        let _ = self.put_file(p.target, None);
        if let Some(index) = p.completion.notifier {
            let _ = self.put_file(index, None);
        }
    }

    fn complete_aio(&mut self, slot: usize, completion: Completion, result: isize) {
        let events = &mut self.files.events;
        events.aio.contexts[slot].push(completion, result);
        if let Some(index) = completion.notifier
            && let Some(Event::Counter { value, .. }) = &mut events.objects[index]
        {
            *value = value.saturating_add(1);
            events.interests.notify(index, IN);
        }
    }

    pub fn poll_aio(&mut self) {
        while self.files.events.aio.active != 0 {
            let before = self.files.events.aio.active;
            for i in 0..REQUESTS {
                let Some(p) = self.files.events.aio.polls[i] else {
                    continue;
                };
                let bits = match self.files.events.objects[p.target] {
                    Some(Event::Signal { mask }) => self
                        .tasks
                        .iter()
                        .find(|task| task.pid == p.submitter && task.alive())
                        .map_or(ready::HUP, |task| {
                            u32::from(task.signalfd_ready(mask)) * (IN | ready::RDNORM)
                        }),
                    _ => self.readiness(p.target).unwrap_or(ERR),
                } & p.mask;
                if bits != 0 {
                    self.finish_poll(i, bits);
                }
            }
            // Completion can signal an eventfd or close a pipe endpoint,
            // satisfying an earlier request. Every extra pass removes at
            // least one pending operation.
            if self.files.events.aio.active == before {
                break;
            }
        }
    }

    fn get_aio(
        &mut self,
        op: usize,
        slot: usize,
        [_, min, max, out, timeout, mask]: [usize; 6],
    ) -> Result<usize> {
        if min > max || max > isize::MAX as usize {
            return Err(EINVAL);
        }
        let task = &self.tasks[self.current];
        let until = match task.select_until {
            Some(saved) => saved,
            None if timeout == 0 => usize::MAX,
            None => {
                let mut raw = [0; 16];
                task.space.read(timeout, &mut raw)?;
                self.clock_ns(1)?.saturating_add(crate::time::decode(raw)?) as usize
            }
        };
        let (ptr, size) = if op == IO_PGETEVENTS && mask != 0 {
            let mut raw = [0; 16];
            task.space.read(mask, &mut raw)?;
            let args = raw.as_chunks::<8>().0;
            (usize::from_le_bytes(args[0]), usize::from_le_bytes(args[1]))
        } else {
            (0, 0)
        };
        self.tasks[self.current].begin_signal_wait(ptr, size)?;
        self.poll_aio();
        let result = self.drain_aio(slot, min, max, out, until);
        let task = &mut self.tasks[self.current];
        if task.state != State::Io {
            task.select_until = None;
            task.end_signal_wait();
        }
        result
    }

    fn drain_aio(
        &mut self,
        slot: usize,
        min: usize,
        max: usize,
        out: usize,
        until: usize,
    ) -> Result<usize> {
        let available = self.files.events.aio.contexts[slot].available();
        if available < min
            && (available == 0 || !self.tasks[self.current].pending_signal())
            && self.wait_if_empty(0, until)?
        {
            return Ok(0);
        }
        self.files.events.aio.contexts[slot].drain(
            &mut self.tasks[self.current].space,
            &mut self.mem,
            out,
            max,
        )
    }
}
