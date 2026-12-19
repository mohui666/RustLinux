//! Missing-page notifications for private anonymous mappings. CLONE_VM
//! shares a page-table root. A fork with new page tables inherits open
//! descriptors, but never the original registration in its own mappings.
mod ioctl;
mod ranges;
use super::*;
use core::ops::Range;
pub(super) use ranges::Registry;

const USER_MODE_ONLY: usize = 1;
const THREAD_ID: u64 = 1 << 8;
const EXACT_ADDRESS: u64 = 1 << 11;
const FEATURES: u64 = THREAD_ID | EXACT_ADDRESS;
const API_COMMANDS: u64 = (1 << 63) | 3;
const RANGE_COMMANDS: u64 = 0x1c;
const MESSAGE_SIZE: usize = 32;
const PARKED: State = State::Sleep(usize::MAX);

#[derive(Clone, Copy)]
pub(super) struct Context {
    root: usize,
    features: Option<u64>,
}

#[derive(Clone, Copy)]
pub(crate) struct PendingFault {
    file: usize,
    address: usize,
    write: bool,
    order: u64,
    reported: bool,
}

impl Kernel<'_> {
    pub(super) fn uffd_open(&mut self, flags: usize) -> Result<usize> {
        if flags & !(NONBLOCK | CLOEXEC | USER_MODE_ONLY) != 0 {
            return Err(EINVAL);
        }
        let task = &self.tasks[self.current];
        if flags & USER_MODE_ONLY == 0 {
            task.id.require(caps::SYS_PTRACE)?;
            return Err(EOPNOTSUPP);
        }
        let ctx = Context {
            root: task.space.root(),
            features: None,
        };
        self.install_event(Event::Userfault(ctx), flags & (NONBLOCK | CLOEXEC))
    }

    pub(crate) fn handle_uffd_fault(&mut self, i: usize, address: usize) -> bool {
        let task = &mut self.tasks[i];
        let events = &mut self.files.events;
        let Some(file) = events.uffd.owner(task.space.root(), address) else {
            return false;
        };
        if !task.space.uffd_missing(address, task.frame.error) {
            return false;
        }
        // Sleep rather than rewinding SYSCALL. The saved RIP still points
        // at the faulting user instruction and is retried after wakeup.
        events.fault_order = events.fault_order.wrapping_add(1);
        task.uffd = Some(PendingFault {
            file,
            address,
            write: task.frame.error & 2 != 0,
            order: events.fault_order,
            reported: false,
        });
        task.state = PARKED;
        events.interests.notify(file, IN);
        true
    }

    fn uffd_wake(&mut self, root: usize, file: Option<usize>, range: Range<usize>, filled: bool) {
        for task in &mut self.tasks {
            if let Some(fault) = task.uffd
                && task.space.root() == root
                && file.is_none_or(|f| f == fault.file)
                && range.contains(&fault.address)
            {
                task.uffd = None;
                if task.state == PARKED {
                    // WAKE alone may only cause another fault on the same page.
                    if filled && task.space.uffd_resolved(fault.address) {
                        task.perf.fault(false);
                    }
                    task.state = State::Ready;
                }
            }
        }
    }

    fn uffd_discard(&mut self, root: usize, file: Option<usize>, range: Range<usize>) {
        self.files.events.uffd.remove(root, file, &range);
        self.uffd_wake(root, file, range, false);
    }

    pub(crate) fn uffd_unmap(&mut self, start: usize, len: usize) {
        if !self.files.events.uffd.empty() {
            let root = self.tasks[self.current].space.root();
            self.uffd_discard(root, None, start..start + len.next_multiple_of(PAGE));
        }
    }

    pub(in crate::io) fn release_uffd(&mut self, file: usize) {
        if let Some(Event::Userfault(ctx)) = self.files.events.objects[file] {
            self.uffd_discard(ctx.root, Some(file), 0..usize::MAX);
        }
    }

    // Drop all registrations before the root frame can be recycled. Fds
    // retained across exec or in other address spaces see a dead target.
    pub(crate) fn detach_uffd(&mut self, i: usize) {
        let root = self.tasks[i].space.root();
        self.tasks[i].uffd = None;
        if root != 0 && self.mem.references(root) == 1 {
            for event in self.files.events.objects.iter_mut().flatten() {
                if let Event::Userfault(ctx) = event
                    && ctx.root == root
                {
                    ctx.root = 0;
                }
            }
            self.files.events.uffd.remove(root, None, &(0..usize::MAX));
        }
    }

    fn uffd_pending(&self, file: usize) -> impl Iterator<Item = (usize, PendingFault)> {
        self.tasks.iter().enumerate().filter_map(move |(i, task)| {
            let f = task.uffd?;
            (f.file == file && task.state == PARKED).then_some((i, f))
        })
    }

    pub(super) fn uffd_info(
        &self,
        file: usize,
        ctx: Context,
        out: &mut impl core::fmt::Write,
    ) -> core::fmt::Result {
        let total = self.uffd_pending(file).count();
        let new = self.uffd_pending(file).filter(|(_, f)| !f.reported).count();
        let features = ctx.features.unwrap_or_default();
        let commands = API_COMMANDS | RANGE_COMMANDS;
        writeln!(
            out,
            "pending:\t{new}\ntotal:\t{total}\nAPI:\taa:{features:x}:{commands:x}"
        )
    }

    pub(super) fn uffd_ready(&self, file: usize, ctx: Context) -> u32 {
        if ctx.root == 0 {
            ready::HUP
        } else if ctx.features.is_none() || self.files.table[file].flags & NONBLOCK == 0 {
            ready::ERR
        } else {
            u32::from(self.uffd_pending(file).any(|(_, f)| !f.reported)) * IN
        }
    }

    pub(super) fn uffd_read(
        &mut self,
        file: usize,
        ctx: Context,
        addr: usize,
        count: usize,
        op: usize,
    ) -> Result<usize> {
        let features = ctx.features.ok_or(EINVAL)?;
        if op != READ || count < MESSAGE_SIZE {
            return Err(EINVAL);
        }
        if ctx.root == 0 {
            return Ok(0);
        }
        let mut done = 0;
        while count - done >= MESSAGE_SIZE {
            let next = self
                .uffd_pending(file)
                .filter(|(_, f)| !f.reported)
                .min_by_key(|(_, f)| f.order);
            let Some((i, mut f)) = next else { break };
            let address = if features & EXACT_ADDRESS != 0 {
                f.address
            } else {
                f.address / PAGE * PAGE
            };
            let tid = if features & THREAD_ID != 0 {
                self.tasks[i].pid
            } else {
                0
            };
            let msg = [0x12, usize::from(f.write), address, tid].map(usize::to_le_bytes);
            if let Err(err) =
                self.tasks[self.current]
                    .space
                    .write(&mut self.mem, addr + done, msg.as_flattened())
            {
                return if done == 0 { Err(err) } else { Ok(done) };
            }
            f.reported = true;
            self.tasks[i].uffd = Some(f);
            done += MESSAGE_SIZE;
        }
        if done == 0 {
            self.block_event_io(file)
        } else {
            Ok(done)
        }
    }
}
