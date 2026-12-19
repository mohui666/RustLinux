//! Descriptor tables and open file descriptions have separate lifetimes.
//! CLONE_FILES takes a reference to the whole table. A regular fork takes
//! one reference per open file including each dup alias.
use super::{Files, Kernel};
use shared::abi::*;

const _: () = assert!(FD_COUNT <= u128::BITS as usize);

#[derive(Clone, Copy)]
pub struct View {
    pub(super) users: usize,
    pub fds: [Option<usize>; FD_COUNT],
    pub cloexec: u128,
}

impl Default for View {
    fn default() -> Self {
        Self {
            users: 0,
            fds: [None; FD_COUNT],
            cloexec: 0,
        }
    }
}

impl Files {
    pub fn fork_view(&mut self, source: usize, shared: bool) -> Result<usize> {
        if shared {
            self.views[source].users += 1;
            return Ok(source);
        }
        let target = self.views[..crate::process::SLOTS]
            .iter()
            .position(|v| v.users == 0)
            .ok_or(EAGAIN)?;
        let view = self.views[source];
        for idx in view.fds.into_iter().flatten() {
            self.retain(idx);
        }
        self.views[target] = View { users: 1, ..view };
        Ok(target)
    }
}

impl Kernel<'_> {
    pub fn unshare_files(&mut self, i: usize) -> Result<()> {
        let key = self.tasks[i].files_id;
        if self.files.views[key].users > 1 {
            self.tasks[i].files_id = self.files.fork_view(key, false)?;
            self.files.views[key].users -= 1;
        }
        Ok(())
    }
    pub fn close_range(&mut self, first: u32, last: u32, flags: u32) -> Result<usize> {
        const PRIVATE: u32 = 2;
        const ON_EXEC: u32 = 4;
        if first > last || flags & !(PRIVATE | ON_EXEC) != 0 {
            return Err(EINVAL);
        }
        let i = self.current;
        if flags & PRIVATE != 0 {
            self.unshare_files(i)?;
        }
        let key = self.tasks[i].files_id;
        for fd in first as usize..FD_COUNT.min(last as usize + 1) {
            if self.files.views[key].fds[fd].is_none() {
                continue;
            }
            if flags & ON_EXEC != 0 {
                self.files.views[key].cloexec |= 1 << fd;
            } else {
                // Linux close_range ignores errors from individual closes.
                let _ = self.close(i, fd);
            }
        }
        Ok(0)
    }
    pub fn release_files(&mut self, i: usize) -> Result<()> {
        let key = self.tasks[i].files_id;
        if self.files.views[key].users == 1 {
            for fd in 0..FD_COUNT {
                if self.files.views[key].fds[fd].is_some() {
                    self.close(i, fd)?;
                }
            }
        }
        self.files.views[key].users -= 1;
        // A zombie may still be inspected in procfs. It must never see
        // descriptors allocated later to a different process.
        self.tasks[i].files_id = crate::process::SLOTS;
        Ok(())
    }
}
