//! Descriptor tables and open file descriptions have separate lifetimes.
//! CLONE_FILES takes a reference to the whole table. A regular fork takes
//! one reference per open file including each dup alias.
use super::{Files, Kernel};
use shared::abi::*;

#[derive(Default, Clone, Copy)]
pub struct View {
    pub(super) users: usize,
    pub fds: [Option<usize>; FD_COUNT],
    pub cloexec: u32,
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
