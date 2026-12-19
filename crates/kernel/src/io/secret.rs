//! Secret memory has no ordinary read/write or page-cache data path.
use super::*;

impl Kernel<'_> {
    pub fn memfd_secret(&mut self, flags: usize) -> Result<usize> {
        let flags = flags as u32 as usize;
        if flags & !CLOEXEC != 0 {
            return Err(EINVAL);
        }
        let fd = self.free_fd()?;
        let index = self.files.available()?;
        let task = &self.tasks[self.current];
        let slot = self.mem.create_secret(&task.id)?;
        self.files.table[index] = File {
            kind: Kind::Secret(slot),
            flags: RDWR | at::LARGEFILE,
            refs: 1,
            ..File::default()
        };
        self.files.names[index] = crate::vfs::Name::EMPTY;
        self.files.opened_by[index] = task.id;
        self.files.open_rights[index] = landlock::OpenRights::default();
        let view = &mut self.files.views[task.files_id];
        view.fds[fd] = Some(index);
        view.cloexec = (view.cloexec & !(1 << fd)) | (u128::from(flags & CLOEXEC != 0) << fd);
        Ok(fd)
    }

    pub(crate) fn secret_file(&self, fd: usize) -> Result<Option<usize>> {
        Ok(match self.files.table[self.file(fd)?].kind {
            Kind::Secret(slot) => Some(slot),
            _ => None,
        })
    }

    pub(super) fn secret_op(&mut self, slot: usize, op: usize, arg: usize) -> Result<usize> {
        let task = &mut self.tasks[self.current];
        match op {
            FTRUNCATE if arg > isize::MAX as usize => Err(EINVAL),
            FTRUNCATE if arg > task.limits[1][0] as usize => {
                task.post(25);
                Err(EFBIG)
            }
            FTRUNCATE => self.mem.resize_secret(slot, arg),
            FCHDIR => Err(ENOTDIR),
            FSTATFS => {
                let mut data = [0; 120];
                for (index, value) in [
                    (0, 0x5345_434d),
                    (1, PAGE),
                    (8, NAME),
                    (9, PAGE),
                    (10, 0x2c),
                ] {
                    data[index * 8..index * 8 + 8].copy_from_slice(&value.to_le_bytes());
                }
                task.space.write(&mut self.mem, arg, &data)?;
                Ok(0)
            }
            _ => Err(EINVAL),
        }
    }
}
