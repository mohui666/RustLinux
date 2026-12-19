//! Native x86-64 quotactl and quotactl_fd for external ext2 vfsv1 files.
use super::*;
use shared::fs::quota::Record;

const SYNC_QUOTA: u32 = 0x800001;
const ON: u32 = 0x800002;
const OFF: u32 = 0x800003;
const GET_FMT: u32 = 0x800004;
const GET_INFO: u32 = 0x800005;
const SET_INFO: u32 = 0x800006;
const GET: u32 = 0x800007;
const SET: u32 = 0x800008;
const NEXT: u32 = 0x800009;
const VFS_V1: u32 = 4;

impl Kernel<'_> {
    fn quota_on(&mut self, device: u16, kind: usize, format: u32, ptr: usize) -> Result<()> {
        let task = &self.tasks[self.current];
        let mut buf = [0; MAX_PATH];
        let path = task.space.cstr(ptr, &mut buf)?;
        let (node, name) = self.resolve_named(AT_FDCWD, path, 0, task.id)?;
        if self.fs.dev(node) != device {
            return Err(EXDEV);
        }
        if format != VFS_V1 {
            return Err(ESRCH);
        }
        if self.fs.meta(node)?.mode & 0xf000 != FILE {
            return Err(EACCES);
        }
        self.landlock_open(node, &name, RDWR, false, FILE)?;
        self.check_text_write(node)?;
        if self.writable_shared(node) {
            return Err(EBUSY);
        }
        let now = self.now() as u32;
        self.mem.flush_pages(&mut self.fs, Some(node), now)?;
        self.fs
            .block(device)?
            .enable_quota(kind, crate::vfs::inode(node))
    }

    fn quota_input(&self, ptr: usize, len: usize) -> Result<[u64; 9]> {
        let mut buf = [0; 72];
        self.tasks[self.current].space.read(ptr, &mut buf[..len])?;
        Ok(buf
            .as_chunks::<8>()
            .0
            .first_chunk::<9>()
            .ok_or(EINVAL)?
            .map(u64::from_ne_bytes))
    }
    fn quota_output(&mut self, ptr: usize, words: &[u64]) -> Result<()> {
        let mut buf = [0; 72];
        for (dst, src) in buf.as_chunks_mut::<8>().0.iter_mut().zip(words) {
            *dst = src.to_ne_bytes();
        }
        self.tasks[self.current].space.write(
            &mut self.mem,
            ptr,
            &buf[..core::mem::size_of_val(words)],
        )
    }

    pub fn quota_call(&mut self, op: usize, [a, b, id, ptr]: [usize; 4]) -> Result<usize> {
        let by_fd = op == QUOTACTL_FD;
        let raw = if by_fd { b } else { a } as u32;
        let cmd = raw >> 8;
        let kind = (raw & 255) as usize;
        let id = id as u32;
        if kind > 1 {
            return Err(EINVAL);
        }
        let device = if by_fd {
            let (node, _) = self.disk_fd(a as u32 as usize)?;
            self.fs.dev(node)
        } else if b == 0 {
            if cmd != SYNC_QUOTA {
                return Err(ENODEV);
            }
            self.fs.sync()?;
            return Ok(0);
        } else {
            let mut buf = [0; MAX_PATH];
            let path = self.tasks[self.current].space.cstr(b, &mut buf)?;
            let special = self.fs.meta(self.resolve(path)?)?;
            if special.mode & 0xf000 != BLK {
                return Err(ENOTBLK);
            }
            special.device
        };
        let root = self.fs.quota_mount(device)?;
        let cred = &self.tasks[self.current].id;
        let own = if kind == 0 {
            id == cred.euid
        } else {
            id == cred.egid || cred.groups[..cred.count].contains(&id)
        };
        if !(matches!(cmd, SYNC_QUOTA | GET_FMT | GET_INFO) || cmd == GET && own) {
            cred.require(caps::SYS_ADMIN)?;
        }
        if matches!(cmd, ON | SET_INFO | SET) {
            self.fs.writable(root)?;
        }
        match cmd {
            SYNC_QUOTA => self.fs.sync_volume(root)?,
            ON => {
                if by_fd {
                    return Err(EINVAL);
                }
                self.quota_on(device, kind, id, ptr)?;
            }
            OFF => {
                self.fs.block(device)?.quota_info(kind)?;
                self.fs.sync_volume(root)?;
                self.fs.block(device)?.disable_quota(kind)?;
            }
            GET_FMT => {
                self.fs.block(device)?.quota_info(kind)?;
                self.tasks[self.current]
                    .space
                    .write(&mut self.mem, ptr, &VFS_V1.to_ne_bytes())?;
            }
            GET_INFO => {
                let [block, inode] = self.fs.block(device)?.quota_info(kind)?;
                self.quota_output(ptr, &[block.into(), inode.into(), 7 << 32])?;
            }
            SET_INFO => {
                let info = self.quota_input(ptr, 24)?;
                let valid = info[2] >> 32;
                if valid & !7 != 0 || valid & 4 != 0 && info[2] as u32 != 0 {
                    return Err(EINVAL);
                }
                let disk = self.fs.block(device)?;
                let mut grace = disk.quota_info(kind)?;
                for (i, t) in grace.iter_mut().enumerate() {
                    if valid & (1 << i) != 0 {
                        *t = u32::try_from(info[i]).map_err(|_| ERANGE)?;
                    }
                }
                disk.set_quota_info(kind, grace)?;
            }
            GET | NEXT => {
                let (found, record) = self.fs.block(device)?.quota_get(kind, id, cmd == NEXT)?;
                let mut data = [0; 9];
                data[..8].copy_from_slice(&record.0);
                data[8] = 63;
                if cmd == NEXT {
                    data[8] |= u64::from(found) << 32;
                }
                self.quota_output(ptr, &data)?;
            }
            SET => {
                let data = self.quota_input(ptr, 72)?;
                let mut record = Record::default();
                record.0.copy_from_slice(&data[..8]);
                self.fs
                    .block(device)?
                    .quota_set(kind, id, record, data[8] as u32)?;
            }
            _ => return Err(EINVAL),
        }
        Ok(0)
    }
}
