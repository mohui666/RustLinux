//! Native file-descriptor mount API. Context state belongs to the open
//! description, so dup, fork and descriptor passing share one transition.
use super::*;

const OPEN_CLONE: usize = 1;
const RECURSIVE: usize = 0x8000;
const LOOKUP: usize = AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | NO_AUTOMOUNT;
const SET_FLAG: u32 = 0;
const SET_STRING: u32 = 1;
const CREATE: u32 = 6;
const RECONFIGURE: u32 = 7;
const CREATE_EXCL: u32 = 8;
const ATTR_RO: u64 = 1;
const ATTR_ATIME: u64 = 0x70;
const ATTR_IDMAP: u64 = 1 << 20;
const ATTR_KNOWN: u64 = 0xff | ATTR_IDMAP | (1 << 21);
const PRIVATE: u64 = 1 << 18;

#[derive(Clone, Copy, PartialEq)]
enum Phase {
    Parameters,
    Ready,
    Selected(u16, u64),
    Failed,
}

#[derive(Clone, Copy, PartialEq)]
pub(in crate::io) struct Context {
    phase: Phase,
    readonly: Option<bool>,
}

impl Kernel<'_> {
    fn mount_target(&self, fd: usize, pointer: usize, flags: usize) -> Result<(u16, Name)> {
        let task = &self.tasks[self.current];
        let mut bytes = [0; MAX_PATH];
        let path = if pointer == 0 && flags & AT_EMPTY_PATH != 0 {
            ""
        } else {
            task.space.cstr(pointer, &mut bytes)?
        };
        let (node, name) = self.resolve_named(dirfd(fd), path, flags & LOOKUP, task.id)?;
        // An fd inherited across chroot cannot move or change a mount that
        // is outside this task's tree. Anonymous files have no mountpoint.
        if crate::vfs::memfd(node) {
            return Err(EINVAL);
        }
        if self.fs.is_dir(node)? {
            self.in_root(node)?;
        } else if name.parent != 0 {
            self.in_root(name.parent)?;
        }
        Ok((node, name))
    }

    fn context_fd(&mut self, phase: Phase, cloexec: bool) -> Result<usize> {
        let fd = self.free_fd()?;
        let index = self.files.available()?;
        self.files.table[index] = File {
            kind: Kind::FsContext(Context {
                phase,
                readonly: None,
            }),
            flags: RDWR,
            refs: 1,
            ..File::default()
        };
        self.files.names[index] = Name::EMPTY;
        let view = &mut self.files.views[self.tasks[self.current].files_id];
        view.fds[fd] = Some(index);
        if cloexec {
            view.cloexec |= 1 << fd;
        }
        Ok(fd)
    }

    fn context(&self, fd: usize) -> Result<(usize, Context)> {
        let index = self.file(fd)?;
        match self.files.table[index].kind {
            Kind::FsContext(ctx) => Ok((index, ctx)),
            _ => Err(EINVAL),
        }
    }

    fn fsconfig(
        &mut self,
        fd: usize,
        cmd: u32,
        key: usize,
        value: usize,
        aux: u32,
    ) -> Result<usize> {
        match cmd {
            SET_FLAG if key != 0 && value == 0 && aux == 0 => {}
            SET_STRING if key != 0 && value != 0 && aux == 0 => {}
            CREATE | RECONFIGURE | CREATE_EXCL if key == 0 && value == 0 && aux == 0 => {}
            2..=5 | 9.. => return Err(EOPNOTSUPP),
            _ => return Err(EINVAL),
        }
        let (index, mut ctx) = self.context(fd)?;
        match cmd {
            CREATE | CREATE_EXCL => {
                if ctx.phase != Phase::Parameters {
                    return Err(EBUSY);
                }
                let source = self.files.names[index];
                let path = source.as_str()?;
                let result = if path.is_empty() {
                    Err(EINVAL)
                } else if cmd == CREATE_EXCL
                    && self.files.table.iter().any(|f| {
                        f.refs != 0
                            && matches!(
                                f.kind,
                                Kind::FsContext(Context {
                                    phase: Phase::Ready,
                                    ..
                                })
                            )
                    })
                {
                    Err(EBUSY)
                } else {
                    self.check_mount_source(path)
                };
                ctx.phase = if result.is_ok() {
                    Phase::Ready
                } else {
                    Phase::Failed
                };
                self.files.table[index].kind = Kind::FsContext(ctx);
                result?;
            }
            RECONFIGURE => {
                let Phase::Selected(root, id) = ctx.phase else {
                    return Err(EBUSY);
                };
                self.files.table[index].kind = Kind::FsContext(Context {
                    phase: Phase::Failed,
                    ..ctx
                });
                if self.fs.mount_root_id(root)? != id {
                    return Err(ESTALE);
                }
                self.in_root(root)?;
                if let Some(ro) = ctx.readonly.take() {
                    self.set_mount_mode(root, ro, true)?;
                }
            }
            _ => {
                if !matches!(ctx.phase, Phase::Parameters | Phase::Selected(..)) {
                    return Err(EBUSY);
                }
                let task = &self.tasks[self.current];
                let mut bytes = [0; NAME + 1];
                let key = task.space.cstr(key, &mut bytes)?;
                match (cmd, key) {
                    (SET_FLAG, "ro" | "rw") => ctx.readonly = Some(key == "ro"),
                    (SET_STRING, "source")
                        if ctx.phase == Phase::Parameters
                            && self.files.names[index] == Name::EMPTY =>
                    {
                        let mut bytes = [0; NAME + 1];
                        self.files.names[index] =
                            Name::new(0, task.space.cstr(value, &mut bytes)?)?;
                    }
                    _ => return Err(EINVAL),
                }
            }
        }
        self.files.table[index].kind = Kind::FsContext(ctx);
        Ok(0)
    }

    fn fsmount(&mut self, fd: usize, flags: usize, attr: u64) -> Result<usize> {
        validate_flags(flags, 1)?;
        if attr & !(ATTR_KNOWN & !ATTR_IDMAP) != 0 || !matches!(attr & ATTR_ATIME, 0 | 0x10 | 0x20)
        {
            return Err(EINVAL);
        }
        if attr & !ATTR_RO != 0 {
            return Err(EOPNOTSUPP);
        }
        let (index, ctx) = self.context(fd)?;
        match ctx.phase {
            Phase::Ready => {}
            Phase::Selected(..) => return Err(EBUSY),
            _ => return Err(EINVAL),
        }
        self.free_fd()?;
        self.files.available()?;
        let source = self.files.names[index];
        let node = self.install_mount(
            source.as_str()?,
            None,
            attr & ATTR_RO != 0,
            ctx.readonly.unwrap_or(false),
        )?;
        let id = self.fs.mount_root_id(node)?;
        let mode = O_PATH | if flags == 1 { CLOEXEC } else { 0 };
        let result = self.finish_open(node, false, Name::EMPTY, mode);
        if result.is_err() {
            self.reap_detached();
        } else {
            self.files.table[index].kind = Kind::FsContext(Context {
                phase: Phase::Selected(node, id),
                readonly: None,
            });
        }
        result
    }

    fn mount_attributes(&self, ptr: usize, len: usize) -> Result<Option<bool>> {
        if len > PAGE {
            return Err(E2BIG);
        }
        if len < 32 {
            return Err(EINVAL);
        }
        self.tasks[self.current].id.require(caps::SYS_ADMIN)?;
        let mut bytes = [0; PAGE];
        self.tasks[self.current]
            .space
            .read(ptr, &mut bytes[..len])?;
        if bytes[32..len].iter().any(|b| *b != 0) {
            return Err(E2BIG);
        }
        let fields = bytes.as_chunks::<8>().0;
        let set = u64::from_le_bytes(fields[0]);
        let clear = u64::from_le_bytes(fields[1]);
        let propagation = u64::from_le_bytes(fields[2]);
        if (set | clear) & !ATTR_KNOWN != 0
            || clear & ATTR_ATIME != 0 && clear & ATTR_ATIME != ATTR_ATIME
            || set & ATTR_ATIME != 0 && clear & ATTR_ATIME == 0
            || !matches!(set & ATTR_ATIME, 0 | 0x10 | 0x20)
        {
            return Err(EINVAL);
        }
        if (set | clear) & !ATTR_RO != 0 || !matches!(propagation, 0 | PRIVATE) {
            return Err(EOPNOTSUPP);
        }
        Ok(((set | clear) & ATTR_RO != 0).then_some(set & ATTR_RO != 0))
    }

    fn open_tree(
        &mut self,
        fd: usize,
        path: usize,
        flags: usize,
        attr: usize,
        len: usize,
    ) -> Result<usize> {
        validate_flags(flags, LOOKUP | OPEN_CLONE | CLOEXEC | RECURSIVE)?;
        if (attr == 0 && len != 0) || flags & (OPEN_CLONE | RECURSIVE) == RECURSIVE {
            return Err(EINVAL);
        }
        if flags & OPEN_CLONE != 0 {
            self.tasks[self.current].id.require(caps::SYS_ADMIN)?;
            return Err(EOPNOTSUPP);
        }
        let (node, name) = self.mount_target(fd, path, flags)?;
        let ro = if attr != 0 {
            self.mount_attributes(attr, len)?
        } else {
            None
        };
        self.free_fd()?;
        self.files.available()?;
        if let Some(ro) = ro {
            self.set_mount_mode(node, ro, false)?;
        }
        self.finish_open(node, false, name, O_PATH | (flags & CLOEXEC))
    }

    pub fn mount_call(&mut self, op: usize, [a, b, c, d, e, _]: [usize; 6]) -> Result<usize> {
        let id = self.tasks[self.current].id;
        let fd = a as u32 as usize;
        let flags = c as u32 as usize;
        match op {
            OPEN_TREE => return self.open_tree(a, b, flags, 0, 0),
            OPEN_TREE_ATTR => return self.open_tree(a, b, flags, d, e),
            MOUNT_SETATTR => {}
            _ => id.require(caps::SYS_ADMIN)?,
        }
        match op {
            FSOPEN => {
                let flags = b as u32 as usize;
                validate_flags(flags, 1)?;
                if self.tasks[self.current].space.cstr(a, &mut [0; MAX_PATH])? != "ext2" {
                    return Err(ENODEV);
                }
                self.context_fd(Phase::Parameters, flags == 1)
            }
            FSPICK => {
                validate_flags(flags, 15)?;
                let lookup = if flags & 2 != 0 {
                    AT_SYMLINK_NOFOLLOW
                } else {
                    0
                } | if flags & 8 != 0 { AT_EMPTY_PATH } else { 0 };
                let (node, _) = self.mount_target(a, b, lookup)?;
                let id = self.fs.mount_root_id(node)?;
                self.context_fd(Phase::Selected(node, id), flags & 1 != 0)
            }
            FSCONFIG => self.fsconfig(fd, b as u32, c, d, e as u32),
            FSMOUNT => self.fsmount(fd, b as u32 as usize, c as u32 as u64),
            MOUNT_SETATTR => {
                validate_flags(flags, LOOKUP | RECURSIVE)?;
                if let Some(ro) = self.mount_attributes(d, e)? {
                    let (node, _) = self.mount_target(a, b, flags)?;
                    if flags & RECURSIVE != 0 && node == shared::fs::ROOT {
                        return Err(EOPNOTSUPP);
                    }
                    self.set_mount_mode(node, ro, false)?;
                }
                Ok(0)
            }
            MOVE_MOUNT => {
                let flags = e as u32 as usize;
                validate_flags(flags, 0x377)?;
                if flags & 0x300 != 0 {
                    return Err(EOPNOTSUPP);
                }
                let lookup = |mode: usize| {
                    let follow = if mode & 1 == 0 {
                        AT_SYMLINK_NOFOLLOW
                    } else {
                        0
                    };
                    if mode & 4 != 0 {
                        follow | AT_EMPTY_PATH
                    } else {
                        follow
                    }
                };
                let (from, _) = self.mount_target(a, b, lookup(flags))?;
                let (to, _) = self.mount_target(c, d, lookup(flags >> 4))?;
                self.attach_mount(from, to)
            }
            _ => Err(ENOSYS),
        }
    }
}
