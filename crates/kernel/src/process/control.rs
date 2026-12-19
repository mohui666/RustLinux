//! Native per-thread controls. Process names are limited to TASK_COMM_LEN,
//! including one terminating zero, independently of the executable path.
use super::Kernel;
use shared::abi::{EFAULT, EINVAL, Result};

const SET_PDEATHSIG: usize = 1;
const GET_PDEATHSIG: usize = 2;
const GET_DUMPABLE: usize = 3;
const SET_DUMPABLE: usize = 4;
const SET_NAME: usize = 15;
const GET_NAME: usize = 16;
const GET_SECCOMP: usize = 21;
const SET_SECCOMP: usize = 22;
const SET_CHILD_SUBREAPER: usize = 36;
const GET_CHILD_SUBREAPER: usize = 37;
const SET_NO_NEW_PRIVS: usize = 38;
const GET_NO_NEW_PRIVS: usize = 39;
const GET_TID_ADDRESS: usize = 40;
const COMM: usize = 16;

impl Kernel<'_> {
    pub fn prctl(&mut self, op: usize, arg: usize, a: usize, b: usize, c: usize) -> Result<usize> {
        let t = &mut self.tasks[self.current];
        match op {
            7 | 8 | 23 | 24 | 27 | 28 | 47 => return t.id.caps.control(op, arg, a, b, c),
            SET_PDEATHSIG if arg <= 64 => t.parent_death = arg,
            GET_PDEATHSIG => {
                t.space
                    .write(&mut self.mem, arg, &(t.parent_death as u32).to_le_bytes())?
            }
            GET_DUMPABLE => return Ok(usize::from(!t.nondumpable)),
            SET_DUMPABLE if arg <= 1 => {
                let root = t.space.root();
                for other in &mut self.tasks {
                    if other.space.root() == root {
                        other.nondumpable = arg == 0;
                    }
                }
            }
            SET_NAME => {
                // A short name can end at a page boundary. Never read past
                // its terminator and only commit once every read succeeds.
                let mut name = [0u8; COMM];
                for (offset, byte) in name[..COMM - 1].iter_mut().enumerate() {
                    t.space.read(
                        arg.checked_add(offset).ok_or(EFAULT)?,
                        core::slice::from_mut(byte),
                    )?;
                    if *byte == 0 {
                        break;
                    }
                }
                // /proc uses UTF-8 text. Avoid splitting the last character
                // if the fixed-size comm field truncates a multibyte name.
                if let Err(error) = core::str::from_utf8(&name[..COMM - 1]) {
                    if error.error_len().is_some() {
                        return Err(EINVAL);
                    }
                    name[error.valid_up_to()..].fill(0);
                }
                t.name.fill(0);
                t.name[..COMM].copy_from_slice(&name);
            }
            GET_NAME => {
                let mut name = [0u8; COMM];
                let text = core::str::from_utf8(&t.name).map_err(|_| EINVAL)?;
                let bytes = text.floor_char_boundary(COMM - 1);
                name[..bytes].copy_from_slice(&t.name[..bytes]);
                t.space.write(&mut self.mem, arg, &name)?;
            }
            GET_SECCOMP => return Ok(t.seccomp.mode()),
            SET_SECCOMP if arg == 1 => return self.seccomp(0, 0, 0),
            SET_SECCOMP if arg == 2 => return self.seccomp(1, 0, a),
            SET_CHILD_SUBREAPER => {
                let group = t.tgid;
                for member in &mut self.tasks {
                    if member.tgid == group {
                        member.subreaper = arg != 0;
                    }
                }
            }
            GET_CHILD_SUBREAPER => {
                t.space
                    .write(&mut self.mem, arg, &u32::from(t.subreaper).to_le_bytes())?;
            }
            SET_NO_NEW_PRIVS if [arg, a, b, c] == [1, 0, 0, 0] => t.no_new_privs = true,
            GET_NO_NEW_PRIVS if [arg, a, b, c] == [0; 4] => return Ok(usize::from(t.no_new_privs)),
            GET_TID_ADDRESS => t
                .space
                .write(&mut self.mem, arg, &t.clear_tid.to_le_bytes())?,
            _ => return Err(EINVAL),
        }
        Ok(0)
    }
}
