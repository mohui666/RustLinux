//! Native x86-64 UFFDIO controls. Only the current address space can be
//! modified. The fd may be duplicated and used by any of its VM sharers.
use super::*;

const API: u32 = 0xc018_aa3f;
const REGISTER: u32 = 0xc020_aa00;
const UNREGISTER: u32 = 0x8010_aa01;
const WAKE: u32 = 0x8010_aa02;
const COPY: u32 = 0xc028_aa03;
const ZEROPAGE: u32 = 0xc020_aa04;
const DONTWAKE: usize = 1;

fn pages(start: usize, len: usize) -> Result<Range<usize>> {
    let end = start.checked_add(len).ok_or(EINVAL)?;
    if !start.is_multiple_of(PAGE)
        || !len.is_multiple_of(PAGE)
        || !crate::memory::user_range(start, end)
    {
        return Err(EINVAL);
    }
    Ok(start..end)
}

impl Kernel<'_> {
    pub(in crate::io::events) fn uffd_ioctl(
        &mut self,
        file: usize,
        mut ctx: Context,
        request: usize,
        ptr: usize,
    ) -> Result<usize> {
        let task = &mut self.tasks[self.current];
        let cmd = request as u32;
        if ctx.root == 0 {
            return Err(ESRCH);
        }
        if ctx.root != task.space.root() {
            return Err(EACCES);
        }
        if cmd != API && ctx.features.is_none() {
            return Err(EINVAL);
        }
        let words = match cmd {
            WAKE | UNREGISTER => 2,
            REGISTER | API | ZEROPAGE => 3,
            COPY => 4,
            _ => return Err(EINVAL),
        };
        let mut data = [[0; 8]; 4];
        task.space.read(ptr, data[..words].as_flattened_mut())?;
        let [first, second, third, fourth] = data.map(usize::from_le_bytes);
        if cmd == API {
            let features = second as u64;
            if first != 0xaa || features & !FEATURES != 0 || ctx.features.is_some() {
                task.space.write(&mut self.mem, ptr, &[0; 24])?;
                return Err(EINVAL);
            }
            let info = [0xaa, FEATURES, API_COMMANDS].map(u64::to_le_bytes);
            task.space.write(&mut self.mem, ptr, info.as_flattened())?;
            ctx.features = Some(features);
            self.files.events.objects[file] = Some(Event::Userfault(ctx));
            return Ok(0);
        }
        let range = pages(first, if cmd == COPY { third } else { second })?;
        match cmd {
            REGISTER => {
                if third & !7 != 0 || third == 0 {
                    return Err(EINVAL);
                }
                if third != 1 {
                    return Err(EOPNOTSUPP);
                }
                if !Registry::fits(&range) {
                    return Err(ENOMEM);
                }
                task.space.uffd_region(&self.mem, range.clone())?;
                task.space.check_write(&mut self.mem, ptr + 24, 8)?;
                self.files.events.uffd.add(ctx.root, file, range)?;
                task.space
                    .write(&mut self.mem, ptr + 24, &RANGE_COMMANDS.to_le_bytes())?;
            }
            UNREGISTER => {
                self.uffd_discard(ctx.root, Some(file), range);
            }
            WAKE => self.uffd_wake(ctx.root, Some(file), range, true),
            _ => {
                let (source, mode) = if cmd == COPY {
                    let end = second.checked_add(third).ok_or(EINVAL)?;
                    if !crate::memory::user_range(second, end) {
                        return Err(EINVAL);
                    }
                    (Some(second), fourth)
                } else {
                    (None, third)
                };
                if mode & !DONTWAKE != 0 {
                    return Err(EINVAL);
                }
                let result = ptr + words * 8;
                task.space.check_write(&mut self.mem, result, 8)?;
                let done = self.uffd_populate(file, range.clone(), source);
                let value = done.map_or_else(|e| e, |n| n as isize);
                self.tasks[self.current].space.write(
                    &mut self.mem,
                    result,
                    &value.to_le_bytes(),
                )?;
                let done = done?;
                if mode & DONTWAKE == 0 {
                    self.uffd_wake(ctx.root, Some(file), first..first + done, true);
                }
                if done != range.len() {
                    return Err(EAGAIN);
                }
            }
        }
        Ok(0)
    }

    fn uffd_populate(
        &mut self,
        file: usize,
        range: Range<usize>,
        source: Option<usize>,
    ) -> Result<usize> {
        let space = &mut self.tasks[self.current].space;
        let mut data = [0; PAGE];
        let mut done = 0;
        for dst in range.step_by(PAGE) {
            let result = (|| {
                if self.files.events.uffd.owner(space.root(), dst) != Some(file) {
                    return Err(ENOENT);
                }
                if let Some(src) = source {
                    space.read(src + done, &mut data)?;
                }
                space.uffd_fill(&mut self.mem, dst, source.map(|_| &data))
            })();
            if let Err(err) = result {
                return if done == 0 { Err(err) } else { Ok(done) };
            }
            done += PAGE;
        }
        Ok(done)
    }
}
