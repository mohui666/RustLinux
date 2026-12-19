//! Versioned PIDFD_GET_INFO replies use x86-64 _IOC_SIZE from the
//! caller. A reaped identity retains only exit status, never a Task slot.
use super::*;

const GET_INFO: u32 = 0xc000_ff0b;
const SIZE_BITS: u32 = 0x3fff_0000;
const VER0: usize = 64;
const VER1: usize = 72;
const IDENTIFIERS: u64 = 1;
const CREDS: u64 = 2;
const EXIT_INFO: u64 = 8;
const COREDUMP: u64 = 16;
const SKIP: u32 = 2;
const USER: u32 = 4;

impl Kernel<'_> {
    pub(crate) fn record_pidfd_exit(&mut self, pid: usize, status: i32) {
        for event in self.files.events.objects.iter_mut().flatten() {
            if let Event::Pid(id, exit) = event
                && *id == pid
            {
                *exit = Some(status);
            }
        }
    }

    pub(in crate::io) fn event_ioctl(
        &mut self,
        index: usize,
        request: usize,
        addr: usize,
    ) -> Result<usize> {
        if let Some(Event::Userfault(ctx)) = self.files.events.objects[index] {
            return self.uffd_ioctl(index, ctx, request, addr);
        }
        if let Some(Event::Perf(slot)) = self.files.events.objects[index] {
            return self.perf_ioctl(slot, request, addr);
        }
        let Some(Event::Pid(pid, status)) = self.files.events.objects[index] else {
            return self.notification_ioctl(index, request, addr);
        };
        let cmd = request as u32;
        let len = ((cmd & SIZE_BITS) >> 16) as usize;
        if cmd & !SIZE_BITS != GET_INFO || len < VER0 {
            return Err(ENOTTY);
        }
        if addr == 0 {
            return Err(EINVAL);
        }
        let mut mask = [0; 8];
        self.tasks[self.current].space.read(addr, &mut mask)?;
        let want = u64::from_le_bytes(mask);
        let mut reply = [0; VER1];
        let fields = reply.as_chunks_mut::<4>().0;
        let mut valid = 0;
        if let Some(status) = status
            && want & EXIT_INFO != 0
        {
            valid |= EXIT_INFO;
            fields[15] = status.to_le_bytes();
        }
        if let Some(t) = self.pidfd_task(pid) {
            valid |= IDENTIFIERS | CREDS;
            let c = t.id;
            let values = [
                pid as u32,
                t.tgid as u32,
                t.ppid as u32,
                c.uid,
                c.gid,
                c.euid,
                c.egid,
                c.saved_uid,
                c.saved_gid,
                c.fsuid,
                c.fsgid,
            ];
            for (dst, value) in fields[4..15].iter_mut().zip(values) {
                *dst = value.to_le_bytes();
            }
            if t.alive() && want & COREDUMP != 0 && len >= VER1 {
                fields[16] = if t.nondumpable { SKIP } else { USER }.to_le_bytes();
            }
        } else if want & EXIT_INFO == 0 {
            return Err(ESRCH);
        }
        if len >= VER1 && want & COREDUMP != 0 {
            valid |= COREDUMP;
        }
        reply[..8].copy_from_slice(&valid.to_le_bytes());
        let space = &mut self.tasks[self.current].space;
        space.check_write(&mut self.mem, addr, len)?;
        space.write(&mut self.mem, addr, &reply[..len.min(VER1)])?;
        for offset in (VER1..len).step_by(128) {
            let size = (len - offset).min(128);
            space.write(&mut self.mem, addr + offset, &[0; 128][..size])?;
        }
        Ok(0)
    }
}
