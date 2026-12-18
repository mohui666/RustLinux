use crate::{
    arch,
    console::Console,
    memory::{Memory, Space},
    process::{Kernel, State},
};
use shared::abi::*;
pub struct Tty {
    bytes: [u8; 1024],
    next: usize,
    len: usize,
    attrs: [u8; 36],
    pub pgrp: usize,
    channel: usize,
    console: Console,
    stopped: bool,
    port: u16,
}
impl Tty {
    pub fn new(channel: usize) -> Self {
        let mut t = Self {
            bytes: [0; 1024],
            next: 0,
            len: 0,
            attrs: [0; 36],
            pgrp: 1,
            channel,
            console: Console::new(channel),
            stopped: false,
            port: 0,
        };
        t.attrs[17..34]
            .copy_from_slice(&[3, 28, 127, 21, 4, 0, 1, 0, 17, 19, 26, 0, 18, 15, 23, 22, 0]);
        t.attrs[1] = 1;
        t.attrs[4] = 5;
        t.attrs[8] = 0xbf;
        t.attrs[12] = 1;
        match channel {
            8 | 9 => t.uart(if channel == 8 { 0x2f8 } else { 0x3e8 }),
            1..=7 => t.cooked(),
            10..=13 => t.attrs[..16].fill(0),
            14..=17 => t.attrs[12] = 3,
            _ => {}
        }
        t
    }
    pub fn set_group(&mut self, g: usize) {
        self.pgrp = g;
    }
    fn uart(&mut self, port: u16) {
        let t = self;
        t.port = port;
        t.attrs[..16].fill(0);
        t.attrs[8] = 0xbf;
        for (reg, v) in [(1, 0), (3, 128), (0, 1), (1, 0), (3, 3), (2, 7), (4, 3)] {
            arch::out8(port + reg, v);
        }
    }
    pub fn cooked(&mut self) {
        self.attrs[12] = 0x1b;
        self.attrs[13] = 2;
    }
    pub fn control(
        &mut self,
        space: &mut Space,
        mem: &mut Memory,
        op: usize,
        addr: usize,
    ) -> Result<usize> {
        match op {
            0x5401 => space.write(mem, addr, &self.attrs)?,
            0x5402..=0x5404 => {
                let mut data = [0u8; 36];
                space.read(addr, &mut data)?;
                self.attrs = data;
                if op == 0x5404 {
                    self.len = 0;
                }
            }
            0x5405..=0x5408 => {
                let mut a = [0; 18];
                if op == 0x5405 {
                    for i in 0..4 {
                        a[i * 2..i * 2 + 2].copy_from_slice(&self.attrs[i * 4..i * 4 + 2]);
                    }
                    a[8..17].copy_from_slice(&self.attrs[16..25]);
                    space.write(mem, addr, &a)?;
                } else {
                    space.read(addr, &mut a)?;
                    for i in 0..4 {
                        self.attrs[4 * i..4 * i + 2].copy_from_slice(&a[i * 2..i * 2 + 2]);
                    }
                    self.attrs[16..25].copy_from_slice(&a[8..17]);
                    if op == 0x5408 {
                        self.len = 0;
                    }
                }
            }
            0x5409 => {}
            0x540a if addr < 2 => self.stopped = addr == 0,
            0x540b if addr < 3 => {
                if addr != 1 {
                    self.len = 0;
                }
            }
            0x540f => space.write(mem, addr, &(self.pgrp as u32).to_le_bytes())?,
            0x5410 => {
                let mut buf = [0; 4];
                space.read(addr, &mut buf)?;
                self.pgrp = u32::from_le_bytes(buf) as usize;
            }
            0x5411 => space.write(mem, addr, &[0; 4])?,
            0x5413 => space.write(mem, addr, &[25, 0, 80, 0, 0, 0, 0, 0])?,
            0x541b => space.write(mem, addr, &(self.len as u32).to_le_bytes())?,
            _ => return Err(EINVAL),
        }
        Ok(0)
    }
    pub fn read(
        &mut self,
        buf: &mut [u8],
        ticks: usize,
        wait: &mut Option<(usize, usize)>,
        flags: usize,
    ) -> Option<usize> {
        let canon = self.attrs[12] & 2 != 0;
        let prior = wait.take();
        if !canon && flags & NONBLOCK == 0 {
            // VTIME is measured in tenths of a second. With VMIN set the
            // timer starts after the first byte and resets on each arrival.
            let minimum = usize::from(self.attrs[23]).min(buf.len());
            let timeout = usize::from(self.attrs[22]) * (HZ / 10);
            if self.len < minimum.max(1) {
                if timeout == 0 || (minimum > 0 && self.len == 0) {
                    return None;
                }
                let deadline = match prior {
                    Some((seen, end)) if seen == self.len => end,
                    _ => ticks + timeout,
                };
                if ticks < deadline {
                    *wait = Some((self.len, deadline));
                    return None;
                }
            }
        } else if self.len == 0 {
            return None;
        }
        if canon
            && self.len < self.bytes.len()
            && !(0..self.len).any(|j| {
                let b = self.bytes[(self.next + j) % 1024];
                b == 10 || b == self.attrs[21]
            })
        {
            return None;
        }
        let mut count = 0;
        while self.len != 0 && count < buf.len() {
            let b = self.bytes[self.next];
            self.next = (self.next + 1) % 1024;
            self.len -= 1;
            if canon && b == self.attrs[21] {
                break;
            }
            buf[count] = b;
            count += 1;
            if canon && b == 10 {
                break;
            }
        }
        Some(count)
    }
    pub fn has_input(&self) -> bool {
        self.len != 0
    }
    pub fn stopped(&self) -> bool {
        self.stopped
    }
    pub fn tostop(&self) -> bool {
        self.attrs[13] & 1 != 0
    }
    pub fn room(&self) -> usize {
        self.bytes.len() - self.len
    }
    pub fn feed(&mut self, buf: &[u8]) -> usize {
        let n = buf.len().min(self.room());
        for &b in &buf[..n] {
            self.push(if b == 13 && self.attrs[1] & 1 != 0 {
                10
            } else {
                b
            });
        }
        n
    }
    pub fn output(&mut self, buf: &[u8]) {
        if self.channel >= 10 {
            return;
        }
        if (1..8).contains(&self.channel) {
            self.console.output(buf);
            return;
        }
        if !self.stopped {
            if self.port == 0 {
                if self.attrs[4] & 5 == 5 {
                    arch::serial_write(buf);
                } else {
                    arch::raw_write(buf);
                }
                self.console.output(buf);
            } else {
                for &b in buf {
                    for _ in 0..10000 {
                        if arch::in8(self.port + 5) & 0x20 != 0 {
                            arch::out8(self.port, b);
                            break;
                        }
                    }
                }
            }
        }
    }
    fn push(&mut self, b: u8) {
        let echo = self.attrs[12] & 8 != 0;
        if self.attrs[12] & 2 != 0 && (b == self.attrs[19] || b == 8 || b == self.attrs[20]) {
            while self.len != 0 && self.bytes[(self.next + self.len - 1) % 1024] != 10 {
                self.len -= 1;
                if echo {
                    self.output(b"\x08 \x08");
                }
                if b != self.attrs[20] {
                    break;
                }
            }
            return;
        }
        if echo && b != self.attrs[21] {
            self.output(&[b]);
        }
        self.bytes[(self.next + self.len) % 1024] = b;
        self.len += 1;
    }
}
impl Kernel<'_> {
    pub fn poll_tty(&mut self) -> Result<()> {
        for tty in &mut self.terminals[8..10] {
            while tty.len < 1024 {
                let status = arch::in8(tty.port + 5);
                if status == 0xff || status & 1 == 0 {
                    break;
                }
                tty.push(arch::in8(tty.port));
            }
        }
        loop {
            let key = self.terminals[0].console.key();
            if let Some(page) = self.terminals[0].console.switch.take() {
                self.terminals[self.active].console.hide();
                self.active = page;
                self.terminals[page].console.show();
                continue;
            }
            let channel = if key.is_some() { self.active } else { 0 };
            let tty = &mut self.terminals[channel];
            if tty.room() == 0 {
                break;
            }
            let Some(mut b) = key.or_else(arch::receive) else {
                break;
            };
            let flags = tty.attrs;
            if b == 13 && flags[1] & 1 != 0 {
                b = 10;
            } else if b == 13 && flags[0] & 128 != 0 {
                continue;
            } else if b == 10 && flags[0] & 64 != 0 {
                b = 13;
            }
            if flags[1] & 2 != 0 {
                b = b.to_ascii_lowercase();
            }
            if flags[1] & 4 != 0 && (b == flags[25] || b == flags[26]) {
                tty.stopped = b == flags[26];
                continue;
            }
            if flags[12] & 1 != 0
                && (b == flags[17] || b == flags[18] || (V012 && b == flags[27] && b != 0))
            {
                let group = if V012 && tty.pgrp > 1 {
                    tty.pgrp
                } else if let State::Wait(pid) = self.tasks[0].state {
                    self.tasks
                        .iter()
                        .find(|t| t.pid == pid)
                        .map_or(tty.pgrp, |t| t.group)
                } else {
                    tty.pgrp
                };
                if group > 1 || self.tasks[0].space.compat {
                    let sig = if b == flags[17] {
                        2
                    } else if b == flags[18] {
                        3
                    } else {
                        20
                    };
                    tty.output(match sig {
                        2 => b"^C\n",
                        3 => b"^\\\n",
                        _ => b"^Z\n",
                    });
                    for t in &mut self.tasks {
                        if t.group == group {
                            t.post(sig);
                        }
                    }
                    continue;
                }
            }
            tty.push(b);
        }
        Ok(())
    }
}
