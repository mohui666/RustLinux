//! Report the effective x86-64 user mappings, including swapped pages,
//! PROT_NONE pages, and lazily allocated brk storage. ELF provenance comes
//! from PT_LOAD, never from guessing a filename for an anonymous page.
use super::*;
use crate::{
    process::{Kernel, Task},
    vfs::Name,
};
use core::fmt::{self, Write};

#[derive(Clone, Copy, Default)]
struct Load {
    start: usize,
    end: usize,
    offset: usize,
}

#[derive(Clone, Copy, Default)]
pub struct Image {
    loads: [Load; 16],
    used: usize,
}
impl Image {
    pub fn record(&mut self, base: usize, offset: usize, size: usize) {
        // Additional segments retain their actual permissions and addresses
        // even if their file identity cannot be retained.
        if size == 0 || self.used == self.loads.len() {
            return;
        }
        self.loads[self.used] = Load {
            start: base / PAGE * PAGE,
            end: (base + size).next_multiple_of(PAGE),
            offset: offset / PAGE * PAGE,
        };
        self.used += 1;
    }
    fn offset(&self, addr: usize) -> Option<usize> {
        self.loads[..self.used]
            .iter()
            .find(|load| (load.start..load.end).contains(&addr))
            .map(|load| load.offset + (addr - load.start))
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Source<'a> {
    Anonymous,
    File(u16, &'a Name),
    Secret(u64),
    Heap,
    Stack,
    Vvar,
    Vdso,
}
struct Region<'a> {
    start: usize,
    end: usize,
    flags: usize,
    source: Source<'a>,
    offset: usize,
}
struct Listing<'a, 'fs> {
    out: &'a mut [u8],
    skip: usize,
    used: usize,
    kernel: &'a Kernel<'fs>,
    region: Option<Region<'a>>,
}
// Support arbitrary read offsets and partial lines without a fixed-size
// table of formatted mappings or heap allocation in the kernel.
impl Write for Listing<'_, '_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let skip = self.skip.min(s.len());
        self.skip -= skip;
        let bytes = &s.as_bytes()[skip..];
        let size = bytes.len().min(self.out.len() - self.used);
        self.out[self.used..self.used + size].copy_from_slice(&bytes[..size]);
        self.used += size;
        if self.used == self.out.len() {
            Err(fmt::Error)
        } else {
            Ok(())
        }
    }
}
impl<'a> Listing<'a, '_> {
    fn emit(&mut self) -> fmt::Result {
        let Some(r) = self.region.take() else {
            return Ok(());
        };
        let flags = r.flags;
        let read = flags & USER != 0;
        let perms = [
            if read { 'r' } else { '-' },
            if read && flags & (WRITE | COW) != 0 {
                'w'
            } else {
                '-'
            },
            if read && flags & NX == 0 { 'x' } else { '-' },
            if flags & mapping::SHARED == 0 {
                'p'
            } else {
                's'
            },
        ];
        let (dev, ino) = match r.source {
            Source::File(node, _) => (self.kernel.fs.dev(node), u64::from(crate::vfs::inode(node))),
            Source::Secret(ino) => (secret::DEV, ino),
            _ => (0, 0),
        };
        write!(
            self,
            "{:08x}-{:08x} {}{}{}{} {:08x} {:02x}:{:02x} {}",
            r.start,
            r.end,
            perms[0],
            perms[1],
            perms[2],
            perms[3],
            r.offset,
            dev >> 8,
            dev & 255,
            ino
        )?;
        let mut data = [0; MAX_PATH];
        let path = match r.source {
            Source::File(node, name) => {
                let len = self.kernel.display_name(node, name, &mut data).unwrap_or(0);
                core::str::from_utf8(&data[..len]).unwrap_or("")
            }
            Source::Secret(_) => "/secretmem (deleted)",
            Source::Heap => "[heap]",
            Source::Stack => "[stack]",
            Source::Vvar => "[vvar]",
            Source::Vdso => "[vdso]",
            Source::Anonymous => "",
        };
        if !path.is_empty() {
            self.write_str(" ")?;
            for (i, part) in path.split('\n').enumerate() {
                if i > 0 {
                    self.write_str("\\012")?;
                }
                self.write_str(part)?;
            }
        }
        self.write_str("\n")
    }
    fn push(&mut self, r: Region<'a>) -> fmt::Result {
        if let Some(prev) = &mut self.region
            && prev.end == r.start
            && prev.source == r.source
            && prev.flags == r.flags
            && (!matches!(r.source, Source::File(..) | Source::Secret(_))
                || prev.offset + (prev.end - prev.start) == r.offset)
        {
            prev.end = r.end;
            return Ok(());
        }
        self.emit()?;
        self.region = Some(r);
        Ok(())
    }
}
impl Kernel<'_> {
    pub fn proc_maps(&self, t: &Task, skip: usize, out: &mut [u8]) -> usize {
        let mut listing = Listing {
            out,
            skip,
            used: 0,
            kernel: self,
            region: None,
        };
        // The formatter stops as soon as the requested window fills.
        let _ = t.space.list_maps(t, &mut listing);
        listing.used
    }
}
impl Space {
    pub fn proc_layout(&self) -> [usize; 4] {
        self.layout
    }
    fn list_maps<'a>(&self, t: &'a Task, listing: &mut Listing<'a, '_>) -> fmt::Result {
        let mem = &listing.kernel.mem;
        let mut cursor = self.heap;
        let heap_end = self.brk.next_multiple_of(PAGE);
        for (base, pt) in self.leaves() {
            for j in 0..512 {
                let pte = entry(pt, j);
                if pte & (VALID | SWAPPED | ZERO) == 0 && !secret::marked(pte) {
                    continue;
                }
                let start = (base + j) * PAGE;
                if cursor < start.min(heap_end) {
                    listing.push(Region {
                        start: cursor,
                        end: start.min(heap_end),
                        flags: USER | WRITE | NX,
                        source: Source::Heap,
                        offset: 0,
                    })?;
                }
                cursor = cursor.max(start + PAGE);
                let (source, offset) = if secret::marked(pte) {
                    let (slot, offset) = mem.secret_backing(pte);
                    (Source::Secret(mem.secret_stat(slot).ino), offset)
                } else if pte & mapping::MAPPED != 0 {
                    if pte & VALID != 0
                        && let Some((node, offset, name)) = mem.mapped_file(pte & ADDR)
                    {
                        (Source::File(node, name), offset)
                    } else {
                        (Source::Anonymous, 0)
                    }
                } else if pte & ADDR == mem.vdso[0] {
                    (Source::Vvar, 0)
                } else if pte & ADDR == mem.vdso[1] {
                    (Source::Vdso, 0)
                } else if (STACK..USER_END).contains(&start) {
                    (Source::Stack, 0)
                } else if (self.heap..heap_end).contains(&start) {
                    (Source::Heap, 0)
                } else if let Some(offset) = self.image.offset(start) {
                    (Source::File(t.exe, &t.exe_name), offset)
                } else if let Some(offset) = self.loader.offset(start) {
                    (Source::File(t.space.interp, &t.space.interp_name), offset)
                } else {
                    (Source::Anonymous, 0)
                };
                let flags = (pte & (USER | NX | mapping::SHARED))
                    | if pte & (COW | WRITE) != 0 { WRITE } else { 0 };
                listing.push(Region {
                    start,
                    end: start + PAGE,
                    flags,
                    source,
                    offset,
                })?;
            }
        }
        listing.emit()
    }
}
