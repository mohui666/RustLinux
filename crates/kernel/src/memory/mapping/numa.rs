//! One memory node backs the entire frame allocator. Policies still belong
//! to threads and address ranges independently. PTE tags survive page
//! replacement, COW, swapping and unmapping without a parallel range tree.
use super::*;
use crate::system::caps::SYS_NICE;
use core::ops::Range;

const DEFAULT: u16 = 0;
const PREFERRED: u16 = 1;
const BIND: u16 = 2;
const INTERLEAVE: u16 = 3;
const LOCAL: u16 = 4;
const MANY: u16 = 5;
const WEIGHTED: u16 = 6;
const MODE: u16 = 7;
const HOME: u16 = 1 << 12; // Internal: explicit home node 0.
const BALANCE: u16 = 1 << 13;
const RELATIVE: u16 = 1 << 14;
const STATIC: u16 = 1 << 15;
const NODE: usize = 1;
const ADDRESS: usize = 2;
const ALLOWED: usize = 4;
const MOVE_ALL: usize = 4;
// PKE/PKS are disabled. The two remaining software bits index three
// nondefault policies in the owning address space. Zero always means default.
const SHIFT: usize = 61;
pub(super) const TAG: usize = 3 << SHIFT;

fn tag(pte: usize) -> usize {
    (pte & TAG) >> SHIFT
}
fn mask_bytes(maxnode: usize) -> Result<usize> {
    // Both the Linux syscall and libnuma pass a one-past-bit-count bound.
    let bits = maxnode.checked_sub(1).ok_or(EINVAL)?;
    if bits > PAGE * 8 {
        return Err(EINVAL);
    }
    Ok(bits.div_ceil(64) * 8)
}

impl Space {
    // One native mask word represents possible node IDs. Users may pass
    // a larger zero-extended mask. Only node zero has physical memory.
    fn read_nodes(&self, ptr: usize, maxnode: usize) -> Result<u64> {
        let bytes = if ptr == 0 { 0 } else { mask_bytes(maxnode)? };
        let mut nodes = 0;
        for i in (0..bytes).step_by(8) {
            let mut raw = [0; 8];
            self.read(ptr.checked_add(i).ok_or(EFAULT)?, &mut raw)?;
            let mut word = u64::from_le_bytes(raw);
            let bits = maxnode - 1 - i * 8;
            if bits < 64 {
                word &= (1 << bits) - 1;
            }
            if i != 0 && word != 0 {
                return Err(EINVAL);
            }
            nodes |= word;
        }
        Ok(nodes)
    }

    fn read_policy(&self, value: usize, ptr: usize, maxnode: usize) -> Result<u16> {
        let raw = u16::try_from(value).map_err(|_| EINVAL)?;
        let mode = raw & MODE;
        let flags = raw & !MODE;
        if mode > WEIGHTED
            || flags & !(STATIC | RELATIVE | BALANCE) != 0
            || flags & STATIC != 0 && flags & RELATIVE != 0
            || flags & BALANCE != 0 && !matches!(mode, BIND | MANY)
        {
            return Err(EINVAL);
        }
        let present = match self.read_nodes(ptr, maxnode)? {
            0 => false,
            1 => true,
            _ => return Err(EINVAL),
        };
        match mode {
            DEFAULT if !present => Ok(DEFAULT),
            PREFERRED | LOCAL if !present && flags == 0 => Ok(LOCAL),
            DEFAULT | LOCAL => Err(EINVAL),
            _ if !present => Err(EINVAL),
            _ if flags & BALANCE != 0 => Err(EOPNOTSUPP),
            _ => Ok(raw),
        }
    }

    fn policy_of(&self, pte: usize) -> u16 {
        match tag(pte) {
            0 => DEFAULT,
            n => self.numa_modes[n - 1],
        }
    }
    fn mapped_entry(&self, addr: usize) -> Result<usize> {
        let p = self.pte(self.index(addr)?);
        if (p == 0 && !self.zero(addr) && !self.is_library(addr))
            || (p & ZERO != 0 && (STACK..self.stack_floor).contains(&addr))
        {
            return Err(EFAULT);
        }
        Ok(p)
    }
    fn resident_node(&self, mem: &Memory, addr: usize) -> Result<usize> {
        let p = self.mapped_entry(addr)?;
        if p & VALID == 0 {
            return Err(ENOENT);
        }
        let frame = p & ADDR;
        if !(FIRST..crate::handoff::LIMIT).contains(&frame) || mem.references(frame) == 0 {
            return Err(EFAULT);
        }
        Ok(0)
    }

    /// Reserve all output tags before changing a PTE. Ignore the pages
    /// being replaced when reclaiming a tag from a previous binding.
    fn binding_plan(
        &self,
        range: Range<usize>,
        change: Option<u16>,
        inside: u8,
    ) -> Result<([u16; 3], [usize; 4])> {
        let mut modes = self.numa_modes;
        if let Some(mode) = change {
            if mode == DEFAULT {
                return Ok((modes, [0; 4]));
            }
            // The common case needs no page-table sweep. Reclaim stale
            // labels only once all three slots have been assigned.
            if let Some(slot) = modes
                .iter()
                .position(|&m| m == mode)
                .or_else(|| modes.iter().position(|&m| m == DEFAULT))
            {
                modes[slot] = mode;
                return Ok((modes, [(slot + 1) << SHIFT; 4]));
            }
        }
        let mut occupied = 0u8;
        for (base, table) in self.leaves() {
            for j in 0..512 {
                if !range.contains(&(base + j)) {
                    occupied |= 1 << tag(entry(table, j));
                }
            }
        }
        let mut tags = [0; 4];
        for (old, target) in tags.iter_mut().enumerate() {
            if inside & (1 << old) == 0 {
                continue;
            }
            let wanted = match change {
                Some(mode) => mode,
                None if old == 0 => continue,
                None => {
                    let mode = self.numa_modes[old - 1];
                    if !matches!(mode & MODE, BIND | MANY) {
                        return Err(EOPNOTSUPP);
                    }
                    mode | HOME
                }
            };
            let slot = modes
                .iter()
                .position(|&mode| mode == wanted)
                .or_else(|| (0..3).find(|i| occupied & (2 << i) == 0))
                .ok_or(ENOMEM)?;
            occupied |= 2 << slot;
            modes[slot] = wanted;
            *target = (slot + 1) << SHIFT;
        }
        Ok((modes, tags))
    }
}

impl Kernel<'_> {
    fn bind_range(
        &mut self,
        start: usize,
        len: usize,
        change: Option<u16>,
        flags: usize,
    ) -> Result<usize> {
        let task = &self.tasks[self.current];
        if !start.is_multiple_of(PAGE) || flags & !7 != 0 || start.checked_add(len).is_none() {
            return Err(EINVAL);
        }
        if flags & MOVE_ALL != 0 && !task.id.has(SYS_NICE) {
            return Err(EPERM);
        }
        if len == 0 {
            return Ok(0);
        }
        if len > MAX_SPAN {
            return Err(ENOMEM);
        }
        let space = &task.space;
        let range = space
            .bounds(start, len)
            .map_err(|_| if change.is_none() { ENOENT } else { EFAULT })?;
        let mut inside = 0u8;
        for j in range.clone() {
            let addr = j * PAGE;
            let p = match space.mapped_entry(addr) {
                Ok(p) => p,
                Err(_) if change.is_none() => continue,
                Err(e) => return Err(e),
            };
            if p & SEALED != 0 {
                return Err(EPERM);
            }
            // No migration is needed when all existing pages already
            // reside in the sole permitted node. Leave lazy pages lazy.
            if flags != 0 && p & VALID != 0 {
                space.resident_node(&self.mem, addr)?;
            }
            inside |= 1 << tag(p);
        }
        if change.is_none() && inside & !1 == 0 {
            return Err(ENOENT);
        }
        let (modes, tags) = space.binding_plan(range.clone(), change, inside)?;
        if change.is_some_and(|mode| mode != DEFAULT) {
            space.convert_heap(&mut self.mem, range.clone())?;
        }
        let root = space.root();
        for j in range {
            let p = space.pte(j);
            if p != 0 {
                space.set_pte(j, (p & !TAG) | tags[tag(p)]);
            }
        }
        for task in self.tasks.iter_mut().filter(|t| t.space.root() == root) {
            task.space.numa_modes = modes;
        }
        Ok(0)
    }

    fn get_policy(&mut self, [out, mask, maxnode, addr, flags, _]: [usize; 6]) -> Result<usize> {
        if flags & !7 != 0
            || flags & ALLOWED != 0 && flags != ALLOWED
            || flags & ADDRESS == 0 && addr != 0
        {
            return Err(EINVAL);
        }
        let bytes = if mask != 0 { mask_bytes(maxnode)? } else { 0 };
        let task = &mut self.tasks[self.current];
        let space = &mut task.space;
        // An address query reports the mapping's policy, never its
        // fallback to the calling thread's allocation preference.
        let mode = if flags == ALLOWED {
            DEFAULT
        } else if flags & ADDRESS != 0 {
            space.policy_of(space.mapped_entry(addr)?) & !HOME
        } else {
            task.mempolicy
        };
        let value = if flags & NODE == 0 {
            mode as u32
        } else if flags & ADDRESS != 0 {
            // Unlike move_pages, a node lookup faults in an absent page.
            let p = space.mapped_entry(addr)?;
            if secret::marked(p) || p != 0 && p & USER == 0 {
                return Err(EFAULT);
            }
            if p & VALID == 0 {
                space.fault(&mut self.mem, addr, 0)?;
            }
            space.resident_node(&self.mem, addr)? as u32
        } else if matches!(mode & MODE, INTERLEAVE | WEIGHTED) {
            0
        } else {
            return Err(EINVAL);
        };
        if out != 0 {
            space.write(&mut self.mem, out, &value.to_le_bytes())?;
        }
        if bytes > 0 {
            let mut data = [0; PAGE];
            data[0] = u8::from(flags == ALLOWED || !matches!(mode & MODE, DEFAULT | LOCAL));
            space.write(&mut self.mem, mask, &data[..bytes])?;
        }
        Ok(0)
    }

    fn migrate_pages(&self, pid: usize, maxnode: usize, src: usize, dst: usize) -> Result<usize> {
        let caller = &self.tasks[self.current];
        let from = caller.space.read_nodes(src, maxnode)?;
        let to = caller.space.read_nodes(dst, maxnode)?;
        let pid = pid as u32 as usize;
        let target = if pid == 0 {
            caller
        } else {
            self.tasks
                .iter()
                .find(|t| t.pid == pid && t.state != crate::process::State::Free)
                .ok_or(ESRCH)?
        };
        // PTRACE_MODE_READ_REALCREDS, then check the destination against
        // the target's cpuset and intersect it with the caller's cpuset.
        if !caller.may_attach(target) || to & !1 != 0 && !caller.id.has(SYS_NICE) {
            return Err(EPERM);
        }
        let allowed = to & 1;
        let space = &target.space;
        if allowed == 0 || space.root() == 0 {
            return Err(EINVAL);
        }
        // Neither an empty source nor an offline node selects a page.
        // Check only resident frames: swapping in a page or allocating a
        // lazy reservation would change the very residency being queried.
        let mut unmoved = 0;
        if from & 1 != 0 {
            for (base, pt) in space.leaves() {
                for j in 0..512 {
                    if entry(pt, j) & VALID == 0 {
                        continue;
                    }
                    let node = space.resident_node(&self.mem, (base + j) * PAGE)?;
                    if from & (1 << node) != 0 && allowed & (1 << node) == 0 {
                        unmoved += 1;
                    }
                }
            }
        }
        Ok(unmoved)
    }

    fn query_nodes(
        &mut self,
        [pid, count, pages, nodes, status, flags]: [usize; 6],
    ) -> Result<usize> {
        if flags & !6 != 0 {
            return Err(EINVAL);
        }
        let caller = &self.tasks[self.current];
        if flags & MOVE_ALL != 0 && !caller.id.has(SYS_NICE) {
            return Err(EPERM);
        }
        let target = if pid == 0 {
            self.current
        } else {
            self.tasks
                .iter()
                .position(|t| t.pid == pid && t.alive())
                .ok_or(ESRCH)?
        };
        if !caller.may_attach(&self.tasks[target]) {
            return Err(EPERM);
        }
        // Page migration to another physical node is unavailable.
        if nodes != 0 {
            return Err(EOPNOTSUPP);
        }
        if count > MAX_SPAN / PAGE {
            return Err(E2BIG);
        }
        if count == 0 {
            return Ok(0);
        }
        self.tasks[self.current]
            .space
            .check_write(&mut self.mem, status, count * 4)?;
        // Snapshot each pointer batch before writing any of its statuses.
        // The two user buffers can overlap.
        for i in (0..count).step_by(16) {
            let n = (count - i).min(16);
            let mut addresses = [0u8; 16 * 8];
            let mut results = [0u8; 16 * 4];
            self.tasks[self.current].space.read(
                pages.checked_add(i * 8).ok_or(EFAULT)?,
                &mut addresses[..n * 8],
            )?;
            let target_space = &self.tasks[target].space;
            for (addr, word) in addresses.as_chunks::<8>().0[..n]
                .iter()
                .zip(results.as_chunks_mut::<4>().0)
            {
                let node = target_space
                    .resident_node(&self.mem, usize::from_le_bytes(*addr))
                    .map_or_else(|err| err as i32, |id| id as i32);
                *word = node.to_le_bytes();
            }
            self.tasks[self.current].space.write(
                &mut self.mem,
                status + i * 4,
                &results[..n * 4],
            )?;
        }
        Ok(0)
    }

    pub fn numa(&mut self, op: usize, args: [usize; 6]) -> Result<usize> {
        let [a, b, c, d, e, f] = args;
        match op {
            SET_MEMPOLICY => {
                let task = &mut self.tasks[self.current];
                task.mempolicy = task.space.read_policy(a, b, c)?;
                Ok(0)
            }
            GET_MEMPOLICY => self.get_policy(args),
            MBIND => {
                let mode = self.tasks[self.current].space.read_policy(c, d, e)?;
                self.bind_range(a, b, Some(mode), f)
            }
            SET_MEMPOLICY_HOME_NODE if c == 0 && d == 0 => self.bind_range(a, b, None, 0),
            MIGRATE_PAGES => self.migrate_pages(a, b, c, d),
            MOVE_PAGES => self.query_nodes(args),
            _ => Err(EINVAL),
        }
    }
}
