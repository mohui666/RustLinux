//! Ext2 external vfsv1 user and group quotas. The quota files are the
//! authoritative records (including the initial usage from quotacheck).
//! Only active file identities and the current syscall context live in RAM.
use super::*;
mod tree;
use tree::Tree;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub struct Record(pub [u64; 8]);

#[derive(Default)]
pub(super) struct State {
    active: [Option<Tree>; 2],
    now: u64,
    override_limit: bool,
    reserved: u16,
}

impl Record {
    // if_dqblk mixes KiB limits, byte usage and inode counts.
    fn update(
        &mut self,
        delta: [i64; 2],
        state: &State,
        grace: [u32; 2],
        explicit: u32,
    ) -> Result<()> {
        for (i, diff) in delta.into_iter().enumerate() {
            let off = i * 3;
            let quantity = self.0[off + 2].saturating_add_signed(diff);
            self.0[off + 2] = quantity;
            let used = if i == 0 {
                quantity.div_ceil(1024)
            } else {
                quantity
            };
            let hard = self.0[off];
            let soft = self.0[off + 1];
            let time = &mut self.0[6 + i];
            let over = soft != 0 && used > soft;
            if diff > 0
                && !state.override_limit
                && ((hard != 0 && used > hard) || (over && *time != 0 && *time <= state.now))
            {
                return Err(EDQUOT);
            }
            if explicit & (16 << i) == 0 {
                if !over {
                    *time = 0;
                } else if *time == 0 {
                    *time = state.now.saturating_add(u64::from(grace[i]));
                }
            }
        }
        Ok(())
    }
}

impl Fs<'_> {
    pub fn quota_context(&mut self, now: u64, privileged: bool) {
        self.quotas.now = now;
        self.quotas.override_limit = privileged;
    }
    fn quota_tree(&self, kind: usize) -> Result<Tree> {
        self.quotas.active.get(kind).ok_or(EINVAL)?.ok_or(ESRCH)
    }
    pub fn quota_file(&self, n: u16) -> bool {
        self.quotas.active.iter().flatten().any(|t| t.file == n)
    }
    pub fn enable_quota(&mut self, kind: usize, file: u16) -> Result<()> {
        if self.quotas.active.get(kind).ok_or(EINVAL)?.is_some() || self.quota_file(file) {
            return Err(EBUSY);
        }
        if self.mode(file)? & 0xf000 != FILE {
            return Err(EACCES);
        }
        let tree = Tree::load(self, file, kind)?;
        self.quotas.active[kind] = Some(tree);
        Ok(())
    }
    pub fn stop_quotas(&mut self) {
        self.quotas.active = [None; 2];
    }
    pub fn disable_quota(&mut self, kind: usize) -> Result<()> {
        self.quotas
            .active
            .get_mut(kind)
            .ok_or(EINVAL)?
            .take()
            .ok_or(ESRCH)?;
        Ok(())
    }
    pub fn quota_info(&self, kind: usize) -> Result<[u32; 2]> {
        Ok(self.quota_tree(kind)?.grace(self))
    }
    pub fn set_quota_info(&mut self, kind: usize, grace: [u32; 2]) -> Result<()> {
        self.quota_tree(kind)?.set_grace(self, grace);
        Ok(())
    }
    pub fn quota_get(&self, kind: usize, id: u32, next: bool) -> Result<(u32, Record)> {
        if id == u32::MAX {
            return Err(EINVAL);
        }
        let tree = self.quota_tree(kind)?;
        let found = if next { tree.next(self, id)? } else { id };
        Ok((found, tree.get(self, found)?))
    }
    pub fn quota_set(&mut self, kind: usize, id: u32, record: Record, valid: u32) -> Result<()> {
        if id == u32::MAX || valid & !63 != 0 {
            return Err(EINVAL);
        }
        let tree = self.quota_tree(kind)?;
        let mut value = tree.get(self, id)?;
        for (i, flag) in [1, 1, 2, 4, 4, 8, 16, 32].into_iter().enumerate() {
            if valid & flag != 0 {
                value.0[i] = record.0[i];
            }
        }
        if value
            .0
            .iter()
            .enumerate()
            .any(|(i, &v)| v > (i64::MAX as u64 >> if i < 2 { 10 } else { 0 }))
        {
            return Err(ERANGE);
        }
        value.update([0, 0], &self.quotas, tree.grace(self), valid)?;
        tree.put(self, id, value)
    }

    // Validate both limits first. If growing the second quota tree runs
    // out of disk space, restore the first tree before returning.
    fn adjust(&mut self, owner: [u32; 2], changed: [bool; 2], delta: [i64; 2]) -> Result<()> {
        let mut changes = [None; 2];
        for (kind, entry) in changes.iter_mut().enumerate() {
            let Some(tree) = self.quotas.active[kind].filter(|_| changed[kind]) else {
                continue;
            };
            let id = owner[kind];
            if id == u32::MAX {
                return Err(EINVAL);
            }
            let old = tree.get(self, id)?;
            let mut new = old;
            new.update(delta, &self.quotas, tree.grace(self), 0)?;
            if old != new {
                *entry = Some((tree, id, old, new));
            }
        }
        if let Some((tree, id, _, new)) = changes[0] {
            tree.put(self, id, new)?;
        }
        if let Some((tree, id, _, new)) = changes[1]
            && let Err(error) = tree.put(self, id, new)
        {
            if let Some((tree, id, old, _)) = changes[0] {
                tree.put(self, id, old)?;
            }
            return Err(error);
        }
        Ok(())
    }
    pub(super) fn transfer_owner(&mut self, n: u16, new: [u32; 2]) -> Result<()> {
        if self.no_quota(n) {
            return Ok(());
        }
        let m = self.meta(n)?;
        let old = [m.uid, m.gid];
        if old == new {
            return Ok(());
        }
        let changed = [old[0] != new[0], old[1] != new[1]];
        let bytes = (self.allocated(n)? * BLOCK) as i64;
        self.adjust(new, changed, [bytes, 1])?;
        self.adjust(old, changed, [-bytes, -1])
    }
    pub(super) fn quotas_enabled(&self) -> bool {
        self.quotas.active.iter().any(Option::is_some)
    }
    fn no_quota(&self, n: u16) -> bool {
        !self.quotas_enabled() || self.quota_file(n)
    }
    pub(super) fn charge_inode(&mut self, n: u16, delta: [i64; 2]) -> Result<()> {
        if self.no_quota(n) {
            return Ok(());
        }
        let m = self.meta(n)?;
        self.adjust([m.uid, m.gid], [true; 2], delta)
    }
    pub(super) fn charge_blocks(&mut self, inode: usize, count: i64) -> Result<()> {
        let n = ((inode - TABLE) / INODE_SIZE + 1) as u16;
        if self.quotas.reserved == n {
            return Ok(());
        }
        self.charge_inode(n, [count * BLOCK as i64, 0])
    }
    // Prepay fallocate's exact cost before zeroing existing bytes.
    pub(super) fn reserve_range(&mut self, n: u16, cost: usize) -> Result<()> {
        if cost == 0 || self.no_quota(n) {
            return Ok(());
        }
        let bytes = (cost * BLOCK) as i64;
        self.charge_inode(n, [bytes, 0])?;
        if self.counts()[1] < cost {
            self.charge_inode(n, [-bytes, 0])?;
            return Err(ENOSPC);
        }
        self.quotas.reserved = n;
        Ok(())
    }
    pub(super) fn end_reservation(&mut self, n: u16, before: usize, cost: usize) -> Result<()> {
        if self.quotas.reserved == n {
            self.quotas.reserved = 0;
            let used = self.allocated(n)?.saturating_sub(before);
            if used < cost {
                self.charge_inode(n, [-(((cost - used) * BLOCK) as i64), 0])?;
            }
        }
        Ok(())
    }
}
