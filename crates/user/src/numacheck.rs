//! Process policy, VMA policy and actual physical residency are independent.
use crate::kernelcheck::check;
use user::*;

fn policy(addr: usize, flags: usize) -> Result<(u32, usize)> {
    let (mut mode, mut mask) = (u32::MAX, usize::MAX);
    let out = (&raw mut mode) as usize;
    cvt(syscall5(
        GET_MEMPOLICY,
        out,
        (&raw mut mask) as usize,
        65,
        addr,
        flags,
    ))?;
    Ok((mode, mask))
}

fn rights() -> u32 {
    let value;
    // SAFETY: called after pkey_alloc has established that OSPKE is live.
    unsafe {
        core::arch::asm!("rdpkru",in("ecx") 0u32,out("eax") value,out("edx") _,options(nostack,preserves_flags));
    }
    value
}
fn set_rights(value: u32) {
    // SAFETY: only the newly allocated key is altered. ECX and EDX must
    // both be zero. Keep the compiler memory barrier around WRPKRU.
    unsafe {
        core::arch::asm!("wrpkru",in("eax") value,in("ecx") 0u32,in("edx") 0u32,options(nostack,preserves_flags));
    }
}
fn protection_keys() -> Result<()> {
    check(syscall(PKEY_ALLOC, 1, 0, 0) == EINVAL && syscall(PKEY_ALLOC, 0, 4, 0) == EINVAL)?;
    let key = cvt(syscall(PKEY_ALLOC, 0, 2, 0))?;
    check((1..16).contains(&key))?;
    let shift = key * 2;
    let enabled = rights() & !(3 << shift);
    check(rights() == enabled | (2 << shift))?;
    let map = cvt(syscall6(MMAP, [0, 2 * PAGE, 3, 0x22, usize::MAX, 0]))?;
    let protect = |addr, k| syscall5(PKEY_MPROTECT, addr, 2 * PAGE, 3, k, 0);
    check(protect(map, 16) == EINVAL && protect(map, key) == 0)?;
    check(syscall(GETTIMEOFDAY, map, 0, 0) == EFAULT && syscall(NANOSLEEP, map, 0, 0) == 0)?;
    set_rights(enabled);
    // SAFETY: write permission is enabled on this live private page.
    unsafe { (map as *mut u32).write_volatile(45) };
    cvt(syscall(MADVISE, map, PAGE, 18))?;
    cvt(syscall(MADVISE, map + PAGE, PAGE, 10))?;
    let nodes = 1usize;
    cvt(syscall6(
        MBIND,
        [map, PAGE, 2, (&raw const nodes) as usize, 65, 0],
    ))?;
    set_rights(enabled | (1 << shift));
    let moved = cvt(syscall5(MREMAP, map, 2 * PAGE, 3 * PAGE, 1, 0))?;
    cvt(syscall(MPROTECT, moved, 3 * PAGE, 3))?;
    check(syscall(NANOSLEEP, moved + PAGE * 2, 0, 0) == EFAULT && policy(moved, 2)? == (2, 1))?;
    let child = fork()?;
    if child == 0 {
        let ok = rights() == enabled | (1 << shift)
            && syscall(NANOSLEEP, moved, 0, 0) == EFAULT
            && syscall(PKEY_FREE, key, 0, 0) == 0
            && policy(moved, 2) == Ok((2, 1))
            && policy(moved + PAGE, 2) == Err(EFAULT);
        set_rights(enabled);
        // SAFETY: the child retained the first page with WIPEONFORK.
        let cleared = unsafe { (moved as *const u32).read_volatile() } == 0;
        exit(usize::from(!ok || !cleared));
    }
    check(wait(child, 0)? == (child, 0) && protect(moved, key) == 0)?;
    check(syscall(PKEY_FREE, key, 0, 0) == 0 && syscall(PKEY_FREE, key, 0, 0) == EINVAL)?;
    check(protect(moved, key) == EINVAL && syscall(GETTIMEOFDAY, moved, 0, 0) == EFAULT)?;
    cvt(protect(moved, 0))?;
    // SAFETY: key zero grants data access and the original value survived.
    check(unsafe { (moved as *const u32).read_volatile() } == 45)?;
    cvt(syscall(MUNMAP, moved, 3 * PAGE, 0))?;
    Ok(())
}

pub fn run() -> Result<()> {
    protection_keys()?;
    let nodes = 1usize;
    let mask = (&raw const nodes) as usize;
    let bad = 2usize;
    check(policy(0, 4)? == (0, 1) && policy(0, 1) == Err(EINVAL))?;
    check(syscall(SET_MEMPOLICY, 2, (&raw const bad) as usize, 65) == EINVAL)?;
    cvt(syscall(SET_MEMPOLICY, 3, mask, 65))?;
    let a = cvt(syscall6(MMAP, [0, 4 * PAGE, 3, 0x22, usize::MAX, 0]))?;
    check(policy(0, 1)? == (0, 1) && policy(a, 2)? == (0, 0))?;
    check(syscall6(MBIND, [a + 1, PAGE, 2, mask, 65, 0]) == EINVAL)?;
    cvt(syscall6(MBIND, [a, 2 * PAGE, 0x8002, mask, 65, 1]))?;
    check(syscall(SET_MEMPOLICY_HOME_NODE, a, PAGE, 1) == EINVAL)?;
    cvt(syscall(SET_MEMPOLICY_HOME_NODE, a, PAGE, 0))?;
    check(policy(a, 3)? == (0, 1))?;
    let pages = [a, a + PAGE, 1];
    let mut status = [1i32; 3];
    let mut args = [
        0,
        3,
        pages.as_ptr() as usize,
        0,
        status.as_mut_ptr() as usize,
        0,
    ];
    let migrate = |pid, from, to| syscall5(MIGRATE_PAGES, pid, 65, from, to, 0);
    check(migrate(0, mask, mask) == 0 && migrate(0, 1, mask) == EFAULT)?;
    check(
        migrate(0, mask, (&raw const bad) as usize) == EINVAL
            && migrate(usize::MAX, mask, mask) == ESRCH,
    )?;
    cvt(syscall6(MOVE_PAGES, args))?;
    check(status == [0, ENOENT as i32, EFAULT as i32])?;
    args[5] = 1;
    check(syscall6(MOVE_PAGES, args) == EINVAL)?;
    // Four independent page policies can coexist in one leaf table.
    let shared = a + 2 * PAGE;
    cvt(syscall6(MMAP, [shared, PAGE, 3, 0x31, usize::MAX, 0]))?;
    let bind = |addr, mode| syscall6(MBIND, [addr, PAGE, mode, mask, 65, 0]);
    cvt(bind(shared, 3))?;
    check(bind(shared + PAGE, 1) == 0 && policy(shared + PAGE, 2)? == (1, 1))?;
    check(policy(shared, 2)? == (3, 1) && policy(a, 2)? == (0x8002, 1))?;
    check(bind(shared, 1) == 0 && policy(shared, 2)? == (1, 1))?;
    let pid = fork()?;
    if pid == 0 {
        // Writing into the bound page triggers COW in this child.
        let ok = syscall(GET_MEMPOLICY, a, 0, 0) == 0
            && syscall(GET_MEMPOLICY, shared, 0, 0) == 0
            && migrate(0, mask, mask) == 0
            && policy(shared, 2) == Ok((1, 1))
            && policy(0, 0) == Ok((3, 1))
            && policy(a, 2) == Ok((0x8002, 1))
            && syscall(MBIND, a, PAGE, 0) == 0
            && policy(a, 2) == Ok((0, 0));
        exit(usize::from(!ok));
    }
    check(wait(pid, 0)? == (pid, 0) && policy(a, 2)? == (0x8002, 1))?;
    // SAFETY: both aligned pages remain mapped and the writer has exited.
    let values = unsafe {
        [
            (a as *const u32).read_volatile(),
            (shared as *const u32).read_volatile(),
        ]
    };
    check(values == [0, 3])?;
    let b = cvt(syscall5(MREMAP, a, PAGE, 2 * PAGE, 1, 0))?;
    check(policy(b + PAGE, 2)? == (0x8002, 1) && policy(a, 2) == Err(EFAULT))?;
    cvt(syscall(MUNMAP, b, 2 * PAGE, 0))?;
    cvt(syscall(MUNMAP, a + PAGE, 3 * PAGE, 0))?;
    cvt(syscall(SET_MEMPOLICY, 0, 0, 0))?;
    Ok(())
}
