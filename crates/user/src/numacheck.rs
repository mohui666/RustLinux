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

pub fn run() -> Result<()> {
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
    // Two distinct bindings already exist (with and without a home
    // node). An occupied third slot is reusable only by its last range.
    let shared = a + 2 * PAGE;
    cvt(syscall6(MMAP, [shared, PAGE, 3, 0x31, usize::MAX, 0]))?;
    let bind = |addr, mode| syscall6(MBIND, [addr, PAGE, mode, mask, 65, 0]);
    cvt(bind(shared, 3))?;
    check(bind(shared + PAGE, 1) == ENOMEM && policy(shared + PAGE, 2)? == (0, 0))?;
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
