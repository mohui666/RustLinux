//! Validate observable x86-64 mapping semantics through the public ABI.
use user::*;
macro_rules! check {
    ($test:expr) => {
        if !$test {
            error!("vmcheck failed at line {}\n", line!());
            return Err(EIO);
        }
    };
}
fn mapping(addr: usize, len: usize, flags: usize) -> Result<usize> {
    cvt(syscall6(MMAP, [addr, len, 3, flags, usize::MAX, 0]))
}
fn unmap(addr: usize, len: usize) -> Result<()> {
    cvt(syscall(MUNMAP, addr, len, 0))?;
    Ok(())
}
fn resident(addr: usize) -> Result<u8> {
    let mut v = 0u8;
    cvt(syscall(MINCORE, addr, PAGE, (&raw mut v) as usize))?;
    Ok(v)
}
fn store(addr: usize, value: u8) {
    // SAFETY: callers supply a mapped and writable byte.
    unsafe {
        (addr as *mut u8).write_volatile(value);
    }
}
fn load(addr: usize) -> u8 {
    // SAFETY: callers supply a mapped and readable byte.
    unsafe { (addr as *const u8).read_volatile() }
}
fn anon() -> Result<()> {
    let size = 64 << 20;
    let base = mapping(0, size, 0x22)?;
    let last = base + size - PAGE;
    check!(resident(base)? == 0 && resident(last)? == 0);
    store(base, 13);
    store(last, 31);
    check!(resident(base)? == 1 && resident(base + PAGE)? == 0 && resident(last)? == 1);
    check!(mapping(base, PAGE, 0x100022) == Err(EEXIST));
    check!(syscall6(MMAP, [base, PAGE, 3, 0x12, usize::MAX, 0]) == EBADF && load(base) == 13);
    check!(mapping(base, PAGE, 0x32)? == base && load(base) == 0 && load(last) == 31);
    cvt(syscall(MADVISE, last, PAGE, 4))?;
    check!(resident(last)? == 0 && load(last) == 0);
    cvt(syscall(MADVISE, base, PAGE, 18))?;
    cvt(syscall(MADVISE, last, PAGE, 10))?;
    store(base, 22);
    store(last, 15);
    let pid = fork()?;
    if pid == 0 {
        let ok =
            load(base) == 0 && resident(last) == Err(ENOMEM) && resident(base + 2 * PAGE) == Ok(0);
        exit(usize::from(!ok));
    }
    check!(wait(pid, 0)? == (pid, 0) && load(base) == 22 && load(last) == 15);
    cvt(syscall(MADVISE, base, PAGE, 19))?;
    cvt(syscall(MADVISE, last, PAGE, 11))?;
    unmap(base, size)?;
    check!(resident(last) == Err(ENOMEM));
    Ok(())
}
fn move_pages() -> Result<()> {
    let start = 0x2500_0000_0000;
    let base = mapping(start, PAGE, 0x100022)?;
    let next = mapping(base + PAGE, PAGE, 0x100022)?;
    store(base, 37);
    store(next, 92);
    check!(syscall5(MREMAP, base, PAGE, 2 * PAGE, 0, 0) == ENOMEM);
    let moved = cvt(syscall5(MREMAP, base, PAGE, 3 * PAGE, 1, 0))?;
    check!(moved != base && load(moved) == 37 && resident(base) == Err(ENOMEM) && load(next) == 92);
    check!(load(moved + PAGE) == 0 && load(moved + 2 * PAGE) == 0);
    check!(syscall5(MREMAP, moved, PAGE * 3, PAGE, 0, 0) == moved as isize);
    check!(resident(moved + PAGE) == Err(ENOMEM));
    let relocated = cvt(syscall5(MREMAP, moved, PAGE, PAGE, 7, next))?;
    check!(relocated == next && load(next) == 37 && load(moved) == 0);
    unmap(next, PAGE)?;
    unmap(moved, PAGE)?;
    let shared = mapping(0, PAGE, 0x21)?;
    let alias = cvt(syscall5(MREMAP, shared, 0, PAGE, 1, 0))?;
    store(shared, 61);
    check!(load(alias) == 61);
    unmap(shared, PAGE)?;
    unmap(alias, PAGE)
}
fn file_pages() -> Result<()> {
    let path = "/tmp/.madvise";
    let fd = open(path, RDWR | CREAT | EXCL)?;
    write(fd, b"abcd")?;
    let private = cvt(syscall6(MMAP, [0, PAGE, 3, 2, fd, 0]))?;
    let shared = cvt(syscall6(MMAP, [0, PAGE, 3, 1, fd, 0]))?;
    store(private, 77);
    store(shared, 42);
    cvt(syscall(MSYNC, shared, PAGE, 4))?;
    check!(syscall(MSYNC, shared, PAGE, 5) == EINVAL && load(private) == 77);
    let remap = |addr, len, prot, page| syscall5(REMAP_FILE_PAGES, addr, len, prot, page, 0);
    check!(remap(private, PAGE, 0, 1) == EINVAL && remap(shared, PAGE, 1, 0) == EINVAL);
    cvt(syscall(FTRUNCATE, fd, 2 * PAGE, 0))?;
    let alias = cvt(syscall6(MMAP, [0, 3 * PAGE, 3, 1, fd, 0]))?;
    store(alias + PAGE, 53);
    check!(remap(alias + 1, PAGE + 3, 0, 1) == 0 && load(alias) == 53);
    store(alias, 67);
    check!(load(alias + PAGE) == 67 && load(shared) == 42);
    let mut byte = 0u8;
    check!(syscall5(PREAD64, fd, (&raw mut byte) as usize, 1, PAGE, 0) == 1 && byte == 67);
    cvt(syscall(FTRUNCATE, fd, 4, 0))?;
    check!(syscall(GETTIMEOFDAY, alias, 0, 0) == EFAULT);
    let pid = fork()?;
    if pid == 0 {
        let _ = load(alias + PAGE);
        exit(1);
    }
    check!(wait(pid, 0)?.1 & 127 == 7);
    cvt(syscall(FTRUNCATE, fd, PAGE + 1, 0))?;
    check!(load(alias) == 0 && load(alias + PAGE) == 0 && load(alias + PAGE + 1) == 0);
    close(fd)?;
    // Reopening the same inode may recycle an fd slot, but it cannot
    // merge two distinct open descriptions into one remappable region.
    let other = open(path, RDWR)?;
    cvt(syscall6(MMAP, [alias + 2 * PAGE, PAGE, 3, 0x11, other, 0]))?;
    check!(remap(alias + PAGE, 2 * PAGE, 0, 0) == EINVAL);
    path_call(UNLINK, path, 0)?;
    close(other)?;
    check!(remap(alias, PAGE, 0, 0) == 0 && load(alias) == 42);
    unmap(alias, 3 * PAGE)?;
    unmap(shared, PAGE)?;
    cvt(syscall(MADVISE, private, PAGE, 4))?;
    check!(load(private) == 42);
    unmap(private, PAGE)
}
fn locks() -> Result<()> {
    let p = mapping(0, 2 * PAGE, 0x22)?;
    cvt(syscall(MLOCK2, p, PAGE, 1))?;
    check!(resident(p)? == 0);
    check!(syscall(MADVISE, p, PAGE, 4) == EINVAL);
    check!(syscall(MSYNC, p, PAGE, 6) == EBUSY);
    cvt(syscall(MLOCK, p + 17, 2 * PAGE - 17, 0))?;
    check!(resident(p)? == 1 && resident(p + PAGE)? == 1);
    cvt(syscall(MUNLOCK, p, 2 * PAGE, 0))?;
    cvt(syscall(MLOCKALL, 6, 0, 0))?;
    let future = mapping(0, PAGE, 0x22)?;
    check!(syscall(MADVISE, future, PAGE, 4) == EINVAL);
    cvt(syscall(MUNLOCKALL, 0, 0, 0))?;
    cvt(syscall(MADVISE, future, PAGE, 4))?;
    unmap(future, PAGE)?;
    let pid = fork()?;
    if pid == 0 {
        let old = syscall(BRK, 0, 0, 0) as usize;
        let first = old.next_multiple_of(PAGE);
        let end = first + 2 * PAGE;
        if syscall(BRK, end, 0, 0) != end as isize {
            exit(1);
        }
        store(first, 33);
        let ok = syscall(MSEAL, first + PAGE, PAGE, 0) == 0
            && syscall(BRK, old, 0, 0) == end as isize
            && load(first) == 33
            && syscall(MSEAL, p, PAGE, 1) == EINVAL
            && syscall(MSEAL, p, PAGE, 0) == 0
            && syscall(MPROTECT, p, PAGE, 1) == EPERM
            && syscall(MUNMAP, p, PAGE, 0) == EPERM
            && mapping(p, PAGE, 0x32) == Err(EPERM)
            && syscall5(MREMAP, p, PAGE, 2 * PAGE, 1, 0) == EPERM;
        exit(usize::from(!ok))
    }
    check!(wait(pid, 0)? == (pid, 0));
    unmap(p, 2 * PAGE)
}
fn stack_growth() -> Result<()> {
    let mut old = [0u64; 2];
    cvt(syscall(GETRLIMIT, 3, old.as_mut_ptr() as usize, 0))?;
    check!(old[0] >= 2 << 20);
    let page = ((&raw const old) as usize & !(PAGE - 1)) - (2 << 20);
    check!(resident(page)? == 0);
    let pid = fork()?;
    if pid == 0 {
        let restricted = [1u64 << 20, old[1]];
        let ok = syscall(SETRLIMIT, 3, restricted.as_ptr() as usize, 0) == 0
            && syscall(GETRLIMIT, 3, page, 0) == EFAULT
            && syscall(SETRLIMIT, 3, old.as_ptr() as usize, 0) == 0
            && syscall(GETRLIMIT, 3, page, 0) == 0
            && resident(page) == Ok(1);
        exit(usize::from(!ok));
    }
    check!(wait(pid, 0)? == (pid, 0) && resident(page)? == 0);
    let pid = fork()?;
    if pid == 0 {
        store(page, 41);
        exit(usize::from(load(page) != 41));
    }
    check!(wait(pid, 0)? == (pid, 0) && resident(page)? == 0);
    Ok(())
}
pub fn run() -> Result<()> {
    stack_growth()?;
    anon()?;
    move_pages()?;
    file_pages()?;
    locks()
}
