//! Compare kernel object identity across fork, CLONE_VM and unshare.
use user::*;

fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(EIO) }
}
fn compare(a: usize, b: usize, kind: usize, x: usize, y: usize) -> Result<usize> {
    cvt(syscall5(KCMP, a, b, kind, x, y))
}
fn distinct(a: usize, b: usize, kind: usize, x: usize, y: usize) -> Result<()> {
    let order = compare(a, b, kind, x, y)?;
    check(
        matches!(order, 1 | 2)
            && compare(a, b, kind, x, y)? == order
            && compare(b, a, kind, y, x)? == 3 - order,
    )
}
fn descriptors(pid: usize) -> Result<()> {
    let fd = cvt(syscall(EVENTFD2, 0, NONBLOCK, 0))?;
    let alias = cvt(syscall(DUP, fd, 0, 0))?;
    let other = cvt(syscall(EVENTFD2, 0, NONBLOCK, 0))?;
    check(
        compare(pid, pid, 0, fd, alias)? == 0 && compare(pid, pid, 0, fd, usize::MAX) == Err(EBADF),
    )?;
    distinct(pid, pid, 0, fd, other)?;
    let ep = cvt(syscall(EPOLL_CREATE1, CLOEXEC, 0, 0))?;
    let event = [1u32, 5, 0];
    cvt(syscall5(EPOLL_CTL, ep, 1, fd, event.as_ptr() as usize, 0))?;
    let target = |who: usize, ep: usize, offset: u32| {
        let slot = [ep as u32, fd as u32, offset];
        compare(pid, pid, 7, who, slot.as_ptr() as usize)
    };
    check(target(alias, ep, 0)? == 0 && target(other, ep, 0)? == compare(pid, pid, 0, other, fd)?)?;
    check(target(alias, fd, 0) == Err(EINVAL) && target(fd, ep, 1) == Err(ENOENT))?;
    check(compare(pid, pid, 7, fd, 1) == Err(EFAULT))?;
    for n in [ep, other, alias, fd] {
        close(n)?;
    }
    Ok(())
}

#[unsafe(naked)]
extern "C" fn spawn(_flags: usize, _top: usize, _gate: usize) -> isize {
    // SAFETY: the VM-sharing child has its own mapped stack. It only
    // reads a byte on that stack and exits through the raw syscall.
    core::arch::naked_asm!(
        "mov r9,rdx","xor edx,edx","xor r10d,r10d","xor r8d,r8d",
        "mov eax,{clone}","syscall","test rax,rax","jnz 2f",
        "mov rdi,r9","lea rsi,[rsp-16]","mov edx,1","mov eax,{read}","syscall",
        "xor edi,edi","cmp rax,1","setne dil","mov eax,{exit}","syscall","ud2",
        "2:","ret",clone=const CLONE,read=const READ,exit=const EXIT);
}

fn sharing(pid: usize, shared: bool) -> Result<()> {
    let mut pipe = [0i32; 2];
    cvt(syscall(PIPE, pipe.as_mut_ptr() as usize, 0, 0))?;
    let [gate, release] = pipe.map(|n| n as usize);
    let stack = cvt(syscall6(MMAP, [0, PAGE, 3, 0x22, usize::MAX, 0]))?;
    let resources = 0x200 | 0x400 | 0x40000;
    let flags = if shared {
        0x100 | 0x800 | 0x8000_0000 | resources
    } else {
        0
    };
    cvt(syscall(IOPRIO_SET, 1, 0, 0x4005))?;
    let child = cvt(spawn(flags | 17, stack + PAGE, gate))?;
    let result = (|| {
        // The ordinary fork duplicates the descriptor table, but both
        // descriptors continue to reference the same open pipe endpoint.
        check(compare(pid, child, 0, gate, gate)? == 0)?;
        for kind in [1, 2, 3, 4, 5, 6] {
            if shared {
                check(compare(pid, child, kind, 0, 0)? == 0)?;
            } else {
                distinct(pid, child, kind, 0, 0)?;
            }
        }
        check(syscall(IOPRIO_GET, 1, child, 0) == 0x4005)?;
        cvt(syscall(IOPRIO_SET, 1, child, 0x4001))?;
        check(syscall(IOPRIO_GET, 1, 0, 0) == if shared { 0x4001 } else { 0x4005 })?;
        if shared {
            cvt(syscall(UNSHARE, resources, 0, 0))?;
            for kind in [2, 3, 6] {
                distinct(pid, child, kind, 0, 0)?;
            }
            check(compare(pid, child, 0, gate, gate)? == 0 && compare(pid, child, 1, 0, 0)? == 0)?;
        }
        Ok(())
    })();
    write(release, b"x")?;
    check(wait(child, 0)? == (child, 0))?;
    close(gate)?;
    close(release)?;
    cvt(syscall(MUNMAP, stack, PAGE, 0))?;
    result
}

fn exercise() -> Result<()> {
    let pid = cvt(syscall(GETPID, 0, 0, 0))?;
    check(compare(pid, usize::MAX, 1, 0, 0) == Err(ESRCH))?;
    check(compare(pid, pid, 5, 0, 0)? == 0 && compare(pid, pid, 8, 0, 0) == Err(EINVAL))?;
    descriptors(pid)?;
    sharing(pid, false)?;
    sharing(pid, true)?;
    let child = fork()?;
    if child == 0 {
        cvt(syscall5(PRCTL, 4, 0, 0, 0, 0))?;
        cvt(syscall(KILL, syscall(GETPID, 0, 0, 0) as usize, 19, 0))?;
        exit(0)
    }
    check(wait(child, 2)? == (child, 0x137f))?;
    cvt(syscall(SETRESUID, usize::MAX, 71_258, usize::MAX))?;
    let denied = compare(pid, child, 1, 0, 0) == Err(EPERM);
    // Restore the saved effective UID and release the stopped child.
    cvt(syscall(SETRESUID, usize::MAX, 0, usize::MAX))?;
    cvt(syscall(KILL, child, 18, 0))?;
    check(wait(child, 0)? == (child, 0) && denied)
}

pub fn run() -> Result<()> {
    let child = fork()?;
    if child == 0 {
        exit(usize::from(exercise().is_err()));
    }
    check(wait(child, 0)? == (child, 0))
}
