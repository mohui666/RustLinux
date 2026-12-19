//! A CLONE_VM child touches three private pages. Its parent resolves the
//! first two faults and releases the last one by closing a shared fd.
use user::*;

fn check(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(EIO) }
}

#[unsafe(naked)]
extern "C" fn touch(_base: usize, _top: usize) -> isize {
    // SAFETY: the child has its own mapped stack. All loads and stores
    // stay inside three private anonymous pages held until wait returns.
    core::arch::naked_asm!(
        "mov r9,rdi", "mov edi,0x511", "xor edx,edx", "xor r10d,r10d","xor r8d,r8d",
        "mov eax,{clone}", "syscall", "test rax,rax", "jnz 3f",
        "mov edi,1", "cmp byte ptr [r9+7],0x4d", "jne 2f",
        "mov byte ptr [r9+4097],9", "cmp byte ptr [r9+4096],0", "jne 2f",
        "cmp byte ptr [r9+8192],0", "jne 2f", "xor edi,edi",
        "2:", "mov eax,{exit}", "syscall", "ud2", "3:", "ret",
        clone=const CLONE,exit=const EXIT,
    )
}

pub fn run() -> Result<()> {
    let base = cvt(syscall6(MMAP, [0, 4 * PAGE, 3, 0x22, usize::MAX, 0]))?;
    let original = cvt(syscall(USERFAULTFD, 1 | NONBLOCK | CLOEXEC, 0, 0))?;
    let fd = cvt(syscall(DUP, original, 0, 0))?;
    let ioctl = |cmd, args: &mut [usize]| syscall(IOCTL, fd, cmd, args.as_mut_ptr() as usize);
    let mut msg = [0usize; 4];
    check(syscall(USERFAULTFD, 4, 0, 0) == EINVAL && syscall(FCNTL, original, 1, 0) == 1)?;
    check(ioctl(0xc018_aa3f, &mut [0xaa, 1, 0]) == EINVAL)?;
    let mut api = [0xaa, 0x900, 0];
    check(ioctl(0xc018_aa3f, &mut api) == 0 && api[2] == (1 << 63) | 3)?;
    let mut registration = [base, PAGE * 3, 1, 0];
    check(ioctl(0xc020_aa00, &mut registration) == 0 && registration[3] == 0x1c)?;
    close(original)?;
    check(syscall(READ, fd, msg.as_mut_ptr() as usize, 32) == EAGAIN)?;
    let child = cvt(touch(base, base + 4 * PAGE))?;
    let mut receive = |addr, write| -> Result<()> {
        let mut item = [fd as u32, 1];
        check(syscall(POLL, item.as_mut_ptr() as usize, 1, 1000) == 1 && item[1] >> 16 == 1)?;
        check(
            syscall(READ, fd, msg.as_mut_ptr() as usize, 32) == 32
                && msg == [0x12, write, addr, child],
        )
    };
    let result = (|| {
        receive(base + 7, 0)?;
        let source = [0x4du8; PAGE];
        let mut copy = [base, source.as_ptr() as usize, PAGE, 1, 0];
        check(ioctl(0xc028_aa03, &mut copy) == 0 && copy[4] == PAGE)?;
        check(ioctl(0xc028_aa03, &mut copy) == EEXIST && copy[4] == EEXIST as usize)?;
        cvt(ioctl(0x8010_aa02, &mut [base, PAGE]))?;
        receive(base + PAGE + 1, 1)?;
        let mut zero = [base + PAGE, PAGE, 0, 0];
        check(ioctl(0xc020_aa04, &mut zero) == 0 && zero[3] == PAGE)?;
        cvt(ioctl(0x8010_aa01, &mut [base, 2 * PAGE]))?;
        receive(base + 2 * PAGE, 0)
    })();
    close(fd)?;
    let status = wait(child, 0)?.1;
    cvt(syscall(MUNMAP, base, 4 * PAGE, 0))?;
    result?;
    check(status == 0)
}
