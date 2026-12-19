//! Inspect the native 64-byte acct_v3 records, including a thread group
//! whose leader exits first and an unlinked log kept open by the kernel.
use user::*;

const FIRST: &str = "/tmp/.acct-log";
const NEXT: &str = "/tmp/.acct-next";
macro_rules! check {
    ($ok:expr) => {
        if !$ok {
            error!("acctcheck failed at line {}\n", line!());
            return Err(EIO);
        }
    };
}

fn word(data: &[u8], at: usize) -> usize {
    u32::from_le_bytes(core::array::from_fn(|n| data[at + n])) as usize
}

fn record(fd: usize, pid: usize, status: usize) -> Result<[u8; 64]> {
    let mut data = [0; 64];
    check!(read(fd, &mut data)? == 64);
    check!(data[1] == 3 && word(&data, 4) == status && word(&data, 16) == pid);
    Ok(data)
}

#[unsafe(naked)]
extern "C" fn thread(_flags: usize, _stack: usize) -> isize {
    // SAFETY: only the leader returns. The child has a private stack and
    // uses native syscalls exclusively until it terminates with SYS_exit.
    core::arch::naked_asm!(
        "xor edx,edx","xor r10d,r10d","xor r8d,r8d","mov eax,{clone}","syscall",
        "test rax,rax","jnz 2f","push 30000000","push 0","mov rdi,rsp","xor esi,esi",
        "mov eax,{sleep}","syscall","mov edi,47","mov eax,{exit}","syscall","ud2","2:","ret",
        clone=const CLONE,sleep=const NANOSLEEP,exit=const EXIT
    )
}

fn workers() -> Result<()> {
    let stack = cvt(syscall6(MMAP, [0, PAGE, 3, 0x22, usize::MAX, 0]))?;
    cvt(syscall5(
        PRCTL,
        15,
        c"acct-worker".as_ptr() as usize,
        0,
        0,
        0,
    ))?;
    cvt(syscall(SETGID, 90001, 0, 0))?;
    cvt(syscall(SETUID, 70001, 0, 0))?;
    check!(syscall(ACCT, 0, 0, 0) == EPERM);
    cvt(thread(0x10900, stack + PAGE))?;
    exit(17)
}

pub fn run() -> Result<()> {
    let me = cvt(syscall(GETPID, 0, 0, 0))?;
    let a = open(FIRST, RDWR | CREAT | EXCL)?;
    let b = open(NEXT, RDWR | CREAT | EXCL)?;
    write(a, b"prefix")?;
    check!(path_call(ACCT, "/tmp", 0) == Err(EISDIR));
    path_call(ACCT, FIRST, 0)?;
    path_call(UNLINK, FIRST, 0)?;
    check!(path_call(ACCT, FIRST, 0) == Err(ENOENT));
    let child = fork()?;
    if child == 0 {
        let _ = workers();
        exit(1)
    }
    check!(wait(child, 0)?.1 == 17 << 8);
    let data = record(a, child, 17 << 8)?;
    check!(data[0] == 3 && word(&data, 8) == 70001 && word(&data, 12) == 90001);
    check!(word(&data, 20) == me && word(&data, 24) > 0 && word(&data, 28) > 0);
    check!(data[36..38] != [0, 0] && &data[48..60] == b"acct-worker\0");
    check!(read(a, &mut [0; 1])? == 0);
    path_call(ACCT, NEXT, 0)?;
    record(a, me, 0)?;
    close(a)?;
    let child = fork()?;
    if child == 0 {
        syscall(KILL, syscall(GETPID, 0, 0, 0) as usize, 9, 0);
        exit(1)
    }
    check!(wait(child, 0)?.1 == 9);
    check!(record(b, child, 9)?[0] == 0x11);
    let child = fork()?;
    if child == 0 {
        let _ = exec("/bin/cat", &["cat", "/dev/null"]);
        exit(1)
    }
    check!(wait(child, 0)?.1 == 0 && record(b, child, 0)?[0] & 1 == 0);
    cvt(syscall(ACCT, 0, 0, 0))?;
    record(b, me, 0)?;
    cvt(syscall(ACCT, 0, 0, 0))?;
    check!(read(b, &mut [0; 1])? == 0);
    close(b)?;
    path_call(UNLINK, NEXT, 0)?;
    Ok(())
}
