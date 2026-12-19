#![no_std]
use core::fmt::{self, Write};
pub use shared::abi::*;
pub mod gui;
pub mod net;

/// Enter a Rust function from the ELF process stack.
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[unsafe(no_mangle)]
        #[unsafe(naked)]
        pub extern "C" fn _start() -> ! {
            // SAFETY: RSP is aligned to 16 bytes, with argc, argv, a null
            // pointer, envp and auxv above it. The called entry never returns.
            core::arch::naked_asm!(
                "xor ebp,ebp",
                "mov rdi,[rsp]",
                "lea rsi,[rsp+8]",
                "lea rdx,[rsi+rdi*8+8]",
                "call {main}",
                "ud2",
                main=sym $main
            );
        }
    };
}

/// Start a command selected by argv[0] from an ELF entry point.
#[macro_export]
macro_rules! commands {
    ($run:path) => {
        $crate::entry!(start);
        extern "C" fn start(argc: usize, argv: *const *const u8, envp: *const *const u8) -> ! {
            // SAFETY: the initial environment stays above the stack until exec or exit.
            unsafe { set_env(envp) };
            // SAFETY: _start is entered directly by the ELF loader.
            let words = match unsafe { arguments(argc, argv) } {
                Ok(v) if argc > 0 => v,
                _ => exit(2),
            };
            let name = words[0].rsplit('/').next().unwrap_or("");
            if let Err(e) = $run(name, &words[1..argc]) {
                if e != EPIPE {
                    error!("{name}: {}\n", reason(e));
                }
                exit(1);
            }
            exit(0)
        }
    };
}

pub struct Directory {
    cursor: usize,
    end: usize,
    data: [u8; 1024],
}
impl Default for Directory {
    fn default() -> Self {
        Self {
            cursor: 0,
            end: 0,
            data: [0; 1024],
        }
    }
}
impl Directory {
    pub fn next_name(&mut self, fd: usize) -> Result<Option<&str>> {
        if self.cursor == self.end {
            self.cursor = 0;
            self.end = cvt(syscall(
                GETDENTS64,
                fd,
                self.data.as_mut_ptr() as usize,
                self.data.len(),
            ))?;
            if self.end == 0 {
                return Ok(None);
            }
        }
        let row = self
            .data
            .get(self.cursor..self.end)
            .filter(|r| r.len() >= 20)
            .ok_or(EIO)?;
        let size = u16::from_le_bytes([row[16], row[17]]) as usize;
        let name = row
            .get(19..size)
            .filter(|_| size.is_multiple_of(8))
            .ok_or(EIO)?;
        let len = name.iter().position(|&b| b == 0).ok_or(EIO)?;
        self.cursor += size;
        Ok(Some(core::str::from_utf8(&name[..len]).map_err(|_| EIO)?))
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    print_to(2, format_args!("user panic: {info}\n"));
    exit(101)
}

pub fn syscall(number: usize, a: usize, b: usize, c: usize) -> isize {
    syscall5(number, a, b, c, 0, 0)
}
pub fn syscall5(number: usize, a: usize, b: usize, c: usize, d: usize, e: usize) -> isize {
    syscall6(number, [a, b, c, d, e, 0])
}
pub fn syscall6(number: usize, [a, b, c, d, e, f]: [usize; 6]) -> isize {
    let result: isize;
    // SAFETY: SYSCALL destroys RCX/R11 and returns the result in RAX.
    // The kernel checks user memory and preserves the remaining registers.
    unsafe {
        core::arch::asm!("syscall", inlateout("rax") number=>result,
            in("rdi") a, in("rsi") b, in("rdx") c, in("r10") d,
            in("r8") e, in("r9") f, lateout("rcx") _, lateout("r11") _);
    }
    result
}
pub fn cvt(r: isize) -> Result<usize> {
    if r < 0 { Err(r) } else { Ok(r as usize) }
}
pub fn exit(status: usize) -> ! {
    syscall(EXIT, status, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}
pub fn read(fd: usize, buf: &mut [u8]) -> Result<usize> {
    cvt(syscall(READ, fd, buf.as_mut_ptr() as usize, buf.len()))
}
pub fn write(fd: usize, mut buf: &[u8]) -> Result<()> {
    while !buf.is_empty() {
        let n = cvt(syscall(WRITE, fd, buf.as_ptr() as usize, buf.len()))?;
        if n == 0 {
            return Err(EIO);
        }
        buf = &buf[n..];
    }
    Ok(())
}
struct Output(usize);
impl Write for Output {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write(self.0, s.as_bytes()).map_err(|_| fmt::Error)
    }
}
pub fn is_terminal(fd: usize) -> bool {
    let mut size = [0u16; 4];
    syscall(IOCTL, fd, 0x5413, size.as_mut_ptr() as usize) == 0
}
pub fn print_to(fd: usize, args: fmt::Arguments<'_>) {
    let error = fd == 2 && is_terminal(fd);
    if (error && write(fd, b"\x1b[91m").is_err())
        || Output(fd).write_fmt(args).is_err()
        || (error && write(fd, b"\x1b[0m").is_err())
    {
        exit(1);
    }
}
#[macro_export]
macro_rules! print { ($($t:tt)*) => { $crate::print_to(1,format_args!($($t)*)) } }
#[macro_export]
macro_rules! error { ($($t:tt)*) => { $crate::print_to(2,format_args!($($t)*)) } }

pub fn cstring(s: &str) -> Result<[u8; MAX_PATH]> {
    if s.len() >= MAX_PATH {
        return Err(ENAMETOOLONG);
    }
    let mut buf = [0; MAX_PATH];
    buf[..s.len()].copy_from_slice(s.as_bytes());
    Ok(buf)
}
pub fn path_call(op: usize, path: &str, flags: usize) -> Result<usize> {
    let name = cstring(path)?;
    let b = if op == MKDIR && flags == 0 {
        0o777
    } else {
        flags
    };
    cvt(syscall(
        op,
        name.as_ptr() as usize,
        b,
        if op == OPEN { 0o666 } else { 0 },
    ))
}
pub fn open(path: &str, flags: usize) -> Result<usize> {
    path_call(OPEN, path, flags)
}
pub fn close(fd: usize) -> Result<()> {
    cvt(syscall(CLOSE, fd, 0, 0))?;
    Ok(())
}
pub fn fork() -> Result<usize> {
    cvt(syscall(FORK, 0, 0, 0))
}
pub fn wait(pid: usize, options: usize) -> Result<(usize, i32)> {
    let mut status = 0i32;
    let id = cvt(syscall(WAIT4, pid, (&raw mut status) as usize, options))?;
    Ok((id, status))
}
pub fn getcwd(buf: &mut [u8]) -> Result<&str> {
    let n = cvt(syscall(GETCWD, buf.as_mut_ptr() as usize, buf.len(), 0))?;
    core::str::from_utf8(&buf[..n - 1]).map_err(|_| EINVAL)
}
static ENV: core::sync::atomic::AtomicPtr<*const u8> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Register the initial process environment.
///
/// # Safety
/// The supplied vector and each entry must be null-terminated, immutable
/// and live until exec or exit, as guaranteed by the initial ELF stack.
// SAFETY: the startup code supplies the kernel-owned layout described above.
pub unsafe fn set_env(ptr: *const *const u8) {
    ENV.store(ptr.cast_mut(), core::sync::atomic::Ordering::Release);
}

pub fn environment() -> impl Iterator<Item = &'static [u8]> {
    let mut ptr = ENV.load(core::sync::atomic::Ordering::Acquire);
    core::iter::from_fn(move || {
        if ptr.is_null() {
            return None;
        }
        // SAFETY: set_env registers a permanent, null-terminated vector.
        let entry = unsafe { *ptr };
        if entry.is_null() {
            return None;
        }
        // SAFETY: a non-null entry guarantees at least the next sentinel.
        ptr = unsafe { ptr.add(1) };
        // SAFETY: the registered strings are immutable and NUL-terminated.
        Some(unsafe { core::ffi::CStr::from_ptr(entry.cast()) }.to_bytes())
    })
}

pub fn exec(path: &str, args: &[&str]) -> Result<usize> {
    if args.len() > MAX_ARGS {
        return Err(E2BIG);
    }
    let mut words = [[0u8; MAX_PATH]; MAX_ARGS];
    let mut ptrs = [0usize; MAX_ARGS + 1];
    for (i, arg) in args.iter().enumerate() {
        words[i] = cstring(arg)?;
        ptrs[i] = words[i].as_ptr() as usize;
    }
    let name = cstring(path)?;
    cvt(syscall(
        EXECVE,
        name.as_ptr() as usize,
        ptrs.as_ptr() as usize,
        ENV.load(core::sync::atomic::Ordering::Acquire) as usize,
    ))
}
/// Decode the argument region constructed by the ELF loader.
///
/// # Safety
/// Only call at process entry, with the argc and argv installed by the kernel.
/// Its zero-terminated strings stay allocated above the stack until exec/exit.
// SAFETY: callers must uphold the loader contract described above.
pub unsafe fn arguments(argc: usize, argv: *const *const u8) -> Result<[&'static str; MAX_ARGS]> {
    if argc > MAX_ARGS {
        return Err(E2BIG);
    }
    let mut args = [""; MAX_ARGS];
    for (i, slot) in args.iter_mut().take(argc).enumerate() {
        // SAFETY: the loader provides argc valid pointers to C strings.
        let word = unsafe { core::ffi::CStr::from_ptr((*argv.add(i)).cast()) };
        *slot = word.to_str().map_err(|_| EINVAL)?;
    }
    Ok(args)
}
pub fn reason(e: isize) -> &'static str {
    match e {
        EPERM => "operation not permitted",
        ENOENT => "not found",
        ESRCH => "no such process",
        EIO => "I/O error",
        E2BIG => "too many arguments",
        ENOEXEC => "invalid executable",
        EBADF => "bad file descriptor",
        ECHILD => "no child",
        EAGAIN => "try again",
        ENOMEM => "out of memory",
        EACCES => "permission denied",
        EFAULT => "bad address",
        EBUSY => "busy",
        EEXIST => "already exists",
        ENOTDIR => "not a directory",
        EISDIR => "is a directory",
        EXDEV => "different volumes",
        ENODEV => "no device",
        EROFS => "read-only filesystem",
        EINTR => "interrupted",
        ENOTTY => "not a terminal",
        EINVAL => "invalid argument",
        EMFILE => "too many files",
        EFBIG => "file too large",
        ENOSPC => "disk full",
        ELOOP => "too many symbolic links",
        EPIPE => "broken pipe",
        ENAMETOOLONG => "name too long",
        ENOTEMPTY => "directory not empty",
        ETIMEDOUT => "timed out",
        ENOBUFS => "socket buffers exhausted",
        ENETDOWN => "network down",
        ENETUNREACH => "network unreachable",
        ENOTSOCK => "not a socket",
        EADDRINUSE => "address in use",
        EADDRNOTAVAIL => "address unavailable",
        EOPNOTSUPP => "operation unsupported",
        ECONNRESET => "connection reset",
        ECONNREFUSED => "connection refused",
        ENOTCONN => "not connected",
        EMSGSIZE => "message too large",
        _ => "system call failed",
    }
}
