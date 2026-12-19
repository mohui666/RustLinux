//! One native x86-64 syscall namespace. The numbers are the public UAPI
//! values from arch/x86/entry/syscalls/syscall_64.tbl (common and 64).
//! This list records implemented entry points, not full semantic coverage.
macro_rules! native_calls {
    ($($name:ident = $nr:literal,)+) => {
        $(pub const $name: usize = $nr;)+
        pub const NATIVE_CALLS: &[(usize, &str)] = &[$(($nr, stringify!($name)),)+];
    };
}
native_calls! {
    READ = 0,
    WRITE = 1,
    OPEN = 2,
    CLOSE = 3,
    STAT = 4,
    FSTAT = 5,
    LSTAT = 6,
    LSEEK = 8,
    MMAP = 9,
    MPROTECT = 10,
    MUNMAP = 11,
    BRK = 12,
    SIGACTION = 13,
    SIGPROCMASK = 14,
    SIGRETURN = 15,
    IOCTL = 16,
    ACCESS = 21,
    PIPE = 22,
    SELECT = 23,
    SCHED_YIELD = 24,
    SHMGET = 29,
    SHMAT = 30,
    SHMCTL = 31,
    DUP = 32,
    DUP2 = 33,
    PAUSE = 34,
    GETITIMER = 36,
    ALARM = 37,
    SETITIMER = 38,
    GETPID = 39,
    SOCKET = 41,
    CONNECT = 42,
    ACCEPT = 43,
    SENDTO = 44,
    RECVFROM = 45,
    SHUTDOWN = 48,
    BIND = 49,
    LISTEN = 50,
    GETSOCKNAME = 51,
    GETPEERNAME = 52,
    SOCKETPAIR = 53,
    SETSOCKOPT = 54,
    GETSOCKOPT = 55,
    CLONE = 56,
    FORK = 57,
    EXECVE = 59,
    EXIT = 60,
    WAIT4 = 61,
    KILL = 62,
    UNAME = 63,
    SEMGET = 64,
    SEMOP = 65,
    SEMCTL = 66,
    SHMDT = 67,
    MSGGET = 68,
    MSGSND = 69,
    MSGRCV = 70,
    MSGCTL = 71,
    FCNTL = 72,
    FSYNC = 74,
    TRUNCATE = 76,
    FTRUNCATE = 77,
    GETCWD = 79,
    CHDIR = 80,
    FCHDIR = 81,
    RENAME = 82,
    MKDIR = 83,
    RMDIR = 84,
    SYS_CREAT = 85,
    LINK = 86,
    UNLINK = 87,
    SYMLINK = 88,
    READLINK = 89,
    CHMOD = 90,
    FCHMOD = 91,
    CHOWN = 92,
    FCHOWN = 93,
    UMASK = 95,
    GETTIMEOFDAY = 96,
    GETRLIMIT = 97,
    GETRUSAGE = 98,
    SYSINFO = 99,
    TIMES = 100,
    PTRACE = 101,
    GETUID = 102,
    SYSLOG = 103,
    GETGID = 104,
    SETUID = 105,
    SETGID = 106,
    GETEUID = 107,
    GETEGID = 108,
    SETPGID = 109,
    GETPPID = 110,
    GETPGRP = 111,
    SETSID = 112,
    SETREUID = 113,
    SETREGID = 114,
    GETGROUPS = 115,
    SETGROUPS = 116,
    GETPGID = 121,
    SIGPENDING = 127,
    SIGSUSPEND = 130,
    UTIME = 132,
    MKNOD = 133,
    STATFS = 137,
    FSTATFS = 138,
    GETPRIORITY = 140,
    SETPRIORITY = 141,
    VHANGUP = 153,
    MODIFY_LDT = 154,
    ADJTIMEX = 159,
    SETRLIMIT = 160,
    CHROOT = 161,
    SYNC = 162,
    SETTIMEOFDAY = 164,
    MOUNT = 165,
    UMOUNT = 166,
    SWAPON = 167,
    SWAPOFF = 168,
    REBOOT = 169,
    SETHOSTNAME = 170,
    SETDOMAINNAME = 171,
    IOPL = 172,
    IOPERM = 173,
    TIME = 201,
    GETRANDOM = 318,
}
pub const COVERAGE_WORDS: usize = 8;
const _: () = {
    let mut i = 0;
    while i < NATIVE_CALLS.len() {
        assert!(NATIVE_CALLS[i].0 < COVERAGE_WORDS * 64);
        assert!(i == 0 || NATIVE_CALLS[i - 1].0 < NATIVE_CALLS[i].0);
        i += 1;
    }
};
pub const ABI_RELEASE: &str = "1.0";
pub const ELOOP: isize = -40;

// Project-specific services have no Linux syscall number. Keep them out
// of both the native syscall range and the x32-reserved numbers.
pub const SETUP: usize = 0x10000;
pub const STIME: usize = 0x10001;
pub const NICE: usize = 0x10002;
pub const SIGNAL: usize = 0x10003;
pub const SGETMASK: usize = 0x10004;
pub const SSETMASK: usize = 0x10005;
pub const USELIB: usize = 0x10006;
pub const READDIR: usize = 0x10007;
pub const CREATE_MODULE: usize = 0x10009;
pub const INIT_MODULE: usize = 0x1000a;
pub const DELETE_MODULE: usize = 0x1000b;
pub const GET_KERNEL_SYMS: usize = 0x1000c;
pub const TASKS: usize = 0x1000d;
pub const TICKS: usize = 0x1000e;
pub const SLEEP: usize = 0x1000f;
pub const POWEROFF: usize = 0x10010;
pub const MEMINFO: usize = 0x10011;
pub const NETINFO: usize = 0x10012;
pub const GRAPHICS: usize = 0x10013;

pub const RDONLY: usize = 0;
pub const WRONLY: usize = 1;
pub const RDWR: usize = 2;
pub const CREAT: usize = 0o100;
pub const TRUNC: usize = 0o1000;
pub const APPEND: usize = 0o2000;
pub const HZ: usize = 100;
pub const MAX_ARGS: usize = 16;
pub const MAX_PATH: usize = 512;
pub const USER_BASE: usize = 0x1_0000;
pub const USER_END: usize = 0x7fff_ff00_0000;
pub const PAGE: usize = 4096;
pub const FD_COUNT: usize = 20;
pub type Result<T> = core::result::Result<T, isize>;
pub const EPERM: isize = -1;
pub const ENOENT: isize = -2;
pub const ESRCH: isize = -3;
pub const EOVERFLOW: isize = -75;
pub const EIO: isize = -5;
pub const E2BIG: isize = -7;
pub const ENOEXEC: isize = -8;
pub const EBADF: isize = -9;
pub const ECHILD: isize = -10;
pub const EAGAIN: isize = -11;
pub const ENOMEM: isize = -12;
pub const EACCES: isize = -13;
pub const EFAULT: isize = -14;
pub const EBUSY: isize = -16;
pub const EEXIST: isize = -17;
pub const ENOTDIR: isize = -20;
pub const EISDIR: isize = -21;
pub const EINVAL: isize = -22;
pub const EMFILE: isize = -24;
pub const EFBIG: isize = -27;
pub const ENOSPC: isize = -28;
pub const EMLINK: isize = -31;
pub const ERANGE: isize = -34;
pub const ENOMSG: isize = -42;
pub const EIDRM: isize = -43;
pub const EPIPE: isize = -32;
pub const ENAMETOOLONG: isize = -36;
pub const ENOSYS: isize = -38;
pub const ENOTEMPTY: isize = -39;

pub const EINTR: isize = -4;
pub const ENODEV: isize = -19;
pub const EXDEV: isize = -18;
pub const ENOTTY: isize = -25;
pub const EROFS: isize = -30;
pub const EXCL: usize = 0o200;
pub const NONBLOCK: usize = 0o4000;
pub const ENOTSOCK: isize = -88;
pub const EDESTADDRREQ: isize = -89;
pub const EMSGSIZE: isize = -90;
pub const ENOPROTOOPT: isize = -92;
pub const EPROTONOSUPPORT: isize = -93;
pub const EOPNOTSUPP: isize = -95;
pub const EAFNOSUPPORT: isize = -97;
pub const EADDRINUSE: isize = -98;
pub const EADDRNOTAVAIL: isize = -99;
pub const ENETDOWN: isize = -100;
pub const ENETUNREACH: isize = -101;
pub const ECONNRESET: isize = -104;
pub const ENOBUFS: isize = -105;
pub const EISCONN: isize = -106;
pub const ENOTCONN: isize = -107;
pub const ETIMEDOUT: isize = -110;
pub const ECONNREFUSED: isize = -111;
pub const EALREADY: isize = -114;
pub const EINPROGRESS: isize = -115;

pub const LIBRARY_BASE: usize = 0x7fff_ff80_0000;

pub const SWAP_SLOTS: usize = 2048;

/// x86-64 Linux struct stat. Explicit padding keeps the copy to user
/// memory independent of the compiler's treatment of uninitialized bytes.
#[repr(C)]
#[derive(Default)]
pub struct Stat {
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub pad: u32,
    pub rdev: u64,
    pub size: i64,
    pub blksize: i64,
    pub blocks: i64,
    pub atime: i64,
    pub atime_nsec: u64,
    pub mtime: i64,
    pub mtime_nsec: u64,
    pub ctime: i64,
    pub ctime_nsec: u64,
    pub reserved: [i64; 3],
}
const _: () = {
    assert!(size_of::<Stat>() == 144);
    assert!(core::mem::offset_of!(Stat, mode) == 24);
    assert!(core::mem::offset_of!(Stat, size) == 48);
    assert!(core::mem::offset_of!(Stat, mtime) == 88);
};
impl Stat {
    pub fn as_bytes(&self) -> &[u8; 144] {
        // SAFETY: the fields are integers with no implicit padding. All
        // 144 bytes, including the reserved fields, are initialized.
        unsafe { &*core::ptr::from_ref(self).cast::<[u8; 144]>() }
    }
}
