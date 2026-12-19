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
    POLL = 7,
    LSEEK = 8,
    MMAP = 9,
    MPROTECT = 10,
    MUNMAP = 11,
    BRK = 12,
    SIGACTION = 13,
    SIGPROCMASK = 14,
    SIGRETURN = 15,
    IOCTL = 16,
    PREAD64 = 17,
    PWRITE64 = 18,
    READV = 19,
    WRITEV = 20,
    ACCESS = 21,
    PIPE = 22,
    SELECT = 23,
    SCHED_YIELD = 24,
    MREMAP = 25,
    MSYNC = 26,
    MINCORE = 27,
    MADVISE = 28,
    SHMGET = 29,
    SHMAT = 30,
    SHMCTL = 31,
    DUP = 32,
    DUP2 = 33,
    PAUSE = 34,
    NANOSLEEP = 35,
    GETITIMER = 36,
    ALARM = 37,
    SETITIMER = 38,
    GETPID = 39,
    SENDFILE = 40,
    SOCKET = 41,
    CONNECT = 42,
    ACCEPT = 43,
    SENDTO = 44,
    RECVFROM = 45,
    SENDMSG = 46,
    RECVMSG = 47,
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
    VFORK = 58,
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
    FLOCK = 73,
    FSYNC = 74,
    FDATASYNC = 75,
    TRUNCATE = 76,
    FTRUNCATE = 77,
    GETDENTS = 78,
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
    LCHOWN = 94,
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
    SETRESUID = 117,
    GETRESUID = 118,
    SETRESGID = 119,
    GETRESGID = 120,
    GETPGID = 121,
    SETFSUID = 122,
    SETFSGID = 123,
    GETSID = 124,
    CAPGET = 125,
    CAPSET = 126,
    SIGPENDING = 127,
    SIGTIMEDWAIT = 128,
    SIGQUEUEINFO = 129,
    SIGSUSPEND = 130,
    SIGALTSTACK = 131,
    UTIME = 132,
    MKNOD = 133,
    PERSONALITY = 135,
    STATFS = 137,
    FSTATFS = 138,
    GETPRIORITY = 140,
    SETPRIORITY = 141,
    SCHED_SETPARAM = 142,
    SCHED_GETPARAM = 143,
    SCHED_SETSCHEDULER = 144,
    SCHED_GETSCHEDULER = 145,
    SCHED_GET_PRIORITY_MAX = 146,
    SCHED_GET_PRIORITY_MIN = 147,
    SCHED_RR_GET_INTERVAL = 148,
    MLOCK = 149,
    MUNLOCK = 150,
    MLOCKALL = 151,
    MUNLOCKALL = 152,
    VHANGUP = 153,
    MODIFY_LDT = 154,
    PRCTL = 157,
    ARCH_PRCTL = 158,
    ADJTIMEX = 159,
    SETRLIMIT = 160,
    CHROOT = 161,
    SYNC = 162,
    ACCT = 163,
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
    QUOTACTL = 179,
    GETTID = 186,
    READAHEAD = 187,
    SETXATTR = 188,
    LSETXATTR = 189,
    FSETXATTR = 190,
    GETXATTR = 191,
    LGETXATTR = 192,
    FGETXATTR = 193,
    LISTXATTR = 194,
    LLISTXATTR = 195,
    FLISTXATTR = 196,
    REMOVEXATTR = 197,
    LREMOVEXATTR = 198,
    FREMOVEXATTR = 199,
    TKILL = 200,
    TIME = 201,
    FUTEX = 202,
    SCHED_SETAFFINITY = 203,
    SCHED_GETAFFINITY = 204,
    IO_SETUP = 206,
    IO_DESTROY = 207,
    IO_GETEVENTS = 208,
    IO_SUBMIT = 209,
    IO_CANCEL = 210,
    EPOLL_CREATE = 213,
    REMAP_FILE_PAGES = 216,
    GETDENTS64 = 217,
    SET_TID_ADDRESS = 218,
    RESTART_SYSCALL = 219,
    SEMTIMEDOP = 220,
    FADVISE64 = 221,
    TIMER_CREATE = 222,
    TIMER_SETTIME = 223,
    TIMER_GETTIME = 224,
    TIMER_GETOVERRUN = 225,
    TIMER_DELETE = 226,
    CLOCK_SETTIME = 227,
    CLOCK_GETTIME = 228,
    CLOCK_GETRES = 229,
    CLOCK_NANOSLEEP = 230,
    EXIT_GROUP = 231,
    EPOLL_WAIT = 232,
    EPOLL_CTL = 233,
    TGKILL = 234,
    UTIMES = 235,
    MBIND = 237,
    SET_MEMPOLICY = 238,
    GET_MEMPOLICY = 239,
    MQ_OPEN = 240,
    MQ_UNLINK = 241,
    MQ_TIMEDSEND = 242,
    MQ_TIMEDRECEIVE = 243,
    MQ_NOTIFY = 244,
    MQ_GETSETATTR = 245,
    WAITID = 247,
    ADD_KEY = 248,
    REQUEST_KEY = 249,
    KEYCTL = 250,
    IOPRIO_SET = 251,
    IOPRIO_GET = 252,
    INOTIFY_INIT = 253,
    INOTIFY_ADD_WATCH = 254,
    INOTIFY_RM_WATCH = 255,
    MIGRATE_PAGES = 256,
    OPENAT = 257,
    MKDIRAT = 258,
    MKNODAT = 259,
    FCHOWNAT = 260,
    FUTIMESAT = 261,
    NEWFSTATAT = 262,
    UNLINKAT = 263,
    RENAMEAT = 264,
    LINKAT = 265,
    SYMLINKAT = 266,
    READLINKAT = 267,
    FCHMODAT = 268,
    FACCESSAT = 269,
    PSELECT6 = 270,
    PPOLL = 271,
    UNSHARE = 272,
    SET_ROBUST_LIST = 273,
    GET_ROBUST_LIST = 274,
    SPLICE = 275,
    TEE = 276,
    SYNC_FILE_RANGE = 277,
    VMSPLICE = 278,
    MOVE_PAGES = 279,
    UTIMENSAT = 280,
    EPOLL_PWAIT = 281,
    SIGNALFD = 282,
    TIMERFD_CREATE = 283,
    EVENTFD = 284,
    FALLOCATE = 285,
    TIMERFD_SETTIME = 286,
    TIMERFD_GETTIME = 287,
    ACCEPT4 = 288,
    SIGNALFD4 = 289,
    EVENTFD2 = 290,
    EPOLL_CREATE1 = 291,
    DUP3 = 292,
    PIPE2 = 293,
    INOTIFY_INIT1 = 294,
    PREADV = 295,
    PWRITEV = 296,
    TGSIGQUEUEINFO = 297,
    PERF_EVENT_OPEN = 298,
    RECVMMSG = 299,
    FANOTIFY_INIT = 300,
    FANOTIFY_MARK = 301,
    PRLIMIT64 = 302,
    NAME_TO_HANDLE_AT = 303,
    OPEN_BY_HANDLE_AT = 304,
    CLOCK_ADJTIME = 305,
    SYNCFS = 306,
    SENDMMSG = 307,
    GETCPU = 309,
    PROCESS_VM_READV = 310,
    PROCESS_VM_WRITEV = 311,
    KCMP = 312,
    SCHED_SETATTR = 314,
    SCHED_GETATTR = 315,
    RENAMEAT2 = 316,
    SECCOMP = 317,
    GETRANDOM = 318,
    MEMFD_CREATE = 319,
    EXECVEAT = 322,
    USERFAULTFD = 323,
    MEMBARRIER = 324,
    MLOCK2 = 325,
    COPY_FILE_RANGE = 326,
    PREADV2 = 327,
    PWRITEV2 = 328,
    PKEY_MPROTECT = 329,
    PKEY_ALLOC = 330,
    PKEY_FREE = 331,
    STATX = 332,
    IO_PGETEVENTS = 333,
    RSEQ = 334,
    PIDFD_SEND_SIGNAL = 424,
    IO_URING_SETUP = 425,
    IO_URING_ENTER = 426,
    IO_URING_REGISTER = 427,
    OPEN_TREE = 428,
    MOVE_MOUNT = 429,
    FSOPEN = 430,
    FSCONFIG = 431,
    FSMOUNT = 432,
    FSPICK = 433,
    PIDFD_OPEN = 434,
    CLONE3 = 435,
    CLOSE_RANGE = 436,
    OPENAT2 = 437,
    PIDFD_GETFD = 438,
    FACCESSAT2 = 439,
    PROCESS_MADVISE = 440,
    EPOLL_PWAIT2 = 441,
    MOUNT_SETATTR = 442,
    QUOTACTL_FD = 443,
    LANDLOCK_CREATE_RULESET = 444,
    LANDLOCK_ADD_RULE = 445,
    LANDLOCK_RESTRICT_SELF = 446,
    MEMFD_SECRET = 447,
    FUTEX_WAITV = 449,
    SET_MEMPOLICY_HOME_NODE = 450,
    CACHESTAT = 451,
    FCHMODAT2 = 452,
    FUTEX_WAKE = 454,
    FUTEX_WAIT = 455,
    FUTEX_REQUEUE = 456,
    STATMOUNT = 457,
    LISTMOUNT = 458,
    MSEAL = 462,
    SETXATTRAT = 463,
    GETXATTRAT = 464,
    LISTXATTRAT = 465,
    REMOVEXATTRAT = 466,
    OPEN_TREE_ATTR = 467,
    FILE_GETATTR = 468,
    FILE_SETATTR = 469,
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
pub const USELIB: usize = 0x10006;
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

pub const AT_FDCWD: usize = (-100isize) as usize;
pub const AT_SYMLINK_NOFOLLOW: usize = 0x100;
pub const AT_REMOVEDIR: usize = 0x200;
pub const AT_EACCESS: usize = 0x200;
pub const AT_SYMLINK_FOLLOW: usize = 0x400;
pub const AT_EMPTY_PATH: usize = 0x1000;
pub const DIRECTORY: usize = 0o200000;
pub const TMPFILE: usize = 0o20000000 | DIRECTORY;
pub const NOFOLLOW: usize = 0o400000;
pub const CLOEXEC: usize = 0o2000000;
pub const O_PATH: usize = 0o10000000;
pub const ESPIPE: isize = -29;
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
pub const FD_COUNT: usize = 128;
pub type Result<T> = core::result::Result<T, isize>;
pub const EPERM: isize = -1;
pub const ENOENT: isize = -2;
pub const ESRCH: isize = -3;
pub const EOVERFLOW: isize = -75;
pub const EBADFD: isize = -77;
pub const EIO: isize = -5;
pub const ENXIO: isize = -6;
pub const ESTALE: isize = -116;
pub const E2BIG: isize = -7;
pub const ENOEXEC: isize = -8;
pub const EBADF: isize = -9;
pub const ECHILD: isize = -10;
pub const EAGAIN: isize = -11;
pub const ENOMEM: isize = -12;
pub const EACCES: isize = -13;
pub const EFAULT: isize = -14;
pub const ENOTBLK: isize = -15;
pub const EBUSY: isize = -16;
pub const EEXIST: isize = -17;
pub const ENOTDIR: isize = -20;
pub const EISDIR: isize = -21;
pub const EINVAL: isize = -22;
pub const ENFILE: isize = -23;
pub const EMFILE: isize = -24;
pub const ETXTBSY: isize = -26;
pub const EFBIG: isize = -27;
pub const ENOSPC: isize = -28;
pub const EDQUOT: isize = -122;
pub const ENOKEY: isize = -126;
pub const EKEYEXPIRED: isize = -127;
pub const EKEYREVOKED: isize = -128;
pub const EMLINK: isize = -31;
pub const EDOM: isize = -33;
pub const ERANGE: isize = -34;
pub const ENOMSG: isize = -42;
pub const EIDRM: isize = -43;
pub const EPIPE: isize = -32;
pub const ENAMETOOLONG: isize = -36;
pub const ENOSYS: isize = -38;
pub const EDEADLK: isize = -35;
pub const ENOLCK: isize = -37;
pub const ENODATA: isize = -61;
pub const ELIBBAD: isize = -80;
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
