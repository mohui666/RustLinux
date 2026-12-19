//! Socket options and address families for native x86-64 calls.
pub const AF_UNIX: usize = 1;
pub const AF_INET: usize = 2;
pub const STREAM: usize = 1;
pub const DGRAM: usize = 2;
pub const RAW: usize = 3;
pub const PEEK: usize = 2;
pub const SOL_SOCKET: usize = 1;
pub const SO_REUSEADDR: usize = 2;
pub const SO_TYPE: usize = 3;
pub const SO_ERROR: usize = 4;
pub const SO_BROADCAST: usize = 6;
pub const SO_SNDBUF: usize = 7;
pub const SO_RCVBUF: usize = 8;
pub const IP_TTL: usize = 2;
