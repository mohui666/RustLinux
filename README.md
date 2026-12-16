# RustLinux

An x86-64 kernel written in freestanding Rust, using Linux 0.11 as a behavioral reference.

The first milestone is a QEMU boot into a user-mode shell with process creation, program loading, and persistent file I/O. This project uses its own x86-64 ABI. It does not claim compatibility with historical Linux binaries.

Reference: [Linux 0.11 source archive](https://www.kernel.org/pub/linux/kernel/Historic/old-versions/).
