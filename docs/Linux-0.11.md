# Linux 0.11 功能对照

对照 [Linux 0.11 源码](https://www.kernel.org/pub/linux/kernel/Historic/old-versions/linux-0.11.tar.gz) 的 `include/linux/sys.h` 核对了 72 个编号和名称。[调用号](../crates/shared/src/abi.rs) 和 [入口](../crates/kernel/src/syscall.rs) 由两种用户程序共用。

## 系统调用

| 功能 | 编号及名称 | 主要实现 |
| --- | --- | --- |
| 启动与同步 | `0 setup`、`36 sync` | [disk.rs](../crates/kernel/src/disk.rs) |
| 进程与程序加载 | `1 exit`、`2 fork`、`7 waitpid`、`11 execve`、`20 getpid`、`64 getppid` | [process.rs](../crates/kernel/src/process.rs) |
| 进程组、会话与调度 | `34 nice`、`57 setpgid`、`65 getpgrp`、`66 setsid` | [system.rs](../crates/kernel/src/system.rs) |
| 时间和系统标识 | `13 time`、`25 stime`、`43 times`、`59 uname` | [system.rs](../crates/kernel/src/system.rs) |
| 身份与权限掩码 | `23 setuid`、`24 getuid`、`46 setgid`、`47 getgid`、`49 geteuid`、`50 getegid`、`60 umask`、`70 setreuid`、`71 setregid` | [system.rs](../crates/kernel/src/system.rs) |
| 信号和闹钟 | `27 alarm`、`29 pause`、`37 kill`、`48 signal`、`67 sigaction`、`68 sgetmask`、`69 ssetmask` | [signal.rs](../crates/kernel/src/signal.rs) |
| 地址空间 | `45 brk` | [memory.rs](../crates/kernel/src/memory.rs) |
| 文件、描述符与管道 | `3 read`、`4 write`、`5 open`、`6 close`、`8 creat`、`18 stat`、`19 lseek`、`28 fstat`、`41 dup`、`42 pipe`、`55 fcntl`、`63 dup2` | [io.rs](../crates/kernel/src/io.rs) |
| 设备控制 | `54 ioctl` | [tty.rs](../crates/kernel/src/tty.rs) |
| 目录、节点、文件属性 | `12 chdir`、`14 mknod`、`15 chmod`、`16 chown`、`30 utime`、`33 access`、`39 mkdir`、`61 chroot` | [io.rs](../crates/kernel/src/io.rs) |
| 链接、删除与挂载 | `9 link`、`10 unlink`、`21 mount`、`22 umount`、`40 rmdir` | [vfs.rs](../crates/kernel/src/vfs.rs) |
| 沿用原版 ENOSYS | `17 break`、`26 ptrace`、`31 stty`、`32 gtty`、`35 ftime`、`38 rename`、`44 prof`、`51 acct`、`52 phys`、`53 lock`、`56 mpx`、`58 ulimit`、`62 ustat` | [syscall.rs](../crates/kernel/src/syscall.rs) |

原版的前 12 个空实现见 `kernel/sys.c`，`ustat` 见 `fs/open.c`。保留这些入口的返回值 `-38`。进程堆通过 `brk` 调整，`break` 是另一个编号。

[原生验收](../crates/tools/src/bin/smoke.rs) 从三次关机日志合并两个位图，核对 59 个功能入口和 13 个空入口。内核记录成功分派，`pause` 记录信号中断。[用户态检查](../crates/user/src/verify.rs) 另外核对信号处理函数返回、权限拒绝、时间戳、二级间接寻址和终端超时。位图无法证明参数组合、异常分支或两个 ABI 的行为完全一致。

## 从 BIOS 到登录

| 路径 | RustLinux | 0.11 参考位置 |
| --- | --- | --- |
| BIOS CHS 软盘读取和 LBA 硬盘读取，A20、保护模式和长模式 | [bios.S](../crates/kernel/boot/bios.S) | `boot/` |
| GDT、IDT、PIT、异常、用户态切换和浮点上下文 | [arch.rs](../crates/kernel/src/arch.rs)、[entry.S](../crates/kernel/src/entry.S) | `kernel/system_call.s`、`kernel/traps.c` |
| 100 Hz 时钟、64 个任务槽、按剩余时间片调度、孤儿进程回收 | [sched.rs](../crates/shared/src/sched.rs)、[process.rs](../crates/kernel/src/process.rs) | `kernel/sched.c`、`fork.c`、`exit.c` |
| 4 KiB 分页、写时复制、共享干净代码页、缺页读入、堆栈与脚本参数 | [memory.rs](../crates/kernel/src/memory.rs)、[elf.rs](../crates/kernel/src/elf.rs) | `mm/memory.c`、`fs/exec.c` |
| Minix v1、位图、硬链接、7 个直接块、一级和二级间接块、只读挂载 | [fs.rs](../crates/shared/src/fs.rs)、[vfs.rs](../crates/kernel/src/vfs.rs) | `fs/` |
| IDE PIO、1.44 MiB 软盘 DMA、内存盘、脏块写回 | [disk.rs](../crates/kernel/src/disk.rs)、[floppy.rs](../crates/kernel/src/floppy.rs) | `kernel/blk_drv/` |
| VGA、PS/2、串口、行编辑、前台组信号、termios 和 termio | [console.rs](../crates/kernel/src/console.rs)、[tty.rs](../crates/kernel/src/tty.rs) | `kernel/chr_drv/` |
| PID 1、启动脚本和登录循环 | [init.rs](../crates/user/src/bin/init.rs) | `init/main.c` |

## 兼容范围与差异

- 内核需要 x86_64 长模式，使用独立页表和软件上下文切换。原版使用 i386 保护模式、LDT 和硬件任务切换。当前版本不能在真实 80386 上启动。浮点状态用 FXSAVE/FXRSTOR 保存，未复刻无协处理器路径。
- 历史环境使用兼容模式的 64 MiB 分段地址空间，加载 i386 ZMAGIC a.out。调用号放在 EAX，参数放在 EBX、ECX、EDX。历史盘中的部分工具还使用了后来的 84 号 oldlstat，在这个没有符号链接的文件系统中复用 stat。其余越界编号按 0.11 返回 -1。
- 项目自带的 ELF64 使用 2 MiB 用户地址空间，调用号和参数分别放在 RAX 和 RDI、RSI、RDX。100 到 107 是原生扩展。原生短版 stat 结构保留旧接口，历史程序使用 32 字节结构。
- 内核先读入根盘以加载 Rust PID 1，setup 再做一次性设备及卷检查。磁盘整卷缓存，IDE 根卷上限为 2 MiB，只选取裸卷或首个匹配的 Minix 主分区。卷使用一块 inode 位图和一块区位图，文件名最多 14 字节。访问时间和状态变更时间仅在内存中缓存。
- 当前的 IDE 和软驱使用轮询，键盘和串口由时钟驱动采样。原版的块请求队列、控制器中断时序、其他软盘几何、所有键盘布局和终端控制序列尚未完全复现。只在 QEMU 单核 PC 上验收过。
- 历史环境的根盘是可写工作副本，含项目的 Rust PID 1 和归档中独立发布的 sed。已实际运行历史 Shell、vi、a.out 和若干命令，未逐个验证根盘内的所有程序。
