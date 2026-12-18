# RustLinux 内核与系统调用

[启动指南](guide.md) · [系统调用编号](../crates/shared/src/abi.rs) · [分派入口](../crates/kernel/src/syscall.rs)

同一内核执行原生 x86-64 ELF 和历史 i386 a.out 两类用户程序。当前以 Linux 0.12 的系统调用表为参照，保留了早期 Linux 的编号和部分空入口。构建和启动都无需选择版本。

## 从 BIOS 到登录

| 路径 | RustLinux | 早期 Linux 参考位置 |
| --- | --- | --- |
| BIOS CHS 软盘读取和 LBA 硬盘读取，A20、保护模式和长模式 | [bios.S](../crates/kernel/boot/bios.S) | `boot/` |
| GDT、IDT、PIT、异常、用户态切换和浮点上下文 | [arch.rs](../crates/kernel/src/arch.rs)、[entry.S](../crates/kernel/src/entry.S) | `kernel/system_call.s`、`kernel/traps.c` |
| 100 Hz 时钟、64 个任务槽、按剩余时间片调度、孤儿进程回收 | [sched.rs](../crates/shared/src/sched.rs)、[process.rs](../crates/kernel/src/process.rs) | `kernel/sched.c`、`fork.c`、`exit.c` |
| 4 KiB 分页、写时复制、共享干净代码页、缺页读入、堆栈与脚本参数 | [memory.rs](../crates/kernel/src/memory.rs)、[elf.rs](../crates/kernel/src/elf.rs) | `mm/memory.c`、`fs/exec.c` |
| Minix v1、位图、硬链接、7 个直接块、一级和二级间接块、只读挂载 | [fs.rs](../crates/shared/src/fs.rs)、[vfs.rs](../crates/kernel/src/vfs.rs) | `fs/` |
| IDE PIO、1.44 MiB 软盘 DMA、内存盘、脏块写回 | [disk.rs](../crates/kernel/src/disk.rs)、[floppy.rs](../crates/kernel/src/floppy.rs) | `kernel/blk_drv/` |
| VGA、PS/2、串口、行编辑、前台组信号、termios 和 termio | [console.rs](../crates/kernel/src/console.rs)、[tty.rs](../crates/kernel/src/tty.rs) | `kernel/chr_drv/` |
| PID 1、启动脚本和登录循环 | [init.rs](../crates/user/src/bin/init.rs) | `init/main.c` |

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

| 编号 | 调用 | 实现 |
| --- | --- | --- |
| 72、73 | `sigsuspend`、`sigpending` | [更换信号掩码、等待与恢复、查询被阻塞的待处理信号](../crates/kernel/src/signal.rs) |
| 74 | `sethostname` | [主机名最多 8 字节，由 uname 读取](../crates/kernel/src/system.rs) |
| 75 至 77 | `setrlimit`、`getrlimit`、`getrusage` | [六组资源限额、继承和提升权限检查、自身及子进程 CPU 时间](../crates/kernel/src/system.rs) |
| 78、79 | `gettimeofday`、`settimeofday` | [客体时钟、微秒字段和时区](../crates/kernel/src/system.rs) |
| 80、81 | `getgroups`、`setgroups` | [最多 32 个附加组，参与权限检查](../crates/kernel/src/system.rs) |
| 82 | `select` | [五字参数块、管道、终端、就绪集合与超时](../crates/kernel/src/io.rs) |
| 83 至 85 | `symlink`、`lstat`、`readlink` | [相对和绝对目标、末级链接、循环检测及删除](../crates/kernel/src/vfs.rs) |
| 86 | `uselib` | [在 64 MiB 地址空间的最后 4 MiB 按需加载库页](../crates/kernel/src/memory.rs) |

原版 `kernel/sys.c` 和 `fs/open.c` 保留了 13 个返回 `-ENOSYS` 的入口。原生测试核对 74 个有实现的调用和这 13 个返回值，信号等待以收到中断返回为成功。覆盖编号只能说明执行到了对应路径。独立的历史模式测试使用归档中的 i386 程序，覆盖其中一部分调用。

[验收程序](../crates/tools/src/bin/smoke.rs) 合并三次关机日志的位图。[用户态检查](../crates/user/src/verify.rs) 还验证权限拒绝、信号处理、时间戳、二级间接寻址与终端超时。

## 可以直接观察的行为

- 在历史 Shell 执行 `cat &` 后，后台读终端会触发 SIGTTIN。用 `jobs` 查看停止原因。用 `fg` 和 Ctrl-Z 验证前台切换、SIGCONT、SIGTSTP 和 waitpid 停止状态。[进程](../crates/kernel/src/process.rs) · [终端](../crates/kernel/src/tty.rs)
- 在 VGA 窗口用左 Alt-F1 至 F8 切换 8 个独立文本页，串口继续连接第一页。两套根盘均提供 4 对伪终端，`systest` 验证第一对双向传输。[控制台](../crates/kernel/src/console.rs)
- i386 用户栈位于 60 MiB 以下。库页跳过 1 KiB 文件头，从缺页异常读入。fork 继承库映射，exec 保留所选库，`uselib(NULL)` 卸载。测试删除库文件的最后一个目录项，再访问映射并检查卸载结果。
- 原生 Shell 先执行 `free`，再运行 `swaptest` 和 `free`。三个进程同时持有 1,152 个私有页，共 4.5 MiB，超过当前 4 MiB 页框池。每页写入进程及页号标识，读回后核对，最后检查空闲页数恢复。交换盘使用 `SWAP-SPACE` 签名与位图，8 MiB 中第一页存放元数据，QEMU 退出后丢弃交换内容。[换页](../crates/kernel/src/swap.rs) · [用户态验收](../crates/user/src/verify.rs)

## 范围

内核在单核 x86_64 长模式运行，通过兼容模式执行 i386 ZMAGIC a.out。保留了项目的 Rust PID 1 和 x86_64 ELF 用户环境。内核使用 80×25 VGA 和硬件浮点上下文保存，未复刻原版的 SVGA 型号检测、扩展字符模式、无 387 时的软件浮点模拟或 386 硬件任务切换。设备仍用轮询，换页采用私有数据页扫描，未复刻原版设备请求调度。资源限额支持查询和设置，未对每类资源强制限额。伪终端的挂断、回显和全部 ioctl 边界仍有差异。

- 项目自带的 ELF64 使用 2 MiB 用户地址空间，调用号和参数分别放在 RAX 和 RDI、RSI、RDX。100 到 107 是原生扩展。原生短版 stat 结构保留旧接口，历史程序使用 32 字节结构。
- 内核先读入根盘以加载 Rust PID 1，setup 再做一次性设备及卷检查。磁盘整卷缓存，IDE 根卷上限为 2 MiB，只选取裸卷或首个匹配的 Minix 主分区。卷使用一块 inode 位图和一块区位图，文件名最多 14 字节。访问时间和状态变更时间仅在内存中缓存。

## 参考文件

[Linux 0.12 发行说明](https://www.kernel.org/pub/linux/kernel/Historic/old-versions/RELNOTES-0.12) 介绍了作业控制、虚拟控制台、伪终端、select、符号链接和交换空间。

- [linux-0.12.tar.gz](https://www.kernel.org/pub/linux/kernel/Historic/old-versions/linux-0.12.tar.gz) 的 SHA-256 为 `302436edd2542dbe4ae082a618c5908a0a4bcd26f0319c8409c8d5a92b3761ee`。
- [rootimage-0.12.Z](https://mirror.math.princeton.edu/pub/oldlinux/Linux.old/Linux-0.12/images/) 解压后的 SHA-256 为 `f412ce911aa959a79044b33af69416f3501a1bdd49afa82c0c0b12bf4f4e76c0`。下载原件留在本地缓存，工作副本加入 Rust 登录程序并补齐终端设备节点。仓库不分发第三方磁盘镜像。
