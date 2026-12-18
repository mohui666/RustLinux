# RustLinux 0.12

[Linux 0.12 发行说明](https://www.kernel.org/pub/linux/kernel/Historic/old-versions/RELNOTES-0.12) 介绍了作业控制、虚拟控制台、伪终端、select、符号链接和交换空间等变化。这个版本用同一套 Rust 内核实现 0.11 与 0.12，构建时由 [版本配置](../scripts/version.sh) 选择。0.11 的启动命令和磁盘路径不变。

## 系统调用

[编号表](../crates/shared/src/abi.rs) 已逐项对照 0.12 的 `include/linux/sys.h`。0 至 71 号沿用 [0.11 编号](Linux-0.11.md)。新增接口如下。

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

## 可以直接观察的行为

- 在历史 Shell 执行 `cat &` 后，后台读终端会触发 SIGTTIN。用 `jobs` 查看停止原因。用 `fg` 和 Ctrl-Z 验证前台切换、SIGCONT、SIGTSTP 和 waitpid 停止状态。[进程](../crates/kernel/src/process.rs) · [终端](../crates/kernel/src/tty.rs)
- 在 VGA 窗口用左 Alt-F1 至 F8 切换 8 个独立文本页，串口继续连接第一页。两套根盘均提供 4 对伪终端，`test012` 验证第一对双向传输。[控制台](../crates/kernel/src/console.rs)
- 0.12 将 i386 用户栈移动到 60 MiB 以下。库页跳过 1 KiB 文件头，从缺页异常读入。fork 继承库映射，exec 保留所选库，`uselib(NULL)` 卸载。测试删除库文件的最后一个目录项，再访问映射并检查卸载结果。
- 原生 Shell 先执行 `free`，再运行 `swaptest` 和 `free`。三个进程同时持有 1,152 个私有页，共 4.5 MiB，超过当前 4 MiB 页框池。每页写入进程及页号标识，读回后核对，最后检查空闲页数恢复。交换盘使用 `SWAP-SPACE` 签名与位图，8 MiB 中第一页存放元数据，QEMU 退出后丢弃交换内容。[换页](../crates/kernel/src/swap.rs) · [用户态验收](../crates/user/src/verify.rs)

## 范围

内核在单核 x86_64 长模式运行，通过兼容模式执行 i386 ZMAGIC a.out。保留了项目的 Rust PID 1 和 x86_64 ELF 用户环境。0.12 使用 80×25 VGA 和硬件浮点上下文保存，未复刻原版的 SVGA 型号检测、扩展字符模式、无 387 时的软件浮点模拟或 386 硬件任务切换。设备仍用轮询，换页采用私有数据页扫描，未复刻原版设备请求调度。资源限额支持查询和设置，未对每类资源强制限额。伪终端的挂断、回显和全部 ioctl 边界仍有差异。

## 参考文件

- [linux-0.12.tar.gz](https://www.kernel.org/pub/linux/kernel/Historic/old-versions/linux-0.12.tar.gz) 的 SHA-256 为 `302436edd2542dbe4ae082a618c5908a0a4bcd26f0319c8409c8d5a92b3761ee`。
- [rootimage-0.12.Z](https://mirror.math.princeton.edu/pub/oldlinux/Linux.old/Linux-0.12/images/) 解压后的 SHA-256 为 `f412ce911aa959a79044b33af69416f3501a1bdd49afa82c0c0b12bf4f4e76c0`。下载原件留在本地缓存，工作副本加入 Rust 登录程序并补齐终端设备节点。仓库不分发第三方磁盘镜像。
