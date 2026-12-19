# RustLinux 内核设计

RustLinux 以 [Linux 1.0](https://www.kernel.org/pub/linux/kernel/v1.0/) 的系统调用表和核心子系统为设计参照，在 x86-64 上定义自己的程序格式约定、数据布局和设备环境。`uname` 报告的 `1.0` 是本项目的功能基线。范围包括进程、内存、文件、终端、时间、IPC 和网络，保留明确的容量上限。用户程序从本仓库的 [ABI](../crates/shared/src/abi.rs) 和 [运行库](../crates/user/src/lib.rs) 构建。

## 从固件到命令行

1. [构建脚本](../scripts/build.sh) 将 ELF64 内核的可加载内容和字库嵌进 `BOOTX64.EFI`，再用 [mkboot](../crates/tools/src/bin/mkboot.rs) 构造 FAT 格式的 EFI 启动卷。
2. [UEFI 入口](../crates/kernel/boot/uefi.rs) 读取时间和可选的 [GOP 屏幕参数](https://uefi.org/specs/UEFI/2.10/12_Protocols_Console_Support.html#graphics-output-protocol)，为内核和页池预留物理地址 32 至 76 MiB，随后 128 MiB 作为根盘缓存，使用内存映射键[退出引导服务](https://uefi.org/specs/UEFI/2.10/07_Services_Boot_Services.html#efi-boot-services-exitbootservices)。随后切换页表和内核栈，跳到 `0x2010000`。图形窗口没有运行宿主终端程序。
3. [内核](../crates/kernel/src/main.rs) 安装异常、陷阱与 TSS，借助 HPET 校准本地 APIC 的 100 Hz 定时器。Q35 提供一颗虚拟 CPU 与 384 MiB 内存。实现依赖固定 PCI 插槽和内存布局，启动脚本是设备配置的权威入口。
4. [VirtIO PCI](../crates/kernel/src/virtio.rs) 使用现代设备能力和分离式队列，按 [VirtIO 规范](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html) 发布描述符并回收已用缓冲区。磁盘、网卡、键盘、指针与宿主控制台共用这层传输。图形显示由固件交接的线性帧缓冲提供。
5. [ELF 加载器](../crates/kernel/src/elf.rs) 校验架构和段范围，加载 `/bin/sh` 为 PID 1，返回用户态。Shell、工具和自测都受同一套地址检查约束。

## 调用与进程

`int 0x80` 进入[系统调用分派](../crates/kernel/src/syscall.rs)。RAX 携带调用号并接收结果，参数依次在 RDI、RSI、RDX、R10、R8 中。指针为 64 位。内核校验用户地址，错误返回负 errno。指令入口和调用编号相同不保证外部系统的二进制能执行。

| 调用范围 | 回归检查 |
| --- | --- |
| 0 至 134 中的 120 项 | 客体执行成功路径，包括等待信号后按约定以 `EINTR` 恢复的 `pause` 和 `sigsuspend` |
| 17、31、32、35、44、51、52、53、56、58、62、98、131、134 | 返回 `ENOSYS`，与参照版本的空实现核对 |
| 113 | `vm86` 返回 `EOPNOTSUPP`，只接受原生 64 位执行模式 |
| 256 至 263 | 项目扩展接口，提供路径、任务、时钟、睡眠、关机、内存、元数据及网络统计 |
| 264 | 前台图形程序的屏幕所有权、像素绘制、输入事件和备用字形 |

调用表对照归档源码 `kernel/sched.c`、`include/linux/sys.h`、`kernel/sys.c` 和 `fs/open.c`。覆盖统计来自三次启动中实际产生的返回值，[测试程序](../crates/tools/src/bin/smoke.rs) 逐号比对。统计验证的是已运行的路径，参数组合和各子系统边界还需独立测试。

- [进程表](../crates/kernel/src/process.rs) 允许 64 个槽位，每进程 20 个描述符。支持抢占调度、fork、exec、wait、进程组、前台作业、clone 和退出回收。
- [信号](../crates/kernel/src/signal.rs) 包含掩码、用户处理函数、信号返回及间隔计时器。[调试接口](../crates/kernel/src/debug.rs) 面向受控子进程，并处理长模式下的权限和描述符操作。
- [System V IPC](../crates/kernel/src/ipc.rs) 实现信号量组、消息队列和共享内存。标识符含代次，进程退出时处理 SEM_UNDO。
- [模块](../crates/kernel/src/modules.rs) 为可信的客体管理员提供四个 16 KiB 模块槽和原生入口，支持创建、初始化、符号查询及卸载。模块运行在内核权限，只用于可信代码的实验。

## 内存和磁盘

[页表](../crates/kernel/src/memory.rs) 使用 4 KiB 页。每个进程在 `0x40000000` 处拥有 32 MiB 用户地址窗口，顶部保留 48 页栈，物理页池共 32 MiB。fork 共享只读页，第一次私有写入触发复制。[显式映射](../crates/kernel/src/memory/mapping.rs) 支持匿名与文件页、共享和私有映射、保护变更及解除映射。专用交换盘共 8 MiB，第一个槽位保存位图及签名。

[ext2 读写器](../crates/shared/src/fs.rs) 与镜像制作工具共享表示，采用[单块组布局](https://www.nongnu.org/ext2-doc/ext2.html)。根盘为 128 MiB，块长 4 KiB，共 4096 个 inode。启动时读取块位图以及已分配的块。写入时用脏位图跟踪变化，刷盘只提交改过的块。目录项用变长记录，文件支持直接块、一级和二级间接块、稀疏区间、截断、硬链接及符号链接。名称最多 255 字节，系统路径缓冲区为 512 字节。仅挂载受支持的几何布局。没有日志恢复和多块组支持。

[procfs](../crates/kernel/src/procfs.rs) 按读取时状态生成只读内容。用 `cat /proc/self/status` 查看调用者，用 `cat /proc/meminfo` 观察内存或交换，用 `ls /proc/net` 查找网络表。

## 网络数据路径

`/bin/box` → [用户套接字接口](../crates/user/src/net.rs) → [socketcall 与文件描述符适配](../crates/kernel/src/net.rs) → [RustNet](https://github.com/mohui666/RustNet) → [VirtIO Net](../crates/kernel/src/nic.rs)。

RustLinux 负责校验地址、描述符生命周期、阻塞唤醒、select、时钟和网卡。独立协议栈负责本地套接字、回环、ARP、IPv4、ICMP、UDP 和 TCP。内核分配 24 个网络槽和 16 个本地槽。TCP 支持监听、主动连接、重传与关闭，一个连接同一时间保留一个未确认段。使用静态 IPv4 地址，未实现 DHCP、IPv6、完整拥塞控制和发送端分片。

[验收流程](guide.md#构建和验证) 同时覆盖用户态网络自测、宿主主动连接、客体主动连接和无网卡启动。图形回归通过 QMP 逐键输入、切换虚拟终端和点击窗口按钮，检查文字区恢复、关机标记及退出码。

## 图形应用

前台进程可用 [user::gui::Screen](../crates/user/src/gui.rs) 申请全屏绘图权，读取实际像素尺寸。`blit` 将矩形区域的 `0x00RRGGBB` 像素复制到屏幕，[内核](../crates/kernel/src/display/app.rs) 检查坐标、缓冲区长度和页权限，维护指针下方的原画面。应用自己组织窗口控件和重绘。`poll` 读取指针移动、按键、滚轮及宿主 UTF-8 字节事件，连续的移动可以合并。`glyph` 获取终端字库中一个宽字符的备用点阵。

同一时间只有一个前台进程能控制屏幕。进程显式归还、停止、换入新程序或退出时，内核恢复当前虚拟终端。无显示设备时申请返回 `ENODEV`。图形回归还从用户态测试错误地址、越界矩形、子进程越权释放、正常归还以及没有调用析构的进程退出。

制作应用镜像时可以提供 `/etc/rc`。PID 1 完成初始化后按行执行其中的 Shell 命令，脚本结束后进入交互终端。标准根盘不附带启动脚本。
