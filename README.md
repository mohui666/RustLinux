# RustLinux

用 Rust 重写 Linux 0.11 的核心机制。第一版能在 QEMU 里从 BIOS 启动，进入用户态 Shell，执行程序并把文件保存到虚拟硬盘。

当前版本面向单核 x86_64，内核和用户程序都使用 `no_std`，四个 Cargo 包之间只有本地依赖。项目参考 [Linux 0.11 官方源码](https://www.kernel.org/pub/linux/kernel/Historic/old-versions/)，采用自定义的 64 位调用约定，尚不兼容原版 i386 程序或现代 Linux 发行版。

## 启动

在已配置工具链的 Mac 上，双击 [RustLinux.command](RustLinux.command) 即可打开终端。也可以在项目目录执行下面的命令。

```sh
./run
```

等到出现 `rl:/ $` 再输入命令。试着创建文件，启动后台进程，然后关机。

```sh
echo "hello rust" > /home/note
cat /home/note | wc
sleep 10 &
ps
shutdown
```

重新启动后执行 `cat /home/note`，可以读到上次保存的内容。`help` 列出命令，`check` 在用户态验证进程与内存隔离。使用 ↑ 召回上一条命令，Ctrl-U 清空当前行，Ctrl-C 中断前台命令。

### 新机器的依赖

需要 rustup、Clang、LLD、llvm-objcopy、QEMU 和 Bash。仓库的 [rust-toolchain.toml](rust-toolchain.toml) 锁定 Rust 1.99.1 与 `x86_64-unknown-none`，在项目内调用 rustup 管理的 Cargo 即可选用该工具链。

macOS 可通过 Homebrew 安装构建工具。已安装 rustup 的机器执行以下命令即可。

```sh
brew install llvm lld qemu
./run
```

### 虚拟磁盘

| 入口 | 行为 |
| --- | --- |
| `./run` | 构建启动镜像，首次运行时复制根盘至 `disks/root.img`，后续启动保留该盘 |
| `./run --no-build` | 直接运行已生成的镜像 |
| `./run --fresh` | 从新构建的用户程序启动一次性快照，退出时丢弃这次写入 |
| `make test` | 运行静态检查、宿主机测试和 QEMU 验收，单独使用 `target/test-root.img` |

`sync` 将修改写回磁盘，`shutdown` 会先同步再关机。强制关闭 QEMU 可能丢失尚未同步的写入。用户态程序也在持久化根盘上，修改 `user/` 后可先用 `./run --fresh` 试新程序。需要让新版本成为默认时，先关机，保留原来的 `disks/root.img` 作为备份并将其移出该路径，再执行 `./run`。

## 从代码看一条命令如何运行

输入 `cat /home/note | wc` 后，Shell 创建一条管道，分别为两边的命令调用 `fork`。子进程用 `dup2` 连接标准输入输出，再调用 `execve`。内核解析 Minix 目录，从磁盘上的 ELF 文件建立新地址空间。两个程序在用户态通过 `read` 和 `write` 传递数据。Shell 通过 `waitpid` 回收子进程并显示下一条提示符。

| 功能 | RustLinux 源码 | Linux 0.11 参考位置 |
| --- | --- | --- |
| BIOS 引导、长模式 | [bios.S](boot/bios.S) | `boot/` |
| 用户态切换、中断、串口 | [entry.S](kernel/src/entry.S)、[arch.rs](kernel/src/arch.rs) | `kernel/system_call.s`、`kernel/chr_drv/` |
| 时间片调度、进程生命周期 | [sched.rs](shared/src/sched.rs)、[process.rs](kernel/src/process.rs) | `kernel/sched.c`、`fork.c`、`exit.c` |
| 分页、写时复制、程序加载 | [memory.rs](kernel/src/memory.rs)、[elf.rs](kernel/src/elf.rs) | `mm/memory.c`、`fs/exec.c` |
| 系统调用和共享文件偏移 | [abi.rs](shared/src/abi.rs)、[syscall.rs](kernel/src/syscall.rs)、[io.rs](kernel/src/io.rs) | `include/unistd.h`、`fs/` |
| Minix v1 磁盘格式、IDE 驱动 | [fs.rs](shared/src/fs.rs)、[disk.rs](kernel/src/disk.rs) | `include/linux/fs.h`、`fs/`、`kernel/blk_drv/hd.c` |
| 用户态 Shell 和命令 | [sh.rs](user/src/bin/sh.rs)、[box.rs](user/src/bin/box.rs) | 本项目独立实现 |

### 当前范围

- 时钟频率 100 Hz，64 个任务槽位。调度器优先选取剩余时间片最多的就绪进程，时间片耗尽时按 `counter / 2 + priority` 补充。没有就绪进程时由内核执行 `hlt`。
- 固定 64 MiB 客体内存。每个进程独立页表，用户空间从 `0x40000000` 开始，大小 2 MiB。支持写时复制、`brk` 和静态 ELF64，暂未做按需加载、交换或动态链接。
- `int 0x80` 的调用号放在 RAX，前三个参数用 RDI、RSI、RDX，返回值或负错误码用 RAX。沿用部分 0.11 调用号，扩展号从 100 开始。当前 `execve` 传递参数，不传环境变量。
- 2 MiB 根盘，128 个 inode，14 字节文件名，1 KiB 块，7 个直接块和一级间接块。单文件上限 519 KiB。挂载时要求项目镜像标记和固定布局，整盘缓存在内存中。
- 当前只有串口终端，支持前台中断和强制终止。通用信号处理、多用户权限、网络、SMP 及完整 Linux 系统调用兼容仍待实现。建议只在 QEMU 里运行可信程序。

## 验证

`make test` 由 [Makefile](Makefile) 驱动。[宿主机测试](shared/tests/core.rs) 覆盖调度、文件系统和命令解析。[QEMU 测试](tools/src/bin/smoke.rs) 从串口逐条输入命令，对比输出，连续启动三次以核对文件持久化、截断和删除。串口记录保存在 `target/boot-1.log` 至 `target/boot-3.log`。

参考源码包为 [linux-0.11.tar.gz](https://www.kernel.org/pub/linux/kernel/Historic/old-versions/linux-0.11.tar.gz)，SHA-256 为 `660997a6b1f03ee5aadce0ac806ffa653dedf1dea6d82c6731f9c9ddf0092673`。仓库只包含本项目的实现。
