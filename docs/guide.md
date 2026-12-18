# RustLinux 启动与兼容性指南

[返回首页](../README.md) · [引导和系统调用对照](Linux-0.11.md) · [作业控制、终端和换页](Linux-0.12.md)

用 Rust 重写 Linux 0.11 和 0.12 的内核功能。两个版本都能在 QEMU 从双软盘引导，运行历史根盘里的 32 位 Shell 和工具，也能启动原生 Rust 用户环境。

| 版本 | Mac 入口 | 历史用户环境 | 原生 Rust 环境 |
| --- | --- | --- | --- |
| 0.12 | [Linux-0.12.command](../scripts/macos/Linux-0.12.command) | `./run --012 --legacy` | `./run --012` |
| 0.11 | [Linux-0.11.command](../scripts/macos/Linux-0.11.command) | `./run --legacy` | `./run` |

## 启动 Linux 0.12 用户环境

双击 [Linux-0.12.command](../scripts/macos/Linux-0.12.command)。首次启动会下载并校验历史根盘。看到 `#` 后逐行输入

```sh
echo RustLinux > /tmp/note
ln -s note /tmp/link
ls -l /tmp
cat /tmp/link
cat &
jobs
fg
```

最后一步把 cat 调回前台。按 Ctrl-Z 暂停，输入 `fg` 恢复，再按 Ctrl-C 结束。输入 `exit 99` 同步并关机。普通 `exit` 会重新登录。

![0.12 历史 Shell 中的符号链接和作业控制](linux012.png)

`./run --012 --legacy --gui` 打开 VGA 窗口。在 Shell 输入 `echo second > /dev/tty2`，再到 VGA 窗口按左 Alt-F2 查看第二屏，左 Alt-F1 返回。默认只有第一屏启动登录 Shell。

`./run --012` 的原生 Shell 提供 `test012`、`swaptest` 和 `free`，可查看新增接口检查结果和实际换页计数。0.12 使用 16 MiB 客体内存、独立的 8 MiB 交换盘快照和 `disks/0.12/` 下的持久盘。加 `--fresh` 只在临时副本试用。详见 [0.12 功能和差异](Linux-0.12.md)。

## Linux 0.11

![QEMU 中运行历史根盘上的 Shell 和 a.out](linux011.png)

### 启动 Linux 0.11 用户环境

在已配置工具链的 Mac 上双击 [Linux-0.11.command](../scripts/macos/Linux-0.11.command)，或在项目目录运行 `./run --legacy`。首次启动下载并校验两份历史文件。看到 `[/usr/root]#` 后可依次输入

```sh
ls -l /bin
cat hello.c
./a.out
cat /etc/rc | grep update
sed s/world/Rust/ hello.c
df
vi /tmp/note
```

在 vi 里按 `i` 输入，按 Esc 后键入 `:wq` 并回车。用 `cat /tmp/note` 查看保存的内容。

- `exit` 注销。PID 1 回收 Shell、同步文件系统并重新登录。
- `exit 99` 同步并关机。这是为 QEMU 增加的退出方式。
- `./run --legacy --fresh` 从干净的临时副本启动，退出后丢弃修改。
- `./run --legacy --gui` 在 macOS 上显示 VGA 窗口，也可在终端操作。其他平台可设置 `RUSTLINUX_DISPLAY=gtk`。

BIOS 从软驱 A 读入内核，Rust 的软驱驱动通过 ISA DMA 从软驱 B 读入根盘。Rust PID 1 先把 `/etc/rc` 接到旧版 `/bin/sh` 的标准输入，再创建会话、打开 `/dev/tty0`、启动登录 Shell。QEMU 使用单核 TCG、64 MiB 内存并关闭虚拟网卡。

### 启动 0.11 原生 Rust 用户环境

双击 [RustLinux.command](../scripts/macos/RustLinux.command) 或运行 `./run`。看到 `rl:/ $` 后输入

```sh
help
echo "hello rust" > /home/note
cat /home/note | wc
sleep 10 &
ps
mount /dev/fd0 /mnt
cat /mnt/hello
umount /dev/fd0
check
test011
shutdown
```

原生模式用 IDE 根盘及独立的 A 盘，支持 `mount /dev/ram /mnt`。用 `./run --fresh` 试用刚构建的用户程序。两种模式都可以用 `--no-build` 跳过构建。

| 文件 | 用途 |
| --- | --- |
| `disks/0.11/legacy.img` | 历史环境的可写 B 盘，1.44 MiB |
| `disks/0.11/root.img` | 原生模式的可写 IDE 根盘，2 MiB |
| `disks/0.11/floppy.img` | 原生模式的可写 A 盘，1.44 MiB |
| `target/reference/` | 校验过的下载缓存 |
| `target/` 下的镜像 | 构建产物及测试副本 |

持久盘只在首次启动时创建。重新构建内核会保留已有用户文件和盘内的程序。旧版 `disks/root.img` 保留在原处。需要重建某张持久盘时，先关机并把该盘移到备份位置。

## 文件放在哪里

- [crates](../crates/) 收纳工作区成员。内核和引导代码放在 `kernel/`，用户态放在 `user/`，共用接口放在 `shared/`，镜像与验收工具放在 `tools/`。
- [scripts](../scripts/) 收纳维护脚本和 [Mac 启动器](../scripts/macos/)。根目录保留 `./run` 和 `Makefile` 两个操作入口。
- 文档、截图放在 `docs/`。构建产物、临时镜像与日志放在 `target/`，持久盘只放在 `disks/`，两者均不提交。
- 新增顶层条目前运行 [目录检查](../scripts/check-layout)。如确实需要新入口，在同一次提交中更新 [AGENTS.md](../AGENTS.md) 中的允许列表并说明用途。

## 构建和验证

需要 rustup、Clang、LLD、llvm-objcopy、QEMU、Bash、curl、gzip 和 shasum。[工具链清单](../rust-toolchain.toml) 指定 Rust 和裸机编译目标。四个 Cargo 包只依赖本地代码。安装 rustup 后，macOS 可用 `brew install llvm lld qemu` 补齐构建工具。

| 命令 | 核对内容 |
| --- | --- |
| `make test012` | 0.12 原生三次启动、87 个调用号、换页读回、软盘和链接持久化 |
| `make test-legacy012` | 0.12 历史 Shell、符号链接、作业控制及重新登录 |
| `make test-all` | 顺序运行两个版本的全部检查 |
| `make test` | 格式、Clippy、宿主机测试和三次 QEMU 启动。核对用户态行为、系统调用返回、硬盘和软盘跨启动读写 |
| `make test-legacy` | 双软盘引导、历史 i386 程序、管道、文件操作、脚本解释器和登录重启 |

0.12 串口记录在 `target/012/boot-0.log` 至 `target/012/boot-3.log`。0.11 串口记录在 `target/boot-0.log` 至 `target/boot-3.log`。两套测试各自使用临时磁盘，顺序运行。原生测试启用 `coverage`，把实际执行的调用号分为成功路径和 `ENOSYS` 两组。编号 0 到 71 中，59 个有实现，13 个沿用原版错误返回。完整调用表和实现差异见 [Linux 0.11 对照表](Linux-0.11.md)。

## 来源

0.12 使用 [Linux 0.12 源码](https://www.kernel.org/pub/linux/kernel/Historic/old-versions/linux-0.12.tar.gz) 作参考，启动时使用 [OldLinux 0.12 根盘](https://mirror.math.princeton.edu/pub/oldlinux/Linux.old/Linux-0.12/images/)。校验值见 [0.12 对照表](Linux-0.12.md)。

0.11 内核参考 [Linux 0.11 源码包](https://www.kernel.org/pub/linux/kernel/Historic/old-versions/linux-0.11.tar.gz)，SHA-256 为 `660997a6b1f03ee5aadce0ac806ffa653dedf1dea6d82c6731f9c9ddf0092673`。

[启动脚本](../scripts/legacy.sh) 从 Princeton OldLinux 镜像下载 [rootimage-0.11.Z](https://mirror.math.princeton.edu/pub/oldlinux/Linux.old/Linux-0.11/images/) 和 [sed.Z](https://mirror.math.princeton.edu/pub/oldlinux/Linux.old/Linux-0.11/binaries/usr.bin/)，校验解压后的 SHA-256。该根盘含后期整理过的程序。盘内 sed 的代码段有连续空块，[镜像工具](../crates/tools/src/bin/legacy.rs) 在工作副本中换入同一归档单独发布的 sed，加入 `/etc/rustinit`，保留下载原件。仓库不包含这些第三方二进制文件。

## 许可证

RustLinux 的原创代码和文档采用 [MIT 许可证](../LICENSE)。启动脚本下载的历史根盘和第三方程序沿用各自的许可条款。
