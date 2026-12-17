# RustLinux

用 Rust 重写 Linux 0.11 的内核功能。在 QEMU 里可以从两张软盘启动，使用历史根盘上的 32 位 Shell、vi 和命令行工具。也可以进入项目自带的 Rust Shell，观察进程、写时复制和文件系统。

![QEMU 中运行历史根盘上的 Shell 和 a.out](docs/linux011.png)

## 启动 Linux 0.11 用户环境

在已配置工具链的 Mac 上双击 [Linux-0.11.command](Linux-0.11.command)，或在项目目录运行 `./run --legacy`。首次启动下载并校验两份历史文件。看到 `[/usr/root]#` 后可依次输入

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

## 启动原生 Rust 用户环境

双击 [RustLinux.command](RustLinux.command) 或运行 `./run`。看到 `rl:/ $` 后输入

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

## 构建和验证

需要 rustup、Clang、LLD、llvm-objcopy、QEMU、Bash、curl、gzip 和 shasum。项目锁定 Rust 1.99.1 与 `x86_64-unknown-none`。四个 Cargo 包只依赖本地代码。安装 rustup 后，macOS 可用 `brew install llvm lld qemu` 补齐构建工具。

| 命令 | 核对内容 |
| --- | --- |
| `make test` | 格式、Clippy、宿主机测试和三次 QEMU 启动。核对用户态行为、系统调用返回、硬盘和软盘跨启动读写 |
| `make test-legacy` | 双软盘引导、历史 i386 程序、管道、文件操作、脚本解释器和登录重启 |

串口记录在 `target/boot-0.log` 至 `target/boot-3.log`。两套测试各自使用临时磁盘，顺序运行。原生测试启用 `coverage`，把实际执行的调用号分为成功路径和 `ENOSYS` 两组。编号 0 到 71 中，59 个有实现，13 个沿用原版错误返回。完整调用表和实现差异见 [Linux 0.11 对照表](docs/Linux-0.11.md)。

## 来源

内核参考 [Linux 0.11 源码包](https://www.kernel.org/pub/linux/kernel/Historic/old-versions/linux-0.11.tar.gz)，SHA-256 为 `660997a6b1f03ee5aadce0ac806ffa653dedf1dea6d82c6731f9c9ddf0092673`。

[启动脚本](scripts/legacy.sh) 从 Princeton OldLinux 镜像下载 [rootimage-0.11.Z](https://mirror.math.princeton.edu/pub/oldlinux/Linux.old/Linux-0.11/images/) 和 [sed.Z](https://mirror.math.princeton.edu/pub/oldlinux/Linux.old/Linux-0.11/binaries/usr.bin/)，校验解压后的 SHA-256。该根盘含后期整理过的程序。盘内 sed 的代码段有连续空块，[镜像工具](tools/src/bin/legacy.rs) 在工作副本中换入同一归档单独发布的 sed，加入 `/etc/rustinit`，保留下载原件。仓库不包含这些第三方二进制文件。
