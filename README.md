![RustLinux · 用 Rust 重写的早期 Linux 内核](docs/hero.svg)

<p align="center">
  <a href="docs/guide.md"><b>启动指南</b></a> ·
  <a href="docs/kernel.md">内核设计</a> ·
  <a href="https://github.com/mohui666/RustNet">RustNet</a> ·
  <a href="https://github.com/mohui666/RustLinux/releases">历史发布</a> ·
  <a href="LICENSE">MIT</a>
</p>

**RustLinux 是用 Rust 编写的 x86-64 内核，正在逐步实现 Linux 的原生用户态接口。** 从 UEFI 引导开始，内核启动 Shell，调度用户进程，读写 ext2 根盘，并通过独立的 [RustNet](https://github.com/mohui666/RustNet) 协议栈收发数据。可以在同一个 QEMU 窗口里直接观察这些操作。

![图形终端实机画面，展示中文目录、文件读写、网络连通性和进程列表](docs/shell.png)

## 启动到 Shell

安装 [rustup](https://rustup.rs/)、LLVM 和带 x86-64 UEFI 固件的 QEMU。macOS 可用 `brew install llvm qemu`。在仓库目录启动临时虚拟机。

```sh
./run --gui --fresh
```

用 Tab 补全命令，按方向键编辑和调出历史。试着在根盘上写一个文件，再从管道和进程表里观察 Shell 的工作。

```sh
cd /home
echo hello > note
cat note | wc
ps
ifconfig
shutdown
```

| 想做的事 | 命令 |
| --- | --- |
| 在当前终端使用临时根盘 | `./run --fresh` |
| 启动图形窗口并保留文件 | `./run --gui` |
| 只用回环通信 | `./run --offline --fresh` |
| 日常检查和单次启动 | `make -j1 test` |
| 验证宿主工具、系统调用、磁盘、网络、键鼠和画面 | `make -j1 test-all` |

主线持久盘位于 `disks/main/`。构建只在 `target/` 生成系统镜像。详见[磁盘说明](docs/guide.md#根盘与数据)。

## 从一次操作读源码

| 操作 | 代码路径 |
| --- | --- |
| 从开机进入用户态 | [UEFI](crates/kernel/boot/uefi.rs) → [内核](crates/kernel/src/main.rs) → [Shell](crates/user/src/bin/sh.rs) |
| 在窗口中编辑命令 | [键鼠](crates/kernel/src/input.rs) → [终端](crates/kernel/src/console.rs) → [行编辑器](crates/user/src/editor.rs) · [绘制](crates/kernel/src/display.rs) |
| 运行 `cat note \| wc` | [进程](crates/kernel/src/process.rs) → [ELF](crates/kernel/src/elf.rs) → [文件和管道](crates/kernel/src/io.rs) → [ext2](crates/shared/src/fs.rs) |
| 查看网络和进程状态 | [网卡](crates/kernel/src/nic.rs) → [套接字](crates/kernel/src/net.rs) → [procfs](crates/kernel/src/procfs.rs) |
| 验证内核行为 | [用户态自测](crates/user/src/kernelcheck.rs) · [启动测试](crates/tools/src/bin/smoke.rs) · [图形测试](scripts/check-graphics) |

当前实现面向教学和实验，采用一套原生 ABI。系统调用与设备的覆盖范围见[实现边界](docs/kernel.md)。字体与第三方许可见[来源](docs/guide.md#来源)。
