![RustLinux · 用 Rust 重写的早期 Linux 内核](docs/hero.svg)

<p align="center">
  <a href="docs/guide.md"><b>启动指南</b></a> ·
  <a href="docs/guide.md#构建和验证"><b>兼容性验证</b></a> ·
  <a href="crates/kernel/src">内核源码</a> ·
  <a href="https://github.com/mohui666/RustLinux/releases">历史发布</a> ·
  <a href="LICENSE">MIT</a>
</p>

**RustLinux 用 Rust 重写早期 Linux 的内核功能。** 从 BIOS 引导到第一个 Shell，整条路径都可以在 QEMU 里跟踪。同一个内核既能运行原生 Rust 用户程序，也能从历史根盘启动当年的 Shell 和工具。

## 启动到 Shell

安装 [rustup](https://rustup.rs/)、Clang、LLD、llvm-objcopy 和 QEMU。macOS 可用 `brew install llvm lld qemu` 安装构建工具。进入仓库后运行以下命令。

```sh
./run --fresh
```

出现 `rl:/ $` 后，写入一行文本，通过管道统计它的行数、单词数和字节数。

```console
rl:/ $ echo hello > /home/note
rl:/ $ cat /home/note | wc
1 1 6
rl:/ $ shutdown
```

`--fresh` 使用临时根盘。想保留文件，改用 `./run`。主线持久盘保存在 `disks/main/`。历史版本的磁盘留在原目录。

## 换一套用户环境

| 启动命令 | 用户环境 |
| --- | --- |
| `./run --fresh` | 在原生 Shell 里试用管道、进程和挂载，输入 `shutdown` 关机。 |
| `./run --legacy --fresh` | 从双软盘引导，运行历史根盘里的程序，输入 `exit 99` 关机。 |

首次启动历史环境会下载并校验根盘。macOS 可追加 `--gui` 打开 VGA 窗口。两种用户环境共用同一内核。启动参数、实际截图和磁盘位置见[启动指南](docs/guide.md)。

## 跟着一条命令读内核

以 `cat /home/note | wc` 为例，沿着这条路径可以找到管道两端的进程，以及在它们之间传递的字节。

| 步骤 | 源码入口 |
| --- | --- |
| 从上电到用户态 | [引导扇区](crates/kernel/boot/bios.S) → [内核入口](crates/kernel/src/main.rs) → [Shell](crates/user/src/bin/sh.rs) |
| 创建进程并加载命令 | [系统调用](crates/kernel/src/syscall.rs) → [进程管理](crates/kernel/src/process.rs) → [程序加载](crates/kernel/src/elf.rs) |
| 打开文件、读写管道 | [文件系统](crates/kernel/src/vfs.rs) · [输入输出](crates/kernel/src/io.rs) · [终端](crates/kernel/src/tty.rs) |
| 查看命令实现 | [原生用户工具](crates/user/src/bin/box.rs) · [用户态接口](crates/user/src/lib.rs) |

## 验证与扩展

`make test` 运行宿主机检查和 QEMU 启动测试，`make test-all` 还会验证历史用户环境中的作业控制和文件操作。测试使用独立磁盘。已实现的系统调用和已知差异见[兼容性记录](docs/guide.md#构建和验证)。

想在 Shell 里编译 C 程序，可以从 [RustCC](https://github.com/mohui666/RustCC) 运行 `./scripts/guest`，启动带有编译器和示例源码的临时系统。

[报告问题](https://github.com/mohui666/RustLinux/issues)　·　[源码与根盘来源](docs/guide.md#来源)　·　[MIT 许可证](LICENSE)

历史根盘及第三方程序沿用各自的许可条款。
