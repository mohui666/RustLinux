# RustLinux 启动与验证指南

[返回首页](../README.md) · [内核与系统调用](kernel.md) · [历史发布](https://github.com/mohui666/RustLinux/releases)

主线只构建一个内核。默认启动 Rust 用户环境，`--legacy` 改用双软盘和历史 i386 用户程序。第一次运行请先[准备构建工具](#构建和验证)。

| 用户环境 | Mac 启动器 | 临时运行 | 保留文件 |
| --- | --- | --- | --- |
| 原生 Rust | [RustLinux.command](../scripts/macos/RustLinux.command) | `./run --fresh` | `./run` |
| 历史 i386 | [Legacy.command](../scripts/macos/Legacy.command) | `./run --legacy --fresh` | `./run --legacy` |

## 原生 Shell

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
abitest
systest
free
swaptest
free
shutdown
```

原生模式用 IDE 根盘及独立的 A 盘，支持 `mount /dev/ram /mnt`。用 `./run --fresh` 试用刚构建的用户程序。镜像构建完成后，两种用户环境都可以用 `--no-build` 跳过构建。

`abitest` 验证进程、信号、权限和文件操作，`systest` 验证资源限制、伪终端、链接和库映射。`swaptest` 写入并读回 1,152 个私有页，可比较前后两次 `free` 的换页计数。

## 历史 Shell

双击 [Legacy.command](../scripts/macos/Legacy.command)。首次启动会下载并校验历史根盘。看到 `#` 后逐行输入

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

![历史 Shell 中的符号链接和作业控制](jobs.png)

`./run --legacy --gui` 打开 VGA 窗口。在 Shell 输入 `echo second > /dev/tty2`，再到 VGA 窗口按左 Alt-F2 查看第二屏，左 Alt-F1 返回。默认只有第一屏启动登录 Shell。

## 持久盘和历史版本

主线第一次持久启动时在 `disks/main/` 创建工作副本。重建内核保留已有磁盘和盘内程序。加 `--fresh` 使用新构建的临时快照，关机后丢弃修改。QEMU 使用 16 MiB 内存和 8 MiB 交换盘快照。

| 文件 | 用途 |
| --- | --- |
| `disks/main/root.img` | 原生 IDE 根盘 |
| `disks/main/floppy.img` | 原生 A 盘 |
| `disks/main/legacy.img` | 历史 B 盘 |
| `target/images/` | 构建镜像、临时测试盘和串口日志 |
| `target/reference/` | 校验过的下载缓存 |

旧的 `disks/0.11/`、`disks/0.12/` 和 `disks/root.img` 保持原样。主线不自动读取或迁移它们。需要复现旧系统时，使用对应的 [v0.11.0](https://github.com/mohui666/RustLinux/releases/tag/v0.11.0) 或 [v0.12.0](https://github.com/mohui666/RustLinux/releases/tag/v0.12.0) 源码和随附说明。先关机并备份，使用磁盘副本。旧版启动参数已移除。

## 文件放在哪里

- [crates](../crates/) 收纳工作区成员。内核和引导代码放在 `kernel/`，用户态放在 `user/`，共用接口放在 `shared/`，镜像与验收工具放在 `tools/`。
- [scripts](../scripts/) 收纳维护脚本和 [Mac 启动器](../scripts/macos/)。根目录保留 `./run` 和 `Makefile` 两个操作入口。
- 文档、截图放在 `docs/`。构建产物、临时镜像与日志放在 `target/`，持久盘只放在 `disks/`，两者均不提交。
- 新增顶层条目前运行 [目录检查](../scripts/check-layout)。如确实需要新入口，在同一次提交中更新 [AGENTS.md](../AGENTS.md) 中的允许列表并说明用途。

## 构建和验证

需要 rustup、Clang、LLD、llvm-objcopy、QEMU、Bash、curl、gzip 和 shasum。[工具链清单](../rust-toolchain.toml) 指定 Rust 和裸机编译目标。四个 Cargo 包只依赖本地代码。安装 rustup 后，macOS 可用 `brew install llvm lld qemu` 补齐构建工具。

| 命令 | 核对内容 |
| --- | --- |
| `make test` | 主线规则、格式、Clippy、宿主单元测试、三次原生 QEMU 启动与系统调用覆盖 |
| `make test-legacy` | 历史 i386 登录、管道、软硬链接、脚本、作业控制和重新登录 |
| `make test-all` | 串行运行以上两组测试 |

历史环境日志在 `target/images/boot-0.log`，原生启动日志为同目录下的 `boot-1.log` 至 `boot-3.log`。测试使用独立磁盘。系统调用范围与实测差异见[内核对照表](kernel.md)。

## 来源

[下载脚本](../scripts/legacy.sh) 从 Princeton OldLinux 镜像获取历史根盘并核验 SHA-256。[镜像工具](../crates/tools/src/bin/legacy.rs) 只修改工作副本。原版内核和根盘来源见[参考文件](kernel.md#参考文件)。

## 许可证

RustLinux 的原创代码和文档采用 [MIT 许可证](../LICENSE)。历史根盘和第三方程序沿用各自的许可条款。
