# 在 QEMU 中使用 RustLinux

## 第一次启动

主线使用 x86-64 UEFI、Q35、现代 VirtIO PCI 和 TCG。启动脚本选择 QEMU 的 max CPU 模型，完整验收需要 AVX2、FSGSBASE 和用户页保护键。宿主机需要 64 位环境，Apple Silicon 可以通过 QEMU 运行相同的客体镜像。请先安装 [rustup](https://rustup.rs/)、Git 和 Make。仓库的 [工具链文件](../rust-toolchain.toml) 会选择 Rust 编译器、裸机、UEFI 和 Linux musl 目标。首次构建需要联网获取固定依赖。

```sh
# macOS
brew install llvm qemu

# Debian / Ubuntu
sudo apt-get install build-essential llvm qemu-system-x86 qemu-system-gui ovmf python3
```

```sh
rustup show
./run --gui --fresh
```

macOS 也可以双击 [RustLinux.command](../scripts/macos/RustLinux.command) 使用持久根盘。去掉 `--gui` 时，终端通过 VirtIO Console 与第一个虚拟终端交互。`--no-build` 直接使用最近一次构建的镜像。以 `shutdown` 结束，等待 `sync complete | power off`。

如果脚本未找到固件，把 `RUSTLINUX_UEFI_CODE`、`RUSTLINUX_UEFI_VARS` 分别设为同一套 x86-64 OVMF 的代码和变量模板路径。Homebrew QEMU 的变量模板是共享的数据文件 `edk2-i386-vars.fd`。启动使用只读代码和临时变量快照。

## 图形终端

![在 QEMU 内运行的图形 Shell](shell.png)

内核通过 UEFI GOP 帧缓冲直接绘制标题栏、壁纸、文字与光标。标题随工作目录更新，提示符颜色反映上一条命令的结果。界面参考 [Ghostty 的终端配色机制](https://ghostty.org/docs/features/theme) 与 Tokyo Night 色系。无需安装宿主终端主题。

| 操作 | 作用 |
| --- | --- |
| ↑、↓、←、→、Tab | 取回历史、移动插入点、补全命令或路径 |
| Ctrl+A、Ctrl+E、Ctrl+W、Ctrl+K、Ctrl+U | 到行首、行尾，删除上一词、光标后的文本或前面的输入 |
| Ctrl+L、`clear`、`history` | 清屏或查看当前会话的命令历史 |
| Ctrl+C、Ctrl+Z、`bg PID`、`fg PID` | 中止前台程序、暂停和恢复作业 |
| Alt+F1 至 Alt+F8 | 切换显示页。默认 Shell 在第一页，可用 `echo hello > /dev/tty2` 测试第二页 |
| 红、黄、绿按钮 | 确认关机、收起、放大或恢复。收起后可点击或按键恢复，关机对话框可按 Esc 取消 |

英文键盘通过 VirtIO 输入，宿主控制台也可传送 UTF-8。显示支持常用中文及全角标点，虚拟机内没有拼音输入法。输出重定向到文件或管道时，命令会避开终端专用颜色。

## 根盘与数据

- `./scripts/build.sh` 生成 `target/images/boot.img`、`root.img` 和 `swap.img`。启动卷只保存 UEFI 应用和内嵌负载，128 MiB ext2 根盘和 8 MiB 交换盘分别对应 `/dev/vda` 与 `/dev/vdb`。
- `RUSTLINUX_MEDIA="$PWD/data.img" ./run --fresh` 可另接一块只读数据盘。用 512 字节的整数倍作为介质长度。程序对 `/dev/vdc` 调用 `open`、`lseek`、`read` 可按字节读取，文件格式由用户程序解释。没有挂载数据盘时，打开该节点返回 `ENODEV`。
- `./run --fresh` 对模板启用快照，关机后放弃本次写入。默认的 `./run` 首次复制模板至 `disks/main/system.img`，此后复用。此前的 `disks/main/root.img` 使用不同的用户程序入口，保留原件。更新代码或重建模板不会替换已有持久盘中的用户程序。
- 请在关机后备份根盘。要使用新模板，可先将原持久盘另存到单独位置，再启动。历史镜像保持原样，对应代码见[历史发布](https://github.com/mohui666/RustLinux/releases)。主线不迁移、格式化或试用旧磁盘。
- `df` 查看可用空间，`sync` 刷新磁盘。测试使用自己的临时盘。安装了 e2fsprogs 时，可在虚拟机关机后用 `e2fsck -fn target/images/test-root.img` 只读检查回归盘。

## 网络实验

默认 [QEMU 用户网络](https://www.qemu.org/docs/master/system/devices/net.html) 使用静态地址 `10.0.2.15/24`，网关为 `10.0.2.2`。`./run --offline --fresh` 不连接虚拟网卡，仍可使用本地套接字和 IPv4 回环。

```sh
ifconfig
ping 10.0.2.2
nettest
cat /proc/net/dev
cat /proc/net/arp
netstat
```

在宿主上运行 `RUSTLINUX_FORWARD=hostfwd=tcp:127.0.0.1:19090-:9090 ./run --fresh`，在客体内运行 `tcpecho 9090`。然后从宿主的另一终端执行 `printf 'hello\n' | nc 127.0.0.1 19090`，可看到客体返回的数据。端口只绑定宿主回环地址。

## 构建和验证

| 命令 | 验证内容 |
| --- | --- |
| `make check` | 布局、文档、主线约束、格式、Clippy、共享库与工具测试 |
| `make smoke` | 用日常根盘的临时快照启动一次，检查进程、写时复制、文件、管道、回环通信和关机 |
| `make -j1 test-all` | 宿主检查、三个独立引导与一次图形引导，验证调用覆盖、持久化、换页、网络、介质、键鼠和画面 |

日常用 `make -j1 test`。普通推送使用相同流程，拉取请求运行完整验收。只有完整验收会编译[诊断程序](../crates/user/src/diagnostics.rs)，将它与两个标准库程序装入临时测试盘。日常镜像只保留小型 `check` 命令。两种镜像都以稀疏文件保存，空闲空间无需预先占满宿主磁盘。

单次启动日志在 `target/images/smoke.log`，完整验收日志在 `target/images/boot-*.log`。验收镜像包含调用覆盖统计，正常启动会重新生成日常使用的镜像。各子系统的限制见[内核设计](kernel.md)。

### 对照 Linux 用户态

`make -j1 test-all` 独立编译[标准库测试程序](../crates/user/linux/probe.rs)，同时测试固定地址和静态 PIE 两种 ELF64。它只使用 Rust 标准库，覆盖启动参数、环境、时钟、分配、跨页读写、目录项、删除后仍打开的文件以及 Unix 套接字。程序还创建三个工作线程，通过屏障、互斥锁和条件变量协调工作，检查 TLS 隔离并等待全部线程退出。另一组线程通过 IPv4 回环地址收发跨页的 TCP 数据，再验证 UDP 往返。程序只写入测试盘。Linux 宿主可运行 `target/images/linux-probe alpha beta` 和 `target/images/linux-pie alpha beta` 进行对照。持续集成运行相同文件。

如已准备好来自同一 x86-64 Alpine 发行版的 `busybox.static`、`busybox` 和 `ld-musl-x86_64.so.1`，把这三个已验证的文件放在同一临时目录，然后运行 `RUSTLINUX_ALPINE=/path/to/fixtures make -j1 test-all`。额外测试会让动态版 BusyBox 通过 musl 运行 Shell 管道。默认构建不下载或分发这些文件。

如果该目录含有原版 `e2fsck`，回归还要求同一发行版的 `debugfs`、`libblkid.so.1`、`libcom_err.so.2`、`libe2p.so.2`、`libeconf.so.0`、`libext2fs.so.2`、`libss.so.2` 和 `libuuid.so.1`。工具在客体内读取独立的 ext2 测试镜像。回归检查文件系统的五个检查阶段、退出状态、文件内容和扩展属性。

同一个临时目录还可以分别放入下列程序及动态库。验收工具根据可执行文件名启用相应检查。

| 文件 | 所需库 | 实测内容 |
| --- | --- | --- |
| `sqlite3` | `libreadline.so.8`、`libncursesw.so.6` | 启用 WAL，在事务内写 1000 行，回滚删除操作，重启后复查行数、总和与完整性 |
| `lua5.4` | `liblua-5.4.so.0`、`libreadline.so.8`、`libncursesw.so.6` | 解释执行循环 |
| `jq` | `libjq.so.1`、`libonig.so.5` | 执行数组生成和求和 |

[CPython 回归](../crates/tools/src/bin/smoke/runtime.py) 由临时目录中的 `python/python3.12` 启用。另需 `libsqlite3.so.0`、`python/libpython3.12.so.1.0` 和 `python/python312.zip`。将 Alpine 软件包中 `usr/lib/python3.12/` 下的标准库 Python 源文件按相对路径放在 ZIP 根目录，采用无压缩存储。将 `lib-dynload` 中的 `_json`、`math`、`select`、`_socket`、`array`、`_datetime`、`_sqlite3`、`fcntl` 和 `_posixsubprocess` 扩展保留原文件名，放在 `python/extensions/`。客体通过 PATH 启动解释器，跨线程传递 JSON，写入和重开 SQLite 数据库，最后运行子进程并读取标准输出。

库名取自所测试的 Alpine 软件包。临时目录内的共享库按 SONAME 命名。

通过 `RUSTLINUX_GLIBC=/path/to/gnu make -j1 test-all` 可独立或同时测试 glibc。把来自同一套 Debian amd64 包的 `hello`、`dash`、`ls`、`cat`、`cp`、`wc`、`stat` 与 `ld-linux-x86-64.so.2`、`libc.so.6`、`libselinux.so.1`、`libcap.so.2`、`libpcre2-8.so.0`、`libacl.so.1`、`libattr.so.1` 放在临时目录。测试盘会保留解释器绝对路径与 Debian 多架构目录布局，启动后检查 Shell 的 PATH 查找和补全、命令退出码、管道、目录查询、文件复制和内容比对。

在上游 Linux 源码树中找到 `arch/x86/entry/syscalls/syscall_64.tbl`。执行 `make -j1 test-all` 后运行 `scripts/check-uapi /path/to/syscall_64.tbl --missing`。工具核对名称、编号和三次启动的成功记录。分母包含 common 和 64 记录中的过时槽位，排除 x32。比例只描述调用入口的实测范围，无法代表系统功能完成度。

## 来源

- [Linux 长期维护分支](https://www.kernel.org/category/releases.html)的 [x86-64 系统调用表](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/entry/syscalls/syscall_64.tbl?h=linux-6.18.y)用于核对原生调用号。仓库维护独立的 Rust 实现。
- [RustNet](https://github.com/mohui666/RustNet) 由内核清单和锁文件固定到特定提交。项目采用 [MIT 许可](../LICENSE)。
- 拉丁字形来自 [noto-sans-mono-bitmap](https://docs.rs/noto-sans-mono-bitmap/)，见[软件许可](licenses/noto-sans-mono-bitmap.txt)与[字体许可](licenses/noto-sans-mono.txt)。宽字形提取自 [GNU Unifont](https://unifoundry.com/unifont/) 的 libbaremetal-unifont 数据，见[许可](licenses/unifont.txt)。
