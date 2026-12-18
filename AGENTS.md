# RustLinux 仓库规则

适用于整个仓库。新增文件前先按用途选择已有目录，禁止在根目录随手创建文件、目录或兼容性软链接。

## 受版本控制的根目录白名单

[目录检查脚本](scripts/check-layout)直接读取下表的第一列。一行一个顶层条目，目录名以 `/` 结尾。只有项目结构确实变化时才修改本表，禁止为临时文件放宽规则。

| 顶层条目 | 用途 |
| --- | --- |
| `.cargo/` | Cargo 构建配置 |
| `.github/` | 持续集成与 GitHub 配置 |
| `.gitignore` | 本地文件排除规则 |
| `AGENTS.md` | 本仓库的操作规则 |
| `Cargo.toml` | Rust 工作区和构建配置 |
| `Cargo.lock` | 锁定的依赖 |
| `rust-toolchain.toml` | Rust 工具链和编译目标 |
| `LICENSE` | 项目许可证 |
| `README.md` | 项目首页 |
| `docs/` | 使用指南、架构说明、插图与兼容性对照表 |
| `scripts/` | 构建、启动、验证脚本与 Mac 启动器 |
| `crates/` | Rust 工作区成员 |
| `Makefile` | 统一构建和测试入口 |
| `run` | 统一启动入口 |

## 文件归属

本地额外允许 Git 元数据、`.DS_Store`、`.ohmyrust/`、`target/` 和 `disks/`。这些条目禁止加入 Git 索引。

- 内核放在 `crates/kernel/src/`，引导代码放在 `crates/kernel/boot/`。各包的链接脚本和构建脚本随包存放。
- 用户态程序放在 `crates/user/`，公共 ABI 和共享逻辑放在 `crates/shared/`，镜像及验收工具放在 `crates/tools/`。
- Mac 双击入口统一放在 `scripts/macos/`。复用根目录的 `./run`，禁止在根目录按版本复制启动器。
- 持久盘只放在本地 `disks/`，禁止提交、覆盖或作为测试盘。测试使用 `target/` 下的临时副本。
- 缓存、下载内容、日志、临时报告与测试输出只放在本地 `target/` 或系统临时目录。禁止提交生成物，禁止用宽泛的忽略规则隐藏散文件。
- 所有 README 均禁止写死版本号。版本差异写入 `docs/` 或所属工程的指南，锁定配置留在工具链、清单或构建脚本里。

## 提交前

1. 移动文件时同步更新构建路径、脚本、测试和文档链接。保留已有用户入口。
2. 运行 `./scripts/check-layout` 和 `./scripts/check-readme`，检查 `git status --short` 与 `git diff --cached --check`。
3. 改动构建、启动或工作区结构时运行 `make test-all`，用临时盘核对受影响的启动入口。
