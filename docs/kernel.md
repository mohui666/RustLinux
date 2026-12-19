# RustLinux 内核设计

RustLinux 以 Linux 长期维护分支的原生 x86-64 用户态接口为演进目标。项目沿用自己的内核实现和设备环境。`uname` 中的 `1.0` 记录项目原有功能基线。应用和内核共用 [ABI 定义](../crates/shared/src/abi.rs)，系统自带工具使用[本地运行库](../crates/user/src/lib.rs)。

## 从固件到命令行

1. [构建脚本](../scripts/build.sh) 将 ELF64 内核的可加载内容和字库嵌进 `BOOTX64.EFI`，再用 [mkboot](../crates/tools/src/bin/mkboot.rs) 构造 FAT 格式的 EFI 启动卷。
2. [UEFI 入口](../crates/kernel/boot/uefi.rs) 读取时间和可选的 [GOP 屏幕参数](https://uefi.org/specs/UEFI/2.10/12_Protocols_Console_Support.html#graphics-output-protocol)，为内核和页池预留物理地址 32 至 176 MiB，随后 128 MiB 作为根盘缓存、32 MiB 作为匿名文件卷，使用内存映射键[退出引导服务](https://uefi.org/specs/UEFI/2.10/07_Services_Boot_Services.html#efi-boot-services-exitbootservices)。随后切换页表和内核栈，跳到 `0x2010000`。图形窗口没有运行宿主终端程序。
3. [内核](../crates/kernel/src/main.rs) 安装异常、陷阱与 TSS，借助 HPET 校准本地 APIC 的 100 Hz 定时器。Q35 提供一颗虚拟 CPU 与 512 MiB 内存。TCG 使用 max CPU 模型，启用 XSAVE、AVX 和 FSGSBASE，处理器支持时开启用户页保护键。[处理器信息](../crates/kernel/src/procfs/cpu.rs) 取自 CPUID。实现依赖固定 PCI 插槽和内存布局，启动脚本是设备配置的权威入口。
4. [VirtIO PCI](../crates/kernel/src/virtio.rs) 使用现代设备能力和分离式队列，按 [VirtIO 规范](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html) 发布描述符并回收已用缓冲区。磁盘、网卡、键盘、指针、随机数设备与宿主控制台共用这层传输。[随机数驱动](../crates/kernel/src/entropy.rs) 通过 VirtIO RNG 从 QEMU 获取数据，供 `getrandom`、`/dev/random` 和 `/dev/urandom` 读取。设备超时会返回错误。图形显示由固件交接的线性帧缓冲提供。
5. [ELF 加载器](../crates/kernel/src/elf.rs) 校验架构和段范围，加载 `/bin/sh` 为 PID 1，返回用户态。Shell、工具和自测都受同一套地址检查约束。

## 调用与进程

[入口汇编](../crates/kernel/src/entry.S) 通过 `syscall` 接收六个参数。RAX 传递调用号和返回值，寄存器顺序为 RDI、RSI、RDX、R10、R8、R9。处理器将返回地址和标志存入 RCX、R11，内核切换到受保护的栈，构造与中断一致的返回帧，再通过 `iretq` 返回。当前入口的栈暂存区仅适用于单核。

[程序加载器](../crates/kernel/src/elf.rs) 识别原生 x86-64 的 ET_EXEC 和位置无关的 ET_DYN。用户栈按 16 字节对齐，启动参数包括 argc、argv、envp 和[辅助向量](https://man7.org/linux/man-pages/man3/getauxval.3.html)。PIE 和解释器使用独立随机装载地址。存在 PT_INTERP 时，先用进程的根目录、工作目录和执行权限解析解释器，再在新的地址空间里装载两个映像。初始 RIP 指向解释器，AT_ENTRY 保留主程序入口，AT_BASE 传递解释器基址。装载错误不替换旧进程。动态依赖库的查找、重定位由用户态加载器完成。默认根盘不附带 Linux 发行版的动态库。

[vDSO](../crates/kernel/src/vdso/lib.rs) 由 Rust 工具链构建，ELF 头地址经 AT_SYSINFO_EHDR 传给用户程序。exec 随机选择相邻的只读时钟页和只读可执行代码页，fork 继承映射。两帧由所有进程共用。按 [x86-64 约定](https://man7.org/linux/man-pages/man7/vdso.7.html) 导出带版本的时间和 CPU 查询符号。墙上时钟、粗粒度单调时间和当前单核拓扑可在用户态读取。高精度单调时钟与 CPU 时间仍使用系统调用。

[分派器](../crates/kernel/src/syscall.rs) 采用 [Linux 6.18 的 x86-64 编号](https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git/tree/arch/x86/entry/syscalls/syscall_64.tbl?h=linux-6.18.y)。映射、文件元数据、套接字和 `select` 使用原生寄存器和长整型布局。RustLinux 专用服务位于 `0x10000` 起的独立范围。未知调用返回 `ENOSYS`。

[回归程序](../crates/tools/src/bin/smoke.rs) 合并三次启动的结果，核对 `NATIVE_CALLS` 里的每个调用号是否成功执行。暂停与挂起等待信号时，按约定返回 EINTR 也计入。io_cancel 成功受理取消时返回 EINPROGRESS，测试还会读回对应完成事件并核对结果。它只统计走过的路径。信号、资源限制、调试接口、文件系统和进程模型仍有语义差异。以下各节记录实际能力和限制。

- [跨进程向量读写](../crates/kernel/src/io/process_vm.rs) 在同一线程组或有跟踪权限的直接子进程间按页检查访问权限，保留写时复制和部分传输语义。[process_madvise](../crates/kernel/src/memory/mapping/control/advice.rs) 使用 pidfd 指定目标。跨地址空间需要检查对方身份并具备 SYS_NICE，可预取、标冷或换出页面。主动换出只处理独占、未锁定的私有匿名页。
- [进程表](../crates/kernel/src/process.rs) 允许 64 个槽位，每个描述符表最多 128 个描述符，全机最多有 256 个打开文件对象。支持抢占调度、进程组和前台作业。[Shell](../crates/user/src/bin/sh.rs) 只在交互模式下切换终端前台进程组，脚本、管道输入和 `sh -c` 继承调用者的进程组。close_range 支持区间关闭、标记执行时关闭和分离共享表。unshare 可以分离文件描述符、文件系统上下文及信号量撤销记录。fork、vfork、clone 和 clone3 共用[任务创建逻辑](../crates/kernel/src/process/spawn.rs)。每个线程独立保存栈、TLS、寄存器和信号掩码，按标志共享地址空间、文件描述符表、工作目录、信号处理方式及信号量撤销记录。vfork 调用者等到子进程成功执行新程序或退出后才返回。最后一个线程退出时才产生进程退出事件，[wait4 和 waitid](../crates/kernel/src/process/wait.rs) 共用状态记录。[进程描述符](../crates/kernel/src/io/events/pidfd.rs) 标记特定进程或线程，可等待退出、发送信号和在权限允许时取得打开文件的引用。
- [子进程接管](../crates/kernel/src/process/reparent.rs) 在创建线程退出后，优先选择同组存活线程，再向上寻找设置了 PR_SET_CHILD_SUBREAPER 的祖先进程，最后交给 PID 1。对已经退出的子进程也会重新投递通知并唤醒等待者。
- [kcmp](../crates/kernel/src/debug/kcmp.rs) 对本进程和满足跟踪权限的直接子进程比较文件、地址空间、描述符表、目录上下文、信号处理表、信号量撤销记录、I/O 上下文以及 epoll 目标。
- [I/O 优先级](../crates/kernel/src/system/ioprio.rs) 可以按线程、进程组和用户设置与查询。普通 fork 复制优先级，CLONE_IO 可共享已分配的上下文。io_uring 中等待管道读写的请求按提交时的优先级排队，同级保持提交顺序。同步磁盘访问还没有分级调度。
- [暂停后的等待恢复](../crates/kernel/src/signal/restart.rs) 保存 nanosleep、poll 和定时 futex 等待原来的截止时间。SIGCONT 后通过 restart_syscall 恢复，已消耗的记录不能重放。select 和 ppoll 保留暂停前的剩余时长。
- [进程记账](../crates/kernel/src/io/acct.rs) 由 acct 开启或关闭，日志采用 acct_v3 记录。最后一个线程退出时记录整个线程组的运行时间、缺页次数、用户和组身份和退出状态。日志文件由内核独立持有，可轮转。
- [单核调度](../crates/kernel/src/system/sched.rs) 按策略和优先级选择就绪线程，区分 FIFO、RR、普通、批处理和空闲任务。支持设置调度参数、查询 CPU 亲和性和在派生时重置策略。[实时时钟](../crates/kernel/src/system/clock.rs) 的调整独立于单调时钟。[CPU 和实时运行时间限制](../crates/kernel/src/signal/resource.rs) 分别处理软限信号和硬限终止。定时中断仍按 100 Hz 产生。
- [权限](../crates/kernel/src/system/caps.rs) 区分实际、有效、保存和文件系统身份，按线程维护有效、许可、可继承、边界和环境能力集。文件访问、调度、时钟、模块与网络按操作检查能力。exec 处理 setuid、setgid 和 no_new_privs。[文件能力](../crates/shared/src/fs/file_caps.rs) 存入 ext2 的 `security.capability`，可读写第二版记录与根 UID 为 0 的第三版记录。执行时结合能力边界、可继承集、环境能力、nosuid 和 no_new_privs 计算新身份及 AT_SECURE。修改文件内容会撤销文件能力。当前只支持初始用户命名空间。
- [用户密钥和密钥环](../crates/kernel/src/process/keyring.rs) 支持线程、进程、会话及按用户划分的密钥环。按所有者、组、持有关系检查权限，支持链接、搜索、撤销和过期。全机共 64 个槽位，每个 user 类型的值最多 32767 字节。request_key 仅搜索本机密钥环，尚不调用用户态帮助程序。
- [Landlock](../crates/kernel/src/io/landlock.rs) 支持 ABI 6。文件与目录权限、设备 ioctl、TCP 绑定及连接端口按层收紧。可以限制信号和抽象 Unix 套接字的跨域访问。子任务和执行新程序后保留限制。跨目录移动需有 REFER 权限，不能扩大有效权限。打开时记录后续 ftruncate 权限。进程跟踪受沙箱层级约束。
- [seccomp](../crates/kernel/src/process/seccomp.rs) 在系统调用分派前执行严格模式或经验证的经典 BPF 过滤器。新策略需要 no_new_privs 或管理能力，可同步到同组线程，在 fork 和 exec 后保留。全机使用固定的 64 个过滤器槽和 4096 条指令空间。用户通知监听器和 ptrace 过滤事件尚未实现。
- [信号](../crates/kernel/src/signal.rs) 使用 64 位掩码、进程和线程待处理队列、备用栈及原生信号帧，保存通用寄存器和 [XSAVE 扩展状态](../crates/kernel/src/arch/xstate.rs)。线程切换时独立保存 x87、SSE、AVX、PKRU、FS 和 GS 基址。信号栈上使用 64 字节对齐的标准格式，辅助向量提供 AT_MINSIGSTKSZ。进程定时器按线程组累计，定向投递仍使用线程 ID。[POSIX 定时器](../crates/kernel/src/signal/posix.rs) 支持绝对和相对到期时间、线程投递和超限计数。[调试接口](../crates/kernel/src/debug.rs) 支持读取和设置通用寄存器、浮点寄存器及 NT_X86_XSTATE。写回前检查大小、功能位、保留区和 MXCSR。
- [可重启序列](../crates/kernel/src/system/rseq.rs) 通过辅助向量公布注册区大小和对齐要求。抢占切换及信号投递会检查临界区并按注册的中止地址恢复执行。内存屏障按当前单核执行环境实现。
- [futex](../crates/kernel/src/futex.rs) 支持等待、位集、批量唤醒、重排队、向量等待和线程退出时清理普通 robust list。共享映射按物理页代次和偏移识别锁，私有映射使用页表根和虚拟地址。实现依赖单核内核态串行执行，优先级继承锁暂未提供。
- [软件性能事件](../crates/kernel/src/io/events/perf.rs) 允许观察调用线程的运行时间、上下文切换和缺页。计时区分用户态与内核态。支持分组读数、启停和复位。目标退出后读数冻结。暂不支持硬件计数、采样环、跨进程采集和子任务自动继承。
- [fanotify](../crates/kernel/src/io/events/fanotify.rs) 提供需要管理能力的通知组。可标记文件、目录与直接子项，合并打开、读取、写入和关闭事件。队列保留目标引用，接收时重新验证访问权限并交付描述符。支持忽略掩码、清空标记和队列溢出通知。尚无权限仲裁、按文件句柄报告或挂载级标记。
- [Linux AIO](../crates/kernel/src/io/events/aio.rs) 使用映射到进程的完成环。定位读写、向量 I/O 和同步操作可在提交时完成。POLL 持有原始打开文件的引用，等待就绪或取消后写入完成环并按需通知 eventfd。允许应用直接消费完成项，支持带超时和临时信号掩码的等待。当前最多 16 个上下文、128 个等待就绪的请求，未实现独立磁盘工作线程或按 I/O 优先级调度。
- [io_uring](../crates/kernel/src/io/events/uring.rs) 在用户进程映射提交队列、完成队列和请求项。注册文件引用打开的文件对象，描述符编号复用不会改变请求目标。可查询操作支持情况，支持 eventfd 通知。[文件操作](../crates/kernel/src/io/events/uring/submit/filesystem.rs) 在提交线程内执行，包括打开、查询、截断、预分配、同步、链接、改名和删除。文件可直接打开到注册槽，日后安装为普通描述符。直接打开时仍需临时占用一个空闲描述符。管道读写在等待期间保留文件引用和向量快照，支持按次指定非阻塞、关闭及退出取消。[请求链](../crates/kernel/src/io/events/uring/chain.rs) 区分软链接与硬链接，可为前一项设置超时。支持修改或移除超时以及按用户数据、描述符或操作码取消。等待前一项完成的后续请求限于可异步排队的操作，暂不支持将同步文件操作排在阻塞请求之后。[套接字请求](../crates/kernel/src/io/events/uring/network.rs) 支持创建、连接、单次接受连接、已连接套接字的收发和关闭方向。等待时保留打开文件及提交线程的缓冲区访问权限，可取消。协议处理复用 RustNet。暂不支持多次完成和指定目标地址的发送。当前最多 8 个环，未提供 SQPOLL 线程。
- [POSIX 消息队列](../crates/kernel/src/io/events/mqueue.rs) 按优先级投递，相同优先级按先进先出处理。消息按需分配页，队列名被删除时已打开的描述符仍可用。支持超时、信号通知及 poll、epoll 就绪事件。当前最多有 16 个队列。
- [System V IPC](../crates/kernel/src/ipc.rs) 通过独立系统调用提供信号量组、消息队列和共享内存。semtimedop 在调度唤醒后继续使用原来的截止时间，操作向量整体生效。标识符含代次，进程退出时处理 SEM_UNDO。消息类型与共享内存地址使用完整的 64 位。控制块按原生 x86-64 布局传递，未实现全部控制命令与命名空间。
- [模块](../crates/kernel/src/modules.rs) 为可信的客体管理员提供四个 16 KiB 模块槽和原生入口，支持创建、初始化、符号查询及卸载。模块运行在内核权限，只用于可信代码的实验。

## 内存和磁盘

[四级页表](../crates/kernel/src/memory/tables.rs) 在 x86-64 的低半规范地址空间内按需分配，页长 4 KiB。用户地址从 64 KiB 开始，32 至 48 MiB 留给内核入口、代码和栈，用户栈顶部的上界为 `0x7fff_ff00_0000`。exec 在 16 MiB 范围内随机选择栈顶，在 4 GiB 范围内随机选择 mmap 起点。personality 支持查询原生执行模式和设置 ADDR_NO_RANDOMIZE，特权执行时清除此标志。AT_RANDOM 每次执行都重新生成。主线程栈预留 8 MiB 虚拟空间，只有初始参数和后续实际访问的页占用物理内存。栈软限制约束新页分配。物理页池共 128 MiB。遍历时跳过空目录，解除显式映射后回收空表。fork 共享只读页，第一次私有写入触发复制。[显式映射](../crates/kernel/src/memory/mapping.rs) 支持匿名与文件页、共享和私有映射、保护变更及解除映射。匿名私有映射默认在首次访问时分配物理页。每次映射最多 4 GiB。[普通文件映射](../crates/kernel/src/memory/mapping/file.rs) 按需装入，按 inode 和文件页偏移共享缓存。私有映射首写时复制。截断会撤销越过文件末尾的页，访问时产生 SIGBUS。文件增长后可重新装入。remap_file_pages 可在同一个打开文件的连续、等权限共享映射内调整页偏移。全机最多保留 256 个映射文件来源，最后一次关闭描述符后仍可访问已映射内容。支持[驻留查询、锁页、密封和访问建议](../crates/kernel/src/memory/mapping/control.rs)，以及[调整大小、移动和共享别名](../crates/kernel/src/memory/mapping/remap.rs)。专用交换盘共 8 MiB，第一个槽位保存位图及签名。

[userfaultfd](../crates/kernel/src/io/events/uffd.rs) 支持私有匿名映射的用户态缺页通知，同一地址空间的线程可按页复制数据、填零和唤醒。支持报告线程号与精确缺页地址。释放最后一个描述符时解除等待。共可登记 64 个 2 MiB 区块，不支持写保护和次缺页模式。

[memfd_secret](../crates/kernel/src/memory/secret.rs) 提供不可执行、按需分配的共享映射。首次访问时检查文件边界和锁页限额，移除对应的内核直接映射。系统调用不能将这些页用作输入或输出缓冲区。关闭描述符后已有映射仍然有效，最后一个引用消失后恢复映射并清零页面。

[内存策略](../crates/kernel/src/memory/mapping/numa.rs) 区分线程默认策略和映射范围的策略。当前只有节点 0，move_pages 可以查询页面驻留情况。migrate_pages 检查进程权限和源、目标节点集合，单节点无需物理迁移。mbind 和 set_mempolicy_home_node 更新映射策略，暂不迁移页面。[按需分配的页表附页](../crates/kernel/src/memory/attributes.rs) 逐页保存策略、DONTFORK 和 WIPEONFORK。标签跟随写时复制、换页和重映射，进程共享地址空间时也共享相应标签。

[内存保护键](../crates/kernel/src/memory/pkeys.rs) 按地址空间分配，线程通过 PKRU 独立限制读写。页表中保留 4 位硬件键号。用户态访问被拒绝时产生带地址和键号的 SEGV_PKUERR。内核为当前线程复制用户缓冲区时也检查权限。

[memfd](../crates/kernel/src/io/at/memfd.rs) 使用独立的 32 MiB 内存卷，文件未链接到可见目录。创建和复制文件描述符、增减长度、写入与共享映射受到[文件封印](../crates/kernel/src/vfs/seals.rs)约束。已有的可写映射可在设置 FUTURE_WRITE 后继续写回。暂不支持大页匿名文件。

[POSIX ACL](../crates/shared/src/fs/acl.rs) 在 ext2 上使用索引 2、3，分别保存访问和默认 ACL。用户态条目使用完整 UID、GID，磁盘条目采用 ext2 紧凑格式。新对象从父目录继承默认权限并受创建模式约束。chmod 同步更新权限掩码，目录遍历和文件打开共用[访问检查](../crates/kernel/src/vfs/permission.rs)。

[ext2 读写器](../crates/shared/src/fs.rs) 与镜像制作工具共享表示，采用[单块组布局](https://www.nongnu.org/ext2-doc/ext2.html)。根盘为 128 MiB，块长 4 KiB，共 4096 个 inode。启动时读取块位图以及已分配的块。写入时用脏位图跟踪变化，刷盘只提交改过的块。[按范围回写](../crates/shared/src/fs/cache.rs) 只提交范围内的数据块，写失败的块保留脏状态。syncfs 针对所属文件系统。cachestat 计算实际分配的块及共享映射中的修改。整个卷常驻内存，预读和 fadvise 只能影响访问预取和回写，不能驱逐固定的卷缓存。目录项用变长记录，文件支持直接块、一级和二级间接块、稀疏区间、截断、硬链接及符号链接。[稀疏文件操作](../crates/shared/src/fs/sparse.rs) 支持查找数据与空洞、分配块、打洞和区域清零。对需要在文件末尾之后保留未初始化块的 KEEP_SIZE 请求返回不支持。文件身份按 ext2 的 Linux 布局保存 UID、GID 的高低字段。名称最多 255 字节，系统路径缓冲区为 512 字节。[用户扩展属性](../crates/shared/src/fs/xattr.rs) 在 inode 外使用独立 ext2 属性块，按名称排序。共享块修改时先复制，删除最后一个引用时回收。仅挂载受支持的几何布局。没有日志恢复和多块组支持。

[按目录描述符访问文件](../crates/kernel/src/io/at.rs)的路径遍历支持 openat2 解析限制、符号链接、挂载点和根目录边界。文件信息可用 statx 或 fstat 读取。[文件句柄](../crates/kernel/src/io/at/handles.rs) 按卷、inode 编号和持久化的代次区分已删除又复用的文件。execveat 支持相对目录和空路径执行。[向量读写](../crates/kernel/src/io/vector.rs) 支持 preadv、pwritev 和带标志的变体。sendfile、splice、tee、vmsplice 与 copy_file_range 通过[内核缓冲区](../crates/kernel/src/io/transfer.rs)传递数据。[文件锁](../crates/kernel/src/io/locks.rs) 分别维护整文件锁、进程记录锁和打开文件描述锁，支持阻塞等待及 /proc/locks 查询。创建匿名临时文件后可以用 linkat 发布，renameat2 支持原子交换目录项。[inotify](../crates/kernel/src/io/events/inotify.rs) 提供文件和目录监听、重命名配对、溢出通知和卸载事件。通过 [signalfd](../crates/kernel/src/signal/signalfd.rs) 可以按掩码读取当前任务的待处理信号。事件等待使用 [poll、epoll、eventfd 和 timerfd](../crates/kernel/src/io/events.rs)。

[磁盘配额](../crates/kernel/src/io/quota.rs) 使用 ext2 卷中的 [vfsv1 用户与组配额文件](../crates/shared/src/fs/quota/tree.rs)。用已有配额文件显式开启后，内核在分配、回收和更改归属时维护用量，检查块与 inode 的硬限额和软限额宽限期。quotactl 可按设备路径开启，quotactl_fd 可按文件描述符查询、修改、同步和关闭。已有数据的初始计数由 quotacheck 建立。未实现项目配额。

[挂载接口](../crates/kernel/src/io/at/mount_api.rs) 使用文件描述符表示文件系统配置和挂载对象。fsopen、fsconfig、fsmount 与 move_mount 可以分步创建和挂接卷。在接入目录树之前，仍可相对挂载描述符查找文件。fspick 支持重新配置，open_tree 和 open_tree_attr 可获取挂载路径，mount_setattr 支持只读、nosuid、nodev、noexec、nosymfollow 和访问时间策略。打开、路径解析、执行、映射及更改页权限时按挂载属性检查。当前仍使用一个挂载命名空间，不支持任意子树克隆、共享传播或挂载身份映射。

[文件属性](../crates/kernel/src/io/at/attr.rs) 由 file_getattr、file_setattr 和两组 ioctl 共享。ext2 的 i_flags 持久保存不可变、仅追加、不转储和不更新访问时间四个标志。设置受保护标志时检查权限和现有的可写共享映射。写入、截断、重命名和删除会重新检查当前属性。

[procfs](../crates/kernel/src/procfs.rs) 按读取时状态生成只读内容，提供 task、fd、fdinfo、maps、cmdline、environ、auxv、limits、exe、cwd 和 root 等条目。[挂载信息](../crates/kernel/src/vfs/mounts.rs) 中的路径按字段转义，mountinfo、fdinfo、statx 使用同一套挂载标识。支持通过 [listmount 和 statmount](../crates/kernel/src/io/at/mounts.rs) 分页列举和查询当前命名空间的挂载。可以执行 `mount /dev/ram /mnt ro` 挂载只读 ext2 卷，用 `umount /mnt` 卸载。用 `cat /proc/self/status` 查看调用者，用 `cat /proc/meminfo` 观察内存或交换，用 `ls /proc/net` 查找网络表。

## 网络数据路径

`/bin/box` → [用户套接字接口](../crates/user/src/net.rs) → [原生套接字调用与文件描述符适配](../crates/kernel/src/net.rs) → [RustNet](https://github.com/mohui666/RustNet) → [VirtIO Net](../crates/kernel/src/nic.rs)。

RustLinux 负责校验地址、描述符生命周期、阻塞唤醒、就绪通知、时钟和网卡。内核把 sendmsg、recvmsg 和批量收发的用户向量转换为协议栈的字节缓冲区，维护本地地址命名空间和对端身份。独立协议栈负责本地套接字、回环、ARP、IPv4、ICMP、UDP 和 TCP。内核分配 24 个网络槽和 16 个本地槽。TCP 支持监听、主动连接、重传与关闭，一个连接同一时间保留一个未确认段。使用静态 IPv4 地址，未实现 DHCP、IPv6、完整拥塞控制和发送端分片。

[套接字超时](../crates/kernel/src/net/timeout.rs) 支持 SO_RCVTIMEO、SO_SNDTIMEO 和对应的 NEW 编号。原生 timeval 以两个 64 位字段传递，向上取整到时钟节拍。阻塞调用在首次等待时确定期限，唤醒重试不重置超时。已完成部分数据时返回传输量。非阻塞调用立即返回。

[本地套接字传递文件](../crates/kernel/src/net/control.rs) 使用 SCM_RIGHTS。发送成功后，内核持有打开文件的引用。stream 以字节位置标记传递边界，datagram 以消息数标记，支持空数据报。接收时分配新描述符并共享文件偏移，可设置 MSG_CMSG_CLOEXEC。预读保留排队内容，控制区不足时返回 MSG_CTRUNC。SO_PASSCRED 可随消息接收发送时的进程身份，显式 SCM_CREDENTIALS 需通过权限检查。SO_PEERCRED 和 SO_PEERPIDFD 取连接建立时的对端身份和进程句柄。流中相邻且身份相同的纯凭据写入合并记录。全局最多有 64 条控制消息记录。暂不允许传递本地套接字或 io_uring，避免嵌套引用形成环。

[完整验收](guide.md#构建和验证) 同时覆盖用户态网络自测、宿主主动连接、客体主动连接和无网卡启动。图形回归通过 QMP 逐键输入、切换虚拟终端和点击窗口按钮，检查文字区恢复、关机标记及退出码。

## 图形应用

前台进程可用 [user::gui::Screen](../crates/user/src/gui.rs) 申请全屏绘图权，读取实际像素尺寸。`blit` 将矩形区域的 `0x00RRGGBB` 像素复制到屏幕，[内核](../crates/kernel/src/display/app.rs) 检查坐标、缓冲区长度和页权限，维护指针下方的原画面。应用自己组织窗口控件和重绘。`poll` 读取指针移动、按键、滚轮及宿主 UTF-8 字节事件，连续的移动可以合并。`glyph` 获取终端字库中一个宽字符的备用点阵。

同一时间只有一个前台进程能控制屏幕。进程显式归还、停止、换入新程序或退出时，内核恢复当前虚拟终端。无显示设备时申请返回 `ENODEV`。图形回归还从用户态测试错误地址、越界矩形、子进程越权释放、正常归还以及没有调用析构的进程退出。

制作应用镜像时可以提供 `/etc/rc`。PID 1 完成初始化后按行执行其中的 Shell 命令，脚本结束后进入交互终端。标准根盘不附带启动脚本。
