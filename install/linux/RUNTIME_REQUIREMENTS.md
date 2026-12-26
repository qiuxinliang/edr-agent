# Linux 安装包运行条件

默认构建镜像使用 Ubuntu 22.04 的系统库。安装器从平台取得本租户的配置，Agent 在线后接收该终端的 Linux 规则包。

在 Ubuntu 22.04 上，Agent 使用 `libc6`、`libssl3`、`libcurl4`、`libzstd1`、`libsqlite3-0` 和 `libyara8`。写者辅助程序使用 `libc6`、`libelf1` 和 `zlib1g`。如果精简系统尚未提供这些运行库，可通过其 Ubuntu 软件源安装。更换构建镜像时，应按实际产物的动态库依赖核对目标系统。

```sh
apt-get install libc6 libssl3 libcurl4 libzstd1 libsqlite3-0 libyara8 libelf1 zlib1g unzip
```

强采集沿用已安装 Agent 的策略。启用 auditd 的终端需要发行版的 auditd 服务。启用 eBPF 的终端需要 systemd 以及内核允许的探针权限：在提供 `/sys/kernel/btf/vmlinux` 的内核（例如银河麒麟 / openEuler 24.03 SP1 6.6 LTS、Ubuntu 22.04+）上，安装包随附预编译的原生 libbpf CO-RE 探针（`edr_linux_ebpf_probe` + `edr-linux-ebpf-probe.bpf.o`），目标机**无需**安装 `bpftrace`、LLVM 或内核头文件。仅当原生 CO-RE 探针缺失或显式设置 `EDR_EBPF_FORCE_BPFTRACE=1` 时，才回退到依赖宿主机 `bpftrace`（兼容内核 BTF 且支持 `%rh`）的 `edr-linux.bt` 路径。端侧已随包携带编译完成的写者程序和内核对象。可从 Agent 的 `sensor_health.linux_file_writer` 和 `sensor_health.linux_host_capabilities`（或运行 `edr_agent --probe-capabilities` / `install.sh --probe-capabilities`）查看就绪状态、`btf_source`、LSM/KYSEC 状态、推荐采集档位和降级原因。

### 自适应降级与外置 BTF（第二、三阶段）

- **外置裁剪 BTF（BTFHub-min 模式）**：对于未内置 `/sys/kernel/btf/vmlinux` 的定制内核（如部分 4.19 / 5.4 国产内核），可使用 `sudo bash install.sh --install-btf <file.btf> [kernel-release]`（或设置 `EDR_LINUX_BTF_PATH`）将校验后的 BTF 安装到 `/etc/edr-agent/btf/<uname -r>.btf`；`edr_linux_ebpf_probe`、`edr_linux_file_write` 与 `edr-ebpf-trace.sh` 会自动按 `vmlinux -> EDR_LINUX_BTF_PATH -> /etc/edr-agent/btf -> /usr/local/lib/edr-agent/btf` 解析。
- **多挂载点文件写者回退（`edr_linux_fanotify_writer`）**：当 `edr_linux_file_write` 因独立挂载点（如 `/var`、`/data`）、缺少 `kallsyms` 或 LSM 禁 BPF 返回退出码 77 时，`edr-ebpf-trace.sh` 会自动切换至基于 `fanotify` 的零 BPF 多挂载点写者程序，输出相同的 `edr.linux.file_write.v1` / `status.v1` FIFO 协议。
- **原生 `/proc/net` RTQ 与 `journald` SSH 日志回退**：实时网络查询在缺少 `ss` 时自动回退原生 `/proc/net/{tcp,tcp6,udp,udp6}`（含 PID 归属，共享套接字不误归属）；认证采集在缺少 `/var/log/auth.log` 与 `/var/log/secure` 时自动回退至 `journalctl -f -u sshd -u ssh` 并兼容 OpenSSH 9.8+ `sshd-session`。
- **能力驱动的进程创建者审计**：`install.sh --process-birth-audit enable` 默认维持 CentOS 7.9 x86_64 准入；在已完成内核验证的其他 `x86_64`/`aarch64` 主机上，可显式设置 `EDR_ALLOW_CAPABILITY_BIRTH_AUDIT=1` 启用。
- **跨发行版/架构适配矩阵**：统一支持 `x86_64` 与 `arm64` 上的银河麒麟（`kylin`）、openEuler（`openeuler`）、统信 UOS（`uos` Server/Desktop）、龙蜥（`anolis`）、RHEL/CentOS/Rocky 与 Debian/Ubuntu；安全基线 `osSecurity.lsmMode` 上报 SELinux / AppArmor / KYSEC 状态，RPM/DPKG 资产采集缓冲区上限提升至 1 MiB。

离线系统需预先提供这些发行版运行库及 `unzip`（安装包解压），不能依赖安装时联网补齐。强采集安装预检还使用 coreutils 的 `timeout`。

## CentOS 7.9 受管安装包

CentOS 7.9 x86_64 受管发布需要面向 glibc 2.17 构建的 Agent 和同一目标环境的专用运行时。运行时输入目录包含实际文件 `bin/python3`、`bin/openssl`、`lib/python3.<次版本>/` 下的标准库，以及 `lib/` 下按 SONAME 命名的共享库。项目构建使用的共享库及 Python 扩展需要纳入依赖清单，并随运行时提供对应许可证。输入使用实文件交付，库别名应在构建阶段物化为目标 SONAME。

在 Linux 构建环境使用 `readelf` 和 `patchelf` 打包，接着沿用受管发布的清单生成、签名、Headless ZIP 绑定和租户构建流程。

```sh
python3 scripts/package_linux_native.py BUILD amd64 LIBBPF_COPYRIGHT --portable-runtime EL7_RUNTIME
python3 scripts/prepare_linux_managed_release.py BUILD/edr-agent-linux-amd64.zip amd64 RELEASE_DIR
```

使用新的 Release 版本发布可移植制品。租户 `.run` 使用系统的 Bash、tar、gzip、coreutils 和 systemd，使用包内 Python 和 OpenSSL 完成注册，并通过 Agent 文件的相对 RUNPATH 加载随包共享库。发布验收覆盖目标内核上的安装、TLS 注册、服务重启、平台心跳和启用的采集来源。

`edr-ebpf-trace.sh --check` 会有界编译本机实际内核的完整 `edr-linux.bt`，不加载或附着探针，不停止已有服务。预检使用工具的 `--emit-elf` 导出编译并检查实际 ELF 产物，不单凭版本号判断兼容；编译失败或超时会明确拒绝强采集安装。仅 `%rh` 检查通过不代表工具能解析该内核的 BTF。预检通过也不替代运行时权限、附着及实际消费事件的健康检查。

### auditd 的本机进程身份

仅在 Agent 直接读取本机 auditd 日志、并与该日志使用同一宿主机 PID 命名空间时，可在 Agent 的服务环境设置 `EDR_LINUX_AUDIT_PROCFS_IDENTITY=1`。默认关闭。此项补充已经启用的 auditd 采集，Linux 内核与 auditd 守护进程仍需加载进程执行审计规则。不要将此项用于接收转发日志的采集器。

Agent 仅关联仍可通过 `/proc` 读取、启动时间早于审计事件且可执行文件与该事件一致的进程。父信息还要求 PPID 前后一致、父进程启动时间早于子进程。采集后的镜像路径表示同一进程在采样时的视图。短命进程已退出、时钟跳变、启动时间精度不足或身份冲突时，保留原审计事件而省略无法证明的关系。已有 eBPF 路径及签名规则的字段上报范围不受此项影响。

### 已在读取本机 auditd 的终端启用网络连接采集

适用于 Linux x86_64 或 ARM64 的原生 64 位进程。管理员可在已有终端或新装终端运行发布 ZIP 内的 `install.sh --network-audit status`，再按需运行 `enable` 或 `disable`。Agent 需要实际读取同一宿主机的 auditd 日志。启动时由 `augenrules --load` 管理审计源的系统支持此模式。该入口可在现役 Agent 3.2.649 上使用。

开启后，同步成功的 `connect` 留下返回值 0。非阻塞发起的 `connect` 留下返回值 -115（EINPROGRESS），是否最终建立连接需要后续套接字状态或通信双方的证据。新规则在内核排除拒绝连接等其他返回值，并覆盖服务账号、普通账号及回环流量。已有完整的未限定 connect 审计时可沿用现有来源。受管片段为 `/etc/audit/rules.d/50-edr-network-connect.rules`，运行时使用私有键 `edr_net_connect` 单独加载和撤销。原审计规则及服务保持运行，开机时由已有加载器从片段重新生成配置。独立禁用只撤销此入口所拥有的规则。出现配置冲突会报告具体原因。

CentOS 7 的 syscall 过滤器无法读取 sockaddr 指针中的目的端口。此源还会增加同主机 Unix socket 等连接调用的内核审计量，开销随主机的连接频率变化。启用前后应比较同长度时段内的审计日志增量、Agent CPU、审计积压与丢失增量，留意审计分区的剩余容量。`status` 返回内核已启用的受管项、外部覆盖、队列和丢失计数。出现新增丢失或队列持续增长时可立即禁用此源。规则包继续决定哪些端口仅本地观察，连接审计本身不确认远程会话或横向移动。

### 关联用网络和 SSH 会话证据

先更新接收端和后台任务，再为读取本机 auditd 的 Agent 设置服务环境变量 `EDR_LINUX_SECURITY_OBSERVATIONS=1`。默认关闭。Agent 上报已匹配的 SMB、RDP 和 WinRM 端口观察，以及 OpenSSH 的登录、失败、结束和客户端连接线索。客户端连接关联覆盖标准 SSH 端口 22。出站记录区分连接完成与连接进行中。每台终端分别限制连接和会话线索各 64 条每分钟。超限在 Agent 日志中可见。

单条端口观察或正常登录只产生端点事件。端口观察需要独立告警才能补充后台横向规则的人工复核。跨主机调查视图按同租户双端地址和时间关联 SSH 连接与登录。地址冲突、多会话歧义或缺少一端时保持线索未关联。

回退前在新版 Agent 上停用该变量，确认包含新观察的待发送批次已经处理，再切回旧版 Agent。旧版发送器缺少新观察的出站校验逻辑。

### 正在使用 auditd 的终端补齐文件审计范围

发布 ZIP 内的 `install.sh --configure-asset-coverage plan` 列出本机将使用的范围。Linux 默认覆盖现有常用 Web 根目录、登录程序、`/etc` 下的配置变更和现有 SSH、AWS、Kubernetes 凭据目录。业务数据目录沿用 `EDR_AUDIT_DATA_DIRS`。新建 Web 根或凭据目录后可以重新生成计划。

此入口适用于使用 `augenrules --load` 的现役终端。使用 `enable` 加载，使用 `status` 核对生效数和丢失计数，使用 `disable` 撤销该入口管理的观察范围。受管片段位于 `/etc/audit/rules.d/52-edr-file-coverage.rules`。新装或撤销部分失败时会尝试恢复操作前的规则，并报告恢复结果。优先核对新规则生效后业务高峰的积压、丢失和日志容量。

文件审计可为 Agent 提供带 PID 的已观察操作。实际写入仍以创建、截断等有明确结果的入口或文件写者数据为准。仅打开可写描述符无法证明写入已经发生。

### CentOS 7.9 x86_64 的进程创建者审计

此入口用于支持进程创建者关联的 Agent，要求 Agent 直接读取本机的 `/var/log/audit/audit.log`，内核允许订阅进程连接器（CN_PROC），并已启用进程执行审计。它采集原生 64 位进程成功的 `clone`、`fork`、`vfork`。内核会同时记录创建线程的系统调用，开销随创建频率变化。启用前后需在相同时长内比较日志增长、审计队列和丢失增量。

1. 在发布 ZIP 中运行 `sudo bash install.sh --process-birth-audit status` 并记录内核计数。运行 `sudo bash install.sh --process-birth-audit enable`，复查 `managed_fragment=1 active_success=1`。此入口独立管理 `/etc/audit/rules.d/51-edr-process-fork.rules` 和键 `edr_proc_fork` 的精确内核规则。若已有冲突的规则，按提示核对其所有者。
2. 由部署方检查 `edr-agent.service` 当前合并配置中该变量的赋值，以及专用文件 `/etc/systemd/system/edr-agent.service.d/51-edr-process-fork.conf` 的归属。已有由管理员配置的相同赋值可沿用，冲突的配置应交给所有者处理。如需创建，使用 root 所有、不可由普通用户写入的专用文件，写入以下两行，并记录创建前状态。该文件独立于审计入口。

   ```ini
   [Service]
   Environment=EDR_LINUX_AUDIT_FORK_IDENTITY=1
   ```

3. 仅在变更 Agent 服务配置时执行 `systemctl daemon-reload` 并重启 `edr-agent.service`。核对新进程该变量、近期服务日志及终端心跳，并以受控父子进程核对告警证据。审计 `status` 只描述规则的装载状态。进程连接器确认、时钟和内核生命周期证据齐备后，Agent 才可给符合规则的执行事件补充创建者。
4. 如需恢复，仅移除本次新建且内容一致的 Agent 专用文件，保留原有赋值和其他单元配置。若发生了变更，重新加载 systemd 并重启 Agent。仅在本次新启用了审计源时执行 `sudo bash install.sh --process-birth-audit disable`，再用 `status` 核对恢复到原先记录的状态。两个审计入口均不重启 auditd，网络采集可独立启停。

同时启用 `EDR_LINUX_AUDIT_PROCFS_IDENTITY=1` 时，Agent 可为立即执行或快速退出的进程补充启动代际。收到创建通知时读取内核 `/proc/<pid>/stat`。只有同一 PID 的执行通知唯一、启动刻度读取可验证、内核生命周期序列连续时，才会把刻度归到相应审计事件。仅在快照还核实了映像和父进程时，才填入相应的映像来源和父进程代际。Web 告警沿用已有的父子关联和创建者证据。启动刻度无法验证或超出等待容量时，执行记录按原样提交。待验队列有 64 个位置，最长等待 1.25 秒。

### Linux 勒索诱饵的路径绑定

在已启用本机 auditd 采集、已部署支持精确诱饵路径的 Agent（已验证基线 3.2.649）上，管理员可从对应版本运维源码的 `install/linux/` 目录取得 `manage_ransomware_canary.py`，用 Python 3.6 或以上版本运行。选择已由 auditd 配置了精确目录写入监视的获准目录。可在该目录下创建文件的账号可参与验收。目录所有者将获得新诱饵的读写权限。审计监视的跨重启维护由原审计配置负责。

```sh
sudo python3 -I manage_ransomware_canary.py bind /var/tmp/edr-linux-exercise
sudo python3 -I manage_ransomware_canary.py status
sudo python3 -I manage_ransomware_canary.py unbind
```

绑定与解绑各重启一次 `edr-agent.service`。首次绑定会独占创建一个随机命名的普通文件，通过专用 systemd 配置传入精确路径，并检查新 Agent 进程的绑定和审计日志。工具会在 tmpfiles 中仅豁免此文件的定期清理，解绑时同时移除豁免。已有其他诱饵绑定时操作停止。再次绑定相同目录可核对现状。签名策略中的 `ransomware_honey` 和规则包继续决定是否告警。

验收时以普通目录所有者身份，对返回的诱饵和同目录新建的普通对照文件分别做一次相同写入。应确认两个审计事件均存在，只有诱饵写入命中诱饵规则，平台记录对应终端、文件及写者。解绑后重新以相同方式核对。解绑仅移除受管配置，保留目录中的文件供调查，输出的 `retained_path` 可用于复核。不自动删除或覆盖已经修改的诱饵。进程切换失败时工具尝试恢复原绑定并报告原始错误；若解绑中断，重新执行 `unbind` 继续。已存在的人工绑定和租户配置独立保留。
