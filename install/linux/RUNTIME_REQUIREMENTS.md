# Linux 安装包运行条件

默认构建镜像使用 Ubuntu 22.04 的系统库。安装器从平台取得本租户的配置，Agent 在线后接收该终端的 Linux 规则包。

在 Ubuntu 22.04 上，Agent 使用 `libc6`、`libssl3`、`libcurl4`、`libzstd1`、`libsqlite3-0` 和 `libyara8`。写者辅助程序使用 `libc6`、`libelf1` 和 `zlib1g`。如果精简系统尚未提供这些运行库，可通过其 Ubuntu 软件源安装。更换构建镜像时，应按实际产物的动态库依赖核对目标系统。

```sh
apt-get install libc6 libssl3 libcurl4 libzstd1 libsqlite3-0 libyara8 libelf1 zlib1g unzip
```

强采集沿用已安装 Agent 的策略。启用 auditd 的终端需要发行版的 auditd 服务。启用 eBPF 的终端需要 systemd、与内核 BTF 兼容且支持 `%rh` 的 bpftrace，以及内核允许的探针权限。端侧已随包携带编译完成的写者程序和内核对象。可从 Agent 的 `sensor_health.linux_file_writer` 查看就绪状态、原因和已启用的目录数。

离线系统需预先提供这些发行版运行库及 `unzip`（安装包解压），不能依赖安装时联网补齐。强采集安装预检还使用 coreutils 的 `timeout`。

`edr-ebpf-trace.sh --check` 会有界编译本机实际内核的完整 `edr-linux.bt`，不加载或附着探针，不停止已有服务。预检使用工具的 `--emit-elf` 导出编译并检查实际 ELF 产物，不单凭版本号判断兼容；编译失败或超时会明确拒绝强采集安装。仅 `%rh` 检查通过不代表工具能解析该内核的 BTF。预检通过也不替代运行时权限、附着及实际消费事件的健康检查。

### auditd 的本机进程身份

仅在 Agent 直接读取本机 auditd 日志、并与该日志使用同一宿主机 PID 命名空间时，可在 Agent 的服务环境设置 `EDR_LINUX_AUDIT_PROCFS_IDENTITY=1`。默认关闭。此项补充已经启用的 auditd 采集，Linux 内核与 auditd 守护进程仍需加载进程执行审计规则。不要将此项用于接收转发日志的采集器。

Agent 仅关联仍可通过 `/proc` 读取、启动时间早于审计事件且可执行文件与该事件一致的进程。父信息还要求 PPID 前后一致、父进程启动时间早于子进程。采集后的镜像路径表示同一进程在采样时的视图。短命进程已退出、时钟跳变、启动时间精度不足或身份冲突时，保留原审计事件而省略无法证明的关系。已有 eBPF 路径及签名规则的字段上报范围不受此项影响。
