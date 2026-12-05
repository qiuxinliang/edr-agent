# Linux 安装包运行条件

默认构建镜像使用 Ubuntu 22.04 的系统库。安装器从平台取得本租户的配置，Agent 在线后接收该终端的 Linux 规则包。

在 Ubuntu 22.04 上，Agent 使用 `libc6`、`libssl3`、`libcurl4`、`libzstd1`、`libsqlite3-0` 和 `libyara8`。写者辅助程序使用 `libc6`、`libelf1` 和 `zlib1g`。如果精简系统尚未提供这些运行库，可通过其 Ubuntu 软件源安装。更换构建镜像时，应按实际产物的动态库依赖核对目标系统。

```sh
apt-get install libc6 libssl3 libcurl4 libzstd1 libsqlite3-0 libyara8 libelf1 zlib1g unzip
```

强采集沿用已安装 Agent 的策略。启用 auditd 的终端需要发行版的 auditd 服务。启用 eBPF 的终端需要 systemd、与内核 BTF 兼容且支持 `%rh` 的 bpftrace，以及内核允许的探针权限。端侧已随包携带编译完成的写者程序和内核对象。可从 Agent 的 `sensor_health.linux_file_writer` 查看就绪状态、原因和已启用的目录数。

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
