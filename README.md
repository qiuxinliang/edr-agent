# EDR Agent（端点）

本目录按 [Cauld Design/EDR_端点详细设计_v1.0.md](../Cauld%20Design/EDR_端点详细设计_v1.0.md) 拆分模块，用于从设计落地到实现的起点。

**改进任务单（按 AGT-xxx 编号，可拆 issue）**：[docs/CLIENT_IMPROVEMENT_TASKS.md](docs/CLIENT_IMPROVEMENT_TASKS.md)。

## 正式发布边界

本独立仓库的 [`.github/workflows/edr-agent-client-release.yml`](.github/workflows/edr-agent-client-release.yml) 是 Windows Agent 唯一正式构建与 Release 入口。`win_<SemVer>` 必须由该工作流产出同一源码提交的 AMD64/ARM64 Runtime、Setup、Setup UI 和 Artifact Manifest，并通过两个原生 Windows 架构的安装、升级、回滚、卸载门禁后才能发布。主仓库只固定本仓库的 gitlink，不得重新编译或用当前 HEAD 覆盖已发布版本资产。

### Windows 与 Linux 的版本管理

Windows 与 Linux 共用 `main` 集成源码，各自决定何时发布和使用哪个版本号。平台专属修改可用短期开发分支；共享代码合入前应验证两个平台受影响的行为。按源码提交记录合并，按制品记录发布。

| 平台 | 版本来源 | 如何确认可部署版本 |
| --- | --- | --- |
| Windows | 正式工作流读取 `win_<SemVer>` 标签或手动指定的版本号，在构建工作区写入该版本。 | 区分验证草稿、已签名候选和正式发布。核对目标架构的清单、制品摘要及安装升级验收结果。 |
| Linux | [托管包脚本](scripts/prepare_linux_managed_release.py)读取所选源码提交中 `CMakeLists.txt` 的 `project(edr_agent VERSION …)`。 | 在目标环境按 `linux` 和 `amd64` 或 `arm64` 分别查询已启用、验证通过且可部署的制品及配套包。两个架构可处于不同版本。 |

追溯某次发布时，记录平台、架构、版本号、渠道、源码提交和制品 SHA-256。确认某台终端可升级时，还需核对其已安装版本到目标版本的升级与回滚记录。

**线程模型（M2）**：[docs/AGENT_THREAD_MODEL.md](docs/AGENT_THREAD_MODEL.md)（**AGT-003**）。**取证 UploadFile 联调**：[docs/AGT009_FORENSIC_UPLOAD_E2E.md](docs/AGT009_FORENSIC_UPLOAD_E2E.md)。**Linux P7 eBPF 路线图**：[docs/AGT012_LINUX_EBPF_P7.md](docs/AGT012_LINUX_EBPF_P7.md)。

### 工程文档与 Windows / Linux 能力对齐（AGT-011）

- **可交付行为变更须随文档**：仓库级约定见根目录 [docs/ENGINEERING_PRINCIPLES.md](../docs/ENGINEERING_PRINCIPLES.md)。
- **能力矩阵（避免「设计有、本分支无」的静默误预期）**：

| 能力 | Windows | Linux（默认 `EDR_WITH_LINUX_COLLECTOR=ON`） | 其它 POSIX |
|------|---------|-----------------------------------------------|------------|
| 采集主路径 | ETW（内核三通道 + TDH + 扩展 Provider，见下文「ETW 增强」） | inotify 文件变化，可选 auditd 系统调用审计及 eBPF 进程、连接探针 | `collector_stub` |
| 预处理 / 批次 / HTTP ingest / control 指令 | 是 | 是 | 是 |
| §19 攻击面 HTTP `POST` | 是（监听/出站路径最完整） | 是（监听/出站依赖 `ss`，上传复用系统组选定的内置 ingest HTTP 通信路线，见 §19 长段） | 同 Linux |
| §17 WinDivert Shellcode | AMD64 可选；正式 ARM64 包不含 WinDivert | 否 | 否 |
| §1.2 API / IAT 用户态 Hook | **本期不做**（**`docs/AGT004_API_MONITOR_DESCope.md`**，AGT-004 descope） | — | — |

**AVE 规则、IOC、证书信任与行为启发式**：行为链、ingest 与告警语义见 **[docs/WP9_BEHAVIOR_AVE.md](docs/WP9_BEHAVIOR_AVE.md)**。端点不再包含 ONNX Runtime、端侧模型或联邦训练链；与平台 + 前端的租户约定仍见 **edr-backend/docs/LOCAL_STACK_INTEGRATION.md**。**管控指令与控制台展示边界**见 **[docs/AVE_PLATFORM_FRONTEND.md](docs/AVE_PLATFORM_FRONTEND.md)**（与 **`docs/SOAR_CONTRACT.md`** 配套）。

#### 检测能力与验收口径

上表描述代码路径，不表示所有发布包或默认策略均开启。以终端上报的
`edr.agent.capabilities.v1` 为事实源，分别核对 `code_supported`、
`build_supported`、`policy_enabled`、`runtime_status` 和规则版本/来源；心跳在线不能证明传感器、告警及证据上传均正常。

- 当前配置默认 `shellcode_mode/webshell_mode/pmfe_mode = 0`；`auto_profile = true` 不覆盖显式关闭。启用增强策略需要单独评估误报、资源和取证预算，不能为能力演示一次性全开。
- Linux 默认使用 inotify 监视配置目录（默认 `/tmp`）。auditd 和 eBPF 分别启用。随包的 systemd 服务加载 eBPF 探针，Agent 收到有效事件后才报告已加载。安装要求见 [Linux 安装说明](docs/AGENT_INSTALLER.md)。
- 静态 AVE 的 `CLEAN / rules_only_no_match` 表示当前规则链未命中，不是未知文件安全证明，也不等同所有文件实时杀毒；YARA、按需扫描和专项检测须按各自路径验收。
- 命令行出现注入 API 名称属于工具/命令迹象，不是观察到了实际内存注入。合成事件测试和 MITRE 标签不能代替真机传感覆盖证明。

采用 [真机行为 E2E 验收](docs/REAL_DEVICE_BEHAVIOR_E2E.md) 的逐段证据标准；可移植 CTest、发布包原生生命周期门禁、受控真机检测实验分别报告，不据单测数量推算实战检出率。

**平台 ingest → `alerts` 先验（WP-1，不依赖本机先跑 Agent）**：**[edr-backend/docs/WP1_ALERT_INGEST_E2E.md](../edr-backend/docs/WP1_ALERT_INGEST_E2E.md)**；脚本 **`edr-backend/scripts/verify_ingest_alert_e2e.sh`** / **`verify_ingest_alert_e2e.ps1`**。真机 P0/告警直出仍见 **`docs/EDR_P0_DIRECT_EMIT_E2E.md`**。

**总线/预处理可运营（WP-2）**：**[docs/WP2_EVENT_BUS_PREPROCESS.md](docs/WP2_EVENT_BUS_PREPROCESS.md)**；环境档示例 **`config/profiles/wp2_lab_e2e.env.example`**、**`config/profiles/wp2_prod_default.env.example`**（见同目录 `README.md`）。

**配置语义与启动 WARN（WP-3）**：**[docs/WP3_CONFIG_VALIDATION.md](docs/WP3_CONFIG_VALIDATION.md)**（`EDR_PLATFORM_REST_BASE` / `[platform].rest_base_url`、**`endpoint_id` / `tenant_id` 在启用平台 REST 时** 的误配提示）。

**HTTP ingest 与耐久交接**：[Agent 流程 P1/P2 修复说明](docs/AGENT_PIPELINE_P1_P2_REPAIR_2026-09-14.md)（单一 SQLite 所有者、失败退避和关停契约）。

**规则工程化：母版 → 预处理 TOML + P0 IR + 版本对账（WP-5）**：**[docs/WP5_RULES_ENGINEERING.md](docs/WP5_RULES_ENGINEERING.md)**；预处理 **`[[preprocessing.rules]]`** 见 **`[docs/PREPROCESS_RULES.md](docs/PREPROCESS_RULES.md)`**（与 P0 包**并列**）。

**批处理与上送**：配置使用 `[upload]`；实际耐久积压查看 `offline_queue_pending`，交接失败查看 `batch_admission_failed`。内存发送队列已移除。

**SQLite 队列与重试/退避**：见下文「SQLite 离线队列」。所有批次先耐久入队，再由传输线程发送，不再提供“只在失败后落盘”的分支。

**ETW/采集 profile 与 P0 合规底线（WP-8）**：**[docs/WP8_ETW_COLLECTION_PROFILE.md](docs/WP8_ETW_COLLECTION_PROFILE.md)**；合规基线环境示例 **`config/profiles/wp8_compliance_baseline.env.example`**（与 `Cauld Design/EDR_P0_Field_Matrix_Signoff.md` 对表）。

**行为回调、AVE 行为管线与 ingest 编码（WP-9）**：**[docs/WP9_BEHAVIOR_AVE.md](docs/WP9_BEHAVIOR_AVE.md)**；stderr 在初始化成功后会有一行 **`[ave] on_behavior_alert=…`** 与 TOML 对表；**管道/本机构建目录** 与 **启动行** 可观测性见该文档 **§2.1**，环境档示例 **`config/profiles/wp9_behavior_ave.env.example`**（与 **WP-5/6/8** 分工不混谈）。

## 目录与 DDD 章节对应

| 代码路径 | 设计文档章节 |
|---------|-------------|
| `include/edr/types.h`, `event_bus.h` | §1.2、§2.3、附录 16 |
| `src/collector/` | §3 ETW / eBPF / 轮询 |
| `src/preprocess/` | §4 本地预处理引擎（ETW1→`EdrBehaviorRecord`、MITRE 初标） |
| `src/serialize/behavior_wire.c` | §6 紧凑线格式 v1（BER1，默认批次帧） |
| `proto/edr/v1/event.proto`、`src/proto/edr/v1/event.pb.*` | §6.1 `BehaviorEvent` — **nanopb** 生成 + `behavior_proto.c` 编码 |
| `src/serialize/behavior_proto_c.c` | 同 wire 的 `edr_behavior_record_encode_protobuf_c`；可选 **protobuf-c** `event.pb-c.*`（见 `third_party/protobuf-c/`） |
| `src/transport/event_batch.c` | §6.2 批次：`BAT1` 头 + 多帧 `u32le` 长度前缀 + wire 体；字节/条数上限见 §11 `upload` |
| `src/ave/`、`include/edr/ave_sdk.h` | §5 AV Engine：`edr_ave_*` 与 09 文档对齐的 **`AVE_*` SDK**；`AVE_ScanFile` 含 **L1** 证书 Stage0、**L2/L3** 哈希白名单与 IOC（见 `docs/AVE_ENGINE_IMPLEMENTATION_PLAN.md`） |
| `src/serialize/` | §6 事件序列化 |
| `proto/edr/v1/ingest.proto` | §7 ingest 消息结构；运行链路已统一为 HTTP ingest / HTTPS control |
| `src/transport/` | §6.2 批次、`transport_stub` 统计与 HTTP ingest 发送 |
| `src/command/` | §8 响应指令执行器 |
| `src/attack_surface/` | §19 `GET_ATTACK_SURFACE`：采集监听并 `POST` 平台 REST |
| `src/self_protect/` | §9 自保护 |
| `src/storage/queue_sqlite.c` | §10 SQLite `event_queue`（可选 `EDR_HAVE_SQLITE`） |
| `src/config/` | §11 配置管理 |
| `tools/edr_monitor.c`（`edr_monitor`） | §1.2 / §14 终端联调：读 `agent.toml`，对平台 REST `healthz`、`[ave]` 模型目录、`[offline]` 队列与 **edr_agent** 进程做黑盒探针（非进程内观测） |
| `src/resource/` | §12 资源限制 |
| `src/shellcode_detector/` | §17 协议层 Shellcode 检测（Windows：WinDivert + 可选 libyara；协议解析含 SMB/RDP/明文 HTTP） |
| `src/webshell_detector/` | §18 Webshell 检测引擎（站点目录监控、专项规则匹配、告警入总线） |

## 构建

```bash
cd edr-agent
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
./build/edr_agent --help
./build/edr_agent --config agent.toml.example
./build/edr_monitor --config agent.toml.example
./build/edr_monitor --config agent.toml.example --json
```

### 加速编译（Windows / Linux）

- **对最终功能的影响**：在**相同 CMake 选项、相同 triplet/依赖**下，下述只缩短编链与 IO；**不**为「加速」单独关功能开关或改源码。杀软排除、盘符、vcpkg 二进制缓存、sccache 均为**环境/缓存层**。详见 Windows 专篇 **[docs/WINDOWS_BUILD_SPEED.md](docs/WINDOWS_BUILD_SPEED.md)**。
- **CMake Presets**（`CMakePresets.json`）：在仓库内 `edr-agent` 目录执行 `cmake --list-presets`；典型用法  
  - 本机已装 vcpkg：在 `edr-agent` 下 **`vcpkg install`** 默认安装产品主线依赖（HTTPS REST/SQLite 等）。`cmake --preset w-vcpkg-ninja-dev` 用于日常快编；`w-vcpkg-ninja-ort-yara` 与 `w-vcpkg-ninja-grpc-ort` 是历史兼容别名，实际均为不含 ONNX Runtime、无 gRPC 的产品构建。
  - **Linux 快编**：`cmake --preset l-ninja-dev`（依赖最少）；可用 `CC="ccache gcc" CXX="ccache g++"` 配合 ccache。
  - **跨平台 Ninja 预设**：`any-ninja-fast-dev` 与 `any-ninja-fast-release-lto`；`EDR_ENABLE_COMPILER_CACHE=ON` 现已由 CMake 消费并自动探测 `sccache`/`ccache`（MSVC 同步启用 `/Z7` 以避免 `C1041`），而遗留的 `EDR_ENABLE_IPO`、`EDR_ENABLE_UNITY_BUILD` 未实现并已从预设与工作流中移除（`any-ninja-fast-release-lto` 保留预设名作兼容，不包含 LTO）。
- **vcpkg 二进制缓存**（本机/团队）：例如 PowerShell 中  
  `$env:VCPKG_BINARY_SOURCES="clear;files,$HOME\.vcpkg-bincache,readwrite"` 后再 `vcpkg install`，curl/OpenSSL/SQLite 等命中缓存时冷启动明显变短；或参考 **`scripts/vcpkg_binary_cache_env.example.ps1`**。CI 中已用 `VCPKG_BINARY_SOURCES` + 缓存目录，与本地思路一致。
- **Ninja / 并行 / sccache（Windows 本机）**：与 Preset 或 `cmake -G Ninja` 一致；可安装 [sccache](https://github.com/mozilla/sccache) 后运行 **`scripts/sccache_env_windows.ps1`** 设 `SCCACHE_DIR`（默认 `%LOCALAPPDATA%\sccache-edr-agent`），再在 CMake 中启用 **`-DEDR_ENABLE_COMPILER_CACHE=ON`**（CMake 已实现该开关，自动绑定 `sccache`/`ccache` 并在 MSVC 下启用 `CMP0141` Embedded `/Z7`；也可直接传 `-DCMAKE_C_COMPILER_LAUNCHER=sccache -DCMAKE_CXX_COMPILER_LAUNCHER=sccache`，须先初始化目标架构的 Visual Studio 环境）。当前托管 Windows release 工作流使用 Ninja 并行编译与 vcpkg 依赖缓存；CMake 没有实现 `EDR_ENABLE_UNITY_BUILD`、`EDR_ENABLE_IPO` 这两个开关。
- **ARM64 发布缓存**：共享依赖 Release 只创建、不覆盖；缓存身份包含架构、锁文件、编译工具、PowerShell 与 runner 镜像版本。镜像升级后创建新缓存，避免旧缓存反复导致 OpenSSL 等依赖重编；相同镜像下不同产品 tag 仍可复用。缓存仅传输 ABI 二进制包与原始下载，始终运行 `vcpkg install` 校验 ABI，不恢复 `vcpkg_installed`。
- **预热与验收**：发布前可对同一代码 ref 运行 `Build Pre-built vcpkg Packages`。首次换键需要预热或源码构建一次；后续查看 job summary 的 `Binary packages restored`、`Source builds started` 和分包耗时。下载到共享缓存不代表 ABI 命中。ARM64 保留原生编译、原生测试和安装生命周期门禁，静态 PCRE2 来源验证也保持独立构建。

**终端监测小工具 `edr_monitor`**：与主程序独立，用于联调阶段快速核对「管控地址是否可达、REST 根是否健康、离线库文件是否存在、本机是否已有 Agent 进程」。详见源码头注释；Windows 安装包/zip 在构建出 `edr_monitor.exe` 时会一并带上（可选）。

**首次部署 / 租户注册**：使用独立安装器调用 **`POST /api/v1/enroll`** 并生成 **`agent.toml`**（`[server].address`、`endpoint_id`、`tenant_id`、`[platform].rest_base_url`）。脚本见 **`scripts/edr_agent_install.py`**（跨平台，标准库）、**`scripts/edr_agent_install.ps1`**（Windows 无 Python）、**`scripts/edr_agent_install.sh`**（调用前者）；说明见 **`docs/AGENT_INSTALLER.md`**。从 **GitHub Release** 下载安装时，优先用 **`EDRAgentSetup-*.exe`（Windows）** 或 zip 内 **`install.sh`（Linux）**，见 **`docs/AGENT_INSTALLER.md`** 中「Release 一键安装」。

**Windows 生产部署（服务账户、ETW/WinDivert 预检、`sc` 示例草案）**：见 **`docs/WINDOWS_DEPLOY.md`**（**AGT-006 已关闭**）；索引见 **`deploy/README.md`**。管理端 zip / MSI 流水线以 **edr-backend** 文档为准。

**无 MSVC、仅验证 Windows 目标能否编过**：在仓库内执行 **`./scripts/build_windows_mingw.sh`**（需 `x86_64-w64-mingw32-gcc` 在 `PATH` 中，或设置 **`MINGW_PREFIX`** 指向工具链根目录；来源可为 **MacPorts / 任意解压的 MinGW**，或 **docker / podman** 可用时自动执行 **`./scripts/build_windows_mingw_docker.sh`**（Ubuntu `apt` 安装 MinGW，**不经 Homebrew ghcr**；**Docker Desktop 异常**时可用 **Colima / Podman Machine** 等，见文档）。**Homebrew ghcr 超时或容器不可用**，见 **`docs/WINDOWS_CROSS_COMPILE.md`**（含 **终端编译注意要点**：保留 **`build-mingw/`** 等中间文件便于后查、MinGW 依赖与 vcpkg 维护）。产物在 **`build-mingw/`**，与 MSVC 二进制 ABI 不同，仅作编译期检查）。

**本机无 CMake / 沙箱或 CI 中编 Linux 版**：在 **`docker`/`podman` 可用**时执行 **`./scripts/build_linux_native_docker.sh`**，在 Ubuntu 容器内 **`apt` 安装 CMake + Ninja + 依赖** 并生成 **`build-linux/edr_agent`**（与 Trae 等沙箱内「干净环境装依赖再编译」同思路）。说明见 **`docs/SANDBOX_LINUX_BUILD.md`**；产品主线不再编译端侧 gRPC 客户端，事件与控制面走 HTTPS REST/HTTP 长轮询。

### CMake 与传输依赖

| 选项 | 含义 |
|------|------|
| `EDR_WITH_INGEST_HTTPS_OPENSSL` | 启用 native HTTPS REST 上报路径；Windows 产品构建默认要求可用。 |
| `EDR_WITH_HTTP2_CURL` / `EDR_REQUIRE_CURL_HTTP2` | 启用 libcurl HTTP/2 控制/上报能力；需要 curl headers 暴露 `CURL_VERSION_HTTP2`。 |
| `EDR_WITH_LINUX_COLLECTOR`（默认 `ON`，**仅 Linux**） | 为 `ON` 时编入 `src/collector/collector_linux.c`；为 `OFF` 时在 Linux 上退回 `collector_stub.c`（与其它 POSIX 一致）。**Windows 不受影响**（始终使用 `collector_win.c`）。 |

#### Linux：inotify（M1）

在 **Linux** 且 `collector_linux.c` 启用时，`[collection] etw_enabled = true`（默认）会启动 **inotify** 后台线程，将目录下文件事件以 **`ETW1`** 文本格式写入事件总线，供预处理与 Windows ETW 路径一致。

| 环境变量 | 说明 |
|---------|------|
| `EDR_INOTIFY_PATHS` | 可选。逗号分隔的**已存在目录**列表（首尾空格会被修剪）；未设置时默认只监视 **`/tmp`**。 |

若 `etw_enabled = false`，不创建 inotify 线程（与 Windows 下不启 ETW 会话一致）。监视目录不存在或不可读时，启动会失败并打印 `[collector_linux]` 提示。

**Windows 清单模式（`vcpkg.json`）**：仓库内声明产品主线依赖（curl/OpenSSL/SQLite/PCRE2 等），不再包含 `grpc-client` feature。CI 对 vcpkg 作浅克隆，**不**在清单里写过旧的 `builtin-baseline`（老 commit 可能缺 `versions/baseline.json` 与浅克隆不兼容）。若需钉死 port 版本，在**全量** vcpkg 克隆上执行 `vcpkg x-update-baseline` 后提交，并在 CI 中改为**非** `--depth 1` 的 vcpkg 克隆，或 `git fetch` 到该基线。

### §17 Shellcode 检测引擎（Windows）

- 配置节 **`[shellcode_detector]`**（见 `agent.toml.example`），默认 **`enabled = false`**，不改变既有部署行为。
- 已编译：**熵 / 启发式 / SMB2·SMB1·RDP·明文 HTTP 载荷区定位**（`proto_parse.c`；HTTPS/TLS 仍按原始字节启发式），单测 `test_shellcode`。
- **WinDivert 闭环（x64）**：安装包随 **`FDSensor.exe`** 放置官方签名的 `WinDivert.dll` 与 `WinDivert64.sys`，`windivert_capture.c` 优先从该目录动态加载（兼容回退 `%SystemRoot%\System32`，无需链接 `WinDivert.lib`）。首次提升权限调用 `WinDivertOpen()` 时驱动按需安装。模块以 `SNIFF | RECV_ONLY` 捕获 TCP 端口集合；**`windivert_tcp_ports`** 为空时使用内置端口（SMB/RDP/WinRM/MSRPC/LDAP 等）；**非空**时为逗号分隔列表（如 `80,443,8443`），据此生成过滤器，且 **`monitor_smb` 等按类开关不再生效**（仅按列表匹配）。TCP 载荷经协议区段提取与启发式打分，**≥ `alert_threshold`** 时投递 **`EDR_EVENT_PROTOCOL_SHELLCODE`**（ETW1，`prov=windivert`），预处理映射 **T1210**。
- **已实现（Phase 2）**：优先使用 **libyara** 扫描已知漏洞规则（`yara_rules_dir` 指向规则目录，加载 `.yar/.yara`）；命中时以 `detector=yara` 和 `rule=<规则名>` 上报。若未安装 libyara 或目录未加载到规则，自动降级为内置匹配器（规则名保持一致：`EternalBlue_MS17_010` / `BlueKeep_CVE_2019_0708` / `PrintNightmare_CVE_2021_34527`）。默认规则文件见 `src/shellcode_detector/rules/known_exploits.yar`。
- **P0（持续迭代）**：IPv6 五元组；**`windivert_tcp_ports`**；**单包或环形 PCAP**（`shellcode_ring_*.pcap`，EN10MB）；**SHA256 + 可选 preview_hex**；环形告警附 **`ring_*_ns` / `ring_trigger_slot`** 与 **`shellcode_json`** 行；**`heuristic_score_scale`** 调启发式灵敏度；**`yara_rules_reload_interval_s`** 热重载规则（libyara）；**`auto_isolate_threshold`** 仍为高优先级标记；**可选端上隔离**：`EDR_SHELLCODE_AUTO_ISOLATE=1` 或 **`auto_isolate_execute`** + 高危策略，与 **`isolate`** 同路径（每进程最多一次）。WinDivert 过滤器在**启动时**固定。**pcapng / 纯服务端编排隔离**等见 **`docs/WINDOWS_SHELLCODE_FORENSIC_TODO.md`**。

### §18 Webshell 检测引擎（Web 服务目录监控）

- 入口：`edr_webshell_detector_init()` / `edr_webshell_detector_shutdown()`（`src/main.c` 已接入）。
- Linux 当前实现：`inotify` 递归监控站点目录的新增/写入完成/移入事件，预过滤后执行 Webshell 专项规则扫描。
- 规则目录：`src/webshell_detector/rules/`（`php_webshell.yar`、`jsp_aspx_webshell.yar`），可通过 `[webshell_detector].webshell_rules_dir` 覆盖。
- 若编译时找到 `libyara` 则优先用 YARA 引擎扫描；否则自动回退到内置关键模式匹配（保证功能可用）。
- 命中后写入事件总线事件类型 `EDR_EVENT_WEBSHELL_DETECTED`，预处理映射 MITRE `T1505.003`。
- 取证上传：agent 命中后走 HTTP upload-file / artifact manifest；失败时自动回退到本地分层落盘（`webshell/{tenant}/{date}/{alert_id}/{filename}`）。

**WinDivert 路径约定（本环境）**

| 用途 | 路径 |
|------|------|
| 用户态 DLL（部署） | **`<Agent 安装目录>\WinDivert.dll`**；仅兼容旧终端时回退 `%SystemRoot%\System32\WinDivert.dll` |
| 内核驱动（安装包） | **`<Agent 安装目录>\WinDivert64.sys`**；官方 DLL 首次 `WinDivertOpen()` 时按需安装 |
| 开发编译 | **`windivert.h` / `WinDivert.lib`** 仍来自官方 SDK 解压目录；CMake 可用 **`WINDIVERT_ROOT`** 指向该目录；**不要**指望 System32 里带有头文件与导入库 |

标准 x64 安装包已携带官方签名运行时与 LGPL/GPL 许可证；首次启用 Shellcode 检测的 Agent 必须具有管理员权限。ARM64 暂不提供该能力，因为官方 WinDivert 2.2.2 发布包没有 ARM64 驱动。

---

## 配置说明（§11 TOML + 环境变量）

### 命令行

| 参数 | 说明 |
|------|------|
| （无参数） | 打印用法说明后退出。 |
| `--config <path>` | 加载 TOML 配置文件；启动 Agent 时须指定（或依赖安装包/计划任务已写入的带 `--config` 的启动方式）。 |
| `--help` / `-h` / `-help` / `/?` | 打印用法说明后退出。 |

`edr_agent` 在 Windows 上执行 **`--help`** 或**无参数**时，帮助文本中会顺带说明 **Inno 安装包 `EDRAgentSetup.exe` 静默安装**时如何通过 **`/EDR_API_BASE=`**、**`/EDR_ENROLL_TOKEN=`**（或 **`/API=`**、**`/TOK=`**）传入平台与注册信息；细则见 **`docs/AGENT_INSTALLER.md`**（Release 一键安装 · Windows）。

解析器为 **tomlc99**（`third_party/tomlc99`）。参考模板：**`agent.toml.example`**，可复制为 `agent.toml` 后修改。与 **platform + 前端 + 种子库** 对齐的联调示例见 **`agent.integration.toml`** 与仓库 **`edr-backend/docs/LOCAL_STACK_INTEGRATION.md`**。**Windows 真机行为检测端到端验收**见 **`docs/REAL_DEVICE_BEHAVIOR_E2E.md`**。

### `[platform]` / `[server]` — 平台接入与历史兼容

| 字段 | 说明 |
|------|------|
| `[platform].rest_base_url` | 平台 HTTP/HTTPS 基址；事件、控制、命令结果与取证产物都从这里派生。 |
| `[server].address` | 历史 `server_addr` 兼容字段；新配置不应依赖它建立 EventIngest gRPC。 |
| `[server].ca_cert` | PEM 路径：HTTPS 服务端/链校验用根或中间 CA。 |
| `[server].client_cert` / `[server].client_key` | 客户端证书与私钥 PEM 路径；与 `ca_cert` 同时配置时走 HTTP ingest/control mTLS。 |
| `[server].connect_timeout_s` | HTTP 请求/控制面单次交互超时参考值，默认 10。 |
| `[server].keepalive_interval_s` | 历史兼容字段；当前在线语义以 HTTP heartbeat/control、`last_seen` 与平台 `T_offline` 为准。 |

仅配置 `ca_cert`、不配客户端证书时，为**单向 TLS**（校验服务端），与完整 mTLS 不同。

#### 本地用 **mkcert** 跑通 TLS / mTLS（本机/内网联调）

1. 安装并信任本机 **CA**（各环境一次）  
   - **macOS**：`brew install mkcert nss`（Firefox 用 nss），然后 `mkcert -install`  
   - **Windows**（或 PowerShell）：[mkcert 发布页](https://github.com/FiloSottile/mkcert/releases) 下可执行档；`choco install mkcert` 亦可。执行 `mkcert -install`，把**本地根 CA** 加进本机受信任区。

2. 为平台 HTTPS 监听地址**签发**证书（名字需与 `rest_base_url` 里的 **host** 能对应上；多个名字写在一行里）：  
   ```text
   mkcert localhost 127.0.0.1 192.168.1.35
   ```  
   会生成如 `localhost+2.pem` / `localhost+2-key.pem`（**服务端** 给平台进程挂 TLS 用）。

3. 若要做 **mTLS**（与 `client_cert` / `client_key` 对应），**再**签一套**客户端** 证书与私钥：  
   ```text
   mkcert -client edr-endpoint-1
   ```  
   会生成如 `edr-endpoint-1-client.pem` / `edr-endpoint-1-client-key.pem`（**Agent 侧**）。

4. **根 CA 路径** 给 TOML 的 `ca_cert`（所有 mkcert 证书都由它签发，校验链正确）：  
   - `mkcert -CAROOT` 会打印目录，其中 `rootCA.pem` 即常用填给 `ca_cert` 的 PEM。  
5. 在 `agent.toml` 中配：  
   - `ca_cert` = 上述 `rootCA.pem`  
   - `client_cert` / `client_key` = 第 3 步的客户端 PEM（**单向 TLS** 可只设 `ca_cert` + 服务端，不配客户端两项）。

平台侧 HTTPS 服务需加载第 2 步的**服务端**证书/私钥；**CN/SAN 与 Agent 所连的 host 一致**即可。若使用其它能导出 PEM 的工具，只要**根 CA、服务端、（可选）客户端**与上述 TOML 项对应即可。

`POST /api/v1/enroll` 返回的 `server_addr` 是历史兼容字段；当前接入主路径使用 `[platform].rest_base_url`。平台当前解析优先级为：

1. 租户 `features.agentServerAddress` / `serverAddress` / `publicApiBase` / `rest_base_url`
2. 租户历史字段 `features.grpcServerAddress`（只读兼容，不再由前端写入）
3. `ENROLL_PUBLIC_SERVER_ADDR`
4. `PUBLIC_API_BASE`（URL 会规范化为 `host[:port]`）
5. `127.0.0.1:8443`（兜底）

### `[agent]`

| 字段 | 说明 |
|------|------|
| `endpoint_id` | 上报、控制和结果回传使用的端点标识。 |
| `tenant_id` | 租户标识（预留，随配置传给后续逻辑）。 |

### `[ave]` — 规则、IOC、L1 证书与 L2/L3 哈希抑制

| 字段 | 说明 |
|------|------|
| `scan_threads` / `max_file_size_mb` / `sensitivity` | 扫描资源和规则敏感度；不再支持模型目录。 |
| `cert_whitelist_enabled` | **Windows** 默认 `true`：`AVE_ScanFile` 先走 **L1**（`WinVerifyTrust`、可选内置链/SQL 白名单/厂商路径）。非 Windows 忽略。 |
| `cert_whitelist_db_path` | 可选 SQLite；`sign_blacklist`、`sign_whitelist` / `sign_cache` 等表供 L1 证书信任与审计使用（需 **`EDR_HAVE_SQLITE`**）。 |
| `file_whitelist_db_path` | 可选 SQLite；表 **`file_hash_whitelist`**（`sha256` TEXT 64 位小写 hex，`is_active`）命中则 **`VERDICT_WHITELISTED`**，`verification_layer=L2`。 |
| `ioc_db_path` | 可选 SQLite；表 **`ioc_file_hash`**（同上 + 可选 `severity`）与 **`ave_db_meta`**（键 **`rules_version`** 等）。预检和后检均可命中，确保 IOC 不会因白名单或行为链被遗漏。 |
| `ioc_precheck_enabled` | 默认 `true`；为 `false` 时跳过预检，但仍执行后检。 |
| `behavior_policy_db_path` | 可选 SQLite；表 **`file_behavior_non_exempt`**（`escalate` 等）用于 **L4** 不可豁免策略。 |
| `behavior_monitor_enabled` | 默认 `true`：在已 **`AVE_RegisterCallbacks`**（含 `on_behavior_alert`）时，**`AVE_StartBehaviorMonitor`** 可拉起行为消费线程；为 `false` 时不拉起（事件仍可 **`AVE_FeedEvent`** 入队）。 |

完整扫描顺序、元数据表、P2 行为管线与单元测试说明见 **`docs/AVE_ENGINE_IMPLEMENTATION_PLAN.md`**。

### `[upload]` — 与 §6.2 批次相关

| 字段 | 说明 |
|------|------|
| `batch_max_events` | 单批最大事件条数（帧数），触顶则刷批。 |
| `batch_max_size_mb` | 单批缓冲区最大字节（内部换算为字节上限）。 |
| `batch_timeout_s` | 空闲超时刷批（秒）。 |

### `[offline]` — SQLite 队列库路径

| 字段 | 说明 |
|------|------|
| `queue_db_path` | 离线队列 SQLite 文件路径（见下文「SQLite 离线队列」）。 |

### 其它表（摘录）

- `collection.max_event_queue_size`：事件总线槽数。
- `preprocessing.*`：去重窗口、高频阈值、白名单采样等；**`[[preprocessing.rules]]`** 可配置路径/命令行等 **子串规则**（`drop` / `emit_always`），在 dedup 之前匹配，**条数无 64 条硬顶**（堆分配），详见 **`docs/PREPROCESS_RULES.md`**。
- `collection.etw_enabled`（仅 Windows）：是否启用 ETW 采集；`false` 可关闭 ETW。
- `collection.etw_*_provider`（仅 Windows，**A4.3**）：除 **Kernel-Process / Kernel-File / Kernel-Network / Kernel-Registry** 为 mandatory 外，**DNS-Client、PowerShell、Security-Auditing、WMI、TCPIP、WFAS** 各有独立布尔（`agent.toml.example`）；默认 **true**。**关**某 Provider 会缩内核/解析负载，**须与** `Cauld Design/EDR_P0_Field_Matrix_Signoff.md` **对表**，避免 P0 漏报。

### 环境变量索引（运行时）

| 变量 | 说明（详情见下文对应章节） |
|------|---------------------------|
| `EDR_QUEUE_PATH` | 覆盖 TOML 中的 `offline.queue_db_path`。 |
| `EDR_QUEUE_MAX_RETRIES` | 单条补传最大重试次数，默认 `100`；`0` 表示不限制。 |
| `EDR_QUEUE_MAX_DB_MB` | 队列库文件大小上限（MB，粗粒度 `stat`），超出则拒绝新入队；未设置则不限制。（当前非 Windows 生效） |
| `EDR_BEHAVIOR_ENCODING` | 见「Protobuf（nanopb）」：`protobuf` / `protobuf_c` / 默认 BER1。 |
| `EDR_P0_DIRECT_EMIT` | `=0` 时禁用 P0 直出；**默认启用**（未设置或设置为1），见 **`docs/EDR_P0_DIRECT_EMIT_E2E.md`**。 |
| `EDR_P0_DEDUP_SEC` | P0 直出对同一 `(rule_id,endpoint_id,pid)` 的**秒级去重**；默认 `2`；`0` 关。 |
| `EDR_P0_MAX_EMITS_PER_MIN` | P0 直出**全进程**滑动 60s 内条数上限；`0` 或未设=不限制。 |
| `EDR_P0_MAX_EMITS_PER_MIN_PER_TENANT` | 按 **tenant_id** 独立滑动 60s 内条数上限；**默认 60/分**；`0` 为关闭**每租户**限流（仍受上项全局限制，若有）。`tenant_id` 空串视为同桶。 |
| `EDR_P0_MAX_EMITS_PER_MIN_PER_ENDPOINT` | 按 **endpoint_id** 独立滑动 60s 内条数上限；**默认 0=关闭**；与上两项叠加。`endpoint_id` 空串同桶。 |
| P0 rule-bundle identity | 不使用环境变量或编译期常量。P0 直出在一次保留的、已验证 IR 快照中同时取得匹配规则、`rules_bundle_version`、SHA-256 与 epoch；同一帧链只使用该副本，避免规则重载时混用不同代际。 |
| （开发）P0 C 对拍 | 改 `p0_golden_vectors.json` 后 **`python3 edr-agent/scripts/gen_p0_golden_vectors_inc.py`**（**仅** `process_create` 写入 `p0_golden_vectors_data.inc`；其它 event 由 Go 金线 + **`edr_p0_ir_record_golden_test`** 覆盖，需 **PCRE2**）。`ctest -R edr_p0_` 或跑 `edr_p0_golden_test` / `edr_p0_ir_record_golden_test`。无 PCRE2 时 PC 行仍 **legacy** 与 Go 对拍。 |
| （开发）A4.1 总线 | **`ctest -R test_event_bus_mpmc_stress`** 或 **`bash scripts/run_event_bus_mpmc_stress.sh`**；长 soak 见 `docs/OPS_PROFILE_AND_RELEASE.md` 与测试源 `tests/test_event_bus_mpmc_stress.c`（`[ms] [producers] [cap]`）。 |
| （monorepo）合并前**推荐** | 仓库根 **`bash edr-backend/scripts/recommended_p0_pr_gates.sh`**：六段**机读**（version、金线、TDH try-order、ETW1 槽文本、**A2.3 P3 UserData 十六进制金体**、**Go P0 manifest**）。`edr-agent` **CI** Ubuntu **precheck** 与上式 **6/6** 一致（另含 preprocess gray-release 预检）。全量 B2.4 留档用 **`bash edr-backend/scripts/collect_p0_b24_evidence.sh`** 或一键 **`bash edr-backend/scripts/p0_pack_machine_gates.sh`**。 |
| `EDR_CMD_ENABLED` / `EDR_CMD_DANGEROUS` | 任一为 `1` 时允许 **kill / isolate / restore_host / forensic / RTR 文件与 eventlog/registry / quarantine / rtr_shell**；亦可由 TOML **`[command] allow_dangerous = true`** 固定策略（环境变量优先于未设置项）。 |
| `EDR_CMD_KILL_ALLOWLIST` | 若设置（逗号分隔 PID 列表），**kill** 仅允许终止列表内进程（仍须先满足高危策略）；未设置则不限制 PID。 |
| `EDR_CMD_AUDIT_PATH` | 若设置，高危指令审计**追加**写入该文件（带时间戳）；stderr 仍会打印 `[command][audit]`。 |
| `EDR_COMMAND_SIGNING_PUBLIC_KEY_PATH` / `EDR_COMMAND_VERIFY_PUBLIC_KEY_PATH` | 生产命令验签公钥 PEM 路径；启用后高危外部命令优先要求 `idempotency_key=<idem>\|sigv2\|ed25519\|<key_id>\|<base64url_sig>`。也可用 TOML `[command] signing_public_key_path`。 |
| `EDR_COMMAND_SIGNING_PUBLIC_KEY` / `EDR_COMMAND_VERIFY_PUBLIC_KEY` | 生产命令验签公钥 PEM 文本；支持 `\n` 转义。优先级高于公钥路径。 |
| `EDR_COMMAND_ACCEPT_LEGACY_HMAC` | 配置公钥后是否临时接受旧 `sigv1` HMAC，`=1` 仅用于灰度迁移。 |
| `EDR_COMMAND_SIGNING_KEY` | 旧版 HMAC 签名密钥；未配置公钥时仍可兼容 `idempotency_key=<idem>\|sigv1\|<key_id>\|<hmac>`。 |
| `EDR_COMMAND_ALLOW_UNSIGNED_DANGEROUS` | `=1` 时允许多数高危命令无签名执行，仅用于本地调试；**不适用于 `rtr_shell`**。 |
| `EDR_COMMAND_STATE_DB` | 覆盖本地命令状态库 JSONL 路径，用于幂等、重启恢复与结果追踪。 |
| `EDR_RTR_SHELL_ALLOWLIST` | `rtr_shell` 必填白名单，逗号分隔首 token，如 `whoami,hostname,ipconfig,tasklist,netstat,dir`；该指令始终要求生产签名、`issued_at_unix_ms`、`deadline_ms` 与签名化 `idempotency_key`，不受 `EDR_COMMAND_ALLOW_UNSIGNED_DANGEROUS` 放行。 |
| `EDR_RTR_SHELL_MAX_TIMEOUT_SEC` | `rtr_shell` 本地最大执行秒数，默认 `60`，硬上限 `300`；payload 的 `timeout_sec` 会被钳制到该值和 SOAR deadline 剩余时间。 |
| `EDR_RTR_SHELL_BLOCKLIST` | `rtr_shell` 追加本地 blocklist 关键字；默认已拒绝破坏性命令、控制操作符、重定向、管道与常见 PowerShell 编码执行形态。 |
| `EDR_SOAR_REPORT_ALWAYS` | `=1` 时对**每条**指令尝试 HTTP **`ReportCommandResult`**（即使无 `soar_correlation_id`）；默认仅在下发含编排字段时上报。 |
| `EDR_ISOLATE_MODE` | 隔离执行模式。**默认 `enforce`**：真实施加 OS 网络隔离（无 `EDR_ISOLATE_HOOK` 时自动调用随包脚本 `windows_isolate_host.ps1` / `linux_isolate_host.sh`），enforcement 失败则**报失败并不留标记**（不再谎报）。`=stamp`：旧行为，仅写隔离标记（+可选 hook），供依赖外部驱动读取标记的部署。 |
| `EDR_ISOLATE_HOOK` | 若设置,`isolate` 用它作为**自定义 enforcement**(`system(hook)`,POSIX 下先 `setenv("EDR_CMD_ID", …)`);优先于随包脚本。返回非零=隔离失败。 |
| `EDR_RESTORE_HOOK` / `EDR_ISOLATE_RESTORE_HOOK` | 若设置，`restore_host` 用它撤销隔离；否则 enforce 模式下自动调用随包脚本的 `Remove`/`remove`。 |
| `EDR_ISOLATE_SCRIPT` | 覆盖随包隔离脚本路径;默认在 agent 可执行同目录或其 `scripts/` 下查找 `windows_isolate_host.ps1`（Win）/ `linux_isolate_host.sh`（Linux）。 |
| `EDR_ISOLATE_ALLOW_REMOTE_ADDRS` / `EDR_ISOLATE_ALLOW_REMOTE_PORTS` | 隔离时放行的管理服务器 IP/CIDR 与端口（默认端口 `443,50051`）。**未设置时 agent 自动用后端 rest_base 解析出的 IP 与端口填充**,确保隔离后 agent↔后端 管理通道仍可达（否则收不到 `restore_host`，主机将永久失联）。 |
| `EDR_RANSOM_CANARY_PATH` / `EDR_RANSOM_CANARY_PATH_FILE` | 勒索 Canary 的**每设备唯一完整路径**，或逐行列出路径的文件；未配置时不启用确定性 Canary，普通 `canary.docx` 等文件不会触发 P0。旧 `EDR_RANSOM_CANARY_TOKENS*` 也仅按完整路径精确匹配。 |
| `EDR_MANAGED_RANSOM_BAIT_PATH` | 在 Windows 或 Linux 的 Agent 服务中配置一个本机诱饵文件的绝对路径，父目录由管理员提前准备。策略中心开启「文件诱饵检测」和「托管诱饵」后，Agent 会在空闲文件名下创建无业务数据的测试文档。选择适合该资产组的目录和独立文件名，避免与已配置的传统 Canary 重合。 |
| `EDR_MANAGED_RANSOM_BAIT_LOCATIONS` | 由终端管理员在 Agent 服务环境配置位置映射，格式为 `标识=绝对文件路径;标识=绝对文件路径`。每条记录对应一个本机文件，最多登记 16 个位置。本机路径中避免分号。 |
| `EDR_RANSOM_AUTO_ISOLATE` | `=1` 或有效 impact=block 时，将隔离写入现有持久化命令队列；执行时仍检查高危策略。通过 `auto-ransom-*` 分别回传终止/隔离结果，同一进程代际重复确认不重复执行。删除旧的进程内重试计数路径，不再使用 `EDR_RANSOM_AUTO_ISOLATE_MAX_ATTEMPTS` / `EDR_RANSOM_AUTO_ISOLATE_RETRY_S`；终态失败不自动反复执行，回执上传由既有 outbox 重试。 |
| `EDR_RANSOM_AUTO_TERMINATE` | `=1` 且自动隔离已开启时，将终止与隔离分别排队；默认关闭，终止必须有事件中观测到的进程创建 FILETIME，并受 `EDR_CMD_KILL_ALLOWLIST`、自保护/关键进程和高危策略约束。同一 OS 句柄校验身份、终止和验证退出；身份缺失/复用、目标已退出、验证失败均不计为成功阻断。 |
| `EDR_SHELLCODE_AUTO_ISOLATE` | `=1` 时，若已允许高危指令且 WinDivert 分数 ≥ **`auto_isolate_threshold`**，执行与 **`isolate`** 等价的隔离（每进程最多一次）。亦可由 TOML **`[shellcode_detector] auto_isolate_execute = true`** 开启（仍须高危策略）。 |
| `EDR_CONFIG_RELOAD_S` | 非 `0` 时每隔 N 秒检测配置文件 mtime，变更则热更 **preprocessing + resource_limit + self_protect**（见 §11.2 初版）。 |
| `EDR_REMOTE_CONFIG_URL` | 若与 **`EDR_REMOTE_CONFIG_POLL_S`**（秒，≥1）同时设置，则周期性用 **`curl`** 下载 TOML 到临时文件并 **`edr_config_load`**，再应用 **preprocessing + resource_limit + self_protect**（**不**重初始化传输层，需重启进程才能对齐证书与批次参数）。URL 勿含未转义引号（Windows `cmd` 限制）。 |
| `EDR_REMOTE_CONFIG_POLL_S` | 与上一项配合：轮询间隔秒数；未设置或 `0` 则禁用远程拉取。 |
| `EDR_AVE_ETW_FEED` | **仅 Windows**：`=0` 关闭 ETW→`AVE_FeedEvent`；默认开。`AVE_NotifyProcessExit` 仍随进程结束上报。见 **`Cauld Design/EDR_P0_Field_Matrix_Signoff.md`（A3）**。 |
| `EDR_AVE_ETW_FEED_EVERY_N` | **仅 Windows、仅 AVE**：`N>1` 时对**非** `PROCESS_TERMINATE` 的 `AVE_FeedEvent` 做 1/**N** 分频，**不**影响 TDH 建槽与总线。用于行为启发式**减负**；与 P0 规则/漏报策略 **会签** 后启用。`N=1` 或未设置=全量。 |
| `EDR_AVE_ETW_ASYNC` | **仅 Windows、仅 AVE、默认关**（A3.2 大全套）：`1` 或 `true`/`yes` 时，非 terminate 事件 `AVE_FeedEvent` 先入队（**256 槽**）再经**单工作线程**调用，与 TDH/入总线**解耦**；`PROCESS_TERMINATE` 仍**同步** `AVE_NotifyProcessExit`。**队列满**时回退**同回调线程同步** `AVE_FeedEvent`，不丢项。可与此表上一行**叠加**分频。 |
| `EDR_ETW_BUFFER_KB` | **仅 Windows**：覆盖 `[collection] etw_buffer_kb`，实时 ETW 会话每缓冲 **KB**（4–1024，缺省 64）。与内核侧丢包/驻留有关；调参见 A4.2 / `docs/OPS_PROFILE_AND_RELEASE.md`。 |
| `EDR_ETW_FLUSH_TIMER_S` | **仅 Windows**：覆盖 `[collection] etw_flush_timer_s`，`FlushTimer` **秒**（1–300，缺省 1）。 |
| `EDR_TDH_LIGHT_PATH` | **仅 Windows、A3.3 首版**：`1`/`y` 时，**Microsoft-Windows-DNS-Client** 在已解出 `qname` 时**不**再拉 `QueryType`；未解出时与关时相同走全量 `dns_try`。缺省/未设/`0` = 与旧版一致（始终试 qname+qtype）。依赖 `qtype` 的规则在开启时可能无 `qtype` 行。 |
| `EDR_TDH_LIGHT_PATH_PS` | **仅 Windows、A3.3+（会签 v1.1+ / 白名单 建议）**：`1`/`y` 时，**Microsoft-Windows-PowerShell** 先只试 `ScriptBlockText`；若**未**解出 `script` 行再全量 `ScriptBlockText`+`Path`（与关时相同）。仅 `path` 的 P0 在「有 script 行」时可能**少** `path` 行，须与 [`EDR_P0_Field_Matrix_Signoff`](../Cauld%20Design/EDR_P0_Field_Matrix_Signoff.md) 附录对表。 |
| `EDR_TDH_LIGHT_PATH_TCPIP` | **仅 Windows、A3.3+ P1 扩面（默认关）**：`1`/`y` 时，**Microsoft-Windows-TCPIP** 且 **EventId=1002**（监听/绑定类）**先** 试 `LocalAddress` / `LocalPort` / `PID` 子集，**任一线条未产生槽文本** 再回退**全** `tcpip_try`。其它 EventId 行为不变。会签/P0 对表后启用；与 `EDR_TDH_LIGHT_PATH`（DNS）/ `EDR_TDH_LIGHT_PATH_PS` 独立。 |
| `EDR_A44_SPLIT_PATH` | **仅 Windows、A4.4 第二期**（**默认关**）：`1`/`y` 时，ETW 回调在 `UserData` ≤32KiB 且 `ExtendedDataCount==0` 时**有界 入队**；**解线程** 再跑与 `edr_collector_tdh_to_bus` 等价的 `Tdh* → 入总线`。`ExtendedData` 或 超长 走**同线程**同步解。队满时 `a44_q_drops` 累计并**同线程**重试、**不**丢。与 `EDR_A44_CB_PHASE_MEAS` 可叠。见 [ADR A4.4](../Cauld%20Design/ADR_A4.4_ETW_Receive_Path_Decouple.md) **§5**。 |
| `EDR_A44_CB_PHASE_MEAS` | **仅 Windows、A4.4 第一期**：`1`/`y` 时在 `EventRecordCallback` 对 **pre-TDH**（map+AVE+slot 初始化）、`edr_tdh_build_slot_payload`、`edr_event_bus_try_push` 三段**分别**做 QPC 纳秒累计；在 **`EDR_ETW_OBS=1` 的 `[etw_obs]` 行**末尾追加 `a44_us_avg[pre,tdh,bus]=[…] a44_n=[…]`（**各段** 平均 us 与样本数，bus 段仅非空载荷）。**不**开 `EDR_ETW_OBS` 时仍累加、但不打印。见 Cauld [`ADR_A4.4`](../Cauld%20Design/ADR_A4.4_ETW_Receive_Path_Decouple.md)。多 Provider 早返扩面见 [`EDR_A3.3_P1_Light_Path_Expansion`](../Cauld%20Design/EDR_A3.3_P1_Light_Path_Expansion.md)。 |
| `EDR_ETW_OBS` | **仅 Windows**：`=1`（或 `y`/`Y`）时，在 **`EDR_CONSOLE_HEARTBEAT_SEC` 同周期** 的 `[heartbeat]` 后多打一行 `[etw_obs]`（累计：非本机 ETW 回调、按 `prov` tag 分桶、`edr_tdh_build_slot_payload` 空载荷次数、总线 `push`/`drop`/占用、`TdhGetProperty*` API 错误与行成功、粗 `err%`）。**A1.2 同机基线 10+ min 步骤**见 `scripts/etw_observability_baseline.sh` 与 **[`Cauld Design/EDR_A1.2_ETW_Observability_Baseline.md`](../Cauld%20Design/EDR_A1.2_ETW_Observability_Baseline.md)**；TDH 回归范围见 **`../Cauld Design/EDR_A2.3_TDH_Regression_Coverage.md`**；**B3.1 / D1.1 简表**见 `docs/OPS_PROFILE_AND_RELEASE.md`。 |
| `EDR_ETW_OBS_EXPORT_PATH` | **仅 Windows、P2**：在 **`EDR_ETW_OBS=1` 时** 将**同一条** `[etw_obs]` 行以追加方式写入该路径（ASCII/UTF-8 路径；`fopen` 失败时 stderr 提示一次并关镜像）。便于本机/共享盘上由 **log shipper** 外送。 |
| `EDR_RESOURCE_STRICT` | `=1` 时即使 `cpu_limit_percent` &lt; 5 也做 CPU 监控（否则跳过以免默认 1% 刷屏）。 |
| `EDR_SELF_PROTECT_WATCHDOG` | `=1` 时周期性 stderr 心跳（极粗看门狗）；与 TOML **`[self_protect] watchdog_log_interval_s`** 可并存。 |
| `EDR_SELF_PROTECT_PIDFILE` | 若设置，启动时写入当前 PID（退出时尝试 `remove`）；便于外部进程管理。 |
| `EDR_FORENSIC_OUT` | 取证输出根目录；未设置时 **POSIX** 默认 `/tmp/edr_forensic`，**Windows** 默认 **`%TEMP%\\edr_forensic`**。 |
| `EDR_FORENSIC_COPY_PATHS` | `=1` 时按 payload **每行一个路径**复制到作业目录（POSIX：**`open`/`read`/`write`**；Windows：**`CopyFileA`**；`#` 行与空行忽略）。 |
| `EDR_ISOLATE_STAMP_PATH` | 隔离标记文件路径；未设置时 POSIX 默认 `/tmp/edr_isolated.state`，Windows 默认 **`%TEMP%\\edr_isolated.state`**。 |
| `EDR_UPLOAD_OUTBOX_DIR` / `EDR_COMMAND_OUTBOX_DIR` | 覆盖取证/RTR artifact 上传失败后的本地 outbox 路径，后续指令到达时会自动重试。 |
| `EDR_PLATFORM_REST_BASE` | 覆盖 **`[platform].rest_base_url`**；攻击面 **`POST`** 的 API 前缀（无尾斜杠）。未设置且 TOML 未配时，指令仍成功结束但不发起 HTTP（结果 detail 含 `skip_no_rest_base`）。 |
| `EDR_PLATFORM_BEARER` | 可选 JWT，作为 **`Authorization: Bearer …`**（优先于 **`[platform].rest_bearer_token`**）。 |
| `EDR_WIN_LISTEN_CACHE_TTL_MS` | **（Windows）** 覆盖 **`[attack_surface].win_listen_cache_ttl_ms`**：监听表 **`edr_win_listen_collect_rows`** 进程内缓存 TTL（毫秒）。`0` 表示关闭缓存；未设置则沿用 TOML/默认。 |
| `EDR_ATTACK_SURFACE_POST_ON_CONFIG_RELOAD` | `=1` 时，**本地 TOML 热重载**或**远程 TOML** 成功应用后，若 **`[attack_surface].enabled=true`** 且 **`endpoint_id`** 有效，额外 **`POST`** 一次快照（`command_id` **`config_reload`**）。默认不 POST，避免配置抖动连打平台。 |
| `EDR_ATTACK_SURFACE_ETW_LIGHT` | `=1` 且 **`etw_tcpip_wf`** 触发时，快照 **`snapshotKind=listenersOnly`**（不采集出站 `ss`/系统策略查询，缩短 ETW 洪峰路径延迟）。 |
| `EDR_ATTACK_SURFACE_LISTENERS_ONLY` | `=1` 时，任意 **`edr_attack_surface_execute`** 均使用 **`listenersOnly`** 快照（调试用）。 |

**系统级网络隔离（nft / 防火墙）**：`isolate` **默认 `enforce`**，施加真实 OS 网络隔离——
- **Windows**：随包 `scripts/windows_isolate_host.ps1`（Defender 防火墙默认 Block in/out + 放行管理服务器，原 profile 存盘供 `restore_host` 恢复）；
- **Linux**：随包 `scripts/linux_isolate_host.sh`（nftables 优先 / iptables 回退：默认 drop + 放行 loopback、已建立连接、DNS、管理服务器）。

隔离前 agent **自动放行后端管理通道**（解析 rest_base 的 host→IP 注入 `EDR_ISOLATE_ALLOW_REMOTE_ADDRS`），保证仍能收到 `restore_host`。需自定义 enforcement 时设 **`EDR_ISOLATE_HOOK`**（优先于随包脚本）。仅依赖外部驱动读取隔离标记的旧部署可设 **`EDR_ISOLATE_MODE=stamp`** 退回纯标记。enforcement 失败时 `isolate` **报失败且不留标记**（不再谎报）；全程配合 **`EDR_CMD_AUDIT_PATH`** 留痕。

> 真机验证清单（无法在构建机替做）：① 在 Win/Linux 端点从前端触发 `isolate`，确认除管理通道外网络被阻断、agent 仍在线并能收 `restore_host`；② `restore_host` 后防火墙/profile 完整恢复；③ 后端按 IP 不可达时,先用 `EDR_ISOLATE_DRY_RUN=1` 预演脚本规则；④ Windows ps1 在 PowerShell 5.1+、Linux sh 需 root + nft 或 iptables。

**SOAR 协议契约**：编排字段（`soar_correlation_id`、`playbook_run_id` 等）在 **`CommandEnvelope`** 中下发；执行结束后终端调用 **`ReportCommandResult`** 回传状态。详见 **`docs/SOAR_CONTRACT.md`**。**§19 攻击面** 手动刷新主路径已收敛到平台 HTTP command outbox 下发 **`REFRESH_ATTACK_SURFACE`**，Agent 执行后复用系统组选定的内置 ingest HTTP 通信路线回传快照（是否 HTTP/2 由传输配置决定）；`refresh-request` 仅保留兼容路径。设计差异见 **`docs/ATTACK_SURFACE_DESIGN_ALIGNMENT.md`**。

**§19 攻击面快照（`GET_ATTACK_SURFACE` / `REFRESH_ATTACK_SURFACE`）**：平台通过现有 Agent command 通道下发 **`GET_ATTACK_SURFACE`** / `get_attack_surface` / `REFRESH_ATTACK_SURFACE` 时，Agent 组装与控制台 **GET** `/api/v1/endpoints/:id/attack-surface` 同形的 **camelCase JSON**，并通过 **`edr_ingest_http_post_json_suffix`** 执行 **`POST`** `{rest_base}/endpoints/{endpoint_id}/attack-surface`，复用 REST base、租户/用户/权限头、bearer、CA/mTLS、proxy 以及系统组选定的 HTTP/HTTP2/fallback 传输配置；不再 shell out 外部 `curl`。该手动命令路径**不检查** **`[attack_surface].enabled`**，`enabled` 仅控制启动自动快照、周期快照、ETW/config reload 触发和旧 `refresh-request` 轮询。**Linux**：监听来自 **`ss -ltnp`**（含 **tcp6** 行；解析同时支持「`LISTEN` 起头」与「`tcp/tcp6 LISTEN`」两种列布局），出站 **`ss -tanp state established`**（**含 IPv6**，不再使用 `-4`）；IPv6 私网/链路本地与 v4 一致参与 **`suspiciousEgressCount`/`riskTag`** 启发式。**Windows**：监听枚举在 **`listen_table_win.c`**（**`edr_win_listen_collect_rows`**），底层 **`GetExtendedTcpTable` / `GetExtendedUdpTable`**（**IPv4+IPv6** / `TCP_TABLE_OWNER_PID_LISTENER` / `UDP_TABLE_OWNER_PID`），进程内 **TTL 缓存**（默认 **2000 ms**，**`[attack_surface].win_listen_cache_ttl_ms`** / **`EDR_WIN_LISTEN_CACHE_TTL_MS`**；`0` 关闭缓存）供 §19 与 §21 PMFE 共用；出站来自 **`GetExtendedTcpTable`**（**IPv4+IPv6** `TCP_TABLE_OWNER_PID_CONNECTIONS`，ESTAB=**5**）；IPv6 见 **`edr_asurf_win_ipv6_to_string` / `edr_asurf_win_bind_scope_v6`**；进程短名由 **`QueryFullProcessImageNameA`**；共享辅助见 **`attack_surface_win_util.c`**；协议字段 **`tcp`/`udp`/`tcp6`/`udp6`**。另：**`edr_attack_surface_refresh_pending`** 对 **`GET {rest_base}/endpoints/{id}/attack-surface/refresh-request`** 轮询（同权限头），仅用于兼容旧控制台排队信号。需 **`[platform].rest_base_url`**（无尾斜杠，如 `http://127.0.0.1:8080/api/v1`）或环境变量 **`EDR_PLATFORM_REST_BASE`** 覆盖；可选 **`EDR_PLATFORM_BEARER`** 或 TOML **`rest_bearer_token`**。请求携带 **`X-Tenant-ID`**（`[agent].tenant_id`）、**`X-User-ID`**（默认 `edr-agent`）、**`X-Permission-Set: endpoint:attack_surface_report`**。`[agent].endpoint_id` 为 **`auto`** 时拒绝上报（避免写错路径）。链接 **`ws2_32` `iphlpapi`**（CMake 已加）。

**监听端口 `riskLevel` / `riskReason`（启发式）**：`attack_surface_report.c` 按 **`scope`**（`public` / `lan` / `loopback`）、绑定是否为全网卡（`0.0.0.0`、`::`、`*`、`[::]`）、端口是否命中内置敏感端口表或 **`[attack_surface].high_risk_immediate_ports`**，为 **`listeners.items[]`** 可选写入 **`riskLevel`（1–3）** 与英文 **`riskReason`**（与控制台 UI 字段对齐）；**`loopback`** 默认不写入风险字段。

**§19.8 TOML `[attack_surface]`**（与《EDR_端点详细设计》§19.8 对齐）：已在 **`EdrConfig`** 中解析 **`enabled`**、各 **`_interval_s`**、**`outbound_top_n`**、**`outbound_exclude_loopback`**、**`geoip_db_path`**、**`high_risk_immediate_ports`**（**内联整型数组**，最多 256 项）、**`firewall_rule_detail_max`**、**`win_listen_cache_ttl_ms`**（**Windows**，监听表进程内缓存毫秒，`0` 关闭；钳 **≤300000**）；默认值见 **`edr_config_apply_defaults`**，钳位见 **`edr_config_clamp`**。**`high_risk_immediate_ports` 为堆数组**，由 **`edr_config_free_heap`** 释放。**周期采集**：全量、网络、资源清单与安全策略独立调度。网络组按 `min(port_interval_s, conn_interval_s)`，清单组按 `service_interval_s`，策略组按 `policy_interval_s`，全量按 `full_snapshot_interval_s`（均钳 60～604800 秒）；同一轮全量优先并重置分组计时。JSON `snapshotKind` 为 `full`、`networkOnly`、`inventoryOnly`、`policyOnly`，ETW 快照沿用 `listenersOnly`。`groupTTLSeconds` 仅给本次采集组提供 `max(300, 3 × min(分组周期, 全量周期))`，最大 86400 秒；服务器按各组实际采集时间判断新鲜度。默认开关仍为关闭；手工查询保持全量。 **`outbound_top_n`** 暂作写入 JSON 的**监听条数上限**（出站 TOP 采集落地后改为仅约束 egress）；**`outbound_exclude_loopback`** 为 true 时丢弃 **`scope=loopback`** 监听行；端口命中 **`high_risk_immediate_ports`** 时写入 **`processHighlights`**；**`firewall_rule_detail_max`** 与 **`geoip_db_path`** 可读性写入 **`firewall.notes`**；常见 Web 端口启发式写入 **`webServices`**。指令 **`GET_ATTACK_SURFACE`** 仍**不**检查 **`enabled`**（与周期开关解耦）。**`edr_agent_run`**：启用攻击面周期采集后，启动及注册完成时经现有指令队列采集全量；周期采集同样通过队列执行，不在主循环枚举系统资源。配置热重载或远程 TOML 成功应用后重置周期计时；可选 `EDR_ATTACK_SURFACE_POST_ON_CONFIG_RELOAD=1` 立即采集一次全量。

---

### 托管勒索诱饵

1. 为资产组准备专用诱饵文件名和现有父目录。文件服务器应选择由本机导出的目录。Linux 上新文件默认归 Agent 服务账号所有，请核对测试账号的访问权限。
2. 在 Agent 服务环境登记映射，例如 Linux 的 `share-documents=/srv/share/Office-supplies.txt;share-projects=/srv/projects/Office-supplies.txt`。位置标识使用小写字母开头，可含小写字母、数字、下划线或连字符，最长 32 字符。为每个位置使用不同的文件。
3. 在「策略 → 防护内容 → 勒索防护 → 托管诱饵」选择模板或填写最多四个位置标识，并启用「按策略布设」和「文件诱饵检测」。发布检查显示每个位置的布设和最近触发。

多位置 Agent 定期核验文件内容、身份及在位情况。替换同内容文件时会报告文件被替换，重命名和删除会报告原位置缺失。仅读取或复制到其他位置不会触发。回执携带位置标识和核验时间，执行用户、进程和共享会话需结合其他遥测核验。停用后保留诱饵和本地回执。

策略可将本机核验间隔设为 5 到 60 秒，缺省 10 秒。发布检查显示 Agent 回执里的实际核验间隔。告警随健康上报送达，送达延迟还取决于上报周期和网络。两次核验之间发生并恢复的变化需要文件事件遥测来确认。

未选择位置时使用已有单位置配置。旧 Agent 按单位置运行，发布检查以实际收到的位置回执为准。旧 API 下发的策略使用单位置契约。多位置回执使用独立的 `state/managed-ransom-bait.<标识>.v2`，回退后的旧 Agent 继续读取原单位置回执。

## HTTP ingest / control 使用说明（§7）

### 行为概要

- **`ReportEvents`**：每次批次 flush 时，将 **12 字节批次头 + 载荷**（BAT1 或 BLZ4，见 §6.2）作为 `payload` 通过 `POST /api/v1/ingest/report-events` 上报，并带 `batch_id`（幂等）、`endpoint_id`、`agent_version`。
- **`upload.max_upload_mbps`**：在 HTTP 上报前对**本批 wire 字节数**（头+体）做**令牌桶**节流（`0` = 不限制；默认 `1` Mbps）；与失败退避独立，二者可能叠加等待。
- **Control**：Agent 通过 HTTPS control / long-poll fallback 获取 `CommandEnvelope`，持久化后发送 received-ack，再调用 **`edr_command_on_envelope`**（`src/command/command_stub.c`）。指令类型含 `noop` / `ping` / `echo`；`isolate` / `restore_host` / `kill` / `forensic` / `rtr_get_file` / `rtr_rm_file` / `eventlog_view` / `registry_query` 在启用高危策略和生产签名后执行；`rtr_shell` 是最后兜底能力，额外强制签名、端侧 allowlist、timeout、审计和本地状态库闭环（见环境变量与 **`[command] allow_dangerous`**）。详见 **`docs/SOAR_CONTRACT.md`**。
- **`ReportCommandResult`**：通过 `POST /api/v1/ingest/report-command-result` 上报 **`CommandExecutionResult`**（状态、exit_code、detail、完成时间等）；与事件批次相互独立。
- **失败退避**：连续失败后，下一次 HTTP 上报前做 **50ms～5s** 的指数退避（减轻对不可用服务端的冲击）。
- 进程退出前会打印 HTTP ingest/control 统计，以及 **`[command] handled=… unknown=…`**。

### 环境变量

| 变量 | 说明 |
|------|------|
| `[platform].rest_base_url` / `EDR_PLATFORM_REST_BASE` | 平台 HTTP/HTTPS 基址；事件、控制与取证产物都从这里派生。 |

### `ingest` 消息代码

`EventIngest` gRPC 代码生成脚本已经归档，默认不会生成或启用 gRPC 桩。若修改 `proto/edr/v1/ingest.proto`，只应更新当前 HTTP 链路仍使用的消息结构。

---

## SQLite 离线队列（§10）— 落盘与出队补传

批次完成本地交接后由 SQLite 持有不可变 wire；HTTP 发送成功和本地交接成功是不同状态。

依赖：编译时 `find_package(SQLite3)` 成功，定义 **`EDR_HAVE_SQLITE`**，并链接 `queue_sqlite.c`。

### 配置与环境变量

| 来源 | 说明 |
|------|------|
| `EDR_QUEUE_PATH` | 若设置且非空，**优先于** TOML 中的 `offline.queue_db_path`，作为队列库文件路径。 |
| `offline.queue_db_path` | 未设置 `EDR_QUEUE_PATH` 时使用；均未设置时 `edr_storage_queue_open` 默认打开当前目录下 **`edr_queue.db`**。 |
| 固定耐久交接 | 每次 flush 先写完整 wire；写失败则保留聚合器中的原批次和 ID，并进行有界间隔重试。旧的可选落盘环境变量不再生效。 |

### 库内数据格式

- 表中 `payload` 存 **§6.2 完整 wire：`12` 字节头 + 体**（与 `ReportEvents` 的 `payload` 一致），便于 **`edr_storage_queue_poll_drain`** 直接调用 HTTP ingest 补传。
- 字段 `compressed` 仅作记录；`retry_count` 在补传失败时递增。

### 出队补传行为

- 由**传输线程**周期性调用 `edr_storage_queue_poll_drain()`；预处理线程不执行网络排空。SQLite 状态由既有队列锁保护，网络 I/O 不占用该状态锁。
- 默认轮询间隔 **1000ms**，单轮普通队列最多 **8** 条；可通过 `EDR_QUEUE_DRAIN_INTERVAL_MS` / `EDR_QUEUE_DRAIN_MAX_ROWS` 在既有边界内调整。失败沿用队列重试、退避与结束当前轮次的处理。
- 成功上传后删除对应行；**`retry_count` 达到 `EDR_QUEUE_MAX_RETRIES`（默认 100，`0` 表示不限制）** 时丢弃该条并打日志（死信式处理）。
- **无法识别魔数**的旧数据（仅历史 body、无 12 字节头）会打日志后删除，避免堵塞队列。

### 无 SQLite 或未链接

队列无法打开时 Agent 启动失败，不能把无耐久存储状态当作正常运行。显式非生产测试配置不用于发布。

---

## 运行与日志

- `[logging] log_dir` 下的 `agent.log` 由进程内追加写入 stdout/stderr，重启保留已有内容。`max_log_size_mb` 达到阈值后轮转；主循环每秒检查一次，因此突发输出可超过阈值约一个检查周期。`max_log_files` 为含当前文件的总保留数量（1～100）；减少数量时清理超额备份。打开或轮转失败保留已有诊断流并限频报告原因。Windows 任务启动器另保留上一份 `startup-agent.stdout/stderr.log.previous`，用于配置加载前的启动失败诊断。
- 心跳与基础健康首次立即发送，之后按终端和任务固定错相；不会增加配置周期的最大间隔。健康消息的 `monitor.interval_s` 表示实际生效周期，包括 `EDR_ENGINE_HEALTH_INTERVAL_S` 覆盖。维护拉取首次有界错相；P0 未就绪或 sensor-interest 未加载时首次立即拉取，已有已验证缓存才错相，签名协议保持不变。
- 运行策略仅在本地仍有已接受的原始签名内容时携带 `If-None-Match`。304 必须提供新签名元数据并重新验证缓存哈希、签名、有效期和序列；缓存或验证失败后清除条件并重新拉取完整内容。已验证且内容相同的预处理规则跳过重复加载。
- 退出时 stderr 汇总含：`wire_events`、`batches`、`batch_lz4`、`batch_timeout_flushes`、`bus_hw80`、`bus_dropped`、去重丢弃、`queue_pending`、HTTP 上报统计与 **`[command] handled` / `unknown`**。
- 启动时若配置了 `[platform].rest_base_url`，传输层会打印 HTTP ingest/control 目标；旧 `server.address` 只作为兼容字段读取。
- 成功加载配置文件路径时，stderr 会打印 **`[config] fingerprint=…`**（FNV-1a 十六进制）；热重载成功后再打一行 **`热重载 fingerprint=…`**。

**Linux**（且 `EDR_WITH_LINUX_COLLECTOR=ON`，默认）编入 `collector_linux.c`：**inotify** 监视目录（默认 `/tmp` 或 `EDR_INOTIFY_PATHS`），产出**文件侧**事件（`ETW1\nprov=inotify…`），**无**进程创建/网络等内核级等价流。**其它非 Windows**（如 macOS）仍为 **`collector_stub`**。在 **Windows** 上构建时自动编译 `src/collector/collector_win.c`：创建实时 ETW 会话、启用 **Kernel-Process / Kernel-File / Kernel-Network** 三通道（§3.1.1），并按配置启用 **§19.10** 的 **Microsoft-Windows-TCPIP** / **WFAS 防火墙** Provider（见「ETW 增强」）；独立线程 `OpenTrace` + `ProcessTrace`，回调中过滤本进程 PID 并写入事件总线。

运行 `edr_agent` 后将以 200ms 周期等待直至 Ctrl+C（控制台）触发关闭。**内核 Provider 通常需要提升权限**（管理员或具备相应 ETW 权限），否则 `StartTrace` / `EnableTraceEx2` 可能返回 `EDR_ERR_ETW_SESSION_CREATE` 或 `EDR_ERR_ETW_PROVIDER_ENABLE`。

### Protobuf（nanopb，§6.1）

- 运行时库：`third_party/nanopb`（`pb_encode.c`、`pb_common.c`），定义 `EDR_HAVE_NANOPB`。
- 生成文件：`src/proto/edr/v1/event.pb.h`、`event.pb.c`（由 `proto/edr/v1/event.proto` + `event.options` 生成）。
- 重新生成：`chmod +x scripts/regen_event_proto.sh && ./scripts/regen_event_proto.sh`（需 Python3，且建议 `pip install protobuf` 与系统 `protoc` 主版本一致，否则 nanopb 生成器可能报错）。
- **发版前（产品 / 工程约定）**：须在 **CI 或本地与发版机一致的** `protoc` + `protobuf`（Python）版本下重生成 `event.pb.{h,c}` 后再出包；**禁止**手工改 `event.pb.*` 与 `event.proto` 长期不一致。涉及 **`process_chain_depth`（`BehaviorEvent` 字段 14）** 的链深检测在 **非 Windows 端**可能不填，平台规则侧见 `edr-backend` 的 `README_dynamic_rules_v1.md` / `INGEST_EVENT_PAYLOAD.md`。
- 编码 API：`edr_behavior_record_encode_protobuf()`（`include/edr/behavior_proto.h`）。
- 默认预处理仍输出 **BER1 线格式**；设置环境变量 `EDR_BEHAVIOR_ENCODING=protobuf` 时尝试 nanopb；`protobuf_c` 时调用 `edr_behavior_record_encode_protobuf_c()`（当前与 nanopb **同一套 protobuf 二进制**，可与 `libprotobuf-c` 解包兼容；若需原生 `*_pack`，见 `third_party/protobuf-c/README_EDR.txt` 与 `scripts/regen_event_proto_c.sh`）；失败则回退 BER1。

### LZ4（可选）

将官方 `lz4.c` / `lz4.h`（v1.9.4）放入 `third_party/lz4/` 后重新 CMake，即定义 `EDR_HAVE_LZ4`：单批原始载荷 ≥1KB 且压缩后更小则使用魔数 **BLZ4**（`EDR_TRANSPORT_BATCH_MAGIC_LZ4`）上传输层；队列落盘与补传行为见上文「SQLite 离线队列（§10）」。

### ETW 增强（Windows）

- **TDH**（`etw_tdh_win.c`）：`TdhGetPropertySize` / `TdhGetProperty` 按 Provider 尝试多组字段名，将事件整理为 UTF-8 文本载荷 `ETW1\nprov=...\npid=...\nimg=...\ncmd=...\n`（见 §3.1.3）。
- **Provider**：在 Kernel 三通道之外，尽力启用 **DNS-Client、PowerShell、Security-Auditing、WMI-Activity**；后四类若因权限或策略失败会**跳过**（内核三通道仍失败则整段启动失败）。
- **§19.10（AGT-001）**：`[collection]` 中 **`etw_tcpip_provider`**（默认 `true`）启用 **Microsoft-Windows-TCPIP**；**`etw_firewall_provider`**（默认 `true`）启用 **Windows Firewall With Advanced Security**。二者启用失败时**仅 stderr 提示并继续**（不导致 `edr_collector_start` 失败）。事件映射：`prov=tcpip`，事件 ID **1002** → `EDR_EVENT_NET_LISTEN`，其余常见 ID → `EDR_EVENT_NET_CONNECT`；`prov=wf` → `EDR_EVENT_FIREWALL_RULE_CHANGE`（MITRE 初标 **T1562.004**）。TDH 对 TCPIP/WF 补充常见属性名（如 `LocalPort` / `RuleName` 等），解析不到时仍可能回退 **UserData 原始字节**。
- **§19.10 → 攻击面联动**：上述 Provider 产生的事件在入总线时置 **`attack_surface_hint`**；预处理线程消费时调用 **`edr_attack_surface_etw_signal()`**；主循环在 **`[attack_surface].enabled=true`** 且 **`etw_refresh_triggers_snapshot=true`（默认）** 时，按 **`etw_refresh_debounce_s`（默认 8，范围 1～300 秒）** 去抖后执行 **`edr_attack_surface_execute("etw_tcpip_wf", …)`**（与周期快照、refresh-request 共用采集与 POST 路径）。关闭联动：将 `etw_refresh_triggers_snapshot` 设为 `false`。
- **优先级**：载荷中出现 `EncodedCommand` / `-Enc` 时置 `priority=0`（对齐 §4 高危特征初筛）；`tcpip` 连接类默认低优先级，`wf` 规则变更默认高优先级。

## 实现阶段建议

1. **核心**：事件总线背压策略（§2.3；**AGT-002 已关闭**：`event_bus.h` 说明当前为互斥环形队列，stderr 汇总 `bus_hw80`/`bus_dropped`）；配置加载（§11）已有 TOML 子集与运行时接入。
2. **采集**：Windows ETW Provider 表（§3.1.1）；Linux eBPF CO-RE 与降级（§3.2）。
3. **预处理 → 上报**：与 protobuf / HTTP ingest 对齐 §6–§7（control→指令分发、队列策略与补传、HTTP 退避已具备初版）。
4. **指令与自保护**：见下方「P1–P6 落地」；**P7 Linux 采集**仍排期在最后。

---

## 实现状态快照（相对设计文档）

| 模块 | 状态 |
|------|------|
| §6–§7 批次上报、HTTP ingest/control、mTLS、指令入口 | 已接通初版 |
| §10 队列 always/on_fail、补传、重试上限、库大小上限 | 已接通初版（Windows 下 MSVC 用 `_stat64` 检查库大小） |
| **P1 §8** | **深化**：`kill` / `isolate` / `forensic`（POSIX/Windows 路径与产物、**`EDR_FORENSIC_COPY_PATHS`**、**`EDR_CMD_AUDIT_PATH`**、**`EDR_ISOLATE_HOOK`**）；TOML **`[command] allow_dangerous`**；**`EDR_CMD_KILL_ALLOWLIST`**；**Windows** 下 **kill** 拒绝本进程；**`self_protect_status` / `agent_health` / `health_status`**。 |
| **P2 §9** | **深化**：**`SIGTERM` / `SIGINT`**、**`EDR_SELF_PROTECT_PIDFILE`**、**`EDR_SELF_PROTECT_WATCHDOG`**；**防调试**（`[self_protect] anti_debug`）、**事件总线背压**告警（`event_bus_pressure_warn_pct`）、可选 **Windows Job Object**（`job_object_windows`）、**`watchdog_log_interval_s`**、**`edr_self_protect_format_status`**。 |
| **P3 §12** | **初版**：`getrusage` 粗算 CPU%、RSS 与 `resource_limit` 比对；`cpu_limit<5%` 且未设 **`EDR_RESOURCE_STRICT=1`** 时不刷屏。**AGT-010**：**`edr_resource_preprocess_throttle_active()`** — 超限时预处理 **跳过低优先级**（`priority!=0`，且非 `attack_surface_hint`）；**Windows** 无 rusage 时可设 **`EDR_PREPROCESS_THROTTLE=1`** 联调。 |
| **P4 §5** | **深化**：规则与离线库统计 + **`edr_ave_file_fingerprint`**；兼容 control 指令类型 **`ave_status` / `ave_fingerprint` / `ave_infer`** 统一执行规则/IOC/行为启发式扫描，并与 **`edr_command_bind_config`** 联动。 |
| **P5 §11.2** | **深化**：本地 mtime 热重载 + **`EDR_REMOTE_CONFIG_URL` / `EDR_REMOTE_CONFIG_POLL_S`** 心跳拉 TOML（依赖 **curl**）；指纹日志；**未**热更传输证书/批次参数。 |
| **P6** | **ctest**：`edr_agent --help`、**`ave_file_fingerprint`**、**`ave_scan_pipeline`**、**`config_fingerprint`**、**`shellcode_modules`**、**`edr_agent_smoke`**（`scripts/agent_smoke.sh` 启动进程后 SIGINT）；**`scripts/ci_build.sh`**、**`.github/workflows/edr-agent-ci.yml`**（**macOS / Ubuntu / Windows**）。 |
| §3 采集 | **Windows**：ETW 内核三通道 + TDH + 扩展 Provider（见上文「ETW 增强」）。**Linux**：**M1 inotify** 文件事件（`collector_linux.c`）；**进程/网络等 §3.2 级采集** 仍属 **P7（eBPF CO-RE）**。**其它 POSIX**：`collector_stub`。 |
| §1.2 API / IAT 监控层 | **本期 descope**（**`docs/AGT004_API_MONITOR_DESCope.md`**）；主路径为 **ETW → 总线 → 预处理**。 |
| Windows 服务 / 权限预检（§1.1 / §13） | **已关闭 AGT-006**（**`docs/WINDOWS_DEPLOY.md`**、**`deploy/README.md`**）；MSI/平台打包见 **edr-backend**。 |
| §7 连接保活 / 控制台「在线」 | **已关闭 AGT-007**：终端 heartbeat/control 与平台 **`T_offline` 在线语义**（**`docs/SOAR_CONTRACT.md` §4**）；**落库与控制台 API** 在 **edr-backend**（**§4.2.3**）。 |
| §2.1 线程 / 主循环 | **已关闭 AGT-003**（**`docs/AGENT_THREAD_MODEL.md`**）。 |
| §12 资源 / 预处理降载 | **已关闭 AGT-010**（预处理 **`priority`** 降载 + **`resource.h`**）；**`README`** 本表 **P3 §12**。 |
| 取证 UploadFile E2E | **已关闭 AGT-009**（**`docs/AGT009_FORENSIC_UPLOAD_E2E.md`**；`forensic` bundle 上传续见 **WINDOWS_SHELLCODE_FORENSIC_TODO**）。 |
| §3.2 Linux P7 eBPF | **已关闭 AGT-012**（路线图 **`docs/AGT012_LINUX_EBPF_P7.md`**；**实现** 按 P7.x PR）。 |

---

## 后续排期（路线图）

| 阶段 | 内容 | 说明 |
|------|------|------|
| **深化 P1–P6** | 系统级网络隔离（nft 等）、更多测试用例 | **SOAR**：终端已实现 **`ReportCommandResult`** 调用（见 **`docs/SOAR_CONTRACT.md`** §5 **平台侧**）；远程配置见 **`EDR_REMOTE_CONFIG_*`** |
| **P7（末段）** | **§3.2 Linux 内核态采集** | 路线图：**`docs/AGT012_LINUX_EBPF_P7.md`**（**AGT-012** 已关闭文档交付；**探针代码** 按 P7.x PR）。当前 Linux 主路径仍为 **inotify M1**。 |

**原则**：**Linux 内核态采集（P7）最后投入**；其余在 `edr-agent/README.md` 与实现保持同步迭代。

P0 rule data is owned by the backend and is not checked into or compiled into
this Agent, and is not carried in installers or update ZIPs. The Agent obtains
its verified P0 bundle and paired SensorInterest manifest through authenticated
runtime delivery and retains the last good cache under `edr_config/` for offline
recovery. Without a validated IR cache, a cold installation reports the IR engine
as unready. The runtime controller verifies the paired SensorInterest manifest
separately. Installer runtime rollback excludes this mutable cache.

Real-rule integration tests require an explicit external backend config directory:
`-DEDR_P0_TEST_CONFIG_DIR=/path/to/edr-backend/platform/config` for CMake, or
`EDR_BACKEND_CONFIG_DIR` for the standalone real-IR runner. Windows release gates
require these inputs. No such inputs are part of production build targets or packages.

The independent Windows release reads the three canonical files from a fixed commit
in private `qiuxinliang/EDRAI` into `.p0-test-inputs/` for tests:
`p0_rule_bundle_ir_v1.json`, `p0_rule_bundle_ir_v1.json.enc`, and
`sensor_interest_manifest.json` at the snapshot root. Configure repository
variable `P0_TEST_INPUTS_REF` and dedicated read-only deploy-key secret
`P0_TEST_INPUTS_SSH_KEY`; manual releases can pin `p0_test_inputs_ref` explicitly.
Preparation freezes that commit and verifies encrypted/plaintext equality plus
the IR/SensorInterest pair. The input commit and combined SHA256 are retained in
existing release provenance and checkpoints. Missing or changed inputs fail the
release; the checkout is never included in installer or update assets.
Linux preparation uses `actions/checkout` without persisting credentials. Windows
uses the CI-only `checkout_private_p0_inputs.ps1` owner: it creates protected
current-user ACLs, pins GitHub's official Ed25519 host key, fetches only the frozen
commit with bounded retries, and deletes temporary SSH credentials in `finally`.
Its native Windows security regression runs before the private checkout. Neither
this helper nor the test inputs are included in runtime packages.
