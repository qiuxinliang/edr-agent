# 沙箱 / 容器内编译 Linux 版 Agent（CMake）

在 **本机未安装 CMake / Ninja** 或 **IDE 沙箱（如 Trae 等）仅提供干净 Linux 环境** 时，可用与 **`build_windows_mingw_docker.sh`** 相同思路：**用 Docker/Podman 拉 Ubuntu，在容器内 `apt` 安装 CMake + Ninja + 依赖再 `cmake` 编译**，产物落在仓库的 **`build-linux/`**（与 Windows 交叉编译的 `build-mingw/` 并列）。

## 一键脚本

```bash
cd edr-agent
export EDR_PCRE2_VCPKG_ROOT=/path/to/clean-pinned-vcpkg
./scripts/build_linux_native_docker.sh
```

- **前置**：宿主机已安装并启动 **Docker** 或 **Podman**（与 `docs/WINDOWS_CROSS_COMPILE.md` §0 一致）。
- 构建使用 `dependencies.lock.json` 指定的 vcpkg 提交，产出当前架构的 `build-linux/edr-agent-linux-arm64.zip` 或 `edr-agent-linux-amd64.zip`。平台安装包生成器随后加入租户配置，Linux 规则包由策略服务签发和下发。
- 包中含 Agent、内建取证工具、强采集安装资产、文件写者辅助程序和与其绑定的 BPF 对象。Clang 和静态 libbpf 在构建容器中使用。安装端沿用强采集配置和受管的 eBPF 服务。
- 随包提供 Ubuntu 22.04 的运行库清单。参见[安装包运行条件](../install/linux/RUNTIME_REQUIREMENTS.md)。
- **说明**：`EDR_WITH_GRPC` 已废弃；脚本会忽略旧环境变量并固定 `-DEDR_WITH_GRPC=OFF`，避免触发 CMake 的废弃选项硬错误。

## 管理台正式 Release Bundle

两个架构分别在对应 Linux 环境中编译，使用不同的空构建目录。显式提供
`VCPKG_DOWNLOADS` 时，各架构的 `tools` 缓存也必须分开；其中的 CMake、Ninja
不能跨架构复用。不要把同一 ELF 改名作为另一架构的制品。

对每个已完成的原生 ZIP 执行（ARM64 对应改为 `arm64`）：

```bash
python3 scripts/prepare_linux_managed_release.py \
  /absolute/build/edr-agent-linux-amd64.zip amd64 /absolute/release/amd64 \
  --source /absolute/source-snapshot
```

`--source` 指向实际构建的源码快照。版本取自其 `CMakeLists.txt`，这是发布者对
构建来源的声明，不是在服务端执行 ELF 探测版本。输出目录必须尚不存在。
每个目录包含 `edr_agent`、该架构带版本号的 ZIP 和 `manifest.json`。
生产者检查完整资产集合、ELF 架构、文件类型、执行权限和大小边界，保留原文件
字节及权限，并从同一源码示例添加 `0600` 的 `agent.toml`，供平台注入配置；
不会把已有租户配置打进可复用基础包。

在管理台配置管理的 Agent 正式版本入口选择 Linux 和对应架构，提交该目录的
原始 `edr_agent`、`manifest.json` 和 Headless ZIP。沿用预检、上传原始制品、
验证启用、ZIP 绑定 Release 的流程。租户安装页须明确选择该版本，再生成含租户
注册信息的 `.run`，不再从未受管的“最新 ZIP”隐式选包。

受管 `.run` 需要预装 Python 3（仅标准库）、OpenSSL、unzip 和对应运行库。
它在终端私有暂存目录生成密钥和 CSR，通过 HTTPS 注册领取终端身份、专用凭据
和证书，再用本包 Agent 验证最终配置。通信设置和策略验签公钥沿用租户模板，
身份、证书及队列/证据/日志位置使用 Linux 路径。注册请求不自动重发；注册后
本机失败会保留不含密钥或 Token 的诊断回执，应先检查签发状态再恢复。
注册资料不会留在最终安装目录中。

清单绑定原始 ELF 的 SHA-256/大小及完整 ZIP 字节的 SHA-256；平台在租户注入前
重验原包。版本、架构、Release/包修订、有效期、下载次数和撤销沿用现有流程。
`installer_required` 表示安装器类别，不代表支持 Linux OTA。

默认输出明确标记为 **unsigned integrity**，只允许现有签名策略本身为 optional
的环境接收；它不是发布者签名。要求 CMS 的环境须走既有可信签名流程，先生成
声明 `cms-detached-sha256`、`signed` 和真实签名者身份的最终清单，再对其原始
字节签名；不能直接给 `format=none` 的清单附加签名或修改服务端策略。

新的受管 `.run` 用于全新安装。已有 Agent、原生安装布局、遗留数据或相关链接
会在修改前被拒绝；应使用该来源版本已验证的过渡升级和回退流程，不能直接覆盖。
独立原生 ZIP 的安装入口保持原有用途。Ubuntu 构建或安装通过不代表麒麟、统信
已认证，仍须按目标发行版、CPU、系统库、内核和采集模式分别验收。

## 环境变量（可选）

| 变量 | 说明 |
|------|------|
| `EDR_LINUX_DOCKER_IMAGE` | 默认 `ubuntu:22.04` |
| `EDR_LINUX_DOCKER_EXTRA` | 附加 `docker run` 参数，如 `--network host` |
| `EDR_CONTAINER` | 强制 `docker` 或 `podman` |
| `EDR_RUN_CTEST` | 设为 `1` 时构建后执行 `ctest`（部分测试可能依赖环境） |
| `http_proxy` / `https_proxy` | 传入容器，便于弱网 `apt` |

## 与 Windows 交叉编译脚本对比

| 脚本 | 目标 | 容器内安装 |
|------|------|------------|
| `scripts/build_windows_mingw_docker.sh` | Windows PE（MinGW） | `mingw-w64`、`cmake`、`ninja` |
| `scripts/build_linux_native_docker.sh` | Linux ELF（本仓库默认开发机架构） | `cmake`、`ninja`、`g++`、SQLite |

## 无容器时

仍可在已安装 CMake 与依赖的机器上直接：

```bash
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build
```

见仓库根 `README.md`「构建」一节。
