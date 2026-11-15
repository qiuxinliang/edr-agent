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
