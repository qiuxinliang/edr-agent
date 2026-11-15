#!/usr/bin/env bash
# 与 GitHub Release 中 linux_* zip 同目录放置；一键安装二进制与默认配置占位。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BIN_SRC="${ROOT}/edr_agent"
EXAMPLE="${ROOT}/agent.toml.example"
INSTALL_BIN="/usr/local/bin/edr_agent"
ETC_DIR="/etc/edr-agent"
LIB_DIR="/usr/local/lib/edr-agent"
COLLECTOR_DIR="${LIB_DIR}/collector"
STRONG_PROFILE="${ROOT}/linux_detection_strong.toml"
if [[ ! -f "$STRONG_PROFILE" && -f "${ROOT}/../../config/profiles/linux_detection_strong.toml" ]]; then
  STRONG_PROFILE="${ROOT}/../../config/profiles/linux_detection_strong.toml"
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "请使用 root 或 sudo 运行，例如: sudo \"$0\"" >&2
  exit 1
fi

# Previous Linux isolation scripts did not record ownership of kernel rules.
# Keep their installed recovery code available until that isolation is lifted.
recovery_state="${EDR_ISOLATE_STATE_PATH:-/var/lib/fdsecurity/isolation/state}"
if [[ -e "$recovery_state" || -L "$recovery_state" ]]; then
    if [[ -L "$recovery_state" || ! -f "$recovery_state" ]] ||
       ! { { grep -qx 'version=2' "$recovery_state" && grep -qx 'engine=nftables' "$recovery_state"; } ||
           { grep -qx 'version=3' "$recovery_state" && grep -qx 'engine=iptables_owned' "$recovery_state"; }; }; then
        echo "[EDR Agent] 检测到旧版或无法识别的隔离恢复记录。请先用现有版本核验并恢复网络，再更新 Agent。" >&2
        exit 1
    fi
fi

# Never mutate an existing paired installation with a half-present candidate.
if { [[ -e "${ROOT}/edr_linux_file_write" ]] && [[ ! -f "${ROOT}/edr-linux-file-write.bpf.o" ]]; } ||
   { [[ -e "${ROOT}/edr-linux-file-write.bpf.o" ]] && [[ ! -f "${ROOT}/edr_linux_file_write" ]]; }; then
  echo "incomplete native Linux file writer assets" >&2
  exit 1
fi

# Read-only candidate preflight, also consumed by the platform .run before copy.
ebpf_preflight_validated=0
strong_preflight() {
  local candidate="$1" config="$2" report
  report=$("$candidate" --config "$config" --config-test) || return
  config_report="$report"
  case "$report" in
    'linux_collection inotify=1 auditd=1 ebpf=0') return 0 ;;
    'linux_collection inotify=1 auditd=1 ebpf=1'|'linux_collection inotify=1 auditd=0 ebpf=1')
      [[ -f "${ROOT}/edr-ebpf-trace.sh" && -f "${ROOT}/edr-linux.bt" ]] || { echo "missing candidate Linux probe assets" >&2; return 1; }
      EDR_EBPF_PROGRAM="${ROOT}/edr-linux.bt" bash "${ROOT}/edr-ebpf-trace.sh" --check || return
      ebpf_preflight_validated=1 ;;
    *) echo "strong collection configuration is not enabled" >&2; return 1 ;;
  esac
}
if [[ "${1:-}" == --collector-preflight && $# == 3 ]]; then
  strong_preflight "$2" "$3"
  exit $?
fi
if [[ "${EDR_ENABLE_STRONG_LINUX:-0}" == 1 ]]; then
  if [[ "${1:-}" == --collector-assets && $# == 3 ]]; then
    strong_preflight "$2" "$3"
  elif [[ $# == 0 ]]; then
    preflight_config="${ETC_DIR}/agent.toml"
    [[ -f "$preflight_config" ]] || preflight_config="$EXAMPLE"
    strong_preflight "$BIN_SRC" "$preflight_config"
  fi
fi

# A normal repair must not replace assets used by a managed strong source.
# It keeps that supported source intact without requiring new tool dependencies.
preserve_ebpf_assets=0
if [[ "$ebpf_preflight_validated" == 0 ]] && command -v systemctl >/dev/null 2>&1; then
  if systemctl is-active --quiet edr-agent-ebpf.service 2>/dev/null || systemctl is-enabled --quiet edr-agent-ebpf.service 2>/dev/null; then
    preserve_ebpf_assets=1
  fi
fi

# Platform .run packages already own the executable/config and systemd unit.
# They call this same asset installer when strong sources are requested.
if [[ "${1:-}" == "--collector-assets" && $# == 3 ]]; then
  INSTALL_BIN="$2"
  CONFIG="$3"
elif [[ $# == 0 ]]; then
  CONFIG="${ETC_DIR}/agent.toml"
  [[ -f "$BIN_SRC" ]] || { echo "缺少发布包中的 edr_agent" >&2; exit 1; }
  if [[ ! -f "$CONFIG" && ! -f "$EXAMPLE" ]]; then
    echo "缺少 agent.toml.example，无法创建 $CONFIG" >&2
    exit 1
  fi
  install -m 0755 -d "$(dirname "$INSTALL_BIN")" "$ETC_DIR"
  install -m 0755 "$BIN_SRC" "$INSTALL_BIN"
  if [[ ! -f "$CONFIG" ]]; then
    install -m 0644 "$EXAMPLE" "$CONFIG"
  fi
else
  echo "usage: $0 [--collector-assets <installed-agent> <config>]" >&2
  exit 2
fi

# Keep enforcement adjacent to the executable, matching its runtime resolver.
for hook in linux_isolate_host.sh linux_isolate_iptables.sh; do
  hook_src="${ROOT}/${hook}"
  if [[ ! -f "$hook_src" && -f "${ROOT}/../../scripts/${hook}" ]]; then
    hook_src="${ROOT}/../../scripts/${hook}"
  fi
  if [[ -f "$hook_src" ]]; then
    install -m 0755 "$hook_src" "$(dirname "$INSTALL_BIN")/${hook}"
  else
    echo "隔离脚本缺失: ${hook}; 旧包保留已安装脚本，隔离命令将明确失败而非模拟成功。" >&2
  fi
done

web_roots=(/var/www /usr/share/nginx/html /srv/www /opt/tomcat/webapps /var/lib/tomcat/webapps)
install -m 0755 -d "$LIB_DIR"
install -m 0755 -d "$COLLECTOR_DIR"
for asset in edr-ebpf-trace.sh edr-linux.bt; do
  if [[ "$preserve_ebpf_assets" == 0 && -f "${ROOT}/${asset}" ]]; then
    install -m 0755 "${ROOT}/${asset}" "${LIB_DIR}/${asset}"
  fi
done
# These paired assets are optional on older packages. The loader verifies the
# exact object digest compiled into the helper before loading kernel programs.
if [[ "$preserve_ebpf_assets" == 0 && -f "${ROOT}/edr_linux_file_write" && -f "${ROOT}/edr-linux-file-write.bpf.o" ]]; then
  install -m 0755 "${ROOT}/edr_linux_file_write" "${LIB_DIR}/edr_linux_file_write"
  install -m 0644 "${ROOT}/edr-linux-file-write.bpf.o" "${LIB_DIR}/edr-linux-file-write.bpf.o"
fi
for asset in forensic_collector forensic_collector_builtin velociraptor; do
  if [[ -f "${ROOT}/collector/${asset}" ]]; then
    install -m 0755 "${ROOT}/collector/${asset}" "${COLLECTOR_DIR}/${asset}"
  fi
done
if [[ "$preserve_ebpf_assets" == 0 && -f "${ROOT}/edr-linux.bt" ]]; then
  chmod 0644 "${LIB_DIR}/edr-linux.bt"
fi
if [[ "$preserve_ebpf_assets" == 0 && -f "${ROOT}/edr-agent-ebpf.service" ]]; then
  install -m 0644 "${ROOT}/edr-agent-ebpf.service" /etc/systemd/system/edr-agent-ebpf.service
fi
if [[ -f "$STRONG_PROFILE" ]]; then
  install -m 0755 -d "${ETC_DIR}/profiles"
  install -m 0644 "$STRONG_PROFILE" "${ETC_DIR}/profiles/linux_detection_strong.toml"
fi

if [[ "${EDR_ENABLE_STRONG_LINUX:-0}" == "1" ]]; then
  # Use the Agent's TOML parser on the actual installed config. Never replace
  # enrollment, trust or a pre-existing policy with a sample strong profile.
  config_report="${config_report:-$("$INSTALL_BIN" --config "$CONFIG" --config-test)}"
  case "$config_report" in
    'linux_collection inotify=1 auditd=1 ebpf=1') audit=1; ebpf=1 ;;
    'linux_collection inotify=1 auditd=1 ebpf=0') audit=1; ebpf=0 ;;
    'linux_collection inotify=1 auditd=0 ebpf=1') audit=0; ebpf=1 ;;
    *) echo "请在 $CONFIG 的 [collection] 开启 etw_enabled，并选择 auditd_enabled 或 ebpf_enabled。" >&2; exit 1 ;;
  esac
  if (( audit )); then
    command -v augenrules >/dev/null || { echo "auditd 采集缺少 augenrules" >&2; exit 1; }
    [[ -f "${ROOT}/edr-agent.rules" ]] || { echo "缺少 edr-agent.rules" >&2; exit 1; }
  fi
  if (( ebpf )); then
    command -v systemctl >/dev/null || { echo "eBPF 数据源需要 systemd" >&2; exit 1; }
    for asset in edr-ebpf-trace.sh edr-linux.bt edr-agent-ebpf.service; do
      [[ -f "${ROOT}/${asset}" ]] || { echo "eBPF 数据源缺少 $asset" >&2; exit 1; }
    done
    # The early candidate preflight owns compilation before asset mutation.
    :
  fi
  if (( ebpf )); then
    # Reuse the existing selected Web roots. The native loader independently
    # verifies each path in PID1's namespace and reports unsupported mounts.
    install -d -m 0755 "$ETC_DIR"
    writer_scopes=$(mktemp "${ETC_DIR}/.file-write.scopes.XXXXXX")
    trap 'rm -f -- "$writer_scopes"' EXIT
    for path in "${web_roots[@]}"; do
      [[ -d "$path" ]] || continue
      printf '%s\n' "$path" >> "$writer_scopes"
    done
    chmod 0600 "$writer_scopes"
    mv -f -- "$writer_scopes" "${ETC_DIR}/file-write.scopes"
    trap - EXIT
  fi
  if (( audit )); then
    install -m 0755 -d /etc/audit/rules.d
    rules=$(mktemp /etc/audit/rules.d/.edr-agent.XXXXXX)
    trap 'rm -f -- "$rules"' EXIT
    cat "${ROOT}/edr-agent.rules" > "$rules"
    # auditctl refuses watches on missing paths. Re-running the asset installer
    # also picks up Web servers provisioned after the Agent.
    for root in "${web_roots[@]}"; do
      if [[ -d "$root" ]]; then
        printf '%s\n' "-w $root -p wa -k edr_webroot" >> "$rules"
      fi
    done
    # A directory watch also observes first creation and atomic replacement.
    # Watching /etc for writes covers a previously absent ld.so.preload.
    printf '%s\n' '-w /etc -p wa -k edr_system_config' >> "$rules"
    for path in /usr/sbin/sshd /usr/lib*/libkeyutils.so* /usr/lib*/*/libkeyutils.so* \
                /usr/lib*/security/pam_unix.so /usr/lib*/*/security/pam_unix.so; do
      [[ -f "$path" && ! -L "$path" ]] || continue
      printf '%s\n' "-w $path -p wa -k edr_login_binary" >> "$rules"
    done
    for path in /root/.ssh /root/.aws /root/.kube /home/*/.ssh /home/*/.aws /home/*/.kube; do
      [[ -d "$path" && "$path" =~ ^/[a-zA-Z0-9._/-]+$ && "$(readlink -f -- "$path")" == "$path" ]] || continue
      printf '%s\n' "-w $path -p rwa -k edr_credentials" >> "$rules"
    done
    # Business data roots are selected by the operator to bound audit volume.
    if [[ -n "${EDR_AUDIT_DATA_DIRS:-}" ]]; then
      [[ "$EDR_AUDIT_DATA_DIRS" =~ ^/[a-zA-Z0-9._/-]+(:/[a-zA-Z0-9._/-]+)*$ ]] || { echo "EDR_AUDIT_DATA_DIRS 需要冒号分隔的绝对目录" >&2; exit 1; }
      IFS=: read -ra data_dirs <<< "$EDR_AUDIT_DATA_DIRS"
      for path in "${data_dirs[@]}"; do
        [[ -d "$path" && "$path" != / && "$(readlink -f -- "$path")" == "$path" ]] || { echo "无效的业务审计目录 $path" >&2; exit 1; }
        printf '%s\n' "-w $path -p wa -k edr_business_data" >> "$rules"
      done
    fi
    chmod 0640 "$rules"
    mv -f -- "$rules" /etc/audit/rules.d/edr-agent.rules
    trap - EXIT
    augenrules --load
  fi
  if (( ebpf )); then
    systemctl daemon-reload
    systemctl enable --now edr-agent-ebpf.service
  fi
fi

if ! command -v ss >/dev/null 2>&1; then
  echo "提示: 实时 Linux 网络 RTQ 需要 iproute2 (ss)；将尝试 netstat，两者均缺失时该查询返回采样失败，其他能力不受影响。" >&2
fi

echo "安装完成: ${INSTALL_BIN}"
echo "注册/写全 agent.toml 见仓库 docs/AGENT_INSTALLER.md；启动示例: ${INSTALL_BIN} --config $CONFIG"
echo "如需强采集，先按 profiles/linux_detection_strong.toml 配置采集项，再设置 EDR_ENABLE_STRONG_LINUX=1 安装数据源。"
