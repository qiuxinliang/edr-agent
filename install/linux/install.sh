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

web_roots=(/var/www /usr/share/nginx/html /srv/www /opt/tomcat/webapps /var/lib/tomcat/webapps)

asset_audit_rules() {
  local path
  local -a data_dirs
  for path in "${web_roots[@]}"; do
    if [[ -d "$path" ]]; then printf '%s\n' "-w $path -p wa -k edr_webroot"; fi
  done
  # Watching /etc for changes also covers first creation of ld.so.preload.
  printf '%s\n' '-w /etc -p wa -k edr_system_config'
  for path in /usr/sbin/sshd /usr/lib*/libkeyutils.so* /usr/lib*/*/libkeyutils.so* \
              /usr/lib*/security/pam_unix.so /usr/lib*/*/security/pam_unix.so; do
    if [[ -f "$path" && ! -L "$path" ]]; then printf '%s\n' "-w $path -p wa -k edr_login_binary"; fi
  done
  for path in /root/.ssh /root/.aws /root/.kube /home/*/.ssh /home/*/.aws /home/*/.kube; do
    if [[ -d "$path" && "$path" =~ ^/[a-zA-Z0-9._/-]+$ && "$(readlink -f -- "$path")" == "$path" ]]; then
      printf '%s\n' "-w $path -p rwa -k edr_credentials"
    fi
  done
  local -a emitted_data_dirs=()
  if [[ -n "${EDR_AUDIT_DATA_DIRS:-}" ]]; then
    [[ "$EDR_AUDIT_DATA_DIRS" =~ ^/[a-zA-Z0-9._/-]+(:/[a-zA-Z0-9._/-]+)*$ ]] ||
      { echo "EDR_AUDIT_DATA_DIRS 需要冒号分隔的绝对目录" >&2; return 1; }
    IFS=: read -ra data_dirs <<< "$EDR_AUDIT_DATA_DIRS"
    for path in "${data_dirs[@]}"; do
      [[ -d "$path" && "$path" != / && "$(readlink -f -- "$path")" == "$path" ]] ||
        { echo "无效的业务审计目录 $path" >&2; return 1; }
      printf '%s\n' "-w $path -p wa -k edr_business_data"
      emitted_data_dirs+=("$path")
    done
  fi
  if [[ "${EDR_AUDIT_AUTODETECT_DATA_MOUNTS:-0}" == "1" ]]; then
    local existing seen _ng_was=0
    local -a _auto_data_paths
    shopt -q nullglob && _ng_was=1
    shopt -s nullglob
    _auto_data_paths=(/data /data[0-9]* /srv /var/backups)
    (( _ng_was )) || shopt -u nullglob
    for path in "${_auto_data_paths[@]+"${_auto_data_paths[@]}"}"; do
      if [[ -d "$path" && ! -L "$path" && "$(readlink -f -- "$path")" == "$path" ]]; then
        seen=0
        for existing in "${emitted_data_dirs[@]+"${emitted_data_dirs[@]}"}"; do
          if [[ "$existing" == "$path" ]]; then seen=1; break; fi
        done
        if (( ! seen )); then
          printf '%s\n' "-w $path -p wa -k edr_business_data"
          emitted_data_dirs+=("$path")
        fi
      fi
    done
  fi
}

# Cover selected file targets without altering the host's existing audit policy.
manage_file_coverage() (
  set -eu
  export LC_ALL=C
  local mode="$1" dir=/etc/audit/rules.d key=edr_file_coverage
  local file="$dir/52-edr-file-coverage.rules" temp="" created=0
  local header='## Managed by edr-agent install.sh --configure-asset-coverage'
  local plan="" boot="" active="" before="" raw file_rule health
  case "$mode" in plan|enable|disable|status) ;; *) echo "expected plan, enable, disable or status" >&2; exit 2 ;; esac

  # Auditctl may print the legacy watch with either spelling for its key.
  normalize_owned() {
    awk -v key="$key" '
      ($0 ~ "(^|[ =])" key "($| )") {
        if(NF!=6 || $1!="-w" || $2!~/^\/[a-zA-Z0-9._\/-]+$/ || $2=="/" || $2~/\/\.\.?\/|\/\.\.?$/ ||
           $3!="-p" || $4!~/^(wa|aw|rwa|raw|war|wra|awr|arw)$/ ||
           !(($5=="-k" && $6==key) || ($5=="-F" && $6=="key=" key))) exit 1
        sub(/\/+$/, "", $2)
        if(seen[$2]++) exit 1
        print $2, (length($4)==2 ? "wa" : "rwa")
      }' | sort
  }
  read_active() {
    local lines
    lines=$(auditctl -l) || return 1
    active=$(normalize_owned <<<"$lines") || { echo "reserved audit key collision: $key" >&2; return 1; }
  }
  apply_watches() {
    local want="$1" changes path perm rc=0
    read_active || return 1
    changes=$(comm -23 <(printf '%s\n' "$active") <(printf '%s\n' "$want"))
    while read -r path perm; do
      [[ -n "$path" ]] || continue
      auditctl -W "$path" -p "$perm" -k "$key" || rc=1
    done <<<"$changes"
    [[ "$rc" == 0 ]] || return 1
    changes=$(comm -13 <(printf '%s\n' "$active") <(printf '%s\n' "$want"))
    while read -r path perm; do
      [[ -n "$path" ]] || continue
      auditctl -w "$path" -p "$perm" -k "$key" || rc=1
    done <<<"$changes"
    read_active && [[ "$active" == "$want" && "$rc" == 0 ]]
  }
  if [[ "$mode" == plan || "$mode" == enable ]]; then
    raw=$(asset_audit_rules) || exit 1
    plan=$(awk '
      NF!=6 || $1!="-w" || $2!~/^\/[a-zA-Z0-9._\/-]+$/ || $2=="/" || $3!="-p" ||
        $4!~/^(wa|rwa)$/ || $5!="-k" {exit 1}
      !seen[$2] || $4=="rwa" {seen[$2]=$4}
      END {for(p in seen) print p,seen[p]}' <<<"$raw" | sort) ||
      { echo "invalid file scope in audit plan" >&2; exit 1; }
    if [[ "$mode" == plan ]]; then printf '%s\n' "$plan"; exit 0; fi
  fi
  [[ -d "$dir" && ! -L "$dir" && "$(stat -c %u "$dir")" == 0 &&
     $((8#$(stat -c %a "$dir") & 0022)) == 0 ]] ||
    { echo "expected an administrator-owned audit rules directory" >&2; exit 1; }
  exec 9<"$dir"
  flock -n 9 || { echo "audit configuration is busy" >&2; exit 1; }
  trap '[[ -z "$temp" ]] || rm -f -- "$temp"' EXIT
  if [[ -e "$file" || -L "$file" ]]; then
    [[ -f "$file" && ! -L "$file" && "$(stat -c %u "$file")" == 0 &&
       $((8#$(stat -c %a "$file") & 0022)) == 0 && "$(head -n 1 "$file")" == "$header" ]] ||
      { echo "existing audit fragment is unrecognized; preserving $file" >&2; exit 1; }
    boot=$(normalize_owned <"$file") || exit 1
    [[ -n "$boot" ]] && cmp -s "$file" <(printf '%s\n' "$header"; awk -v k="$key" '{print "-w "$1" -p "$2" -k "k}' <<<"$boot") ||
      { echo "unexpected entries in audit fragment; preserving $file" >&2; exit 1; }
  fi
  for file_rule in "$dir"/*.rules; do
    [[ -f "$file_rule" && "$file_rule" != "$file" ]] || continue
    if grep -Eq "(^|[[:space:]=])$key([[:space:]]|$)" "$file_rule"; then
      echo "reserved file coverage key is declared in $file_rule" >&2; exit 1
    fi
  done
  read_active || exit 1
  before="$active"
  if [[ -n "$(comm -23 <(printf '%s\n' "$active") <(printf '%s\n' "$boot"))" ]]; then
    echo "active file coverage has no owned boot fragment" >&2; exit 1
  fi
  if [[ "$mode" == status ]]; then
    awk 'NF {n++} END {print "persistent_watches=" n+0}' <<<"$boot"
    awk 'NF {n++} END {print "active_watches=" n+0}' <<<"$active"
    auditctl -s
    exit
  fi
  if [[ "$mode" == disable && -z "$boot" ]]; then exit 0; fi
  if [[ "$mode" == enable && -n "$boot" && "$boot" != "$plan" ]]; then
    echo "selected paths changed; disable the existing file coverage before applying the new plan" >&2; exit 1
  fi
  if [[ "$mode" == enable && "$active" == "$plan" ]]; then exit 0; fi
  health=$(auditctl -s) || exit 1
  [[ "$(awk '$1=="enabled" {print $2}' <<<"$health")" == 1 ]] ||
    { echo "audit configuration must be enabled and mutable to change file coverage" >&2; exit 1; }
  if [[ "$mode" == enable ]]; then
    systemctl is-active --quiet auditd.service && systemctl show -p ExecStartPost auditd.service |
      grep -Eq 'augenrules[[:space:]]+--load([[:space:];}]|$)' ||
      { echo "active auditd with an augenrules boot source is required" >&2; exit 1; }
    if [[ -z "$boot" ]]; then
      temp=$(mktemp "$dir/.edr-file-coverage.XXXXXX")
      printf '%s\n' "$header" >"$temp"
      awk -v k="$key" '{print "-w "$1" -p "$2" -k "k}' <<<"$plan" >>"$temp"
      chmod 0640 "$temp" && ln "$temp" "$file" || exit 1
      created=1
    fi
  fi
  if apply_watches "$plan" && { [[ "$mode" == enable ]] || rm -- "$file"; }; then
    printf 'managed file audit %s complete\n' "$mode"
    exit 0
  fi
  echo "file audit $mode failed; restoring prior kernel watches" >&2
  if apply_watches "$before" && { (( ! created )) || rm -- "$file"; }; then
    echo "prior file audit watches restored" >&2
  else
    echo "file audit recovery failed; inspect $file and auditctl -l before retry" >&2
  fi
  exit 1
)

if [[ "${1:-}" == --configure-asset-coverage ]]; then
  [[ $# == 2 ]] || { echo "usage: install.sh --configure-asset-coverage {plan|status|enable|disable}" >&2; exit 2; }
  manage_file_coverage "$2"
  exit $?
fi

# An existing Agent may already read auditd without owning the rest of the host's
# kernel audit policy. This mode is also usable directly from the native ZIP.
manage_audit_source() (
  set -eu
  local source="$1" mode="$2" dir=/etc/audit/rules.d tmp="" runtime stored=0
  local key file calls label filter old_mask=0 want=0 created=0 rc=0 enabled
  local -a filters
  case "$mode" in enable|disable|status) ;; *) echo "expected enable, disable or status" >&2; exit 2 ;; esac
  if [[ "$source" == --network-audit ]]; then
    case "$(uname -m)" in x86_64|aarch64) ;; *) echo "unsupported native connect audit ABI" >&2; exit 1 ;; esac
    key=edr_net_connect; file="$dir/50-edr-network-connect.rules"; label=network
    calls=connect; filters=(exit=0 exit=-115)
  else
    if [[ "$mode" == enable ]]; then
      if [[ "${EDR_ALLOW_CAPABILITY_BIRTH_AUDIT:-0}" == "1" ]]; then
        case "$(uname -m)" in x86_64|aarch64) ;; *) echo "unsupported native process birth audit ABI" >&2; exit 1 ;; esac
      elif ! { [[ "$(uname -m)" == x86_64 ]] &&
          grep -Eq '^CentOS Linux release 7\.9([. ]|$)' /etc/centos-release 2>/dev/null; }; then
        echo "managed process birth source requires CentOS 7.9 x86_64" >&2; exit 1
      fi
    fi
    key=edr_proc_fork; file="$dir/51-edr-process-fork.rules"; label="process birth"
    calls=clone,fork,vfork; filters=(success=1)
  fi
  local full_mask=$(( (1 << ${#filters[@]}) - 1 ))
  [[ -d "$dir" && ! -L "$dir" && "$(stat -c %u "$dir")" == 0 && $((8#$(stat -c %a "$dir") & 0022)) == 0 ]] ||
    { echo "expected an administrator-owned audit rules directory" >&2; exit 1; }
  exec 9<"$dir"
  flock -n 9 || { echo "audit configuration is busy" >&2; exit 1; }
  trap '[[ -z "$tmp" ]] || rm -f -- "$tmp"' EXIT

  fragment() {
    printf '## Managed by edr-agent install.sh %s\n' "$source"
    for filter in "${filters[@]}"; do
      printf '%s\n' "-a always,exit -F arch=b64 -S $calls -F $filter -k $key"
    done
  }
  # Accept equivalent auditctl -l spellings, irrespective of field order.
  # An unrelated process/user filter cannot establish system-wide coverage.
  classify() {
    awk -v key="$key" -v source="$source" '
      function contains(list,name) {return index("," list ",","," name ",")!=0}
      !/^(-a|-A|-w) / {next}
      {
        action=""; arch=""; calls=""; outcome=""; success=""; owner=""; other=0
        for(i=1;i<=NF;i++) {
          if($i=="-a" || $i=="-A") action=$(++i)
          else if($i=="-S") calls=calls (calls ? "," : "") $(++i)
          else if($i=="-k") owner=$(++i)
          else if($i=="-F") {
            f=$(++i)
            if(f ~ /^arch=/) arch=substr(f,6)
            else if(f ~ /^exit=/) outcome=substr(f,6)
            else if(f ~ /^success=/) success=substr(f,9)
            else if(f ~ /^key=/) owner=substr(f,5)
            else other=1
          } else other=1
        }
        native=(arch=="b64" || arch=="c000003e" || (source=="--network-audit" && arch=="c00000b7"))
        always=(action=="always,exit" || action=="exit,always")
        network=(source=="--network-audit")
        forks=contains(calls,"clone")+contains(calls,"fork")+contains(calls,"vfork")
        overlaps=(calls=="all" || (network ? contains(calls,"connect") : forks>0))
        compatible=(arch=="" || native)
        never_task=(action=="never,task" || action=="task,never")
        never_exit=(action=="never,exit" || action=="exit,never")
        birth_result=(success!="0" && success!="no" && (outcome=="" || outcome+0>0))
        if(compatible && (never_task || (never_exit && overlaps)) &&
           (network ? (!other && outcome=="" && success=="") : birth_result)) print "suppressed"
        if(owner==key) {
          state=""
          if(native && always && !other) {
            if(network && calls=="connect" && success=="") {
              if(outcome=="0") state="owned0"
              else if(outcome=="-115" || outcome=="-EINPROGRESS") state="owned1"
            } else if(!network && forks==3 && split(calls,parts,",")==3 && outcome=="" &&
                      (success=="1" || success=="yes")) state="owned0"
          }
          if(!state || seen[state]++) print "collision"
          else print state
        } else if((native || (!network && arch=="")) && always && overlaps) {
          if(network && !other && outcome=="" && success=="") print "broad"
          # The birth collector requires its own key. A preceding overlapping
          # successful fork rule can take ownership of the event in the kernel.
          else if(!network && birth_result) print "broad"
        }
      }'
  }
  has() { grep -qx -- "$2" <<<"$1"; }
  read_runtime() {
    local loaded
    loaded=$(auditctl -l) || return 1
    runtime=$(classify <<<"$loaded") || return 1
    ! has "$runtime" collision || { echo "reserved audit key is used by another rule" >&2; return 1; }
  }
  mask() {
    local bits=0 i
    for i in "${!filters[@]}"; do if has "$runtime" "owned$i"; then bits=$((bits | 1 << i)); fi; done
    printf '%s' "$bits"
  }
  apply_mask() {
    local desired="$1" keep_going="$2" i op failed=0
    for i in "${!filters[@]}"; do
      read_runtime || return 1
      if has "$runtime" "owned$i"; then
        (( desired & 1 << i )) && continue
        op=-d
      else
        (( desired & 1 << i )) || continue
        op=-a
      fi
      if ! auditctl "$op" always,exit -F arch=b64 -S "$calls" -F "${filters[i]}" -k "$key"; then
        failed=1; (( keep_going )) || return 1
      fi
    done
    read_runtime && [[ "$(mask)" == "$desired" && "$failed" == 0 ]]
  }

  if [[ -e "$file" || -L "$file" ]]; then
    [[ -f "$file" && ! -L "$file" && "$(stat -c %u "$file")" == 0 &&
       $((8#$(stat -c %a "$file") & 0022)) == 0 ]] && cmp -s "$file" <(fragment) ||
      { echo "existing audit fragment is unrecognized; preserving it" >&2; exit 1; }
    stored=1
  fi
  read_runtime || exit 1
  old_mask=$(mask)
  if (( !stored && old_mask )); then echo "active audit key has no owned fragment" >&2; exit 1; fi
  local f all="" text
  for f in "$dir"/*.rules; do
    [[ -e "$f" && "$f" != "$file" ]] || continue
    text=$(classify < "$f") || exit 1
    all+="$text"$'\n'
  done
  if has "$all" collision || has "$all" owned0 || has "$all" owned1; then
    echo "reserved audit key declared in another persistent rules file" >&2; exit 1
  fi
  local external_live=0 external_boot=0
  if has "$runtime" broad; then external_live=1; fi
  if has "$all" broad; then external_boot=1; fi
  local health
  health=$(auditctl -s) || exit 1
  enabled=$(awk '$1=="enabled" {print $2}' <<<"$health")
  if [[ "$mode" == status ]]; then
    printf 'managed_fragment=%s active_success=%s' "$stored" "$((old_mask & 1))"
    if [[ "$source" == --network-audit ]]; then printf ' active_in_progress=%s' "$((old_mask >> 1))"; fi
    printf ' external_runtime=%s external_persistent=%s\n' "$external_live" "$external_boot"
    awk '$1 ~ /^(enabled|lost|backlog|backlog_limit|rate_limit)$/ {print "audit_"$1"="$2}' <<<"$health"
    exit 0
  fi
  if [[ "$mode" == disable && "$stored" == 0 ]]; then echo "no managed $label audit source"; exit 0; fi
  if [[ "$mode" == enable ]]; then
    [[ "$enabled" == 1 || "$enabled" == 2 ]] || { echo "kernel auditing is disabled" >&2; exit 1; }
    systemctl is-active --quiet auditd.service && systemctl show -p ExecStartPost auditd.service |
      grep -Eq 'augenrules[[:space:]]+--load([[:space:];}]|$)' ||
      { echo "active auditd with an augenrules --load boot source is required" >&2; exit 1; }
    if has "$runtime" suppressed || has "$all" suppressed; then
      echo "existing audit policy suppresses the native $label source; reconcile its owner" >&2; exit 1
    fi
    if [[ "$source" == --process-birth-audit ]] && (( external_live || external_boot )); then
      echo "another fork audit filter can shadow the required $key; reconcile its owner" >&2; exit 1
    fi
    if (( !stored && (external_live || external_boot) )); then
      if (( external_live && external_boot )); then echo "covered by existing unfiltered connect auditing"; exit 0; fi
      echo "existing connect audit differs between kernel and boot configuration; reconcile its owner" >&2; exit 1
    fi
    if (( stored && old_mask == full_mask )); then echo "managed $label audit already active"; exit 0; fi
    want=$full_mask
  fi
  [[ "$enabled" == 1 ]] || { echo "audit configuration must be enabled and mutable to change rules" >&2; exit 1; }
  if (( want && !stored )); then
    tmp=$(mktemp "$dir/.edr-audit-source.XXXXXX")
    fragment > "$tmp" && chmod 0640 "$tmp" && ln "$tmp" "$file" || exit 1
    created=1
  fi
  # All changes are addressable by their exact filter and private key. Never
  # reload/clear the host ruleset. The boot loader consumes the fragment.
  apply_mask "$want" 0 || rc=$?
  if (( !rc && !want )); then rm -- "$file" || rc=$?; fi
  if (( rc )); then
    echo "$label audit $mode failed; restoring the prior kernel rules" >&2
    local recovery=0
    apply_mask "$old_mask" 1 || recovery=1
    if (( !recovery && created )); then rm -- "$file" || recovery=1; fi
    if (( recovery )); then echo "$label audit recovery failed; inspect $file and auditctl -l before retry" >&2; fi
    exit "$rc"
  fi
  printf 'managed %s audit %s complete; prior host rules preserved\n' "$label" "$mode"
)

if [[ "${1:-}" == --network-audit || "${1:-}" == --process-birth-audit ]]; then
  [[ $# == 2 ]] || { echo "usage: install.sh $1 {status|enable|disable}" >&2; exit 2; }
  manage_audit_source "$1" "$2"
  exit $?
fi

if [[ "${1:-}" == --probe-capabilities ]]; then
  probe_bin="$BIN_SRC"
  [[ -x "$probe_bin" ]] || probe_bin="$INSTALL_BIN"
  if [[ -x "$probe_bin" ]]; then
    exec "$probe_bin" --probe-capabilities
  fi
  echo "no executable edr_agent found for --probe-capabilities" >&2
  exit 1
fi

install_btf_file() {
  local src="$1" release="${2:-$(uname -r)}" btf_dir="${EDR_BTF_DIR:-/etc/edr-agent/btf}"
  [[ -f "$src" && ! -L "$src" ]] || { echo "BTF source must be a regular file: $src" >&2; exit 1; }
  [[ -n "$release" && "${#release}" -le 128 && "$release" =~ ^[A-Za-z0-9._+-]+$ && "$release" != *..* ]] ||
    { echo "invalid kernel release name for BTF installation: $release" >&2; exit 1; }
  local magic size
  size=$(wc -c < "$src" | tr -d ' ')
  [[ "$size" =~ ^[0-9]+$ && "$size" -ge 24 ]] || { echo "BTF file is too small or unreadable: $src" >&2; exit 1; }
  magic=$(od -An -tx1 -N2 "$src" | tr -d ' \n')
  [[ "$magic" == "9feb" || "$magic" == "eb9f" ]] || { echo "invalid BTF magic bytes ($magic): $src" >&2; exit 1; }
  install -m 0755 -d "$btf_dir"
  local tmp
  tmp=$(mktemp "$btf_dir/.btf.XXXXXX")
  trap 'rm -f -- "$tmp"' EXIT
  cp -- "$src" "$tmp"
  chmod 0644 "$tmp"
  mv -f -- "$tmp" "$btf_dir/${release}.btf"
  trap - EXIT
  printf 'installed BTF %s/%s.btf\n' "$btf_dir" "$release"
}

if [[ "${1:-}" == --install-btf ]]; then
  [[ $# == 2 || $# == 3 ]] || { echo "usage: install.sh --install-btf <btf-file> [<kernel-release>]" >&2; exit 2; }
  install_btf_file "$2" "${3:-}"
  exit $?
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
if { [[ -e "${ROOT}/edr_linux_ebpf_probe" ]] && [[ ! -f "${ROOT}/edr-linux-ebpf-probe.bpf.o" ]]; } ||
   { [[ -e "${ROOT}/edr-linux-ebpf-probe.bpf.o" ]] && [[ ! -f "${ROOT}/edr_linux_ebpf_probe" ]]; }; then
  echo "incomplete native Linux eBPF core probe assets" >&2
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
      local has_native_core=0
      if [[ -f "${ROOT}/edr_linux_ebpf_probe" && -f "${ROOT}/edr-linux-ebpf-probe.bpf.o" ]]; then
        has_native_core=1
      fi
      [[ -f "${ROOT}/edr-ebpf-trace.sh" && ( "$has_native_core" == 1 || -f "${ROOT}/edr-linux.bt" ) ]] || { echo "missing candidate Linux probe assets" >&2; return 1; }
      if [[ "$has_native_core" == 1 ]]; then
        EDR_EBPF_CORE_BIN="${ROOT}/edr_linux_ebpf_probe" \
        EDR_EBPF_CORE_OBJECT="${ROOT}/edr-linux-ebpf-probe.bpf.o" \
        EDR_EBPF_PROGRAM="${ROOT}/edr-linux.bt" \
        bash "${ROOT}/edr-ebpf-trace.sh" --check || return
      else
        EDR_EBPF_PROGRAM="${ROOT}/edr-linux.bt" bash "${ROOT}/edr-ebpf-trace.sh" --check || return
      fi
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
  if [[ -d "${ROOT}/runtime/lib" ]]; then
    install_portable_runtime() {
      local src_root="$1" dst_root="$2" _rt_stage _rt_backup=""
      _copy_runtime_tree() {
        local sdir="$1" ddir="$2" entry base
        local _ng=0 _dg=0
        shopt -q nullglob && _ng=1
        shopt -q dotglob && _dg=1
        shopt -s nullglob dotglob
        mkdir -p -- "$ddir"
        chmod 0755 "$ddir"
        for entry in "$sdir"/*; do
          base="${entry##*/}"
          if [[ -L "$entry" ]]; then
            echo "便携运行时包含非法符号链接: $entry" >&2
            (( _ng )) || shopt -u nullglob
            (( _dg )) || shopt -u dotglob
            return 1
          elif [[ -d "$entry" ]]; then
            _copy_runtime_tree "$entry" "$ddir/$base" || {
              (( _ng )) || shopt -u nullglob
              (( _dg )) || shopt -u dotglob
              return 1
            }
          elif [[ -f "$entry" ]]; then
            install -m 0644 -- "$entry" "$ddir/$base" || {
              (( _ng )) || shopt -u nullglob
              (( _dg )) || shopt -u dotglob
              return 1
            }
            if [[ -x "$entry" || "$sdir" == "${src_root}/bin" || "$base" == *.so || "$base" == *.so.* ]]; then
              chmod 0755 "$ddir/$base"
            fi
          fi
        done
        (( _ng )) || shopt -u nullglob
        (( _dg )) || shopt -u dotglob
      }
      install -m 0755 -d /usr/local/edr-agent
      _rt_stage=$(mktemp -d /usr/local/edr-agent/.runtime.stage.XXXXXX)
      _rt_cleanup() {
        if [[ -n "${_rt_stage:-}" && -e "$_rt_stage" ]]; then rm -rf -- "$_rt_stage"; fi
        if [[ -n "${_rt_backup:-}" && -e "$_rt_backup" ]]; then rm -rf -- "$_rt_backup"; fi
      }
      trap _rt_cleanup RETURN
      _copy_runtime_tree "$src_root" "$_rt_stage" || return 1
      if [[ -e "$dst_root" || -L "$dst_root" ]]; then
        _rt_backup="/usr/local/edr-agent/.runtime.bak.$$"
        mv -- "$dst_root" "$_rt_backup" || return 1
      fi
      if ! mv -- "$_rt_stage" "$dst_root"; then
        if [[ -n "$_rt_backup" && -e "$_rt_backup" ]]; then
          mv -- "$_rt_backup" "$dst_root" || true
          _rt_backup=""
        fi
        return 1
      fi
      _rt_stage=""
      if [[ -n "$_rt_backup" && -e "$_rt_backup" ]]; then
        rm -rf -- "$_rt_backup"
        _rt_backup=""
      fi
    }
    install_portable_runtime "${ROOT}/runtime" /usr/local/edr-agent/runtime
  fi
  install -m 0755 "$BIN_SRC" "$INSTALL_BIN"
  if [[ ! -f "$CONFIG" ]]; then
    install -m 0600 "$EXAMPLE" "$CONFIG"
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
if [[ "$preserve_ebpf_assets" == 0 && -f "${ROOT}/edr_linux_ebpf_probe" && -f "${ROOT}/edr-linux-ebpf-probe.bpf.o" ]]; then
  install -m 0755 "${ROOT}/edr_linux_ebpf_probe" "${LIB_DIR}/edr_linux_ebpf_probe"
  install -m 0644 "${ROOT}/edr-linux-ebpf-probe.bpf.o" "${LIB_DIR}/edr-linux-ebpf-probe.bpf.o"
fi
if [[ "$preserve_ebpf_assets" == 0 && -f "${ROOT}/edr_linux_fanotify_writer" ]]; then
  install -m 0755 "${ROOT}/edr_linux_fanotify_writer" "${LIB_DIR}/edr_linux_fanotify_writer"
fi
write_file_write_scopes() {
  local include_web_roots="$1" allow_empty="$2" scopes_tmp _p
  local -a _fw_dirs
  install -d -m 0755 "${ETC_DIR}"
  scopes_tmp=$(mktemp "${ETC_DIR}/.file-write.scopes.XXXXXX")
  trap 'rm -f -- "$scopes_tmp"' RETURN
  : > "$scopes_tmp"
  if [[ "$include_web_roots" == "1" ]]; then
    for _p in "${web_roots[@]}"; do
      if [[ -d "$_p" ]]; then
        grep -qxF "$_p" "$scopes_tmp" || printf '%s\n' "$_p" >> "$scopes_tmp"
      fi
    done
  fi
  if [[ -n "${EDR_AUDIT_DATA_DIRS:-}" ]]; then
    IFS=: read -ra _fw_dirs <<< "$EDR_AUDIT_DATA_DIRS"
    for _p in "${_fw_dirs[@]}"; do
      if [[ -d "$_p" && "$_p" != / && "$(readlink -f -- "$_p")" == "$_p" ]]; then
        grep -qxF "$_p" "$scopes_tmp" || printf '%s\n' "$_p" >> "$scopes_tmp"
      fi
    done
  fi
  if [[ "${EDR_AUDIT_AUTODETECT_DATA_MOUNTS:-0}" == "1" ]]; then
    local _ng_was=0
    local -a _auto_scope_paths
    shopt -q nullglob && _ng_was=1
    shopt -s nullglob
    _auto_scope_paths=(/data /data[0-9]* /srv /var/backups /var/lib/mysql /var/lib/postgresql)
    (( _ng_was )) || shopt -u nullglob
    for _p in "${_auto_scope_paths[@]+"${_auto_scope_paths[@]}"}"; do
      if [[ -d "$_p" && ! -L "$_p" && "$(readlink -f -- "$_p")" == "$_p" ]]; then
        grep -qxF "$_p" "$scopes_tmp" || printf '%s\n' "$_p" >> "$scopes_tmp"
      fi
    done
  fi
  if [[ "$allow_empty" == "1" || -s "$scopes_tmp" ]]; then
    chmod 0600 "$scopes_tmp"
    mv -f -- "$scopes_tmp" "${ETC_DIR}/file-write.scopes"
  else
    rm -f -- "$scopes_tmp"
  fi
  trap - RETURN
}

if [[ "${EDR_AUDIT_AUTODETECT_DATA_MOUNTS:-0}" == "1" || -n "${EDR_AUDIT_DATA_DIRS:-}" ]]; then
  write_file_write_scopes 0 0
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
  if [[ -d /etc/systemd/system ]] || command -v systemctl >/dev/null 2>&1; then
    install -D -m 0644 "${ROOT}/edr-agent-ebpf.service" /etc/systemd/system/edr-agent-ebpf.service
    _ebpf_krel=$(uname -r 2>/dev/null || echo "0.0")
    _ebpf_kmaj=${_ebpf_krel%%.*}
    _ebpf_krest=${_ebpf_krel#*.}
    _ebpf_kmin=${_ebpf_krest%%.*}
    _ebpf_kmin=${_ebpf_kmin%%-*}
    if [[ "$_ebpf_kmaj" =~ ^[0-9]+$ && "$_ebpf_kmin" =~ ^[0-9]+$ ]] &&
       (( _ebpf_kmaj < 4 || (_ebpf_kmaj == 4 && _ebpf_kmin < 20) )); then
      install -d -m 0755 /etc/systemd/system/edr-agent-ebpf.service.d
      cat >/etc/systemd/system/edr-agent-ebpf.service.d/10-fanotify-mount-ns.conf <<'DROPIN'
[Service]
ProtectSystem=false
ProtectHome=false
PrivateTmp=false
DROPIN
      chmod 0644 /etc/systemd/system/edr-agent-ebpf.service.d/10-fanotify-mount-ns.conf
    fi
  fi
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
    for asset in edr-ebpf-trace.sh edr-agent-ebpf.service; do
      [[ -f "${ROOT}/${asset}" ]] || { echo "eBPF 数据源缺少 $asset" >&2; exit 1; }
    done
    if ! { [[ -f "${ROOT}/edr_linux_ebpf_probe" && -f "${ROOT}/edr-linux-ebpf-probe.bpf.o" ]] || [[ -f "${ROOT}/edr-linux.bt" ]]; }; then
      echo "eBPF 数据源缺少原生 CO-RE 探针 (edr_linux_ebpf_probe + edr-linux-ebpf-probe.bpf.o) 或 edr-linux.bt" >&2
      exit 1
    fi
    # The early candidate preflight owns compilation before asset mutation.
    :
  fi
  if (( ebpf )); then
    # Reuse the existing selected Web roots (plus any configured data mounts).
    # The native loader independently verifies each path in PID1's namespace
    # and reports unsupported mounts.
    write_file_write_scopes 1 1
  fi
  if (( audit )); then
    if command -v auditctl >/dev/null 2>&1; then
      audit_state=$(auditctl -s 2>/dev/null || true)
      if printf '%s\n' "$audit_state" | grep -Eq '^enabled[[:space:]]+2([[:space:]]|$)'; then
        echo "auditd 规则处于不可变模式 (enabled 2)，请先解除或通过重启流程更新 /etc/audit/rules.d/edr-agent.rules。" >&2
        exit 1
      fi
    fi
    install -m 0755 -d /etc/audit/rules.d
    rules=$(mktemp /etc/audit/rules.d/.edr-agent.XXXXXX)
    rules_bak=""
    cleanup_audit_rules() {
      rm -f -- "$rules"
      if [[ -n "$rules_bak" ]]; then rm -f -- "$rules_bak"; fi
    }
    trap cleanup_audit_rules EXIT
    krel=$(uname -r 2>/dev/null || echo "0.0")
    kmaj=${krel%%.*}
    krest=${krel#*.}
    kmin=${krest%%.*}
    kmin=${kmin%%-*}
    has_execveat=1
    if [[ "$kmaj" =~ ^[0-9]+$ && "$kmin" =~ ^[0-9]+$ ]]; then
      if (( kmaj < 3 || (kmaj == 3 && kmin < 19) )); then
        has_execveat=0
      fi
    fi
    while IFS= read -r rline || [[ -n "$rline" ]]; do
      if [[ "$has_execveat" == 0 && "$rline" == *execveat* ]]; then
        rline=$(printf '%s' "$rline" | sed -E 's/,execveat\b//g; s/\bexecveat,//g; s/-S execveat([[:space:]]|$)//g')
      fi
      if [[ ! -d /etc/cron.d && "$rline" =~ ^-w[[:space:]]+/etc/cron\.d/?([[:space:]]|$) ]]; then
        continue
      fi
      printf '%s\n' "$rline" >> "$rules"
    done < "${ROOT}/edr-agent.rules"
    asset_audit_rules >> "$rules"
    chmod 0640 "$rules"
    target_rules="/etc/audit/rules.d/edr-agent.rules"
    had_target_rules=0
    if [[ -f "$target_rules" ]]; then
      rules_bak=$(mktemp /etc/audit/rules.d/.edr-agent.bak.XXXXXX)
      cp -p "$target_rules" "$rules_bak"
      had_target_rules=1
    fi
    mv -f -- "$rules" "$target_rules"
    if ! augenrules --load; then
      if [[ "$had_target_rules" == 1 && -n "$rules_bak" && -f "$rules_bak" ]]; then
        mv -f -- "$rules_bak" "$target_rules"
        rules_bak=""
      else
        rm -f -- "$target_rules"
      fi
      echo "auditd 规则加载失败，已回滚 $target_rules。" >&2
      exit 1
    fi
    cleanup_audit_rules
    trap - EXIT
  fi
  if (( ebpf )); then
    systemctl daemon-reload
    systemctl enable --now edr-agent-ebpf.service
  fi
fi

if ! command -v ss >/dev/null 2>&1; then
  echo "提示: 缺少 iproute2 (ss)，实时 Linux 网络 RTQ 将自动回退原生 /proc/net 采样（或 netstat），其他能力不受影响。" >&2
fi

if [[ "${EDR_INSTALL_SYSTEMD_SERVICE:-0}" == "1" ]] && [[ -d /etc/systemd/system || -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1; then
  install -m 0700 -d /var/lib/edr /var/log/edr-agent
  _edr_ca_line=""
  for _edr_ca in /etc/pki/tls/certs/ca-bundle.crt /etc/ssl/certs/ca-certificates.crt /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/ssl/cert.pem; do
    if [[ -f "$_edr_ca" && -r "$_edr_ca" ]]; then
      _edr_ca_line="Environment=\"SSL_CERT_FILE=${_edr_ca}\""
      break
    fi
  done
  cat >/etc/systemd/system/edr-agent.service <<UNITEOF
[Unit]
Description=EDR Agent
After=network-online.target auditd.service edr-agent-ebpf.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=/var/lib/edr
${_edr_ca_line}
ExecStart=${INSTALL_BIN} --config ${CONFIG}
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNITEOF
  chmod 0644 /etc/systemd/system/edr-agent.service
  systemctl daemon-reload
  systemctl enable --now edr-agent.service
fi

echo "安装完成: ${INSTALL_BIN}"
echo "注册/写全 agent.toml 见仓库 docs/AGENT_INSTALLER.md；启动示例: ${INSTALL_BIN} --config $CONFIG"
echo "如需强采集，先按 profiles/linux_detection_strong.toml 配置采集项，再设置 EDR_ENABLE_STRONG_LINUX=1 安装数据源。"
