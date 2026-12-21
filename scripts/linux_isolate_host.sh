#!/usr/bin/env bash
# edr.isolation.observation.v2
if [[ ${1:-} == observe ]]; then
 shift
 # Observe the product's current firewall enforcement. Recovery belongs to the
 # action scripts and must never run as part of a status observation.
 set -euo pipefail
 export LC_ALL=C
 umask 077

 report() {
  printf '{"schema":"edr.isolation.observation.v2","state":"%s","restoration_verified":%s,"reason":"%s"}\n' "$1" "${3:-false}" "$2"
 }
 unknown() { report unknown os_state_unverified; exit 0; }

 [[ $# = 0 && $(id -u) = 0 && ${EDR_ISOLATE_DRY_RUN:-0} != 1 ]] || unknown
 state=${EDR_ISOLATE_STATE_PATH:-/var/lib/fdsecurity/isolation/state}
 prefix=${EDR_ISOLATE_RULE_PREFIX:-EDR-Isolate}
 table=$(printf '%s' "$prefix" | tr '[:upper:]-' '[:lower:]_')
 chain=$(printf '%s' "$prefix" | tr '[:lower:]-' '[:upper:]_')
 [[ $state = /* && $state != *$'\n'* && $table =~ ^[a-z_][a-z0-9_]{0,62}$ && $chain =~ ^[A-Z_][A-Z0-9_]{0,18}$ ]] || unknown
 input=${chain}_IN
 output=${chain}_OUT

 safe_owner() {
  local mode
  [[ $(stat -c %u "$1") = 0 ]] || return 1
  mode=$(stat -c %a "$1") || return 1
  [[ $mode =~ ^[0-7]{1,4}$ ]] && (( (8#$mode & 0022) == 0 ))
 }
 ancestor=$state
 while :; do
  ancestor=$(dirname "$ancestor")
  [[ $ancestor != / ]] || break
  [[ ! -L $ancestor ]] || unknown
  if [[ -e $ancestor ]]; then [[ -d $ancestor ]] && safe_owner "$ancestor" || unknown; fi
 done
 for file in "$state" "$state.lock"; do
  [[ ! -L $file ]] || unknown
  if [[ -e $file ]]; then
   [[ -f $file && $(stat -c %h "$file") = 1 ]] && safe_owner "$file" || unknown
  fi
 done
 # Existing actions take the exclusive lock before inspecting or changing rules.
 # A never-isolated installation has no lock. Observe without creating one and
 # reject the sample if a concurrent action creates its first lock.
 locked=0
 if [[ -e $state.lock ]]; then
  exec 9<"$state.lock" || unknown
  flock -sn 9 || unknown
  locked=1
 else
  [[ ! -e $state ]] || unknown
 fi
 work=$(mktemp -d) || unknown
 trap 'rm -rf -- "$work"' EXIT
 field() { if [[ -f $state ]]; then sed -n "s/^$1=//p" "$state"; fi; }
 if [[ -e $state ]]; then
  size=$(stat -c %s "$state") || unknown
  [[ $size =~ ^[0-9]+$ ]] && (( size <= 16384 )) || unknown
 fi
 engine=$(field engine) || unknown
 phase=$(field phase) || unknown

 # Bound output even on hosts with unusually large administrator rulesets.
 capture() { local file=$1; shift; (ulimit -f 4096; "$@") >"$file" 2>/dev/null; }
 module_inactive() {
  local config="/boot/config-$(uname -r)"
  [[ -r /proc/modules && -d /sys/module && ! -e /sys/module/$1 && -r $config ]] &&
   grep -Eq "^CONFIG_$2=m$|^# CONFIG_$2 is not set$" "$config"
 }
 if module_inactive nf_tables NF_TABLES; then
  : >"$work/nft"
 elif command -v nft >/dev/null; then
  capture "$work/nft" nft -s list ruleset || unknown
 else
  unknown
 fi
 scopes=$(awk -v table="$table" -v in_chain="$input" -v out_chain="$output" '
  $1 == "table" {
    owned = ($2 == "inet" && $3 == table)
    if (owned) ++native
  }
  !owned && /comment "fdsecurity:/ { alternate=1 }
  !owned && ($1 == "chain" || $1 == "jump" || $1 == "goto") && ($2 == in_chain || $2 == out_chain) { compat=1 }
  END { print native+0, compat+0, alternate+0 }
 ' "$work/nft") || unknown
 read -r native compat alternate <<<"$scopes" || unknown
 [[ $alternate = 0 && $native -le 1 ]] || unknown

 iptables_markers() {
  awk -v in_chain="$input" -v out_chain="$output" '
  $1 == (":" in_chain) || $1 == (":" out_chain) { found=1 }
  ($1 == "-N" || $1 == "-A") && ($2 == in_chain || $2 == out_chain) { found=1 }
  $1 == "-A" { for (i=3; i<NF; i++)
   if ($i ~ /^(-j|-g|--jump|--goto)$/ && ($(i+1) == in_chain || $(i+1) == out_chain)) found=1 }
  END { print found+0 }' "$1"
 }
 capture_iptables_save() {
  # With no table selector, *-save only dumps loaded tables. Asking -S for
  # an absent filter table can initialize it through the kernel module loader.
  capture "$1" "$2"-save || return 1
  awk '
  /^\*/ { if (name) exit 1; name=substr($0,2); input=0; output=0; next }
  /^:INPUT (ACCEPT|DROP) / { input=1 }
  /^:OUTPUT (ACCEPT|DROP) / { output=1 }
  /^COMMIT$/ { if (!name || (name=="filter" && !(input && output))) exit 1; name=""; next }
  NF && !name && $1 !~ /^#/ { exit 1 }
  END { if (name) exit 1 }' "$1"
 }
 capture_iptables() {
  local name=$1 proc=$2 module=$3 flag=$4 tool=$1 version tables markers
  if ! command -v "$tool" >/dev/null; then
   tool=$name-legacy
   if ! command -v "$tool" >/dev/null; then
    if [[ -e $proc ]]; then
     tables=$(cat "$proc") || return 1
     [[ $'\n'"$tables"$'\n' != *$'\nfilter\n'* ]] || return 1
    else
     module_inactive "$module" "$flag" || return 1
    fi
   : >"$work/$name.save"
    return 0
   fi
  fi
  version=$("$tool" --version 2>/dev/null) || return 1
  [[ $version = "$name v"* ]] || return 1
  capture_iptables_save "$work/$name.save" "$tool" || return 1
  markers=$(iptables_markers "$work/$name.save") || return 1
  if [[ $markers = 1 ]]; then
   grep -Fxq '*filter' "$work/$name.save" && capture "$work/$name" "$tool" -S || return 1
  fi
  if [[ $version = *'(nf_tables)' ]]; then
   : >"$work/$name.nft"
   if [[ -e $proc ]]; then
    tables=$(cat "$proc") || return 1
    if [[ $'\n'"$tables"$'\n' = *$'\nfilter\n'* ]]; then
     capture_iptables_save "$work/$name.legacy" "$name-legacy" || return 1
     grep -Fxq '*filter' "$work/$name.legacy" || return 1
     [[ $(iptables_markers "$work/$name.legacy") = 0 ]] || return 1
    fi
   else
    module_inactive "$module" "$flag" || return 1
   fi
  elif [[ -e $proc ]]; then
   tables=$(cat "$proc") || return 1
   if [[ $'\n'"$tables"$'\n' = *$'\nfilter\n'* ]]; then
    grep -Fxq '*filter' "$work/$name.save" || return 1
   fi
  fi
 }
 capture_iptables iptables /proc/net/ip_tables_names ip_tables IP_NF_IPTABLES || unknown
 capture_iptables ip6tables /proc/net/ip6_tables_names ip6_tables IP6_NF_IPTABLES || unknown
 markers4=$(iptables_markers "$work/iptables.save") || unknown
 markers6=$(iptables_markers "$work/ip6tables.save") || unknown

 chain_verified() {
  local tool=$1 chain_name=$2 builtin=$3 actual first expected
  expected=$(field "${tool}_${chain_name}") || return 1
  [[ $expected =~ ^[a-f0-9]{64}$ ]] || return 1
  actual=$(awk -v chain_name="$chain_name" '($1=="-N" || $1=="-A") && $2==chain_name' "$work/$tool" | sha256sum) || return 1
  first=$(awk -v builtin="$builtin" '$1=="-A" && $2==builtin { print; exit }' "$work/$tool") || return 1
  [[ ${actual%% *} = "$expected" && $first = "-A $builtin -j $chain_name" ]]
 }
 # A restored phase may also be written after an interrupted apply.
 # Require proof of a complete baseline in addition to the live checks
 # for absent product rules across all three firewall views.
 removal_recorded() {
  local tool name digest
  case $engine in
   nftables)
    [[ $(field owner) =~ ^[.a-zA-Z0-9_-]+$ && $(field rules_sha256) =~ ^[a-f0-9]{64}$ &&
       $(field ports) =~ ^[0-9]+(,[0-9]+)*$ && $(field addresses) =~ ^[0-9a-fA-F.:/]+(,[0-9a-fA-F.:/]+)*$ &&
       -z $(field restore_pending) ]] ;;
   iptables_owned)
    for tool in iptables ip6tables; do
     for name in "$input" "$output"; do
      digest=$(field "${tool}_${name}") || return 1
      [[ $digest =~ ^[a-f0-9]{64}$ ]] && grep -Fxq "restore_pending=${tool}_${name}" "$state" || return 1
     done
    done
    [[ $(grep -c '^restore_pending=' "$state") = 4 ]] ;;
  esac
 }
 restored=false
 verified=normal
 if [[ $native = 1 ]]; then
  [[ $compat = 0 && $markers4 = 0 && $markers6 = 0 && $engine = nftables && -z $phase && $(field version) = 2 && $(field table) = "$table" ]] || unknown
  owner=$(field owner) || unknown
  expected=$(field rules_sha256) || unknown
  [[ $owner =~ ^[.a-zA-Z0-9_-]+$ && $expected =~ ^[a-f0-9]{64}$ ]] || unknown
  capture "$work/owned" nft -s list table inet "$table" || unknown
  grep -Fq "comment \"fdsecurity:$owner\"" "$work/owned" &&
   grep -q 'hook input .*policy drop;' "$work/owned" && grep -q 'hook output .*policy drop;' "$work/owned" || unknown
  actual=$(sha256sum "$work/owned") || unknown
  [[ ${actual%% *} = "$expected" ]] || unknown
  verified=isolated
 elif [[ $compat = 1 || $markers4 = 1 || $markers6 = 1 ]]; then
  [[ $markers4 = 1 && $markers6 = 1 && $engine = iptables_owned && -z $phase && $(field version) = 3 && $(field prefix) = "$chain" ]] || unknown
  [[ -z $(field restore_pending) ]] || unknown
  if [[ $compat = 1 ]]; then
   [[ -e $work/iptables.nft && -e $work/ip6tables.nft ]] || unknown
  else
   [[ ! -e $work/iptables.nft && ! -e $work/ip6tables.nft ]] || unknown
  fi
  for tool in iptables ip6tables; do
   chain_verified "$tool" "$input" INPUT && chain_verified "$tool" "$output" OUTPUT || unknown
  done
  verified=isolated
 elif [[ -e $state ]]; then
  [[ $phase = restored ]] || unknown
  case $engine in
   nftables) [[ $(field version) = 2 && $(field table) = "$table" ]] || unknown ;;
   iptables_owned) [[ $(field version) = 3 && $(field prefix) = "$chain" ]] || unknown ;;
   *) unknown ;;
  esac
  if [[ ${EDR_RTR_VERIFY_REMOVAL:-0} = 1 ]] && removal_recorded; then restored=true; fi
 fi
 if [[ $locked = 1 ]]; then
  [[ $state.lock -ef /proc/$$/fd/9 ]] || unknown
 else
  [[ ! -e $state.lock && ! -L $state.lock && ! -e $state && ! -L $state ]] || unknown
 fi
 report "$verified" "" "$restored"
 exit 0
fi

# nft ownership and recovery are deliberately separate from Agent intent.
set -euo pipefail
umask 077
fail() { echo "$*" >&2; exit 1; }
ACTION=${1:-enable}
case "$ACTION" in enable|remove|disable|restore|status) ;; *) fail 'unknown isolation action';; esac
STATE=${EDR_ISOLATE_STATE_PATH:-/var/lib/fdsecurity/isolation/state}
TABLE=$(printf '%s' "${EDR_ISOLATE_RULE_PREFIX:-EDR-Isolate}" | tr '[:upper:]-' '[:lower:]_')
[[ $TABLE =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || fail 'invalid nft table scope'
[[ $STATE = /* && $STATE != *$'\n'* ]] || fail 'state path must be absolute'
if [[ ${EDR_ISOLATE_DRY_RUN:-0} = 1 ]]; then
 [[ $ACTION != status ]] || fail 'dry run cannot certify isolation'
 printf 'DRYRUN: action=%s table=%s state=%s; no firewall or state changes\n' "$ACTION" "$TABLE" "$STATE"
 exit 0
fi
[[ $(id -u) = 0 ]] || fail 'isolation requires root'
# A persisted engine remains authoritative even if tooling availability changes.
if [[ -f $STATE && ! -L $STATE ]] && grep -qx 'engine=iptables_owned' "$STATE"; then
 exec /bin/bash "$(dirname "$0")/linux_isolate_iptables.sh" "$ACTION"
fi
if ! command -v nft >/dev/null; then
 command -v iptables >/dev/null || fail 'no firewall backend; recovery baseline retained'
 exec /bin/bash "$(dirname "$0")/linux_isolate_iptables.sh" "$ACTION"
fi
command -v sha256sum >/dev/null || fail 'sha256sum unavailable'
DIR=$(dirname "$STATE")
# Reject symlink traversal and non-root writable state directories.
p=$DIR
while [[ $p != / ]]; do
 [[ ! -L $p ]] || fail 'symlink in state directory'
 if [[ -d $p ]]; then
  [[ $(stat -c %u "$p") = 0 ]] || fail 'state ancestor owner must be root'
  ancestor_mode=$(stat -c %a "$p")
  (( (8#$ancestor_mode & 0022) == 0 )) || fail 'writable state ancestor'
 fi
 p=$(dirname "$p")
done
mkdir -p "$DIR"
[[ $(stat -c %u "$DIR") = 0 ]] || fail 'state directory owner must be root'
mode=$(stat -c %a "$DIR")
(( (8#$mode & 0022) == 0 )) || fail 'state directory must not be group/world writable'
for file in "$STATE" "$STATE.lock"; do
 [[ ! -L $file && ( ! -e $file || -f $file ) ]] || fail 'unsafe state or lock file'
 if [[ -e $file ]]; then
  [[ $(stat -c %u "$file") = 0 && $(stat -c %h "$file") = 1 ]] || fail 'unsafe state or lock owner/link count'
  file_mode=$(stat -c %a "$file")
  (( (8#$file_mode & 0022) == 0 )) || fail 'writable state or lock file'
 fi
done
exec 9>>"$STATE.lock"
flock -n 9 || fail 'isolation operation already active'
work=$(mktemp -d "$DIR/.isolation.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
baseline_valid() {
 [[ -f $STATE ]] && grep -qx 'version=2' "$STATE" && grep -qx 'engine=nftables' "$STATE" && grep -qx "table=$TABLE" "$STATE"
}
list_tables() { nft list tables >"$work/tables" || fail 'cannot inspect nft tables'; }
exists() { grep -qx "table inet $TABLE" "$work/tables"; }
generate_rules() {
 local target=$1 kind=$2 input_header='' output_header=''
 if [[ $kind = hooked ]]; then
  input_header='type filter hook input priority 0; policy drop;'
  output_header='type filter hook output priority 0; policy drop;'
 fi
 echo "create table inet $target"
 echo "table inet $target {"
 echo "comment \"fdsecurity:$owner\";"
 echo "chain input { $input_header icmpv6 type { packet-too-big, nd-neighbor-solicit, nd-neighbor-advert } accept; iif lo accept comment \"fdsecurity:$owner\"; ct state established,related accept; }"
 local dns_rule='udp dport 53 accept; tcp dport 53 accept;'
 if [[ ${EDR_ISOLATE_DNS_RATE_LIMIT:-} =~ ^[0-9]+/(second|minute)$ ]]; then
  dns_rule="udp dport 53 limit rate ${EDR_ISOLATE_DNS_RATE_LIMIT} accept; tcp dport 53 limit rate ${EDR_ISOLATE_DNS_RATE_LIMIT} accept;"
 fi
 local mgmt_scope=''
 if [[ ${EDR_ISOLATE_AGENT_UID:-} =~ ^[0-9]+$ ]]; then
  mgmt_scope="meta skuid ${EDR_ISOLATE_AGENT_UID} "
 fi
 if [[ -n ${EDR_ISOLATE_AGENT_CGROUP_V2:-} ]]; then
  [[ ${EDR_ISOLATE_AGENT_CGROUP_V2} =~ ^([0-9]+):(/[a-zA-Z0-9_.-]+)+$ ]] || fail 'invalid cgroupv2 match'
  local cg_level="${BASH_REMATCH[1]}"
  local cg_path="${EDR_ISOLATE_AGENT_CGROUP_V2#*:}"
  mgmt_scope="${mgmt_scope}socket cgroupv2 level ${cg_level} \"${cg_path}\" "
 fi
 echo "chain output { $output_header icmpv6 type { packet-too-big, nd-neighbor-solicit, nd-neighbor-advert } accept; oif lo accept; ct state established,related accept; $dns_rule"
 local addr family
 local -a addrs
 IFS=, read -ra addrs <<<"$ADDRS"
 for addr in "${addrs[@]}"; do
  family=ip; [[ $addr != *:* ]] || family=ip6
  echo "${mgmt_scope}$family daddr $addr tcp dport {$PORTS} accept;"
 done
 echo '}'
 echo '}'
}
checkpoint_restored() {
 grep -v '^phase=' "$STATE" >"$work/state"
 echo 'phase=restored' >>"$work/state"
 mv "$work/state" "$STATE"
}
recover_digest() {
 ADDRS=$(sed -n 's/^addresses=//p' "$STATE")
 PORTS=$(sed -n 's/^ports=//p' "$STATE")
 [[ $ADDRS =~ ^[0-9a-fA-F.:/]+(,[0-9a-fA-F.:/]+)*$ && $PORTS =~ ^[0-9]+(,[0-9]+)*$ ]] || fail 'saved management scope invalid; retained'
 local reference="edr_verify_${work##*/}"
 reference=${reference//./_}
 generate_rules "$reference" regular >"$work/reference-rules"
 nft -f "$work/reference-rules" || fail 'cannot create private unhooked verification table; retained'
 nft -s list table inet "$reference" >"$work/reference" || fail 'cannot inspect verification table'
 # Only the two expected base-chain declarations may differ from the
 # unreachable regular-chain template. Extra/swapped hooks stay in the diff.
 awk -v table="$reference" '
  NR==1 { print "table inet " table " {"; next }
  /chain input \{/ { chain="input" }
  /chain output \{/ { chain="output" }
  /^[ \t]*type filter hook input priority (filter|0); policy drop;$/ && chain=="input" { next }
  /^[ \t]*type filter hook output priority (filter|0); policy drop;$/ && chain=="output" { next }
  {print}
 ' "$work/current" >"$work/normalized"
 if ! cmp -s "$work/reference" "$work/normalized"; then
  nft delete table inet "$reference" || true
  fail 'interrupted apply differs from complete expected rules; baseline retained'
 fi
 nft delete table inet "$reference" || fail 'verification cleanup failed; baseline retained'
 expected=$(sha256sum "$work/current"); expected=${expected%% *}
 cp "$STATE" "$work/state"
 printf 'rules_sha256=%s\n' "$expected" >>"$work/state"
 mv "$work/state" "$STATE"
}
verify_active() {
 baseline_valid || fail 'legacy or ambiguous recovery baseline; retained for explicit recovery'
 nft -s list table inet "$TABLE" >"$work/current" || fail 'cannot inspect owned table'
 owner=$(sed -n 's/^owner=//p' "$STATE")
 [[ $owner =~ ^[.a-zA-Z0-9_-]+$ ]] || fail 'missing table ownership marker; baseline retained'
 grep -Fq "comment \"fdsecurity:$owner\"" "$work/current" || fail 'table ownership mismatch; retained'
 grep -q 'hook input .*policy drop;' "$work/current" && grep -q 'hook output .*policy drop;' "$work/current" || fail 'isolation policies unverified'
 expected=$(sed -n 's/^rules_sha256=//p' "$STATE")
 [[ -n $expected ]] || recover_digest
 actual=$(sha256sum "$work/current"); actual=${actual%% *}
 [[ $expected = "$actual" ]] || fail 'owned rules differ from recovery baseline; retained'
}
list_tables
# A crash after deletion, or an atomic apply rejected before creation, leaves
# a valid baseline with no table. Reconcile absence without touching any rules.
if [[ -e $STATE ]] && baseline_valid && ! exists; then
 case "$ACTION" in
  remove|disable|restore)
   checkpoint_restored
   echo '{"schema":"edr.isolation.status.v1","isolated":false,"restored":true,"enforcement_verified":true}'
   exit 0;;
  enable)
   if grep -qx 'phase=restored' "$STATE" || ! grep -q '^rules_sha256=' "$STATE"; then rm "$STATE"; fi;;
  status)
   if grep -qx 'phase=restored' "$STATE"; then
    echo '{"schema":"edr.isolation.status.v1","isolated":false,"restored":true,"enforcement_verified":true}'
   else
    echo '{"schema":"edr.isolation.observation.v2","state":"unknown","restoration_verified":false,"reason":"os_state_unverified"}'
   fi
   exit 0;;
 esac
fi
case "$ACTION" in
 enable)
  if [[ -e $STATE ]]; then verify_active; exists || fail 'owned table absent';
  else
   exists && fail 'table already exists without ownership baseline; refusing overwrite'
   ADDRS=${EDR_ISOLATE_ALLOW_REMOTE_ADDRS:-}
   [[ $ADDRS =~ ^[0-9a-fA-F.:/]+(,[0-9a-fA-F.:/]+)*$ ]] || fail 'non-empty management address members required'

   PORTS=${EDR_ISOLATE_ALLOW_REMOTE_PORTS:-443,50051}
   [[ $PORTS =~ ^[0-9]+(,[0-9]+)*$ ]] || fail 'invalid port list'
   IFS=, read -ra ports <<<"$PORTS"
   for port in "${ports[@]}"; do ((10#$port>=1 && 10#$port<=65535)) || fail 'port outside range'; done
   owner=$(basename "$work")
   generate_rules "$TABLE" hooked >"$work/rules"
   # Persist recovery intent before the atomic kernel transaction.
   printf 'version=2\nengine=nftables\ntable=%s\nowner=%s\nports=%s\naddresses=%s\n' "$TABLE" "$owner" "$PORTS" "${EDR_ISOLATE_ALLOW_REMOTE_ADDRS:-}" >"$work/state"
   mv "$work/state" "$STATE"
   nft -f "$work/rules" || fail 'nft apply failed; recovery intent retained'
   nft -s list table inet "$TABLE" >"$work/current" || fail 'cannot verify applied table; baseline retained'
   digest=$(sha256sum "$work/current"); digest=${digest%% *}
   printf 'rules_sha256=%s\n' "$digest" >>"$STATE"
   verify_active
  fi
  echo '{"schema":"edr.isolation.status.v1","isolated":true,"restored":false,"enforcement_verified":true}'
  ;;
 remove|disable|restore)
  baseline_valid || fail 'missing/legacy recovery baseline; refusing to alter administrator rules'
  verify_active
  nft delete table inet "$TABLE" || fail 'nft delete failed; recovery baseline retained'
  list_tables
  exists && fail 'owned table remains; recovery baseline retained'
  checkpoint_restored
  echo '{"schema":"edr.isolation.status.v1","isolated":false,"restored":true,"enforcement_verified":true}'
  ;;
 status)
  if [[ -e $STATE ]]; then verify_active
   echo '{"schema":"edr.isolation.status.v1","isolated":true,"restored":false,"enforcement_verified":true}'
  else
   exists && fail 'unowned table exists; state unknown'
   echo '{"schema":"edr.isolation.observation.v2","state":"unknown","restoration_verified":false,"reason":"recovery_baseline_missing"}'
  fi
  ;;
 *) fail 'usage: enable|remove|status';;
esac
