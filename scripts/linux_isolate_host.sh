#!/usr/bin/env bash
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
 echo "chain output { $output_header icmpv6 type { packet-too-big, nd-neighbor-solicit, nd-neighbor-advert } accept; oif lo accept; ct state established,related accept; udp dport 53 accept; tcp dport 53 accept;"
 local addr family
 local -a addrs
 IFS=, read -ra addrs <<<"$ADDRS"
 for addr in "${addrs[@]}"; do
  family=ip; [[ $addr != *:* ]] || family=ip6
  echo "$family daddr $addr tcp dport {$PORTS} accept;"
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
