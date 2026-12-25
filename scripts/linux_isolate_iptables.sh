#!/usr/bin/env bash
# Dedicated filter chains only; never restore a whole administrator ruleset.
set -euo pipefail
umask 077
fail() { echo "$*" >&2; exit 1; }
ACTION=${1:-enable}
case "$ACTION" in enable|remove|restore|disable|status) ;; *) fail "unknown isolation action";; esac
STATE=${EDR_ISOLATE_STATE_PATH:-/var/lib/fdsecurity/isolation/state}
PREFIX=$(printf '%s' "${EDR_ISOLATE_RULE_PREFIX:-EDR-Isolate}" | tr '[:lower:]-' '[:upper:]_')
[[ $PREFIX =~ ^[A-Z_][A-Z0-9_]{0,18}$ ]] || fail 'invalid iptables chain prefix'
[[ $STATE = /* && $STATE != *$'\n'* ]] || fail 'state must be absolute'
[[ $(id -u) = 0 ]] || fail 'isolation requires root'
for tool in iptables ip6tables iptables-translate ip6tables-translate flock sha256sum sync; do command -v "$tool" >/dev/null || fail "required firewall dependency unavailable: $tool; baseline retained"; done
DIR=$(dirname "$STATE")
p=$DIR
while [[ $p != / ]]; do
 [[ ! -L $p ]] || fail 'symlink state ancestor'
 if [[ -d $p ]]; then
  [[ $(stat -c %u "$p") = 0 ]] || fail 'state ancestor not root owned'
  mode=$(stat -c %a "$p"); (( (8#$mode & 0022)==0 )) || fail 'writable state ancestor'
 fi
 p=$(dirname "$p")
done
mkdir -p "$DIR"
for file in "$STATE" "$STATE.lock"; do
 [[ ! -L $file && ( ! -e $file || -f $file ) ]] || fail 'unsafe state or lock'
 if [[ -e $file ]]; then
  [[ $(stat -c %u "$file") = 0 && $(stat -c %h "$file") = 1 ]] || fail 'unsafe state ownership'
  mode=$(stat -c %a "$file"); (( (8#$mode & 0022)==0 )) || fail 'writable state or lock'
 fi
done
exec 9>>"$STATE.lock"; flock -n 9 || fail 'isolation operation already active'
work=$(mktemp -d "$DIR/.iptables.XXXXXXXX");trap 'rm -rf "$work"' EXIT
IN=${PREFIX}_IN;OUT=${PREFIX}_OUT
owned() { [[ -f $STATE ]] && grep -qx 'version=3' "$STATE" && grep -qx 'engine=iptables_owned' "$STATE" && grep -qx "prefix=$PREFIX" "$STATE"; }
exists() { "$1" -w 5 -S >"$work/all" || fail "cannot inspect firewall backend; state retained"; grep -qx -- "-N $2" "$work/all"; }
hash_chain() { "$1" -w 5 -S "$2" >"$work/current" || fail 'cannot inspect owned chain'; sha256sum "$work/current" | cut -d ' ' -f1; }
plan_rule() {
 local tool=$1 chain=$2;shift 2
 printf '%s\n' "-A $chain $*" >>"$STATE.$tool.$chain.plan"
 sync -f "$STATE.$tool.$chain.plan"
 "$tool" -w 5 -A "$chain" "$@"
}
canonical_rules() {
 local tool=$1 path=$2 line translated
 while IFS= read -r line;do
  if [[ $line = "-N "* ]];then printf '%s\n' "$line";continue;fi
  local args=();read -ra args <<<"$line"
  [[ ${args[0]:-} = -A ]] || return 1
  translated=$("$tool-translate" "${args[@]}") || return 1
  [[ $translated = "nft add rule "* ]] || return 1
  printf '%s\n' "$translated"
 done <"$path"
}
verify_chain() {
 local tool=$1 chain=$2 key=${1}_${2} expected
 expected=$(sed -n "s/^${key}=//p" "$STATE")
 if [[ -z $expected && $ACTION != status && $ACTION != enable && -f $STATE.$tool.$chain.plan ]];then
  "$tool" -w 5 -S "$chain" >"$work/check" || fail 'cannot inspect chain'
  lines=$(wc -l <"$work/check")
  head -n "$lines" "$STATE.$tool.$chain.plan" >"$work/prefix"
  canonical_rules "$tool" "$work/check" >"$work/actual.canonical" || fail 'cannot canonicalize existing recovery chain'
  canonical_rules "$tool" "$work/prefix" >"$work/expected.canonical" || fail 'cannot canonicalize recovery plan'
  if cmp -s "$work/actual.canonical" "$work/expected.canonical";then return;fi
 fi
 expected=$(sed -n "s/^${key}=//p" "$STATE")
 if [[ $ACTION = remove || $ACTION = restore || $ACTION = disable ]] && grep -qx "restore_pending=${key}" "$STATE" && [[ $("$tool" -w 5 -S "$chain") = "-N $chain" ]];then return;fi
 [[ -n $expected && $(hash_chain "$tool" "$chain") = "$expected" ]] || fail 'owned firewall chain changed or incomplete; state retained'
}
first_jump() { "$1" -w 5 -S "$2" >"$work/builtin" || fail 'cannot inspect firewall entry'; [[ $(sed -n '/^-A /{p;q;}' "$work/builtin") = "-A $2 -j $3" ]]; }
verify_active() {
 owned || fail 'legacy or ambiguous recovery ownership; retained'
 if grep -q '^restore_pending=' "$STATE";then fail 'recovery is incomplete; isolation cannot be certified or re-enabled';fi
 for tool in iptables ip6tables; do
  verify_chain "$tool" "$IN";verify_chain "$tool" "$OUT"
  first_jump "$tool" INPUT "$IN" && first_jump "$tool" OUTPUT "$OUT" || fail 'isolation entry is not first; enforcement unverified'
 done
}
case "$ACTION" in
 enable)
 if [[ -e $STATE ]] && grep -qx 'phase=restored' "$STATE";then
  owned || fail 'ambiguous restored owner'
  for tool in iptables ip6tables;do for chain in "$IN" "$OUT";do if exists "$tool" "$chain";then fail 'rules survived recovery';fi;done;done
  rm "$STATE"
 fi
 if [[ -e $STATE ]]; then verify_active
 else
  PORTS=${EDR_ISOLATE_ALLOW_REMOTE_PORTS:-443,50051}
  [[ $PORTS =~ ^[0-9]+(,[0-9]+)*$ ]] || fail 'invalid management ports'
  IFS=, read -ra ports <<<"$PORTS";for port in "${ports[@]}";do ((10#$port>=1&&10#$port<=65535))||fail 'invalid management port';done
  [[ -n ${EDR_ISOLATE_ALLOW_REMOTE_ADDRS:-} ]] || fail 'management addresses required'
  [[ $EDR_ISOLATE_ALLOW_REMOTE_ADDRS != ,* && $EDR_ISOLATE_ALLOW_REMOTE_ADDRS != *, && $EDR_ISOLATE_ALLOW_REMOTE_ADDRS != *,,* ]] || fail "empty management address"
  IFS=, read -ra addrs <<<"$EDR_ISOLATE_ALLOW_REMOTE_ADDRS"
  for addr in "${addrs[@]}";do [[ $addr =~ ^[0-9a-fA-F.:/]+$ ]] || fail 'invalid management address';done
  for tool in iptables ip6tables;do for chain in "$IN" "$OUT";do if exists "$tool" "$chain";then fail 'firewall chain exists without ownership';fi;done;done
  printf 'version=3\nengine=iptables_owned\nprefix=%s\n' "$PREFIX" >"$work/state";mv "$work/state" "$STATE"; sync -f "$STATE"; sync -f "$DIR"
  for tool in iptables ip6tables;do
   for chain in "$IN" "$OUT";do
    printf -- "-N %s\n" "$chain" >"$work/plan"
    mv "$work/plan" "$STATE.$tool.$chain.plan"
    sync -f "$STATE.$tool.$chain.plan"
    sync -f "$DIR"
    "$tool" -w 5 -N "$chain"
    if [[ $chain = "$IN" ]];then plan_rule "$tool" "$chain" -i lo -j ACCEPT;else plan_rule "$tool" "$chain" -o lo -j ACCEPT;fi
    plan_rule "$tool" "$chain" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    # IPv6 management still needs PMTU and neighbour discovery. Do not allow
    # arbitrary echo traffic through the isolation boundary.
    if [[ $tool = ip6tables ]];then
     for kind in 2 135 136;do plan_rule "$tool" "$chain" -p ipv6-icmp -m icmp6 --icmpv6-type "$kind" -j ACCEPT;done
    fi
    if [[ $chain = "$OUT" ]];then
     if [[ -n ${EDR_ISOLATE_DNS_RATE_LIMIT:-} ]];then
      [[ $EDR_ISOLATE_DNS_RATE_LIMIT =~ ^[0-9]+/(s|sec|second|m|min|minute)$ ]] || fail 'invalid DNS rate limit'
      for proto in udp tcp;do plan_rule "$tool" "$chain" -p "$proto" -m "$proto" --dport 53 -m limit --limit "$EDR_ISOLATE_DNS_RATE_LIMIT" --limit-burst 20 -j ACCEPT;done
     else
      for proto in udp tcp;do plan_rule "$tool" "$chain" -p "$proto" -m "$proto" --dport 53 -j ACCEPT;done
     fi
     mgmt_match=()
     if [[ ${EDR_ISOLATE_AGENT_UID:-} =~ ^[0-9]+$ ]];then
      mgmt_match+=(-m owner --uid-owner "$EDR_ISOLATE_AGENT_UID")
     fi
     if [[ -n ${EDR_ISOLATE_AGENT_CGROUP_PATH:-} ]];then
      [[ $EDR_ISOLATE_AGENT_CGROUP_PATH =~ ^/[a-zA-Z0-9_./-]+$ ]] || fail 'invalid cgroup path'
      mgmt_match+=(-m cgroup --path "$EDR_ISOLATE_AGENT_CGROUP_PATH")
     fi
     for addr in "${addrs[@]}";do
      if [[ $tool = ip6tables && $addr != *:* || $tool = iptables && $addr = *:* ]];then continue;fi
      [[ $addr = */* ]] || { if [[ $addr = *:* ]];then addr=$addr/128;else addr=$addr/32;fi; }
      for port in "${ports[@]}";do plan_rule "$tool" "$chain" -d "$addr" -p tcp -m tcp --dport "$port" ${mgmt_match[@]+"${mgmt_match[@]}"} -j ACCEPT;done
     done
    fi
    plan_rule "$tool" "$chain" -j DROP
    printf '%s_%s=%s\n' "$tool" "$chain" "$(hash_chain "$tool" "$chain")" >>"$STATE"
   done
  done
  for tool in iptables ip6tables;do "$tool" -w 5 -I INPUT 1 -j "$IN";"$tool" -w 5 -I OUTPUT 1 -j "$OUT";done
  verify_active
 fi
 echo '{"schema":"edr.isolation.status.v1","isolated":true,"restored":false,"enforcement_verified":true}'
 ;;
 remove|restore|disable)
 owned || fail 'legacy or ambiguous recovery ownership; retained'
 # Verify all surviving chains before removing any rules. Missing chains may
 # represent an earlier successful recovery step and are safe to retry.
 for tool in iptables ip6tables;do for chain in "$IN" "$OUT";do if exists "$tool" "$chain";then verify_chain "$tool" "$chain";fi;done;done
 for tool in iptables ip6tables;do
  for spec in "INPUT:$IN" "OUTPUT:$OUT";do
   builtin=${spec%%:*};chain=${spec#*:}
   if "$tool" -w 5 -C "$builtin" -j "$chain" 2>/dev/null;then "$tool" -w 5 -D "$builtin" -j "$chain";fi
   if exists "$tool" "$chain";then printf "restore_pending=%s_%s\n" "$tool" "$chain" >>"$STATE"; "$tool" -w 5 -F "$chain";"$tool" -w 5 -X "$chain";fi
   if exists "$tool" "$chain";then fail 'owned chain survived restore';fi
  done
 done
 printf "phase=restored\n" >>"$STATE"
 echo '{"schema":"edr.isolation.status.v1","isolated":false,"restored":true,"enforcement_verified":true}'
 ;;
 status)
 if [[ ! -e $STATE ]];then
  for tool in iptables ip6tables;do for chain in "$IN" "$OUT";do if exists "$tool" "$chain";then fail 'unowned chain present';fi;done;done
  echo '{"schema":"edr.isolation.observation.v2","state":"unknown","restoration_verified":false,"reason":"recovery_baseline_missing"}';exit 0
 fi
 if owned && grep -qx 'phase=restored' "$STATE";then
  for tool in iptables ip6tables;do for chain in "$IN" "$OUT";do if exists "$tool" "$chain";then fail 'rules survived recovery';fi;done;done
  echo '{"schema":"edr.isolation.status.v1","isolated":false,"restored":true,"enforcement_verified":true}';exit 0
 fi
 verify_active
 echo '{"schema":"edr.isolation.status.v1","isolated":true,"restored":false,"enforcement_verified":true}'
 ;;
 *) fail 'usage: enable|remove|restore|disable|status';;
esac
