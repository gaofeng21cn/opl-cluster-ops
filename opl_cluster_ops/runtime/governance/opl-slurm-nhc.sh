#!/usr/bin/env bash
# OplCluster Slurm Node Health Check (NHC) 脚本
# 运行于全部 Slurm 计算/GPU/PPU 节点（可通过 HealthCheckProgram=/usr/local/sbin/opl-slurm-nhc.sh 每 300s 调度）。
#
# 检查项：
#   1. /pool/pool1p 与 /pool/pool2p 挂载存活（4s 超时防卡死）
#   2. /scratch 目录存在、可读写且使用率 < 95%
#   3. 网络主 Bond/物理口存在且 UP
#   4. 若配置了 NVIDIA GPU / PPU：卡数与 gres.conf 一致、非零未纠正 ECC 校验、dmesg 硬件致命 Xid (48/63/64/74/79/94/95)
#      支持单调时钟水位确认 (--ack-xid 写入 /var/lib/opl-nhc/xid-ack.uptime)，避免已恢复历史 Xid 永久重复 DRAIN 节点（无需清空 dmesg）。
#
# 异常处理：非 --dry-run 时，若节点尚未处于 drain/down，则幂等置为 DRAIN；绝不自动 RESUME 人工维护或 ADR-07 常驻推理节点。
set -euo pipefail
SECONDS=0
# Alibaba Cloud Linux installs the Slurm clients here, outside slurmd’s PATH.
export PATH="${PATH}:/usr/local/sbin:/usr/local/bin:/usr/local/slurm/bin"

_NHC_CFG_BUS="$(dirname "$0")/opl_cluster_config.py"
[[ -f "${_NHC_CFG_BUS}" ]] || _NHC_CFG_BUS="$(dirname "$0")/../opl_cluster_config.py"
_NHC_DEF_POOLS="/pool/pool1p /pool/pool2p"
_NHC_DEF_NEVER_RESUME="gpu-ws-01"
_NHC_DEF_SCRATCH="/scratch"
_NHC_DEF_SCRATCH_MAX_PCT="95"
if [[ -n "${OPL_CLUSTER_CONFIG:-}" && -f "${_NHC_CFG_BUS}" ]] && command -v python3 >/dev/null 2>&1; then
  _nhc_cfg_lines="$(python3 "${_NHC_CFG_BUS}" --policy governance --print-json 2>/dev/null | python3 -c '
import json, sys
try:
    nhc = (json.load(sys.stdin) or {}).get("nhc") or {}
    print(nhc.get("defaultPools") or "")
    print(nhc.get("neverResumeNodes") if "neverResumeNodes" in nhc else "gpu-ws-01")
    print(nhc.get("scratchDir") or "/scratch")
    print(nhc.get("scratchMaxPct") or 95)
except Exception:
    pass
' 2>/dev/null || true)"
  if [[ -n "${_nhc_cfg_lines}" ]]; then
    {
      IFS= read -r _l1 || true
      IFS= read -r _l2 || true
      IFS= read -r _l3 || true
      IFS= read -r _l4 || true
    } <<< "${_nhc_cfg_lines}"
    [[ -n "${_l1:-}" ]] && _NHC_DEF_POOLS="${_l1}"
    _NHC_DEF_NEVER_RESUME="${_l2:-}"
    [[ -n "${_l3:-}" ]] && _NHC_DEF_SCRATCH="${_l3}"
    [[ "${_l4:-}" =~ ^[0-9]+$ ]] && _NHC_DEF_SCRATCH_MAX_PCT="${_l4}"
  fi
fi

DRY_RUN=0
SELF_TEST=0
ACK_XID=0
SCRATCH_MAX_PCT="${OPL_NHC_SCRATCH_MAX_PCT:-${_NHC_DEF_SCRATCH_MAX_PCT}}"
NHC_TIMEOUT="${OPL_NHC_TIMEOUT:-4}"

NHC_MOUNT_RETRIES="${OPL_NHC_MOUNT_RETRIES:-3}"
NHC_MOUNT_RETRY_DELAY="${OPL_NHC_MOUNT_RETRY_DELAY:-3}"
NHC_AUTO_RESUME="${OPL_NHC_AUTO_RESUME:-1}"

NHC_NEVER_RESUME_NODES="${OPL_NHC_NEVER_RESUME_NODES-${_NHC_DEF_NEVER_RESUME}}"
NHC_FSTAB="${OPL_NHC_FSTAB:-/etc/fstab}"
NHC_MOUNTINFO="${OPL_NHC_MOUNTINFO:-/proc/self/mountinfo}"
NHC_XID_ACK_FILE="${OPL_NHC_XID_ACK_FILE:-/var/lib/opl-nhc/xid-ack.uptime}"
SELF_TEST_SYNTHETIC_DEV=0

usage() {
  echo "Usage: $0 [--dry-run|--self-test|--ack-xid]" >&2
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --self-test)
      SELF_TEST=1
      shift
      ;;
    --ack-xid)
      ACK_XID=1
      shift
      ;;
    -h|--help)
      usage
      ;;
    *)
      usage
      ;;
  esac
done

ack_current_xid_watermark() {
  local ack_file="${NHC_XID_ACK_FILE}" up_sec tmp_ack
  if [[ -n "${OPL_NHC_SAMPLE_UPTIME:-}" ]]; then
    up_sec="${OPL_NHC_SAMPLE_UPTIME}"
  elif [[ -r /proc/uptime ]]; then
    read -r up_sec _ < /proc/uptime
  else
    echo "ERROR: /proc/uptime unavailable" >&2
    return 1
  fi
  mkdir -p "$(dirname "${ack_file}")"
  tmp_ack="$(mktemp "${ack_file}.tmp.XXXXXX")"
  printf '%s\n' "${up_sec}" > "${tmp_ack}"
  chmod 0644 "${tmp_ack}"
  mv -f "${tmp_ack}" "${ack_file}"
  echo "ACK_XID_WATERMARK=${up_sec} file=${ack_file}"
}

if [ "${ACK_XID}" -eq 1 ]; then
  ack_current_xid_watermark
  exit 0
fi

count_expected_gpus() {
  local gres_file="${1:-/etc/slurm/gres.conf}"
  if [ -n "${OPL_NHC_EXPECTED_GPUS:-}" ]; then
    echo "${OPL_NHC_EXPECTED_GPUS}"
    return
  fi
  if [ ! -f "${gres_file}" ]; then
    echo 0
    return
  fi
  awk '!/^\s*(#|$)/ && /Name=gpu/ { c++ } END { print c+0 }' "${gres_file}"
}

check_xid_text() {
  # 只判硬件/链路致命 Xid（48,63,64,74,79,94,95）；排除用户程序导致的 13/31/43 避免误 DRAIN。
  # 若存在单调时钟确认水位文件且 ack_sec <= 当前 /proc/uptime（重启自动失效），过滤 <= ack_sec 的历史已恢复记录。
  local xid_input="${1:-}" ack_file="${NHC_XID_ACK_FILE}" cur_up=""
  if [[ -n "${OPL_NHC_SAMPLE_UPTIME:-}" ]]; then
    cur_up="${OPL_NHC_SAMPLE_UPTIME}"
  elif [[ -r /proc/uptime ]]; then
    read -r cur_up _ < /proc/uptime
  fi
  OPL_NHC_XID_INPUT="${xid_input}" python3 - "${ack_file}" "${cur_up}" <<'PY'
import os, re, sys
from pathlib import Path

ack_path, cur_up_s = sys.argv[1], sys.argv[2]
ack_sec = None
try:
    cur_up = float(cur_up_s) if cur_up_s else None
    p = Path(ack_path)
    if p.is_file():
        val = float(p.read_text().strip().splitlines()[0])
        if val >= 0 and (cur_up is None or val <= cur_up + 1.0):
            ack_sec = val
except Exception:
    ack_sec = None

pat = re.compile(r"NVRM:\s*Xid.*:\s*(48|63|64|74|79|94|95)(?:[^0-9]|$)")
ts_pat = re.compile(r"^\s*\[\s*([0-9]+(?:\.[0-9]+)?)\s*\]")
last_hit = ""
for line in os.environ.get("OPL_NHC_XID_INPUT", "").splitlines():
    if not pat.search(line):
        continue
    if ack_sec is not None:
        m_ts = ts_pat.match(line)
        if m_ts:
            try:
                if float(m_ts.group(1)) <= ack_sec:
                    continue
            except ValueError:
                pass
    last_hit = line.rstrip("\n")
if last_hit:
    print(last_hit)
PY
}

has_ppu_gres() {
  local gres_file="${1:-/etc/slurm/gres.conf}"
  if [ -n "${OPL_NHC_SAMPLE_PPU:-}" ]; then
    return 0
  fi
  [ -f "${gres_file}" ] && grep -Eq '^\s*Name=gpu\b.*Type=ppu\b' "${gres_file}"
}

# Linux uptime is monotonic across wall-clock corrections. Use a process-independent clock on macOS.
clock_ms() {
  local sec frac rest
  if [[ -r /proc/uptime ]]; then
    IFS='. ' read -r sec frac rest < /proc/uptime
    NOW=$((sec*1000 + 10#${frac}*10))
  else
    NOW=$(perl -MTime::HiRes=clock_gettime,CLOCK_MONOTONIC -e 'print int(clock_gettime(CLOCK_MONOTONIC)*1000)')
  fi
}
clock_ms
START=$NOW
NHC_TOTAL_BUDGET=${OPL_NHC_TOTAL_BUDGET:-44}
NHC_SLURM_RESERVE=${OPL_NHC_SLURM_RESERVE:-10}
POOL_BUDGET=${OPL_NHC_POOL_BUDGET:-24}
for n in "$NHC_TOTAL_BUDGET" "$NHC_SLURM_RESERVE" "$POOL_BUDGET" "$NHC_TIMEOUT" "$NHC_MOUNT_RETRIES"; do
  [[ $n =~ ^[1-9][0-9]{0,5}$ ]] || usage
done
[[ $NHC_MOUNT_RETRY_DELAY =~ ^(0|[1-9][0-9]{0,5})$ ]] || usage
PROBE_DEADLINE=$((NHC_TOTAL_BUDGET-NHC_SLURM_RESERVE))
(( NHC_TOTAL_BUDGET <= 55 && NHC_SLURM_RESERVE >= 10 && PROBE_DEADLINE >= 8 )) || usage
(( POOL_BUDGET <= PROBE_DEADLINE-6 )) || POOL_BUDGET=$((PROBE_DEADLINE-6))
LIMIT=$((START+1000*PROBE_DEADLINE))
POLICY="${OPL_NHC_POLICY_FILE:-}"
if [[ -z "${POLICY}" && -n "${OPL_CLUSTER_INSTANCE:-}" && -e "${OPL_CLUSTER_INSTANCE}/configs/storage/opl-nhc-pools.conf" ]]; then
  POLICY="${OPL_CLUSTER_INSTANCE}/configs/storage/opl-nhc-pools.conf"
fi
if [[ -z "${POLICY}" ]]; then
  POLICY=/etc/opl-nhc-pools.conf
fi
if [[ -z "${OPL_NHC_POLICY_FILE:-}" && ! -e "${POLICY}" ]]; then
  POLICY="$(dirname "$0")/../configs/storage/opl-nhc-pools.conf"
  if [[ ! -e "${POLICY}" ]]; then
    POLICY="$(dirname "$0")/../_selftest_instance/configs/storage/opl-nhc-pools.conf"
  fi
fi
run_timed() {
  local t=$((1000*$1)) duration
  shift
  clock_ms
  (( t <= LIMIT-NOW )) || t=$((LIMIT-NOW))
  (( t > 0 )) || return 124
  printf -v duration '%d.%03d' "$((t/1000))" "$((t%1000))"
  timeout -k 1 "$duration" "$@"
}

# One parser for the deployed policy, fstab and kernel snapshot. Never source data.
mount_record() {
  run_timed "$NHC_TIMEOUT" python3 - "$POLICY" "$NHC_FSTAB" "$NHC_MOUNTINFO" "$1" "${OPL_NHC_ALLOW_TEST_PATHS:-0}" "${_NHC_DEF_NEVER_RESUME}" <<'PY'
import errno, os, re, sys
from pathlib import Path

policy, table, info, pool, test, expected_reserved_csv = sys.argv[1:]
def decode(value):
    return re.sub(r'\\(040|011|012|134)', lambda m: chr(int(m.group(1), 8)), value).rstrip('/') or '/'

def resolve_local(path_str, mount_types):
    # Resolve local symlinks without issuing stat/lstat on an active NFS mountpoint.
    if not path_str.startswith('/'):
        return ''
    cur = '/'
    rest = [c for c in path_str.split('/') if c and c != '.']
    hops = 0
    while rest:
        comp = rest.pop(0)
        if comp == '..':
            cur = os.path.dirname(cur.rstrip('/')) or '/'
            continue
        nxt = ('/' + comp) if cur == '/' else (cur + '/' + comp)
        if nxt in mount_types:
            if not rest:
                return nxt
            # A local /pool or /mnt can contain both aliases and mounts.
            # Do not walk through a remote or automounted ancestor.
            if mount_types[nxt] & {'nfs', 'nfs4', 'autofs'}:
                raise ValueError('cannot verify alias below remote mount')
            cur = nxt
            continue
        try:
            target = os.readlink(nxt)
        except OSError as exc:
            if exc.errno == errno.EINVAL:
                cur = nxt
                continue
            return ''
        hops += 1
        if hops > 40:
            return ''
        parts = [c for c in target.split('/') if c and c != '.']
        if target.startswith('/'):
            cur = '/'
        rest = parts + rest
    return cur

def inspect():
    rules = {}
    reserved = None
    for line in Path(policy).read_text().splitlines():
        if not line or line.startswith('#'):
            continue
        kind, *args = line.split('|')
        if kind == 'ADR07_NEVER_RESUME_NODES' and reserved is None:
            nodes, = args
            reserved = [n for n in nodes.split(',') if n]
            continue
        path, targets, hosts, export, root, types, mode = args
        if (kind != 'POOL_RULE' or path in rules or not path.startswith('/pool/')
                or root != '/' or mode != 'rw' or types.split(',') != ['nfs','nfs4']
                or not re.fullmatch(r'/[\w.-]+',export)
                or any(not re.fullmatch(r'[\w.-]+',h) for h in hosts.split(','))
                or any(not t.startswith('/') for t in targets.split(','))):
            return 'mount_unverified'
    expected_reserved = {n.strip() for n in re.split(r'[,\s]+', expected_reserved_csv) if n.strip()}
    if not reserved or (expected_reserved and not expected_reserved <= set(reserved)):
        return 'mount_unverified'
    for line in Path(policy).read_text().splitlines():
        if not line or line.startswith('#'):
            continue
        kind, *args = line.split('|')
        if kind == 'POOL_RULE':
            path, targets, hosts, export, root, types, mode = args
            rules[path] = targets.split(','), hosts.split(','), export, root, types.split(',')
    mock = test == '1' and not pool.startswith('/pool/')
    key = '/pool/'+os.path.basename(pool) if mock else pool
    if key not in rules:
        return 'mount_unverified'
    info_rows = list(map(str.split, open(info)))
    mount_types = {}
    for fields in info_rows:
        mount_types.setdefault(decode(fields[4]), set()).add(fields[fields.index('-', 6)+1])
    target_mp = resolve_local(pool, mount_types)
    if not target_mp or target_mp == '/':
        return 'mount_unmounted'
    targets, hosts, export, root, types = rules[key]
    if not mock and target_mp not in targets:
        return 'mount_wrong_target'
    sources = [decode(f[0]) for f in map(str.split,open(table)) if len(f)>=3
               and not f[0].startswith('#') and decode(f[1]) == target_mp and f[2] in types]
    if len(sources) != 1:
        return 'mount_unverified'
    if sources[0] not in [host+':'+export for host in hosts]:
        return 'mount_wrong_source'
    mounts = {}
    for fields in info_rows:
        if decode(fields[4]) != target_mp:
            continue
        mid, parent = map(int, fields[:2])
        if mid in mounts:
            return 'mount_unverified'
        mounts[mid] = parent, fields
    if not mounts:
        return 'mount_unmounted'
    top, = mounts.keys() - {parent for parent,_ in mounts.values()}
    seen = set()
    cursor = top
    while cursor in mounts:
        if cursor in seen:
            return 'mount_unverified'
        seen.add(cursor)
        cursor = mounts[cursor][0]
    if seen != mounts.keys():
        return 'mount_unverified'
    f = mounts[top][1]
    fs, src, opts = f[f.index('-',6)+1:]
    if fs not in types:
        return 'mount_autofs' if fs == 'autofs' else 'mount_bad_fstype'
    if decode(src) != sources[0]:
        return 'mount_wrong_source'
    if decode(f[3]) != root:
        return 'mount_wrong_root'
    for options in (f[5],opts):
        flags = options.split(',')
        if 'rw' not in flags or 'ro' in flags:
            return 'mount_ro'
    major, minor = map(int,f[2].split(':'))
    if min(major,minor)<0:
        return 'mount_unverified'
    device = (minor&255) | ((major&4095)<<8) | ((minor>>8)<<20) | ((major>>12)<<44)
    return f'{device}:{target_mp}'
try:
    print(inspect())
except (ValueError, IndexError, OSError):
    print('mount_unverified')
PY
}

probe_error() {
  case $1 in 124|137) echo mount_timeout ;; *) echo "$2" ;; esac
}
probe_pool_once() {
  local p=$1 mp dev parent expected record flag=-c rc=0
  record=$(mount_record "$p") || { probe_error $? mount_unverified; return; }
  if [[ $record == mount_* ]]; then echo "$record"; return; fi
  [[ $record =~ ^[0-9]+:/ ]] || { echo mount_unverified; return; }
  expected=${record%%:*}
  mp=$(run_timed "$NHC_TIMEOUT" readlink -f "$p") || { probe_error $? mount_stale; return; }
  [[ $mp == "${record#*:}" ]] || { echo mount_wrong_target; return; }
  run_timed "$NHC_TIMEOUT" test -d "$mp" || { probe_error $? mount_stale; return; }
  if [[ $SELF_TEST == 1 && -n ${OPL_NHC_PROBE_CMD:-} ]]; then
    "$OPL_NHC_PROBE_CMD" "$p" "$mp" >/dev/null || rc=$?
  else
    [[ $OSTYPE != darwin* ]] || flag=-f
    dev=$(run_timed "$NHC_TIMEOUT" stat "$flag" %d "$mp/") || { probe_error $? mount_stale; return; }
    parent=$(run_timed "$NHC_TIMEOUT" stat "$flag" %d "${mp%/*}/") || { probe_error $? mount_stale; return; }
    if [[ $SELF_TEST_SYNTHETIC_DEV != 1 ]]; then
      [[ $dev =~ ^[0-9]+$ && $parent =~ ^[0-9]+$ ]] || { echo mount_unverified; return; }
      [[ $dev != "$parent" ]] || { echo mount_unmounted; return; }
      [[ $dev == "$expected" ]] || { echo mount_dev_mismatch; return; }
    fi
    run_timed "$NHC_TIMEOUT" ls -d "$mp/" >/dev/null 2>&1 || rc=$?
  fi
  if ((rc)); then probe_error "$rc" mount_stale; else echo OK; fi
}

is_auto_resumable_nhc_reason() {
  local reason="$1" token pattern='^mount_(stale|timeout):/[^[:space:];]+$'
  local suffix=' +\[[^]@ ]+@[^] ]+\]$'
  [[ "${reason}" == 'NHC: '* && "${reason}" != *$'\n'* ]] || return 1
  if [[ "${reason}" =~ ${suffix} ]]; then
    reason="${reason%"${BASH_REMATCH[0]}"}"
  fi
  reason="${reason#NHC: }"
  while :; do
    token="${reason%%;*}"
    [[ "${token}" =~ ${pattern} ]] || return 1
    [[ "${reason}" == *';'* ]] || return 0
    reason="${reason#*;}"
  done
}

is_reserved_reason() {
  [[ "${1:-}" =~ ^[[:space:]]*[Rr][Ee][Ss][Ee][Rr][Vv][Ee][Dd]: ]]
}

# ADR-07 常驻推理节点即使当前 Reason 被挂载故障占用也不得自动开放。
can_auto_resume_node() {
  if [[ -n "${_NHC_DEF_NEVER_RESUME}" && ",${_NHC_DEF_NEVER_RESUME}," == *",$1,"* ]]; then
    return 1
  fi
  local reserved
  reserved=$(awk -F'|' '$1=="ADR07_NEVER_RESUME_NODES" {print $2}' "$POLICY") || reserved=''
  [[ ,$reserved, != *",$1,"* ]] || return 1
  local tokens=" ${NHC_NEVER_RESUME_NODES//,/ } "
  tokens="${tokens//[[:space:]]/ }"
  [[ "${tokens}" != *" $1 "* ]]
}

check_health() {
  local failures=()
  local check_pools="${OPL_NHC_POOLS:-${_NHC_DEF_POOLS}}"
  local p attempt result
  [[ "${check_pools}" =~ [^[:space:]] ]] || failures+=(mount_unverified:empty)
  local -a pools
  read -r -a pools <<< "${check_pools//$'\n'/ }"
  clock_ms
  local pool_start=$NOW idx=0 delay LIMIT=$((START+PROBE_DEADLINE*1000))
  for p in "${pools[@]}"; do
    idx=$((idx+1))
    LIMIT=$((pool_start+POOL_BUDGET*1000*idx/${#pools[@]}))
    ((LIMIT <= START+PROBE_DEADLINE*1000)) || LIMIT=$((START+PROBE_DEADLINE*1000))
    for ((attempt=1; attempt<=NHC_MOUNT_RETRIES; attempt++)); do
      result="$(probe_pool_once "${p}")" || result=mount_unverified
      case "${result}" in
        mount_timeout|mount_stale) ;;
        *) break ;;
      esac
      clock_ms
      delay=$((1000*NHC_MOUNT_RETRY_DELAY))
      if ((attempt == NHC_MOUNT_RETRIES || NOW+delay >= LIMIT)); then break; fi
      if ((delay)); then sleep "$NHC_MOUNT_RETRY_DELAY"; fi
    done
    [[ "${result}" == OK ]] || failures+=("${result}:${p}")
  done

  LIMIT=$((START+1000*PROBE_DEADLINE))
  local scr="${OPL_NHC_SCRATCH:-${_NHC_DEF_SCRATCH}}"
  if ! run_timed "$NHC_TIMEOUT" test -d "$scr"; then
    failures+=("scratch_missing:${scr}")
  else
    local pct
    pct="$(run_timed "${NHC_TIMEOUT}" df -P "${scr}" 2>/dev/null | awk 'NR==2 {gsub("%","",$5); print $5}' || echo "")"
    if [ -z "${pct}" ]; then
      failures+=("scratch_df_failed")
    elif [ "${pct}" -ge "${SCRATCH_MAX_PCT}" ]; then
      failures+=("scratch_full:${pct}%")
    fi
    if [[ -z ${OPL_NHC_SKIP_WRITETEST:-} ]]; then
      run_timed "$NHC_TIMEOUT" sh -c 'file=$(mktemp "$1/.nhc_write_probe.XXXXXX") && rm -f "$file"' sh "$scr" || failures+=(scratch_ro)
    fi
  fi

  if [ -z "${OPL_NHC_SKIP_NET:-}" ]; then
    local up_cnt=0
    local d
    for d in /sys/class/net/*; do
      [ -e "${d}" ] || continue
      local nic
      nic="$(basename "${d}")"
      case "${nic}" in
        lo|docker*|br-*|veth*|cni*|virbr*|podman*) continue ;;
      esac
      if [ "$(run_timed "$NHC_TIMEOUT" cat "${d}/operstate" 2>/dev/null || echo down)" = "up" ]; then
        up_cnt=$((up_cnt + 1))
      fi
    done
    if [ "${up_cnt}" -eq 0 ]; then
      failures+=("no_net_link_up")
    fi
  fi

  local exp_gpus accel_label="gpu"
  local gres_conf="${OPL_NHC_GRES_CONF:-/etc/slurm/gres.conf}"
  exp_gpus="$(count_expected_gpus "${gres_conf}")"
  if [ "${exp_gpus}" -gt 0 ]; then
    if has_ppu_gres "${gres_conf}"; then
      accel_label="ppu"
      local ppu_out=""
      if [ -n "${OPL_NHC_SAMPLE_PPU:-}" ]; then
        ppu_out="${OPL_NHC_SAMPLE_PPU}"
      elif command -v ppu-smi >/dev/null 2>&1; then
        ppu_out="$(run_timed "${NHC_TIMEOUT}" ppu-smi -L 2>/dev/null || true)"
      fi
      if [ -z "${ppu_out}" ]; then
        failures+=("ppu_smi_failed")
      else
        local act_ppus
        act_ppus="$(printf '%s\n' "${ppu_out}" | awk '/^PPU [0-9]+:/ {c++} END {print c+0}')"
        if [ "${act_ppus}" -lt "${exp_gpus}" ]; then
          failures+=("ppu_count:${act_ppus}/${exp_gpus}")
        fi
      fi
    else
      local nv_out="" nv_rc=0
      if [ -n "${OPL_NHC_SAMPLE_NVIDIA:-}" ]; then
        nv_out="${OPL_NHC_SAMPLE_NVIDIA}"
      elif command -v nvidia-smi >/dev/null 2>&1; then
        nv_out="$(run_timed "${NHC_TIMEOUT}" nvidia-smi --query-gpu=index,ecc.errors.uncorrected.volatile.total --format=csv,noheader,nounits 2>&1)" || nv_rc=$?
      fi
      if [ "${nv_rc}" -ne 0 ] || printf '%s\n' "${nv_out}" | grep -qiE 'Failed to initialize NVML|Driver/library version mismatch|Unable to determine the device handle'; then
        if printf '%s\n' "${nv_out}" | grep -qiE 'Driver/library version mismatch|Failed to initialize NVML'; then
          failures+=("nvml_driver_mismatch")
        elif [ "${nv_rc}" -eq 124 ]; then
          failures+=("nvidia_smi_timeout")
        else
          failures+=("nvidia_smi_error:${nv_rc}")
        fi
      elif [ -z "${nv_out}" ]; then
        failures+=("nvidia_smi_failed")
      else
        local act_gpus
        act_gpus="$(printf '%s\n' "${nv_out}" | awk 'NF>0 {c++} END {print c+0}')"
        if [ "${act_gpus}" -lt "${exp_gpus}" ]; then
          failures+=("gpu_count:${act_gpus}/${exp_gpus}")
        fi
        local bad_ecc
        bad_ecc="$(printf '%s\n' "${nv_out}" | awk -F',' '{gsub(/ /,"",$2); if ($2 ~ /^[0-9]+$/ && $2+0 > 0) print "gpu"$1":"$2}' | tr '\n' ',' | sed 's/,$//')"
        if [ -n "${bad_ecc}" ]; then
          failures+=("gpu_ecc_uncorr:${bad_ecc}")
        fi
      fi

      local xid_txt=""
      if [ -n "${OPL_NHC_SAMPLE_DMESG:-}" ]; then
        xid_txt="${OPL_NHC_SAMPLE_DMESG}"
      elif command -v dmesg >/dev/null 2>&1; then
        xid_txt="$(run_timed "$NHC_TIMEOUT" dmesg 2>/dev/null | grep -E 'NVRM: Xid' || true)"
      fi
      local fatal_xid
      fatal_xid="$(check_xid_text "${xid_txt}")"
      if [ -n "${fatal_xid}" ]; then
        failures+=("gpu_fatal_xid")
      fi
    fi
  fi

  clock_ms
  ((NOW < LIMIT)) || failures+=(nhc_budget_exceeded)
  if [ "${#failures[@]}" -gt 0 ]; then
    local msg
    msg="$(IFS=';'; echo "${failures[*]}")"
    echo "UNHEALTHY: ${msg}"
    return 1
  fi
  echo "OK: pools/scratch/net/${accel_label}(${exp_gpus}) healthy"
  return 0
}

self_test() (
  local tmpd
  tmpd="$(mktemp -d)"
  tmpd="$(cd "${tmpd}" && pwd -P)"
  trap 'rm -rf "${tmpd}"' EXIT
  unset OPL_NHC_EXPECTED_GPUS OPL_NHC_SAMPLE_PPU OPL_NHC_PROBE_CMD OPL_NHC_NEVER_RESUME_NODES
  unset OPL_NHC_ALLOW_TEST_SPECS OPL_NHC_XID_ACK_FILE OPL_NHC_SAMPLE_UPTIME
  local pool1="${tmpd}/pool/pool1p" pool2="${tmpd}/pool/pool2p"
  local src1=192.0.2.179:/dfs_pool1 src2=192.0.2.34:/dfs_pool2_share
  local NHC_FSTAB="${tmpd}/fstab" NHC_MOUNTINFO="${tmpd}/mountinfo"
  local NHC_XID_ACK_FILE="${tmpd}/xid-ack.uptime"
  local SELF_TEST_SYNTHETIC_DEV=1 NHC_NEVER_RESUME_NODES='gpu-ws-01'
  export OPL_NHC_ALLOW_TEST_PATHS=1 OPL_NHC_POOLS="${pool1} ${pool2}"
  export OPL_NHC_SCRATCH="${tmpd}/scratch" OPL_NHC_SKIP_NET=1
  export OPL_NHC_XID_ACK_FILE="${NHC_XID_ACK_FILE}"
  fixtures() {
    cat > "${NHC_FSTAB}" <<EOF
${src1}/ $1/ nfs defaults 0 0
${src2} $2 nfs4 defaults 0 0
EOF
    cat > "${NHC_MOUNTINFO}" <<EOF
200 100 0:50 / $1 rw,noatime shared:1 - nfs ${src1} rw
100 25 0:49 / $1 rw - autofs systemd-1 rw
201 25 0:51 / $2 rw - nfs4 ${src2}/ rw
EOF
  }
  fixtures "${pool1}" "${pool2}"
  mkdir -p "${tmpd}/pool/pool1p" "${tmpd}/pool/pool2p" "${tmpd}/scratch"
  cat > "${tmpd}/gres.conf" <<'EOF'
# 8x A100
Name=gpu Type=a100 File=/dev/nvidia0 Cores=0-63
Name=gpu Type=a100 File=/dev/nvidia1 Cores=0-63
EOF

  # Case 1: healthy GPU + user Xid 31 ignored
  OPL_NHC_POOLS="${tmpd}/pool/pool1p ${tmpd}/pool/pool2p" \
  OPL_NHC_SCRATCH="${tmpd}/scratch" \
  OPL_NHC_SKIP_NET=1 \
  OPL_NHC_GRES_CONF="${tmpd}/gres.conf" \
  OPL_NHC_SAMPLE_NVIDIA=$'0, 0\n1, [Not Supported]' \
  OPL_NHC_SAMPLE_DMESG='NVRM: Xid (PCI:0000:01:00): 31, pid=1234' \
  check_health >/dev/null

  # Case 2: missing GPU + fatal Xid 79 caught
  local out rc=0
  out="$(OPL_NHC_POOLS="${tmpd}/pool/pool1p ${tmpd}/pool/pool2p" \
    OPL_NHC_SCRATCH="${tmpd}/scratch" \
    OPL_NHC_SKIP_NET=1 \
    OPL_NHC_GRES_CONF="${tmpd}/gres.conf" \
    OPL_NHC_SAMPLE_NVIDIA=$'0, 0' \
    OPL_NHC_SAMPLE_DMESG='NVRM: Xid (PCI:0000:01:00): 79, GPU has fallen off the bus.' \
    check_health)" || rc=$?
  [ "${rc}" -ne 0 ]
  printf '%s' "${out}" | grep -q 'gpu_count:1/2'
  printf '%s' "${out}" | grep -q 'gpu_fatal_xid'

  # Case 2c: NVML driver/library mismatch must report nvml_driver_mismatch, never gpu_count:2/N
  local nvml_out nvml_rc=0
  nvml_out="$(OPL_NHC_POOLS="${tmpd}/pool/pool1p ${tmpd}/pool/pool2p" \
    OPL_NHC_SCRATCH="${tmpd}/scratch" \
    OPL_NHC_SKIP_NET=1 \
    OPL_NHC_GRES_CONF="${tmpd}/gres.conf" \
    OPL_NHC_SAMPLE_NVIDIA=$'Failed to initialize NVML: Driver/library version mismatch\nNVML library version: 595.112' \
    check_health)" || nvml_rc=$?
  [ "${nvml_rc}" -ne 0 ]
  printf '%s' "${nvml_out}" | grep -q 'nvml_driver_mismatch'
  ! printf '%s' "${nvml_out}" | grep -q 'gpu_count:'

  # Case 2b: XID monotonic uptime watermark ack prevents infinite re-DRAIN, catches newer XIDs & resets after reboot
  OPL_NHC_SAMPLE_UPTIME=200.0 ack_current_xid_watermark >/dev/null
  OPL_NHC_SAMPLE_UPTIME=250.0 \
  OPL_NHC_GRES_CONF="${tmpd}/gres.conf" \
  OPL_NHC_SAMPLE_NVIDIA=$'0, 0\n1, 0' \
  OPL_NHC_SAMPLE_DMESG='[  120.500000] NVRM: Xid (PCI:0000:01:00): 79, GPU has fallen off the bus.' \
  check_health >/dev/null

  rc=0
  out="$(OPL_NHC_SAMPLE_UPTIME=250.0 \
    OPL_NHC_GRES_CONF="${tmpd}/gres.conf" \
    OPL_NHC_SAMPLE_NVIDIA=$'0, 0\n1, 0' \
    OPL_NHC_SAMPLE_DMESG='[  220.100000] NVRM: Xid (PCI:0000:01:00): 79, GPU has fallen off the bus.' \
    check_health)" || rc=$?
  [ "${rc}" -ne 0 ] && printf '%s' "${out}" | grep -q 'gpu_fatal_xid'

  # Post-reboot (uptime=50.0 < ack=200.0) must invalidate old ack and catch [30.0] XID
  rc=0
  out="$(OPL_NHC_SAMPLE_UPTIME=50.0 \
    OPL_NHC_GRES_CONF="${tmpd}/gres.conf" \
    OPL_NHC_SAMPLE_NVIDIA=$'0, 0\n1, 0' \
    OPL_NHC_SAMPLE_DMESG='[   30.000000] NVRM: Xid (PCI:0000:01:00): 79, GPU has fallen off the bus.' \
    check_health)" || rc=$?
  [ "${rc}" -ne 0 ] && printf '%s' "${out}" | grep -q 'gpu_fatal_xid'
  rm -f "${NHC_XID_ACK_FILE}"

  # Case 3: PPU healthy (2 cards)
  cat > "${tmpd}/gres_ppu.conf" <<'EOF'
# 2x PPU
Name=gpu Type=ppu File=/dev/alixpu_ppu0
Name=gpu Type=ppu File=/dev/alixpu_ppu1
EOF
  local ppu_ok_out
  ppu_ok_out="$(OPL_NHC_POOLS="${tmpd}/pool/pool1p ${tmpd}/pool/pool2p" \
    OPL_NHC_SCRATCH="${tmpd}/scratch" \
    OPL_NHC_SKIP_NET=1 \
    OPL_NHC_GRES_CONF="${tmpd}/gres_ppu.conf" \
    OPL_NHC_SAMPLE_PPU=$'PPU 0: PPU-ZW810E (UUID: GPU-0)\nPPU 1: PPU-ZW810E (UUID: GPU-1)' \
    check_health)"
  printf '%s' "${ppu_ok_out}" | grep -q 'ppu(2) healthy'

  # Case 4: PPU missing card (1/2)
  local ppu_bad_out ppu_rc=0
  ppu_bad_out="$(OPL_NHC_POOLS="${tmpd}/pool/pool1p ${tmpd}/pool/pool2p" \
    OPL_NHC_SCRATCH="${tmpd}/scratch" \
    OPL_NHC_SKIP_NET=1 \
    OPL_NHC_GRES_CONF="${tmpd}/gres_ppu.conf" \
    OPL_NHC_SAMPLE_PPU='PPU 0: PPU-ZW810E (UUID: GPU-0)' \
    check_health)" || ppu_rc=$?
  [ "${ppu_rc}" -ne 0 ]
  printf '%s' "${ppu_bad_out}" | grep -q 'ppu_count:1/2'

  # Cases 5–6: only RPC failures retry, stopping at the first success.
  local OPL_NHC_PROBE_CMD=test_probe mode=transient
  local NHC_MOUNT_RETRIES=3 NHC_MOUNT_RETRY_DELAY=0
  export OPL_NHC_EXPECTED_GPUS=0
  test_probe() {
    echo "$1 $2" >> "${tmpd}/attempts"
    case "${mode}" in
      transient) [ "$(wc -l < "${tmpd}/attempts")" -eq 2 ] || return 124 ;;
      stale_transient) [ "$(wc -l < "${tmpd}/attempts")" -eq 3 ] || return 1 ;;
      timeout) return 124 ;;
      stale) return 1 ;;
    esac
  }
  out="$(OPL_NHC_POOLS="${pool1}" check_health)"
  [[ "${out}" == OK:* ]]
  [ "$(wc -l < "${tmpd}/attempts")" -eq 2 ]
  : > "${tmpd}/attempts"
  mode=stale_transient
  out="$(OPL_NHC_POOLS="${pool1}" check_health)"
  [[ "${out}" == OK:* ]]
  [ "$(wc -l < "${tmpd}/attempts")" -eq 3 ]
  for mode in timeout stale; do
    : > "${tmpd}/attempts"
    rc=0
    out="$(OPL_NHC_POOLS="${pool1}" check_health)" || rc=$?
    [ "${rc}" -eq 1 ]
    [ "${out}" = "UNHEALTHY: mount_${mode}:${pool1}" ]
    [ "$(wc -l < "${tmpd}/attempts")" -eq 3 ]
  done
  unset OPL_NHC_PROBE_CMD

  # Case 7: strict allowlist, including malformed lists and reserved nodes.
  is_auto_resumable_nhc_reason 'NHC: mount_stale:/pool/pool1p'
  is_auto_resumable_nhc_reason 'NHC: mount_timeout:/pool/pool1p;mount_stale:/pool/pool2p [root@2026-12-14T21:48:11]'
  local bad
  for bad in 'NHC: mount_stale:/pool/pool1p;gpu_fatal_xid' 'NHC: gpu_ecc_uncorr:gpu0:1' \
    'ADR-07 protect live LLM inference' 'manual maintenance' none '' 'NHC: ' \
    'NHC: mount_timeout:/a;' 'NHC: mount_stale:/a;;mount_timeout:/b' \
    'NHC: scratch_ro' 'NHC: no_net_link_up' 'NHC: gpu_count:1/2' 'NHC: ppu_count:1/2'; do
    if is_auto_resumable_nhc_reason "${bad}"; then return 1; fi
  done
  can_auto_resume_node cpu-node-01
  can_auto_resume_node gpu-xpu-01
  NHC_NEVER_RESUME_NODES=$'cpu-node-01,cpu-node-02\tcpu-node-03\ncpu-node-04'
  for bad in gpu-ws-01 cpu-node-01 cpu-node-02 cpu-node-03 cpu-node-04; do
    if can_auto_resume_node "${bad}"; then return 1; fi
  done
  can_auto_resume_node cpu-node-010
  for bad in unmounted wrong_source wrong_target autofs bad_fstype unverified; do
    if is_auto_resumable_nhc_reason "NHC: mount_${bad}:/pool/pool1p"; then return 1; fi
  done

  # Case 8: run the actual scheduler entry point, isolating all Slurm commands.
  unset SELF_TEST_SYNTHETIC_DEV OPL_NHC_ALLOW_TEST_PATHS
  export OPL_NHC_FSTAB="${NHC_FSTAB}" OPL_NHC_MOUNTINFO="${NHC_MOUNTINFO}"
  export OPL_NHC_AUTO_RESUME=1 OPL_NHC_MOUNT_RETRY_DELAY=0
  export MOCK_NODE=cpu-node-01 MOCK_LOG="${tmpd}/scontrol.log"
  mkdir "${tmpd}/bin"
  cat > "${tmpd}/bin/hostname" <<'EOF'
#!/bin/sh
echo "$MOCK_NODE"
EOF
  export OPL_NHC_SELF_TEST_CHILD=1 OPL_NHC_ALLOW_TEST_PATHS=1
  export OPL_NHC_MOUNT_RETRIES=1
  cat > "$tmpd/bin/sinfo" <<'EOF'
#!/bin/sh
[ "${QUERY_FAIL:-0}" = 0 ] || exit 1
if [ "${EMPTY_SINFO:-0}" = 1 ]; then exit 0; fi
if [ "${BLANK_STATE_SINFO:-0}" = 1 ]; then echo "   |${WHY:-Reserved: active LLM API}"; exit 0; fi
echo "${STATE:-drained}|${WHY:-NHC: mount_stale:/pool/pool1p}"
EOF
  cat > "$tmpd/bin/scontrol" <<'EOF'
#!/bin/sh
if [ "$1" = "-o" ] && [ "$2" = "show" ] && [ "$3" = "node" ]; then
  [ -n "${SCONTROL_SHOW_LINE:-}" ] || exit 1
  printf "%s\n" "$SCONTROL_SHOW_LINE"
  exit 0
fi
[ "$1" = update ] || exit 1
echo "$*" >> "$MOCK_LOG"
if [ "${FAIL:-0}" = 1 ]; then echo denied >&2; exit 9; fi
EOF
  chmod 755 "$tmpd/bin/"*
  export PATH="$tmpd/bin:$PATH"
  child_check() {
    local code=0 text
    : > "$MOCK_LOG"
    text=$(bash "$0" 2>"$tmpd/errors") || code=$?
    echo "case $1 rc=$code $text $(cat "$MOCK_LOG") $(cat "$tmpd/errors")"
    [[ $code == "$2" && $text == *"$1"* ]]
    if [[ -n ${3:-} ]]; then
      [[ $(wc -l < "$MOCK_LOG") -eq 1 && $(cat "$MOCK_LOG") == "update NodeName=${MOCK_NODE} State=$3"* ]]
    else
      [[ ! -s $MOCK_LOG ]]
    fi
    if [[ -n ${4:-} ]]; then grep -Fq "$4" "$tmpd/errors"; fi
  }
  : > "$NHC_MOUNTINFO"
  OPL_NHC_ALLOW_TEST_PATHS=0 child_check mount_unverified 1
  child_check mount_unmounted 1
  rmdir "$pool1" "$pool2"
  mkdir -p "$tmpd/mnt/dfs_pool1" "$tmpd/mnt/dfs_pool2"
  ln -s "$tmpd/mnt/dfs_pool1" "$pool1"
  ln -s "$tmpd/mnt/dfs_pool2" "$pool2"
  fixtures "$tmpd/mnt/dfs_pool1" "$tmpd/mnt/dfs_pool2"
  cp "$NHC_FSTAB" "$tmpd/good.fstab"
  cp "$NHC_MOUNTINFO" "$tmpd/good"
  child_check mount_unmounted 1
  cat > "$tmpd/bin/stat" <<'EOF'
#!/bin/sh
case "$3" in
 */dfs_pool1/) echo "${DEV:-50}" ;;
 */dfs_pool2/) echo 51 ;;
 */mnt/) echo 20 ;;
 *) exit 1 ;;
esac
EOF
  chmod 755 "$tmpd/bin/stat"
  child_check OK: 0 RESUME
  DEV=99 child_check mount_dev_mismatch 1
  OPL_NHC_POLICY_FILE="$tmpd/missing" child_check mount_unverified 1
  OPL_NHC_POOLS="$tmpd/scratch" child_check mount_unverified 1
  OPL_NHC_FSTAB="$tmpd/missing" child_check mount_unverified 1
  OPL_NHC_MOUNTINFO="$tmpd/missing" child_check mount_unverified 1
  QUERY_FAIL=1 child_check OK: 1 '' 'failed to query'
  FAIL=1 child_check OK: 1 RESUME 'resume failed'
  MOCK_NODE=gpu-xpu-01 child_check OK: 0 RESUME
  MOCK_NODE=gpu-ws-01 child_check OK: 0
  MOCK_NODE=cpu-node-01
  OPL_NHC_NEVER_RESUME_NODES=cpu-node-01 child_check OK: 0
  echo "$src2 $tmpd/mnt/dfs_pool1 nfs defaults 0 0" >> "$NHC_FSTAB"
  child_check mount_unverified 1
  sed "s|$src1|$src2|" "$tmpd/good.fstab" > "$NHC_FSTAB"
  child_check mount_wrong_source 1
  cp "$tmpd/good.fstab" "$NHC_FSTAB"
  mutation() {
    sed "1$1" "$tmpd/good" > "$NHC_MOUNTINFO"
    child_check "$2" 1
  }
  mutation 's/rw,noatime/ro,noatime/' mount_ro
  mutation 's/rw$/ro/' mount_ro
  mutation 's| / | /unrelated |' mount_wrong_root
  mutation 's/ nfs / ext4 /' mount_bad_fstype
  mutation 's/ nfs / autofs /' mount_autofs
  mutation "s|$src1|$src2|" mount_wrong_source
  mutation 's/200 100/200 25/' mount_unverified
  mutation 's/200 100/200 200/' mount_unverified
  echo "300 200 0:52 / $tmpd/mnt/dfs_pool1 ro - nfs $src1 rw" > "$NHC_MOUNTINFO"
  cat "$tmpd/good" >> "$NHC_MOUNTINFO"
  DEV=52 child_check mount_ro 1
  cp "$tmpd/good" "$NHC_MOUNTINFO"
  # An independent local ancestor is not the pool itself. Never descend into
  # NFS/autofs to discover a link, or trust a changed canonical target.
  printf '25 1 8:2 / %s/mnt rw - ext4 /dev/test rw\n26 1 0:4 / %s/pool rw - tmpfs tmpfs rw\n' "$tmpd" "$tmpd" >> "$NHC_MOUNTINFO"
  MOCK_NODE=gpu-xpu-01 child_check OK: 0 RESUME
  MOCK_NODE=gpu-ws-01 child_check OK: 0
  printf '27 1 0:9 / %s rw - autofs systemd-1 rw\n' "$tmpd" >> "$NHC_MOUNTINFO"
  child_check mount_unverified 1
  cp "$tmpd/good" "$NHC_MOUNTINFO"
  printf '#!/bin/sh\necho /other\n' > "$tmpd/bin/readlink"
  chmod 755 "$tmpd/bin/readlink"
  child_check mount_wrong_target 1
  rm "$tmpd/bin/readlink"
  for cmd in readlink test ls; do
    printf '#!/bin/sh\nexit 124\n' > "$tmpd/bin/$cmd"
    chmod 755 "$tmpd/bin/$cmd"
    child_check "mount_timeout:$pool1;mount_timeout:$pool2" 1
    rm "$tmpd/bin/$cmd"
  done
  printf '#!/bin/sh\nsleep 7\n' > "$tmpd/bin/ls"
  chmod 755 "$tmpd/bin/ls"
  export OPL_NHC_POOL_BUDGET=4 OPL_NHC_MOUNT_RETRIES=3 OPL_NHC_MOUNT_RETRY_DELAY=8
  local start=$SECONDS
  STATE=idle child_check "mount_timeout:$pool1;mount_timeout:$pool2" 1 DRAIN
  ((SECONDS-start < 10))
  WHY=maintenance child_check mount_timeout 1
  STATE=idle FAIL=1 child_check mount_timeout 1 DRAIN 'drain failed'
  is_reserved_reason 'Reserved: active LLM API'
  is_reserved_reason '  reserved: benchmark'
  ! is_reserved_reason 'NHC: mount_stale:/pool/pool1p'
  ! is_reserved_reason 'none'
  EMPTY_SINFO=1 child_check mount_timeout 1 '' 'failed to query'
  BLANK_STATE_SINFO=1 child_check mount_timeout 1 '' 'failed to query'
  EMPTY_SINFO=1 SCONTROL_SHOW_LINE="NodeName=cpu-node-01 State=IDLE+DRAIN Reason=Reserved: active LLM API [root@2026-12-14T14:40:13] Comment=adr07" child_check mount_timeout 1
  STATE=completing WHY='Reserved: active LLM API' child_check mount_timeout 1
  rm "$tmpd/bin/ls"
  EMPTY_SINFO=1 SCONTROL_SHOW_LINE="NodeName=cpu-node-01 State=IDLE+DRAIN Reason=Reserved: active LLM API [root@2026-12-14T14:40:13] Comment=adr07" child_check OK: 0
  EMPTY_SINFO=1 SCONTROL_SHOW_LINE="NodeName=cpu-node-01 State=IDLE+DRAIN Reason=NHC: mount_stale:/pool/pool1p [root@2026-12-14T21:48:11] Comment=transient" child_check OK: 0 RESUME

  # Regression (2026-12-22 gpu-xpu-01 false mount_unmounted latch):
  # Non-timeout RPC failures (rc=1, e.g. NFSv4 ESTALE/EIO/NO_GRACE) in `test -d` or `readlink -f`
  # while the mount remains active in mountinfo MUST classify as `mount_stale` (3x retry + auto-resumable),
  # whereas genuinely missing mountinfo entries MUST still fail-closed as `mount_unmounted`.
  export OPL_NHC_POOL_BUDGET=24 OPL_NHC_MOUNT_RETRIES=3 OPL_NHC_MOUNT_RETRY_DELAY=0
  cat > "$tmpd/bin/test" <<EOF
#!/bin/sh
case "\$2" in
  */dfs_pool1*|*/dfs_pool2*)
    echo t >> "$tmpd/test_attempts"
    if [ "\${TRANSIENT_RECOVER:-0}" = 1 ] && [ "\$(wc -l < "$tmpd/test_attempts")" -ge 3 ]; then
      exit 0
    fi
    exit 1
    ;;
esac
exec /bin/test "\$@"
EOF
  chmod 755 "$tmpd/bin/test"
  : > "$tmpd/test_attempts"
  STATE=idle child_check "mount_stale:$pool1;mount_stale:$pool2" 1 DRAIN
  [ "$(wc -l < "$tmpd/test_attempts")" -eq 6 ]
  : > "$tmpd/test_attempts"
  OPL_NHC_POOLS="$pool1" TRANSIENT_RECOVER=1 STATE=idle child_check OK: 0
  [ "$(wc -l < "$tmpd/test_attempts")" -eq 3 ]
  rm "$tmpd/bin/test"

  cat > "$tmpd/bin/readlink" <<EOF
#!/bin/sh
echo r >> "$tmpd/rl_attempts"
if [ "\${TRANSIENT_RECOVER:-0}" = 1 ] && [ "\$(wc -l < "$tmpd/rl_attempts")" -ge 2 ]; then
  case "\$2" in
    *pool1p) printf '%s\n' "$tmpd/mnt/dfs_pool1"; exit 0 ;;
    *pool2p) printf '%s\n' "$tmpd/mnt/dfs_pool2"; exit 0 ;;
  esac
fi
exit 1
EOF
  chmod 755 "$tmpd/bin/readlink"
  : > "$tmpd/rl_attempts"
  MOCK_NODE=gpu-xpu-01 STATE=idle child_check "mount_stale:$pool1;mount_stale:$pool2" 1 DRAIN
  [ "$(wc -l < "$tmpd/rl_attempts")" -eq 6 ]
  : > "$tmpd/rl_attempts"
  OPL_NHC_POOLS="$pool2" TRANSIENT_RECOVER=1 MOCK_NODE=gpu-xpu-01 STATE=idle child_check OK: 0
  [ "$(wc -l < "$tmpd/rl_attempts")" -eq 2 ]
  # Structural failures must win without attempting a potentially blocking readlink -f.
  : > "$tmpd/rl_attempts"
  OPL_NHC_POOLS="$pool1" mutation "s|$src1|$src2|" mount_wrong_source
  [ ! -s "$tmpd/rl_attempts" ]
  : > "$NHC_MOUNTINFO"
  MOCK_NODE=gpu-xpu-01 STATE=idle child_check "mount_unmounted:$pool1;mount_unmounted:$pool2" 1 DRAIN
  [ ! -s "$tmpd/rl_attempts" ]
  cp "$tmpd/good" "$NHC_MOUNTINFO"
  rm "$tmpd/bin/readlink"
  MOCK_NODE=gpu-xpu-01 STATE=drained WHY='NHC: mount_unmounted:/pool/pool2p' child_check OK: 0
  # Auto-resume succeeds once transient RPC error clears
  MOCK_NODE=gpu-xpu-01 STATE=drained WHY="NHC: mount_stale:/pool/pool2p [root@2026-12-22T09:35:50]" child_check OK: 0 RESUME
  echo 'PASS opl-slurm-nhc self-test'
)
if ((SELF_TEST)); then
  if [[ -f $(dirname "$0")/opl-storage-ssot.py ]]; then python3 "$(dirname "$0")/opl-storage-ssot.py" --check; fi
  self_test
  exit 0
fi
query_state() {
  local data
  if data=$(run_timed 4 sinfo -h -n "$node" -o '%T|%E' | sort -u) && [[ $data == *'|'* && $data != *$'\n'* ]]; then
    cur_state=${data%%|*}
    cur_state=${cur_state//[[:space:]]/}
    cur_reason=${data#*|}
  fi
  if [[ -z $cur_state ]]; then
    cur_reason=''
    data=$(run_timed 4 scontrol -o show node "$node") || return 1
    [[ $data == "NodeName=$node "* && $data =~ [[:space:]]State=([^[:space:]]+) ]] || return 1
    cur_state=${BASH_REMATCH[1]}
    if [[ $data == *' Reason='* ]]; then
      cur_reason=${data##* Reason=}
      cur_reason=${cur_reason%% Comment=*}
      cur_reason=${cur_reason%% Extra=*}
    fi
  fi
  [[ $cur_state =~ ^[[:alpha:]][[:alnum:]_+*~#$@%!-]*$ ]] || return 1
  cur_state=$(printf '%s' "$cur_state" | tr '[:upper:]' '[:lower:]')
}
update_state() {
  local action=$1 output code
  shift
  if output=$(run_timed 4 scontrol update "NodeName=$node" "State=$action" "$@" 2>&1); then
    echo "[nhc] ${action} succeeded for $node"
    return 0
  else
    code=$?
    echo "[nhc] ERROR: scontrol $(echo "$action" | tr '[:upper:]' '[:lower:]') failed for $node (rc=$code): $output" >&2
    return 1
  fi
}
report() {
  local node cur_state='' cur_reason='' reason
  clock_ms
  LIMIT=$((NOW+1000*NHC_SLURM_RESERVE))
  ((LIMIT <= START+1000*NHC_TOTAL_BUDGET)) || LIMIT=$((START+1000*NHC_TOTAL_BUDGET))
  node=$(run_timed 2 hostname -s) && [[ -n $node ]] || return 1
  if ! query_state; then
    echo "[nhc] ERROR: failed to query Slurm state for ${node}; skip state mutation" >&2
    return 1
  fi
  if is_reserved_reason "$cur_reason"; then
    return 0
  fi
  case $cur_state in
    *down*|*maint*) return 0 ;;
    *drain*)
      if ((rc == 0 && NHC_AUTO_RESUME == 1)) && can_auto_resume_node "$node" && is_auto_resumable_nhc_reason "$cur_reason"; then
        update_state RESUME || return 1
      fi ;;
    idle*|mix*|alloc*|comp*|planned*)
      if ((rc)) && can_auto_resume_node "$node"; then
        reason=${res#UNHEALTHY: }
        update_state DRAIN "Reason=NHC: $reason" || return 1
        echo "[nhc] drained node ${node}: NHC: ${reason}"
      fi ;;
    *) echo "[nhc] ERROR: uncertain state $cur_state for $node" >&2; return 1 ;;
  esac
}
rc=0
res=$(check_health) || rc=$?
echo "$res"
if ((DRY_RUN == 0)); then
  report || rc=1
  if [[ -d /run && -w /run && ${OPL_NHC_SELF_TEST_CHILD:-0} != 1 ]]; then
    marker=$(mktemp /run/opl-slurm-nhc.last.XXXXXX)
    printf 'epoch=%s elapsed=%ss rc=%s status=%s\n' "$(date +%s)" "$SECONDS" "$rc" "$res" > "$marker"
    mv -f "$marker" /run/opl-slurm-nhc.last
  fi
fi
exit "$rc"
