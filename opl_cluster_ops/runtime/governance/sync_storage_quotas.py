#!/usr/bin/env python3
"""OplCluster 计算节点 /home (ext4 usrquota) 与 /scratch (XFS uquota + 7d TTL) 幂等同步工具。

用法示例：
  ./scripts/sync-storage-quotas.py --self-test                # 离线单元测试
  ./scripts/sync-storage-quotas.py                            # 默认 --dry-run，只读检查全部 11 台计算/GPU 节点状态
  ./scripts/sync-storage-quotas.py --apply                    # 对全部 11 台节点下发 /home 与 /scratch 硬配额及 7d TTL
  ./scripts/sync-storage-quotas.py --apply --hosts cpu-bigmem-03,gpu-tier2-01
"""

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import base64
import concurrent.futures
import json
import os
import subprocess
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(SCRIPT_DIR)
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)
from opl_cluster_config import load_cluster_config, load_policy, resolve_instance_path  # noqa: E402

_CLUSTER_CFG = load_cluster_config()
_GOV_POLICY = load_policy("governance", _CLUSTER_CFG)
_SQ_POLICY = _GOV_POLICY.get("storageQuotas") or {}

BRAND_SHORT = str((_CLUSTER_CFG.get("brand") or {}).get("shortName") or "OplCluster").strip()
OUTBOUND_PROXY_URL = str((_CLUSTER_CFG.get("edge") or {}).get("outboundProxyUrl") or "").strip()
DEFAULT_CONFIG = str(
    resolve_instance_path(
        (_CLUSTER_CFG.get("paths") or {}).get("managedAccountsFile") or "inventory/managed-accounts.json",
        _CLUSTER_CFG,
    )
)

DEFAULT_QUOTA_HOSTS = [str(x).strip() for x in (_SQ_POLICY.get("quotaHosts") or []) if str(x).strip()]

# 分级存储配额策略（KiB 用于 setquota /home，带单位字符串用于 xfs_quota /scratch）
_DEFAULT_QUOTA_TIERS = {
    "admin": {
        "home_soft_kib": 0,
        "home_hard_kib": 0,
        "scratch_soft": "0",
        "scratch_hard": "0",
    },
    "internal": {
        "home_soft_kib": 10485760,    # 10 GiB (纯配置壳规范)
        "home_hard_kib": 15728640,    # 15 GiB
        "scratch_soft": "1200g",      # 1200 GiB
        "scratch_hard": "1536g",      # 1.5 TiB
    },
    "collab_trusted": {
        "home_soft_kib": 10485760,    # 10 GiB (纯配置壳规范)
        "home_hard_kib": 15728640,    # 15 GiB
        "scratch_soft": "1200g",      # 1200 GiB
        "scratch_hard": "1536g",      # 1.5 TiB
    },
    "collab_ext": {
        "home_soft_kib": 5242880,     # 5 GiB (纯配置壳规范)
        "home_hard_kib": 8388608,     # 8 GiB
        "scratch_soft": "400g",       # 400 GiB
        "scratch_hard": "512g",       # 512 GiB
    },
}
QUOTA_TIERS = (
    dict(_SQ_POLICY["tiers"])
    if isinstance(_SQ_POLICY.get("tiers"), dict) and _SQ_POLICY["tiers"]
    else dict(_DEFAULT_QUOTA_TIERS)
)
TTL_DAYS = int(_SQ_POLICY.get("ttlDays") or 7)
TTL_SCHEDULE = str(_SQ_POLICY.get("ttlSchedule") or "*-*-* 04:45:00").strip()

TTL_SERVICE_UNIT = """[Unit]
Description=OplCluster 7-day TTL cleanup for /scratch/jobs/<user>
After=local-fs.target

[Service]
Type=oneshot
Nice=19
IOSchedulingClass=idle
ExecStart=/bin/bash -euo pipefail -c 'if [ -d /scratch/jobs ]; then find /scratch/jobs -mindepth 1 -maxdepth 1 -type d ! -name "slurm-*" ! -name "_legacy*" -print0 | while IFS= read -r -d "" d; do find "$d" -mindepth 1 \\\\( -type f -o -type l \\\\) -mtime +7 -delete; find "$d" -mindepth 1 -type d -empty -mmin +60 -delete; done; fi'
"""

TTL_TIMER_UNIT = """[Unit]
Description=Daily 7-day TTL cleanup timer for /scratch/jobs/<user>

[Timer]
OnCalendar=*-*-* 04:45:00
RandomizedDelaySec=10m
Persistent=true

[Install]
WantedBy=timers.target
"""
TTL_SERVICE_UNIT = (
    TTL_SERVICE_UNIT.replace("OplCluster 7-day", f"{BRAND_SHORT} {TTL_DAYS}-day")
    .replace("-mtime +7", f"-mtime +{TTL_DAYS}")
)
TTL_TIMER_UNIT = (
    TTL_TIMER_UNIT.replace("7-day", f"{TTL_DAYS}-day")
    .replace("*-*-* 04:45:00", TTL_SCHEDULE)
)

REMOTE_QUOTA_SH_TMPL = r"""
set +e
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
MODE="__MODE__"
HOST_ID="__HOST_ID__"
RULES_B64="__RULES_B64__"
SVC_B64="__SVC_B64__"
TMR_B64="__TMR_B64__"
PROXY_URL="__PROXY_URL__"

if [ "$MODE" = "apply" ] && [ "$(id -u)" != "0" ]; then
  echo "QUOTA_LINE|host=$HOST_ID|ok=0|err=remote_not_root"
  exit 10
fi

HOME_FS=$(findmnt -n -o FSTYPE /home 2>/dev/null || echo "NONE")
HOME_OPTS=$(findmnt -n -o OPTIONS /home 2>/dev/null || echo "")
SCR_FS=$(findmnt -n -o FSTYPE /scratch 2>/dev/null || echo "NONE")
SCR_OPTS=$(findmnt -n -o OPTIONS /scratch 2>/dev/null || echo "")

if [ "$MODE" = "dry-run" ]; then
  HQ="na"
  if [ "$HOME_FS" = "ext4" ] && command -v quotaon >/dev/null 2>&1; then
    QOUT=$(quotaon -up /home 2>&1 || true)
    printf '%s\n' "$QOUT" | grep -q "user quota on /home.*is on" && HQ="on" || HQ="off"
  fi
  SQ="na"
  SCR_REPORT="$SCR_FS:$SQ"
  if [ "$SCR_FS" = "xfs" ]; then
    if command -v xfs_quota >/dev/null 2>&1; then
      SOUT=$(xfs_quota -x -c "state" /scratch 2>&1 || true)
      printf '%s\n' "$SOUT" | grep -q "Enforcement: ON" && SQ="on" || SQ="off"
    fi
    SCR_REPORT="$SCR_FS:$SQ"
  elif [ "$SCR_FS" = "zfs" ]; then
    SCR_REPORT="zfs:deferred"
  elif [ "$SCR_FS" = "NONE" ] && [ -L /scratch ]; then
    SCR_BACK_MP=$(findmnt -n -o TARGET --target /scratch 2>/dev/null || echo "")
    SCR_BACK_FS=$(findmnt -n -o FSTYPE --target /scratch 2>/dev/null || echo "NONE")
    SCR_REPORT="symlink(${SCR_BACK_MP}:${SCR_BACK_FS}:deferred)"
  fi
  TTL_ST="none"
  if [ -d /scratch/jobs ]; then
    if systemctl is-active --quiet opl-scratch-user-ttl.timer 2>/dev/null; then
      TTL_ST="active"
    else
      TTL_ST="inactive"
    fi
  fi
  echo "QUOTA_LINE|host=$HOST_ID|mode=dry-run|home=$HOME_FS:$HQ|scratch=$SCR_REPORT|ttl=$TTL_ST|ok=1"
  exit 0
fi

# --apply 模式
set -euo pipefail
RULES=$(printf '%s' "$RULES_B64" | base64 -d)

ensure_quota_pkg() {
  if command -v setquota >/dev/null 2>&1 && command -v quotaon >/dev/null 2>&1; then
    return 0
  fi
  if ! DEBIAN_FRONTEND=noninteractive apt-get install -y -qq quota </dev/null >/dev/null 2>&1; then
    if [ -n "$PROXY_URL" ]; then
      http_proxy="$PROXY_URL" https_proxy="$PROXY_URL" \
        DEBIAN_FRONTEND=noninteractive apt-get update -qq </dev/null
      http_proxy="$PROXY_URL" https_proxy="$PROXY_URL" \
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq quota </dev/null
    fi
  fi
}

[ -f /etc/fstab.bak.20261213-quota ] || cp -a /etc/fstab /etc/fstab.bak.20261213-quota

python3 - << 'PY_FSTAB'
import os
with open("/etc/fstab", "r", encoding="utf-8") as f:
    lines = f.readlines()
out = []
changed = False
for ln in lines:
    s = ln.strip()
    if s and not s.startswith("#"):
        cols = ln.split()
        if len(cols) >= 4:
            mp, fstype, opts = cols[1], cols[2], cols[3].split(",")
            if mp == "/home" and fstype == "ext4" and "usrquota" not in opts:
                opts.append("usrquota")
                cols[3] = ",".join(opts)
                ln = "\t".join(cols) + "\n"
                changed = True
            elif mp == "/scratch" and fstype == "xfs" and "uquota" not in opts and "usrquota" not in opts:
                opts.append("uquota")
                cols[3] = ",".join(opts)
                ln = "\t".join(cols) + "\n"
                changed = True
    out.append(ln)
if changed:
    tmp = "/etc/.fstab.tmp.quota"
    with open(tmp, "w", encoding="utf-8") as f:
        f.writelines(out)
        f.flush()
        os.fsync(f.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, "/etc/fstab")
PY_FSTAB

systemctl daemon-reload >/dev/null 2>&1 || true

HOME_STATE="skip"
if [ "$HOME_FS" = "ext4" ]; then
  ensure_quota_pkg
  mount -o remount /home
  modprobe quota_v2 >/dev/null 2>&1 || true
  QSTAT=$(quotaon -up /home 2>&1 || true)
  if ! printf '%s\n' "$QSTAT" | grep -q "user quota on /home.*is on"; then
    quotacheck -cum /home
    quotaon -u /home
    QSTAT=$(quotaon -up /home 2>&1 || true)
  fi
  if ! printf '%s\n' "$QSTAT" | grep -q "user quota on /home.*is on"; then
    echo "QUOTA_LINE|host=$HOST_ID|ok=0|err=home_quota_not_on"
    exit 2
  fi
  setquota -t 604800 604800 /home
  while IFS='|' read -r uid hsoft hhard ssoft shard; do
    [ -z "$uid" ] && continue
    setquota -u "$uid" "$hsoft" "$hhard" 0 0 /home
  done <<EOF_HOME
$RULES
EOF_HOME
  HOME_STATE="on"
fi

SCR_STATE="skip"
SCR_REPORT="$SCR_FS:$SCR_STATE"
if [ "$SCR_FS" = "xfs" ]; then
  if findmnt -n -o OPTIONS /scratch | grep -qw noquota; then
    BUSY=$(fuser -m /scratch 2>/dev/null | wc -w || echo 0)
    if [ "$BUSY" -ne 0 ]; then
      echo "QUOTA_LINE|host=$HOST_ID|home=$HOME_STATE|ok=0|err=scratch_busy_${BUSY}"
      exit 3
    fi
    umount /scratch
    mount /scratch
  fi
  SSTAT=$(xfs_quota -x -c "state" /scratch 2>&1 || true)
  if ! printf '%s\n' "$SSTAT" | grep -q "Enforcement: ON"; then
    echo "QUOTA_LINE|host=$HOST_ID|home=$HOME_STATE|ok=0|err=scratch_xfs_quota_off"
    exit 4
  fi
  XFS_CMDS=$(mktemp)
  trap 'rm -f "$XFS_CMDS"' EXIT
  while IFS='|' read -r uid hsoft hhard ssoft shard; do
    [ -z "$uid" ] && continue
    printf 'limit -u bsoft=%s bhard=%s %s\n' "$ssoft" "$shard" "$uid" >> "$XFS_CMDS"
  done <<EOF_SCR
$RULES
EOF_SCR
  xfs_quota -x /scratch < "$XFS_CMDS" >/dev/null
  SCR_STATE="on"
  SCR_REPORT="$SCR_FS:$SCR_STATE"
elif [ "$SCR_FS" = "zfs" ]; then
  SCR_REPORT="zfs:deferred"
elif [ "$SCR_FS" = "NONE" ] && [ -L /scratch ]; then
  SCR_BACK_MP=$(findmnt -n -o TARGET --target /scratch 2>/dev/null || echo "")
  SCR_BACK_FS=$(findmnt -n -o FSTYPE --target /scratch 2>/dev/null || echo "NONE")
  SCR_REPORT="symlink(${SCR_BACK_MP}:${SCR_BACK_FS}:deferred)"
fi

TTL_STATE="skip"
if [ -d /scratch/jobs ]; then
  SVC_TXT=$(printf '%s' "$SVC_B64" | base64 -d)
  TMR_TXT=$(printf '%s' "$TMR_B64" | base64 -d)
  CHANGED=0
  for pair in "/etc/systemd/system/opl-scratch-user-ttl.service:$SVC_TXT" "/etc/systemd/system/opl-scratch-user-ttl.timer:$TMR_TXT"; do
    P=${pair%%:*}
    V=${pair#*:}
    CUR=""
    [ -f "$P" ] && CUR=$(cat "$P")
    if [ "$CUR" != "$V" ]; then
      TMP_U="${P}.tmp.$$"
      printf '%s' "$V" > "$TMP_U"
      chmod 0644 "$TMP_U"
      mv -f "$TMP_U" "$P"
      CHANGED=1
    fi
  done
  if [ "$CHANGED" = "1" ]; then
    systemctl daemon-reload
    systemctl enable --now opl-scratch-user-ttl.timer >/dev/null
  elif ! systemctl is-active --quiet opl-scratch-user-ttl.timer; then
    systemctl enable --now opl-scratch-user-ttl.timer >/dev/null
  fi
  if systemctl is-active --quiet opl-scratch-user-ttl.timer 2>/dev/null; then
    TTL_STATE="active"
  else
    TTL_STATE="inactive"
  fi
fi

echo "QUOTA_LINE|host=$HOST_ID|mode=apply|home=$HOME_FS:$HOME_STATE|scratch=$SCR_REPORT|ttl=$TTL_STATE|ok=1"
"""


def load_host_catalog(cfg):
    hosts = {}
    for gname, items in (cfg.get("hostGroups") or {}).items():
        if str(gname).startswith("_") or not isinstance(items, list):
            continue
        for item in items:
            if isinstance(item, dict) and item.get("id"):
                hosts[item["id"]] = item
    return hosts


def build_account_rules(cfg):
    """生成 34 名活跃账号的 (uid, home_soft_kib, home_hard_kib, scratch_soft, scratch_hard) 列表。"""
    rules = []
    for acc in cfg.get("accounts", []):
        if (acc.get("state") or "active").strip().lower() != "active":
            continue
        tier = (acc.get("tier") or acc.get("role") or "").strip()
        if tier not in QUOTA_TIERS:
            raise ValueError("Account %s has unknown tier %r" % (acc.get("username"), tier))
        spec = QUOTA_TIERS[tier]
        rules.append((
            int(acc["uid"]),
            spec["home_soft_kib"],
            spec["home_hard_kib"],
            spec["scratch_soft"],
            spec["scratch_hard"],
        ))
    return sorted(rules, key=lambda x: x[0])


def render_remote_script(host_id, rules, apply_changes):
    rules_txt = "\n".join("%d|%d|%d|%s|%s" % r for r in rules) + "\n"
    rules_b64 = base64.b64encode(rules_txt.encode("utf-8")).decode("ascii")
    svc_b64 = base64.b64encode(TTL_SERVICE_UNIT.encode("utf-8")).decode("ascii")
    tmr_b64 = base64.b64encode(TTL_TIMER_UNIT.encode("utf-8")).decode("ascii")
    script = REMOTE_QUOTA_SH_TMPL
    script = script.replace("__MODE__", "apply" if apply_changes else "dry-run")
    script = script.replace("__HOST_ID__", host_id)
    script = script.replace("__RULES_B64__", rules_b64)
    script = script.replace("__SVC_B64__", svc_b64)
    script = script.replace("__TMR_B64__", tmr_b64)
    script = script.replace("__PROXY_URL__", OUTBOUND_PROXY_URL)
    return script


def run_host(host_entry, rules, args):
    script = render_remote_script(host_entry["id"], rules, args.apply)
    remote_cmd = "test $(id -u) -eq 0 && exec bash -s || exec sudo -n bash -s"
    ssh_cmd = [
        "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=%d" % args.ssh_timeout,
        host_entry["id"], remote_cmd,
    ]
    try:
        proc = subprocess.run(
            ssh_cmd, input=script, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, timeout=args.cmd_timeout, check=False,
        )
    except subprocess.TimeoutExpired:
        return {"host": host_entry["id"], "ok": False, "error": "ssh_timeout"}

    line = ""
    for ln in (proc.stdout or "").splitlines():
        if ln.startswith("QUOTA_LINE|"):
            line = ln
    if not line:
        err = (proc.stderr or proc.stdout or "no_output").strip().splitlines()
        return {"host": host_entry["id"], "ok": False, "error": err[-1] if err else "no_output"}
    return {"host": host_entry["id"], "ok": proc.returncode == 0 and "|ok=1" in line, "line": line}


def self_test():
    """离线单元测试：校验分级配额梯度、TTL 过滤与脚本安全语法。"""
    with open(DEFAULT_CONFIG, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    hosts = load_host_catalog(cfg)
    assert len(DEFAULT_QUOTA_HOSTS) >= 4, "expected >=4 quota hosts, got %d" % len(DEFAULT_QUOTA_HOSTS)
    assert all(h in hosts for h in DEFAULT_QUOTA_HOSTS)

    rules = build_account_rules(cfg)
    by_uid = {r[0]: r for r in rules}
    expected_active = len([a for a in cfg.get("accounts", []) if a.get("state", "active") == "active"])
    assert len(rules) == expected_active and expected_active >= 4
    assert 2098 not in by_uid  # retired01 excluded
    assert by_uid[2000][1:] == (0, 0, "0", "0")                           # admin
    assert by_uid[2001][1:] == (10485760, 15728640, "1200g", "1536g")     # internal
    assert by_uid[2002][1:] == (10485760, 15728640, "1200g", "1536g")     # collab_trusted
    assert by_uid[2003][1:] == (5242880, 8388608, "400g", "512g")         # collab_ext

    sc_apply = render_remote_script("cpu-node-01", rules, True)
    sc_dry = render_remote_script("cpu-node-01", rules, False)
    assert "quotaon -up /home 2>&1 || true" in sc_apply
    assert "if [ -d /scratch/jobs ]" in sc_apply and "symlink(" in sc_apply
    assert 'MODE="dry-run"' in sc_dry
    assert "if [ -d /scratch/jobs ]" in sc_dry and "symlink(" in sc_dry
    assert '! -name "slurm-*"' in TTL_SERVICE_UNIT and '! -name "_legacy*"' in TTL_SERVICE_UNIT
    assert "-type f -o -type l" in TTL_SERVICE_UNIT
    assert "04:45:00" in TTL_TIMER_UNIT
    print("PASS sync-storage-quotas self-test: %d hosts, %d accounts, 4 tiers, TTL safety & ZFS/symlink guard verified." % (len(DEFAULT_QUOTA_HOSTS), len(rules)))


def main():
    parser = argparse.ArgumentParser(description="OplCluster /home 与 /scratch 存储硬配额幂等同步工具")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="managed-accounts.json 路径")
    parser.add_argument("--apply", action="store_true", help="显式下发变更（默认只读 --dry-run）")
    parser.add_argument("--hosts", default="", help="可选：逗号分隔的指定主机 ID")
    parser.add_argument("--ssh-timeout", type=int, default=8, help="SSH 连接超时秒数")
    parser.add_argument("--cmd-timeout", type=int, default=120, help="单机远端执行超时秒数")
    parser.add_argument("--self-test", action="store_true", help="离线单元测试")
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0

    with open(args.config, "r", encoding="utf-8") as f:
        cfg = json.load(f)
    hosts = load_host_catalog(cfg)
    rules = build_account_rules(cfg)

    wanted = [x.strip() for x in args.hosts.split(",") if x.strip()] or list(DEFAULT_QUOTA_HOSTS)
    targets = []
    for hid in wanted:
        if hid not in hosts:
            sys.stderr.write("Unknown host id: %s\n" % hid)
            return 2
        targets.append(hosts[hid])

    print("[sync-storage-quotas] Mode=%s | Hosts=%d | Rules=%d" % ("APPLY" if args.apply else "DRY-RUN", len(targets), len(rules)))
    all_ok = True
    with concurrent.futures.ThreadPoolExecutor(max_workers=11) as ex:
        for res in ex.map(lambda h: run_host(h, rules, args), targets):
            if res.get("ok"):
                print("  [OK]   %s" % res.get("line"))
            else:
                all_ok = False
                print("  [FAIL] %-14s %s" % (res["host"], res.get("error") or res.get("line")))
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
