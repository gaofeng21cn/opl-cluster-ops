#!/usr/bin/env python3
"""OplCluster 每日配置防漂移巡检 + 每周运维资源体检中文报告生成与推送工具。

支持 VIP (.86) 守卫（ctrl-01/02 部署）：
- --mode weekly : 汇总 Prometheus 7 天 CPU/GPU 利用率、存储水位、Slurm 作业 Top 用户、FreeIPA 账号健康状态与告警/RMA 状态，生成中文周报。
- --mode drift  : 结合 Prometheus + Slurm/HA 本地状态 + 只读采集钥核查配置漂移（网卡 Ring、irqbalance、fstab soft/hard、opl-hw-metrics@*.timer 存活与零 OPL Cron 残留、pam_slurm_adopt、NHC、idmapd 域、Prolog、storage-policy、edge-01 /scratch 与归档索引缓存 /mnt/ssd 卸载、普通本地账号/反向隧道/个人 cron 与 linger 边界），发现漂移即刻外发告警。
- --send        : 通过 edge-01 alert-bridge (/digest) 发送；不加则仅打印/落盘（默认 --dry-run）。
- --self-test   : 离线单元测试。
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import concurrent.futures
import datetime as dt
import fcntl
import html
import json
import math
import os
import re
import smtplib
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from opl_cluster_config import (  # noqa: E402
    atomic_write_json,
    load_cluster_config,
    load_policy,
    resolve_instance_path,
    resolve_instance_root,
)

_CLUSTER_CFG = load_cluster_config()
_DIGEST_POLICY = load_policy("digest", _CLUSTER_CFG)
_BRAND_CFG = _CLUSTER_CFG.get("brand") or {}
_DOMAIN_CFG = _CLUSTER_CFG.get("domain") or {}
_CTRL_CFG = _CLUSTER_CFG.get("controlPlane") or {}
_EDGE_CFG = _CLUSTER_CFG.get("edge") or {}
_PATHS_CFG = _CLUSTER_CFG.get("paths") or {}
_DIGEST_BRAND = _DIGEST_POLICY.get("branding") or {}
_DIGEST_PATHS = _DIGEST_POLICY.get("paths") or {}
_PRECOMP_CFG = _DIGEST_POLICY.get("precomputedAdvice") or {}
_BG_EXEMPT = _DIGEST_POLICY.get("backgroundWorkloadExemptions") or {}
_RULE_THRESH = _DIGEST_POLICY.get("ruleAdviceThresholds") or {}
_ACCT_HEALTH_THRESH = _DIGEST_POLICY.get("accountHealthThresholds") or {}
_LLM_ADVICE_CFG = _DIGEST_POLICY.get("llmAdvice") or {}
_MULTI_VIP_COUNTS: Dict[str, int] = {
    str(k): int(v)
    for k, v in ((_DIGEST_POLICY.get("driftPatrol") or {}).get("multiVipExpectedCounts") or {}).items()
}

BRAND_SHORT = str(_BRAND_CFG.get("shortName") or "OPL-HPC")
STEWARD_TITLE = str(_BRAND_CFG.get("stewardTitle") or f"{BRAND_SHORT} AI 管家")
PORTAL_URL = str(_BRAND_CFG.get("portalUrl") or "")
DOCS_URL = str(_BRAND_CFG.get("docsUrl") or "")
COST_URL = str(_BRAND_CFG.get("costUrl") or "")
REPORT_ORG_PHRASE = str(_DIGEST_BRAND.get("reportOrgPhrase") or _BRAND_CFG.get("orgName") or BRAND_SHORT)
PI_INTERNAL_GROUP_LABEL = str(_DIGEST_BRAND.get("piInternalGroupLabel") or f"{REPORT_ORG_PHRASE}（本组含 PI）")
DEFAULT_PI_LEAD = str(_DIGEST_BRAND.get("defaultPiLead") or "")
LDAP_BASE_DN = str(_DOMAIN_CFG.get("ldapBaseDn") or "dc=cluster,dc=local")
DEFAULT_LLM_ENDPOINT = str(_DOMAIN_CFG.get("llmEndpoint") or "")
DEFAULT_LLM_MODEL = str(_DOMAIN_CFG.get("llmModel") or "deepseek-v4.1-flash")
OPS_BG_QOS_LIST: Tuple[str, ...] = tuple(
    str(x).strip() for x in (_BG_EXEMPT.get("opsBackgroundQos") or []) if str(x).strip()
)
OPS_BG_NOTES = str(
    _BG_EXEMPT.get("notes")
    or "集群后台公共压缩队列（14 天时限、自带断点续传、科研抢占）"
)
EXCLUDED_ROLES = frozenset(
    str(x).strip().lower() for x in (_BG_EXEMPT.get("excludedRoles") or ["ops_vendor"]) if str(x).strip()
)

VIP_ADDR = str(_CTRL_CFG.get("vip") or "")
CTRL_HOST_IPS: Tuple[str, ...] = tuple(
    str(ip).strip() for ip in (_CTRL_CFG.get("hostIps") or {}).values() if str(ip).strip()
)
PROM_URL = os.environ.get("OPL_PROM_URL", str(_EDGE_CFG.get("prometheusUrl") or "http://127.0.0.1:9090"))
BRIDGE_DIGEST_URL = os.environ.get("OPL_BRIDGE_DIGEST_URL", str(_EDGE_CFG.get("alertBridgeDigestUrl") or ""))
BRIDGE_NOTIFY_USER_URL = os.environ.get("OPL_BRIDGE_NOTIFY_USER_URL", str(_EDGE_CFG.get("alertBridgeNotifyUserUrl") or ""))
DEFAULT_KEY = str(_CTRL_CFG.get("collectorKeyPath") or "")
REPORT_DIR = Path(str(_DIGEST_PATHS.get("reportDir") or "/srv/opl-cluster/logs"))
COST_LEDGER_SNAPSHOT_PATH = os.environ.get(
    "OPL_COST_LEDGER_PATH",
    str(_DIGEST_PATHS.get("costLedgerSnapshot") or "/run/opl-cluster-cost-ledger.json"),
)
FALLBACK_COST_LEDGER_PATH = str(_DIGEST_PATHS.get("fallbackCostLedgerSnapshot") or "/data/iso-repo/cost-ledger.json")
COMPUTE_SNAPSHOT_PATH = os.environ.get("OPL_COMPUTE_SNAPSHOT_PATH", COST_LEDGER_SNAPSHOT_PATH)
REAL_COMPUTE_SNAPSHOT_PATH = str(_DIGEST_PATHS.get("computeSnapshot") or "/run/opl-cluster-compute-status.json")
FALLBACK_SNAPSHOT_PATH = str(_DIGEST_PATHS.get("fallbackComputeSnapshot") or "/data/iso-repo/compute-status.json")
REPO_ROOT = resolve_instance_root(_CLUSTER_CFG)
if not (REPO_ROOT / "inventory" / "managed-accounts.json").is_file() and Path("/srv/opl-cluster/inventory/managed-accounts.json").is_file():
    REPO_ROOT = Path("/srv/opl-cluster")
DEFAULT_ACCOUNTS_PATH = str(resolve_instance_path(_PATHS_CFG.get("managedAccountsFile") or "inventory/managed-accounts.json", _CLUSTER_CFG))
DEFAULT_ALIAS_PATH = str(resolve_instance_path(_PATHS_CFG.get("identityDirectoryFile") or "inventory/identity-directory.json", _CLUSTER_CFG))
DEFAULT_SMTP_ENV = str(_DIGEST_PATHS.get("smtpEnvFile") or "")
DEFAULT_LLM_ENV = str(_DIGEST_PATHS.get("llmEnvFile") or "")
DEFAULT_AI_ADVICE_DIR = str(_DIGEST_PATHS.get("aiAdviceDir") or "")
DEFAULT_MONTHLY_OUT_DIR = str(_DIGEST_PATHS.get("monthlyPersonalOutDir") or "")
DEFAULT_WEEKLY_OUT_DIR = str(_DIGEST_PATHS.get("weeklyPersonalOutDir") or "")
_ADVICE_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,47}$")
_DEFAULT_LLM_BODY_OPTS: Dict[str, Any] = {"reasoning_effort": "none"}


def _atomic_write_text(path: Path, content: str, *, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    try:
        with tmp.open("w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
        raise


class DriftHost(NamedTuple):
    alias: str
    ip: str
    check_irq: bool
    check_slurm: bool
    check_pam_adopt: bool
    check_idmap: bool
    check_user_boundary: bool = True
    expected_rmem: int = 33554432
    check_rw_nfs: bool = False
    check_nfs_ra: bool = False
    expected_hw_modes: Tuple[str, ...] = ("bond", "smart")
    check_archive_nfs_mg: bool = False
    check_edge_catalog_rbac: bool = False
    check_ctrl_ha_sync: bool = False
    check_pcie_acs: bool = False
    check_edge_ssd_offload: bool = False


def _build_drift_hosts() -> List[DriftHost]:
    dp_cfg = (_DIGEST_POLICY.get("driftPatrol") or {}) if isinstance(_DIGEST_POLICY, dict) else {}
    raw_hosts = dp_cfg.get("hosts")
    if isinstance(raw_hosts, list) and raw_hosts:
        out: List[DriftHost] = []
        ctrl_ips = dict((_CLUSTER_CFG.get("controlPlane") or {}).get("hostIps") or {})
        edge_cfg = _CLUSTER_CFG.get("edge") or {}
        for idx, entry in enumerate(raw_hosts, 1):
            alias = str(entry.get("alias") if isinstance(entry, dict) else entry).strip()
            if not alias:
                continue
            ip = (
                str(entry.get("ip"))
                if isinstance(entry, dict) and entry.get("ip")
                else ctrl_ips.get(alias)
                or (str(edge_cfg.get("ip")) if alias == edge_cfg.get("host") else f"192.0.2.{10 + idx}")
            )
            if isinstance(entry, dict) and (
                "check_irq" in entry or "checkIrq" in entry or "expected_hw_modes" in entry or "expectedHwModes" in entry
            ):
                def _b(k1, k2, default=False):
                    if k1 in entry: return bool(entry[k1])
                    if k2 in entry: return bool(entry[k2])
                    return default
                modes_raw = entry.get("expected_hw_modes", entry.get("expectedHwModes", ("bond", "smart")))
                hw_modes = tuple(str(m).strip() for m in modes_raw if str(m).strip()) if isinstance(modes_raw, (list, tuple)) else ("bond", "smart")
                out.append(
                    DriftHost(
                        alias,
                        ip,
                        _b("check_irq", "checkIrq", True),
                        _b("check_slurm", "checkSlurm", False),
                        _b("check_pam_adopt", "checkPamAdopt", False),
                        _b("check_idmap", "checkIdmap", False),
                        _b("check_user_boundary", "checkUserBoundary", True),
                        int(entry.get("expected_rmem", entry.get("expectedRmem", 33554432))),
                        _b("check_rw_nfs", "checkRwNfs", False),
                        _b("check_nfs_ra", "checkNfsRa", False),
                        hw_modes,
                        _b("check_archive_nfs_mg", "checkArchiveNfsMg", False),
                        _b("check_edge_catalog_rbac", "checkEdgeCatalogRbac", False),
                        _b("check_ctrl_ha_sync", "checkCtrlHaSync", False),
                        _b("check_pcie_acs", "checkPcieAcs", False),
                        _b("check_edge_ssd_offload", "checkEdgeSsdOffload", False),
                    )
                )
            elif alias.startswith("ctrl-"):
                out.append(DriftHost(alias, ip, True, False, False, False, False, 33554432, False, True, ("bond", "smart"), check_ctrl_ha_sync=True))
            elif alias.startswith("edge-"):
                out.append(DriftHost(alias, ip, True, False, False, True, True, 16777216, True, True, ("bond", "smart"), check_edge_catalog_rbac=True, check_edge_ssd_offload=True))
            elif alias.startswith("gpu-"):
                out.append(DriftHost(alias, ip, True, True, True, True, True, 33554432, True, True, ("gpu", "bond", "smart")))
            elif alias.startswith("stor-"):
                out.append(DriftHost(alias, ip, True, False, False, False, False, 33554432, False, True, ("zfs", "bond", "smart"), check_archive_nfs_mg=True))
            else:
                out.append(DriftHost(alias, ip, True, True, True, True, True, 33554432, True, True, ("bond", "smart")))
        if out:
            return out
    return [
        DriftHost("ctrl-01", "192.0.2.10", True, False, False, False, False, 33554432, False, True, ("bond", "smart"), check_ctrl_ha_sync=True),
        DriftHost("edge-01", "192.0.2.11", True, False, False, True, True, 16777216, True, True, ("bond", "smart"), check_edge_catalog_rbac=True, check_edge_ssd_offload=True),
        DriftHost("gpu-node-01", "192.0.2.12", True, True, True, True, True, 33554432, True, True, ("gpu", "bond", "smart")),
        DriftHost("gpu-node-02", "192.0.2.13", True, True, True, True, True, 33554432, True, True, ("gpu", "bond", "smart")),
        DriftHost("cpu-node-01", "192.0.2.14", True, True, True, True, True, 33554432, True, True, ("bond", "smart")),
        DriftHost("stor-01", "192.0.2.15", True, False, False, False, False, 33554432, False, True, ("zfs", "bond", "smart"), check_archive_nfs_mg=True),
    ]


DRIFT_HOSTS = _build_drift_hosts()


def has_vip(vip: str = VIP_ADDR) -> bool:
    if not vip:
        return True
    try:
        p = subprocess.run(["ip", "-4", "addr", "show"], capture_output=True, text=True, timeout=5)
        return f" {vip}/" in p.stdout
    except Exception:
        return False


def prom_query(expr: str, base_url: str = PROM_URL, timeout: float = 15.0) -> List[Dict[str, Any]]:
    url = base_url.rstrip("/") + "/api/v1/query?query=" + urllib.parse.quote(expr)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return data.get("data", {}).get("result", [])


def prom_alerts(base_url: str = PROM_URL) -> List[Dict[str, Any]]:
    url = base_url.rstrip("/") + "/api/v1/alerts"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=6.0) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return data.get("data", {}).get("alerts", [])


def parse_sacct_7d(txt: str) -> Tuple[int, int, List[Tuple[str, float]]]:
    """Return (total_jobs, failed_jobs, top_users[(user, cpu_hours)])."""
    total = 0
    failed = 0
    user_hrs: Dict[str, float] = {}
    for line in txt.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        state, cpus_s, elap_s, user = parts[:4]
        total += 1
        if state.upper().startswith(("FAILED", "NODE_FAIL", "TIMEOUT", "OUT_OF_MEMORY")):
            failed += 1
        try:
            cpus = int(cpus_s)
            elap = int(elap_s)
        except ValueError:
            cpus, elap = 0, 0
        user_hrs[user] = user_hrs.get(user, 0.0) + (cpus * elap / 3600.0)
    top = sorted(user_hrs.items(), key=lambda kv: kv[1], reverse=True)[:5]
    return total, failed, top


def _parse_ipa_utc(ts_raw: str) -> Optional[dt.datetime]:
    val = (ts_raw or "").strip()
    if not val or val.upper() == "N/A":
        return None
    m = re.match(r"^(\d{14})Z$", val)
    if not m:
        return None
    try:
        return dt.datetime.strptime(m.group(1), "%Y%m%d%H%M%S").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def parse_freeipa_ldif(ldif_text: str) -> Dict[str, Dict[str, Any]]:
    """Parse FreeIPA user LDIF records returned by ldapi EXTERNAL ldapsearch."""
    unfolded: List[str] = []
    for raw_line in ldif_text.splitlines():
        if raw_line.startswith(" ") and unfolded:
            unfolded[-1] += raw_line[1:]
        else:
            unfolded.append(raw_line)

    users: Dict[str, Dict[str, Any]] = {}
    cur: Dict[str, str] = {}

    def flush_entry() -> None:
        uid = cur.get("uid", "").strip()
        if not uid or uid == "admin":
            cur.clear()
            return
        try:
            fails = int(cur.get("krbloginfailedcount", "0") or "0")
        except ValueError:
            fails = 0
        lock_raw = cur.get("nsaccountlock", "").strip().upper()
        last_auth = _parse_ipa_utc(cur.get("krblastsuccessfulauth", ""))
        exp_dt = _parse_ipa_utc(cur.get("krbprincipalexpiration", ""))
        users[uid] = {
            "uid": uid,
            "uidNumber": cur.get("uidnumber", "").strip(),
            "disabled": lock_raw == "TRUE",
            "failed_logins": fails,
            "last_auth": last_auth,
            "expiration": exp_dt,
        }
        cur.clear()

    for line in unfolded:
        if not line.strip():
            flush_entry()
            continue
        if line.startswith("#"):
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            k_low = k.strip().lower()
            v_str = v.lstrip(":").strip()
            if k_low in {"uid", "uidnumber", "nsaccountlock", "krbloginfailedcount", "krblastsuccessfulauth", "krbprincipalexpiration"}:
                cur[k_low] = v_str
    flush_entry()
    return users


def merge_freeipa_replicas(replica_maps: List[Dict[str, Dict[str, Any]]]) -> Dict[str, Dict[str, Any]]:
    """Merge multi-master FreeIPA replica user views (failed counts are host-local)."""
    merged: Dict[str, Dict[str, Any]] = {}
    for rmap in replica_maps:
        for uid, rec in rmap.items():
            if uid not in merged:
                merged[uid] = dict(rec)
                continue
            cur = merged[uid]
            cur["disabled"] = bool(cur.get("disabled") or rec.get("disabled"))
            cur["failed_logins"] = max(int(cur.get("failed_logins", 0)), int(rec.get("failed_logins", 0)))
            la_cur, la_new = cur.get("last_auth"), rec.get("last_auth")
            if la_new and (not la_cur or la_new > la_cur):
                cur["last_auth"] = la_new
            ex_cur, ex_new = cur.get("expiration"), rec.get("expiration")
            if ex_new and (not ex_cur or ex_new < ex_cur):
                cur["expiration"] = ex_new
    return merged


def evaluate_account_health(
    users: Dict[str, Dict[str, Any]],
    sacct_90d_users: set[str],
    now_utc: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    """Summarize locked/expiring/dormant FreeIPA accounts without false positives."""
    now = now_utc or dt.datetime.now(dt.timezone.utc)
    lock_thresh = int(_ACCT_HEALTH_THRESH.get("failedLoginLockRisk") or 5)
    exp_days_thresh = int(_ACCT_HEALTH_THRESH.get("expiringSoonDays") or 30)
    dormant_days_thresh = float(_ACCT_HEALTH_THRESH.get("dormantIdleDays") or 60.0)
    active_count = 0
    disabled_count = 0
    locked_risk: List[Tuple[str, int]] = []
    expiring_soon: List[Tuple[str, str, int]] = []
    dormant_60d: List[Tuple[str, str]] = []

    for uid in sorted(users):
        rec = users[uid]
        if rec.get("disabled"):
            disabled_count += 1
            continue
        active_count += 1
        fails = int(rec.get("failed_logins", 0))
        if fails >= lock_thresh:
            locked_risk.append((uid, fails))
        exp_dt: Optional[dt.datetime] = rec.get("expiration")
        if exp_dt is not None:
            days_left = int((exp_dt - now).total_seconds() // 86400)
            if days_left <= exp_days_thresh:
                expiring_soon.append((uid, exp_dt.strftime("%Y-%m-%d"), days_left))
        last_auth: Optional[dt.datetime] = rec.get("last_auth")
        if last_auth is not None and uid not in sacct_90d_users:
            idle_days = (now - last_auth).total_seconds() / 86400.0
            if idle_days >= dormant_days_thresh:
                dormant_60d.append((uid, last_auth.strftime("%Y-%m-%d")))

    return {
        "active_count": active_count,
        "disabled_count": disabled_count,
        "sacct_90d_active_count": len(sacct_90d_users),
        "locked_risk": locked_risk,
        "expiring_soon": expiring_soon,
        "dormant_60d": dormant_60d,
    }


def _query_one_ipa_replica_ldif(host_ip: str, key_path: str) -> str:
    cmd_inner = (
        'cname=$(podman ps --format "{{.Names}}" | grep -i freeipa | head -n 1); '
        '[ -n "$cname" ] || exit 0; '
        'podman exec "$cname" bash -c \''
        'sock=$(ls /run/slapd-*.socket 2>/dev/null | head -n 1); '
        '[ -n "$sock" ] || exit 0; '
        'enc=$(python3 -c "import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=\\"\\"))" "$sock"); '
        f'ldapsearch -Q -Y EXTERNAL -H "ldapi://$enc" -b "cn=users,cn=accounts,{LDAP_BASE_DN}" '
        '"(objectClass=posixAccount)" uid uidNumber nsAccountLock krbLoginFailedCount krbLastSuccessfulAuth krbPrincipalExpiration'
        "'"
    )
    try:
        local_ips = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=4).stdout.split()
    except Exception:
        local_ips = []
    try:
        if host_ip in local_ips:
            p = subprocess.run(["bash", "-c", cmd_inner], capture_output=True, text=True, timeout=15)
        else:
            ssh_cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new"]
            if key_path and Path(key_path).is_file():
                ssh_cmd.extend(["-i", key_path])
            ssh_cmd.extend([host_ip, cmd_inner])
            p = subprocess.run(ssh_cmd, capture_output=True, text=True, timeout=15)
        return p.stdout if p.returncode == 0 else ""
    except Exception:
        return ""


def collect_freeipa_account_health(key_path: str = DEFAULT_KEY) -> Optional[Dict[str, Any]]:
    replica_maps: List[Dict[str, Dict[str, Any]]] = []
    for ip in CTRL_HOST_IPS:
        ldif = _query_one_ipa_replica_ldif(ip, key_path)
        if ldif:
            parsed = parse_freeipa_ldif(ldif)
            if parsed:
                replica_maps.append(parsed)
    if not replica_maps:
        return None

    lookback_days = int(_ACCT_HEALTH_THRESH.get("sacctActiveLookbackDays") or 90)
    sacct_90d_users: set[str] = set()
    try:
        since_90 = (dt.date.today() - dt.timedelta(days=lookback_days)).strftime("%Y-%m-%d")
        p = subprocess.run(["sacct", "-S", since_90, "-X", "--noheader", "-o", "User"], capture_output=True, text=True, timeout=12)
        if p.returncode == 0:
            for line in p.stdout.splitlines():
                u = line.strip()
                if u and u != "root":
                    sacct_90d_users.add(u)
    except Exception:
        pass

    merged = merge_freeipa_replicas(replica_maps)
    return evaluate_account_health(merged, sacct_90d_users)


def load_weekly_cloud_cost(snapshot_path: str = COMPUTE_SNAPSHOT_PATH) -> Optional[Dict[str, Any]]:
    """Fail-open reader for cost-ledger snapshot -> 7d cloudCost leaderboard digest."""
    candidates = [snapshot_path]
    if snapshot_path == COMPUTE_SNAPSHOT_PATH:
        for fb in (COST_LEDGER_SNAPSHOT_PATH, FALLBACK_COST_LEDGER_PATH, REAL_COMPUTE_SNAPSHOT_PATH, FALLBACK_SNAPSHOT_PATH):
            if fb and fb not in candidates:
                candidates.append(fb)

    raw_data: Optional[Dict[str, Any]] = None
    for path in candidates:
        if not path or not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as fh:
                parsed = json.load(fh)
            if isinstance(parsed, dict) and isinstance(parsed.get("cloudCost"), dict):
                raw_data = parsed
                break
        except Exception:
            continue

    if not raw_data:
        return None

    cc = raw_data.get("cloudCost") or {}
    win7 = (cc.get("windows") or {}).get("7d") or {}
    by_user = win7.get("byUser") or {}
    summary = win7.get("summary") or {}
    if not isinstance(by_user, dict) or (not by_user and not summary):
        return None

    name_by_uid: Dict[str, str] = {}
    tier_by_uid: Dict[str, str] = {}
    for urec in raw_data.get("userResources") or []:
        if not isinstance(urec, dict):
            continue
        uid = str(urec.get("userId") or "").strip()
        dname = str(urec.get("displayName") or "").strip()
        tier = str(urec.get("tier") or "").strip()
        if uid:
            name_by_uid[uid] = dname or uid
            tier_by_uid[uid] = tier

    tier_buckets: Dict[str, Dict[str, Any]] = {
        "internal": {"label": "课题组成员", "users": 0, "totalYuan": 0.0, "storageMonthlyYuan": 0.0},
        "collab_trusted": {"label": "联合课题合作者", "users": 0, "totalYuan": 0.0, "storageMonthlyYuan": 0.0},
        "collab_ext": {"label": "非本组课题成员", "users": 0, "totalYuan": 0.0, "storageMonthlyYuan": 0.0},
    }

    rows: List[Dict[str, Any]] = []
    waste_rows: List[Tuple[str, str, float, float]] = []
    for uid, b in by_user.items():
        if not isinstance(b, dict):
            continue
        dname = name_by_uid.get(uid, uid)
        raw_tier = tier_by_uid.get(uid, "")
        bucket_key = (
            "collab_trusted"
            if raw_tier == "collab_trusted"
            else ("collab_ext" if raw_tier == "collab_ext" else "internal")
        )
        total_y = float(b.get("totalYuan") or 0.0)
        cpu_y = float(b.get("cpuYuan") or 0.0)
        gpu_y = float(b.get("gpuYuan") or 0.0)
        stor_y = float(b.get("storageYuan") or 0.0)
        stor_mo_y = float(b.get("storageMonthlyYuan") or 0.0)
        waste_y = float(b.get("idleGpuWasteYuan") or 0.0)
        waste_h = float(b.get("idleGpuHours") or 0.0)
        tier_buckets[bucket_key]["users"] += 1
        tier_buckets[bucket_key]["totalYuan"] += total_y
        tier_buckets[bucket_key]["storageMonthlyYuan"] += stor_mo_y
        rows.append({
            "userId": uid,
            "displayName": dname,
            "totalYuan": total_y,
            "computeYuan": round(cpu_y + gpu_y, 2),
            "storageYuan": stor_y,
            "storageMonthlyYuan": stor_mo_y,
            "idleGpuWasteYuan": waste_y,
        })
        waste_min_y = float(_RULE_THRESH.get("weeklySummaryIdleWasteMinYuan", 20.0))
        if waste_y >= waste_min_y:
            waste_rows.append((uid, dname, waste_y, waste_h))

    rows.sort(key=lambda r: (r["totalYuan"], r["storageMonthlyYuan"], r["computeYuan"]), reverse=True)
    waste_rows.sort(key=lambda x: x[2], reverse=True)
    grand_tot = sum(v["totalYuan"] for v in tier_buckets.values())
    for bk, bval in tier_buckets.items():
        bval["totalYuan"] = round(bval["totalYuan"], 2)
        bval["storageMonthlyYuan"] = round(bval["storageMonthlyYuan"], 2)
        bval["sharePct"] = round((bval["totalYuan"] / grand_tot * 100.0), 1) if grand_tot > 0.0 else 0.0

    return {
        "currencySymbol": str(cc.get("currencySymbol") or "¥"),
        "summary": summary,
        "publicPools": cc.get("publicPools") or {},
        "tierBreakdown": tier_buckets,
        "top5": rows[:5],
        "topWaste": waste_rows[:5],
    }


def build_weekly_markdown(
    now_str: str,
    online_nodes: int,
    total_nodes: int,
    cpu_util_7d: List[Tuple[str, float]],
    gpu_util_7d: List[Tuple[str, float, float]],
    storage_rows: List[Tuple[str, str]],
    firing_alerts: List[Tuple[str, str, str]],
    sacct_stats: Tuple[int, int, List[Tuple[str, float]]],
    ipa_health: Optional[Dict[str, Any]] = None,
    cloud_cost_digest: Optional[Dict[str, Any]] = None,
    cpu_cores_by_node: Optional[Dict[str, int]] = None,
) -> str:
    lines = [
        f"### 📊 {BRAND_SHORT} 集群每周运维与资源体检报告 ({now_str})",
        "",
        f"**1. 在线与告警总览**：在线节点 `{online_nodes}/{total_nodes}`；当前触发中告警 `{len(firing_alerts)}` 条（含已知硬件 RMA 静默项请至 `/ops-portal/` 核查）。",
    ]
    if firing_alerts:
        for name, node, sev in firing_alerts[:6]:
            lines.append(f"  - `[{sev}]` `{node}` · {name}")

    lines.append("")
    lines.append("**2. AI GPU/PPU 7 日平均算力 & 当前显存**：")
    for n, u, vm in gpu_util_7d:
        lines.append(f"  - `{n}`：7 日算力 `{u:.1f}%`，当前显存 `{vm:.1f}%`")

    tot_cores = sum(c for c in (cpu_cores_by_node or {}).values() if c > 0) or 1824
    lines.append("")
    if not cpu_util_7d:
        lines.append(f"**3. CPU 算力池 ({tot_cores:,} 核)**：7 日利用率数据暂缺（Prometheus 查询异常，请核查监控）。")
    else:
        weights = {n: int((cpu_cores_by_node or {}).get(n) or 0) for n, _ in cpu_util_7d}
        if all(w > 0 for w in weights.values()):
            w_sum = sum(weights.values())
            avg_cpu = sum(v * weights[n] for n, v in cpu_util_7d) / w_sum
        else:
            avg_cpu = sum(v for _, v in cpu_util_7d) / len(cpu_util_7d)
        max_cpu = max(cpu_util_7d, key=lambda x: x[1])
        _tier_cfg = ((_DIGEST_POLICY.get("weekly") or {}).get("cpuTierPrefixes")) if isinstance(_DIGEST_POLICY, dict) else None
        if isinstance(_tier_cfg, list) and _tier_cfg:
            _tier_specs = [
                (str(t.get("label") or "").strip(), str(t.get("prefix") or "").strip())
                for t in _tier_cfg
                if isinstance(t, dict) and str(t.get("label") or "").strip() and str(t.get("prefix") or "").strip()
            ]
        else:
            _tier_specs = [("std", "cpu-node-"), ("xeon", "cpu-compute-"), ("epyc", "cpu-bigmem-")]
        tier_buckets: Dict[str, List[Tuple[str, float]]] = {lbl: [] for lbl, _ in _tier_specs}
        for n, v in cpu_util_7d:
            for lbl, pfx in _tier_specs:
                if n.startswith(pfx):
                    tier_buckets[lbl].append((n, v))
                    break
        tier_parts: List[str] = []
        for tk, _ in _tier_specs:
            items = tier_buckets[tk]
            if not items:
                continue
            if all(weights[n] > 0 for n, _ in items):
                tv = sum(v * weights[n] for n, v in items) / sum(weights[n] for n, _ in items)
            else:
                tv = sum(v for _, v in items) / len(items)
            tier_parts.append(f"{tk} {tv:.1f}%")
        tier_suffix = f" · 分层：{' / '.join(tier_parts)}" if len(tier_parts) >= 2 else ""
        lines.append(f"**3. CPU 算力池 ({tot_cores:,} 核)**：7 日全池平均利用率 `{avg_cpu:.1f}%`（最高 `{max_cpu[0]} {max_cpu[1]:.1f}%`{tier_suffix}）。")

    lines.append("")
    lines.append("**4. 存储水位摘要**：")
    for name, info in storage_rows:
        lines.append(f"  - `{name}`：{info}")

    tot_j, fail_j, top_u = sacct_stats
    lines.append("")
    lines.append(f"**5. Slurm 近 7 天作业 ({tot_j} 笔，异常退出 {fail_j} 笔)**：")
    if top_u:
        lines.append("  - 活跃核时 Top 5：" + ", ".join(f"`{u}` ({h:.1f}h)" for u, h in top_u))
    else:
        lines.append("  - 近 7 天无显著排队计算消耗。")

    sec_idx = 6
    if cloud_cost_digest is not None:
        sym = str(cloud_cost_digest.get("currencySymbol") or "¥")
        csum = cloud_cost_digest.get("summary") or {}
        pub = cloud_cost_digest.get("publicPools") or {}
        p_tot = float(csum.get("personalTotalYuan") or 0.0)
        p_comp = float(csum.get("cpuYuan") or 0.0) + float(csum.get("gpuYuan") or 0.0)
        p_stor = float(csum.get("storageYuan") or 0.0)
        p_mo = float(csum.get("storageMonthlyYuan") or 0.0)
        pub_mo = float(pub.get("totalMonthlyYuan") or 0.0)
        lines.append("")
        lines.append(
            f"**{sec_idx}. 近 7 天云计算成本 Top 5（全员汇总与存储月折算）**："
            f"全员 7 天折算 `{sym}{p_tot:,.2f}`（算力 `{sym}{p_comp:,.2f}` / 存储 `{sym}{p_stor:,.2f}`）· "
            f"当前个人占盘月折算 `{sym}{p_mo:,.2f}/月` · 公共存储与常驻推理 `{sym}{pub_mo:,.2f}/月`"
        )
        tb = cloud_cost_digest.get("tierBreakdown") or {}
        if tb:
            t_parts = []
            for tk in ("internal", "collab_trusted", "collab_ext"):
                tv = tb.get(tk) or {}
                t_parts.append(f"{tv.get('label', tk)} `{sym}{float(tv.get('totalYuan') or 0.0):,.0f}` ({float(tv.get('sharePct') or 0.0):.1f}%)")
            lines.append("  - 身份结构占比：" + " · ".join(t_parts))
        for idx, row in enumerate(cloud_cost_digest.get("top5") or [], start=1):
            uid = row["userId"]
            dname = row["displayName"]
            name_disp = f"**{dname}** (`{uid}`)" if dname and dname != uid else f"`{uid}`"
            lines.append(
                f"  - #{idx} {name_disp}：`{sym}{row['totalYuan']:,.2f}`"
                f"（算力 `{sym}{row['computeYuan']:,.2f}` / 存储 `{sym}{row['storageYuan']:,.2f}` · 当前占盘月折算 `{sym}{row['storageMonthlyYuan']:,.2f}/月`）"
            )
        waste_list = cloud_cost_digest.get("topWaste") or []
        if waste_list:
            waste_str = "、".join(
                (f"{d} (`{u}`) {sym}{wy:,.0f} ({wh:.1f}h)" if d and d != u else f"`{u}` {sym}{wy:,.0f} ({wh:.1f}h)")
                for u, d, wy, wh in waste_list
            )
            lines.append(f"  - 低算力占显存提醒：{waste_str}")
        sec_idx += 1

    if ipa_health is not None:
        lines.append("")
        lines.append(
            f"**{sec_idx}. FreeIPA 账号健康与休眠巡检（只读预警）**：启用 `{ipa_health['active_count']}` 人 / 禁用 `{ipa_health['disabled_count']}` 人（近 90 天 Slurm 活跃 `{ipa_health['sacct_90d_active_count']}` 人）。"
        )
        locked = ipa_health.get("locked_risk") or []
        expiring = ipa_health.get("expiring_soon") or []
        dormant = ipa_health.get("dormant_60d") or []
        if locked:
            lines.append("  - 密码锁定风险（失败>=5 次）：" + ", ".join(f"`{u}` ({c}次)" for u, c in locked[:8]))
        if expiring:
            lines.append("  - 30 天内到期/已到期：" + ", ".join(f"`{u}` ({d}, 剩{dl}天)" for u, d, dl in expiring[:8]))
        if dormant:
            lines.append("  - 连续 >=60 天未认证且无 Slurm 作业：" + ", ".join(f"`{u}` (末次认证 {d})" for u, d in dormant[:8]))
        if not locked and not expiring and not dormant:
            lines.append("  - 账号健康度良好：无锁定、无 30 天内到期及长期休眠预警。")

    lines.append("")
    lines.append(f"> 运维控制台：{PORTAL_URL} ｜ 资源与成本账单：{COST_URL} ｜ 仅在发现漂移时由每日巡检额外报警。")
    return "\n".join(lines)


def collect_weekly_report(prom_url: str = PROM_URL) -> Tuple[str, str]:
    now_str = dt.datetime.now(dt.timezone(dt.timedelta(hours=8))).strftime("%Y-%m-%d %H:%M CST")
    try:
        up_res = prom_query('up{job="cluster_nodes"}', prom_url)
        online_n = sum(1 for r in up_res if float(r["value"][1]) == 1.0)
        total_n = len(up_res)
    except Exception:
        online_n, total_n = 0, 0

    cpu_rows: List[Tuple[str, float]] = []
    cpu_cores: Dict[str, int] = {}
    try:
        res = prom_query(
            '(1 - avg by(node)(rate(node_cpu_seconds_total{job="cluster_nodes",role="cpu",mode="idle"}[7d]))) * 100',
            prom_url,
            timeout=30.0,
        )
        for r in res:
            val = float(r["value"][1])
            if not math.isfinite(val):
                continue
            cpu_rows.append((r["metric"].get("node", "?"), max(0.0, min(100.0, val))))
        cpu_rows.sort()
    except Exception as exc:
        print(f"[weekly] warn: cpu 7d query failed: {exc}", file=sys.stderr)
    try:
        c_res = prom_query(
            'count by(node)(node_cpu_seconds_total{job="cluster_nodes",role="cpu",mode="idle"})',
            prom_url,
            timeout=10.0,
        )
        for r in c_res:
            node = r["metric"].get("node", "")
            val = float(r["value"][1])
            if node and math.isfinite(val) and val > 0:
                cpu_cores[node] = int(round(val))
    except Exception as exc:
        print(f"[weekly] warn: cpu cores query failed: {exc}", file=sys.stderr)

    gpu_rows: List[Tuple[str, float, float]] = []
    try:
        u_res = prom_query('avg by(node)(avg_over_time(opl_gpu_util_ratio[7d:30m])) * 100', prom_url, timeout=25.0)
        m_res = prom_query('avg by(node)(opl_gpu_mem_used_bytes / opl_gpu_mem_total_bytes) * 100', prom_url, timeout=15.0)
        m_map = {r["metric"].get("node"): float(r["value"][1]) for r in m_res}
        for r in sorted(u_res, key=lambda x: x["metric"].get("node", "")):
            n = r["metric"].get("node", "?")
            gpu_rows.append((n, float(r["value"][1]), m_map.get(n, 0.0)))
    except Exception as exc:
        print(f"[weekly] warn: gpu 7d query failed: {exc}", file=sys.stderr)

    stor_rows: List[Tuple[str, str]] = []
    try:
        _fs_metric_pfx = str(((_CLUSTER_CFG.get("telemetry") or {}).get("hwMetricsFsAdapter") or {}).get("metricPrefix") or "opl_dfs").strip() or "opl_dfs"
        for pid, pspec in (_CLUSTER_CFG.get("storagePools") or {}).items():
            if not isinstance(pspec, dict) or pspec.get("readOnly"):
                continue
            rp = prom_query(f'max({_fs_metric_pfx}_used_ratio{{pool="{pid}"}})', prom_url)
            if rp:
                title_lbl = f"{pspec.get('shortTitle') or pid} ({pspec.get('mount') or ('/pool/' + str(pid))})"
                stor_rows.append((title_lbl, f"{float(rp[0]['value'][1])*100:.1f}% 已用"))
        rz = prom_query("opl_zfs_pool_capacity_ratio >= 0.80", prom_url)
        for r in rz:
            stor_rows.append((f"{r['metric'].get('node')}/{r['metric'].get('pool')}", f"高水位 {float(r['value'][1])*100:.1f}%"))
    except Exception:
        pass

    firing: List[Tuple[str, str, str]] = []
    try:
        for a in prom_alerts(prom_url):
            if a.get("state") == "firing":
                lbl = a.get("labels", {})
                if lbl.get("alertname") == "Watchdog":
                    continue
                firing.append((lbl.get("alertname", "?"), lbl.get("node", lbl.get("instance", "cluster")), lbl.get("severity", "warning")))
    except Exception:
        pass

    sacct_txt = ""
    try:
        since = (dt.date.today() - dt.timedelta(days=7)).strftime("%Y-%m-%d")
        p = subprocess.run(["sacct", "-S", since, "-X", "--noheader", "-o", "State,AllocCPUS,ElapsedRaw,User"],
                           capture_output=True, text=True, timeout=10)
        if p.returncode == 0:
            sacct_txt = p.stdout
    except Exception:
        pass
    s_stats = parse_sacct_7d(sacct_txt)
    ipa_health = collect_freeipa_account_health()
    cost_digest = load_weekly_cloud_cost()

    md = build_weekly_markdown(
        now_str, online_n, total_n, cpu_rows, gpu_rows, stor_rows, firing, s_stats,
        ipa_health=ipa_health, cloud_cost_digest=cost_digest,
        cpu_cores_by_node=cpu_cores or None,
    )
    return f"📊 {BRAND_SHORT} 集群每周运维与资源周报", md


def parse_drift_kv(line: str) -> Dict[str, str]:
    kv: Dict[str, str] = {}
    for tok in line.strip().split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            kv[k] = v
    return kv


def parse_drift_probe_output(alias: str, line: str) -> List[str]:
    kv = parse_drift_kv(line)
    issues: List[str] = []
    if kv.get("RING", "ok") != "ok":
        issues.append(f"{alias}: nic_ring_drift({kv.get('RING')})")
    if kv.get("RING_SVC", "ok") != "ok":
        issues.append(f"{alias}: nic_ring_service_{kv.get('RING_SVC')}")
    if kv.get("NET_SYSCTL", "ok") != "ok":
        issues.append(f"{alias}: net_sysctl_drift({kv.get('NET_SYSCTL')})")
    if kv.get("IRQ", "ok") != "ok":
        issues.append(f"{alias}: irqbalance_{kv.get('IRQ')}")
    if kv.get("SOFT", "0") != "0":
        issues.append(f"{alias}: rw_nfs_fstab_still_soft")
    if kv.get("NFSV4_RW", "0") != "0":
        issues.append(f"{alias}: rw_nfs_fstab_legacy_v42_or_nolock")
    if kv.get("RW_NFS", "ok") not in ("ok", "skip"):
        issues.append(f"{alias}: rw_nfs_option_drift({kv.get('RW_NFS')})")
    if kv.get("NFS_RA", "ok") not in ("ok", "skip"):
        issues.append(f"{alias}: nfs_readahead_drift({kv.get('NFS_RA')})")
    if kv.get("PAM", "ok") != "ok":
        issues.append(f"{alias}: pam_slurm_adopt_{kv.get('PAM')}")
    if kv.get("NHC", "ok") != "ok":
        issues.append(f"{alias}: slurm_nhc_{kv.get('NHC')}")
    idmap_val = kv.get("IDMAP", "skip")
    if idmap_val not in ("skip", "localdomain"):
        issues.append(f"{alias}: idmapd_domain_drift({idmap_val})")
    if kv.get("PROLOG", "ok") != "ok":
        issues.append(f"{alias}: slurm_mkhomedir_prolog_{kv.get('PROLOG')}")
    if kv.get("TASKPROLOG", "ok") != "ok":
        issues.append(f"{alias}: slurm_task_prolog_{kv.get('TASKPROLOG')}")
    if kv.get("STORPOL", "ok") != "ok":
        issues.append(f"{alias}: storage_policy_profile_{kv.get('STORPOL')}")
    local_acct = kv.get("LOCAL_ACCT", "skip")
    if local_acct not in ("skip", "ok"):
        issues.append(f"{alias}: unexpected_local_accounts({local_acct})")
    tunnel_val = kv.get("TUNNEL", "skip")
    if tunnel_val not in ("skip", "ok"):
        issues.append(f"{alias}: unauthorized_tunnel({tunnel_val})")
    cron_linger = kv.get("CRON_LINGER", "skip")
    if cron_linger not in ("skip", "ok"):
        issues.append(f"{alias}: cron_linger_drift({cron_linger})")
    hw_timers = kv.get("HW_TIMERS", "ok")
    if hw_timers not in ("skip", "ok"):
        issues.append(f"{alias}: hw_metrics_timer_drift({hw_timers})")
    opl_cron = kv.get("OPL_CRON", "ok")
    if opl_cron not in ("skip", "ok"):
        issues.append(f"{alias}: legacy_opl_cron_residue({opl_cron})")
    nfs_mg = kv.get("NFS_MG", "skip")
    if nfs_mg not in ("skip", "n"):
        issues.append(f"{alias}: archive_nfs_manage_gids_drift({nfs_mg})")
    cat_perm = kv.get("CATALOG_PERM", "skip")
    if cat_perm not in ("skip", "750:0:60020"):
        issues.append(f"{alias}: catalog_rbac_perm_drift({cat_perm})")
    arch_idx = kv.get("ARCH_IDX", "skip")
    if arch_idx not in ("skip", "building"):
        try:
            if int(arch_idx) <= 0:
                issues.append(f"{alias}: archive_index_empty({arch_idx})")
        except ValueError:
            issues.append(f"{alias}: archive_index_error({arch_idx})")
    ctrl_head = kv.get("CTRL_HEAD", "skip")
    if ctrl_head != "skip" and ctrl_head in ("", "err", "unknown"):
        issues.append(f"{alias}: ctrl_git_head_error({ctrl_head})")
    ctrl_dirty = kv.get("CTRL_DIRTY", "skip")
    if ctrl_dirty not in ("skip", "0"):
        issues.append(f"{alias}: ctrl_git_dirty_tree({ctrl_dirty})")
    ctrl_scripts = kv.get("CTRL_SCRIPTS", "skip")
    if ctrl_scripts not in ("skip", "ok"):
        issues.append(f"{alias}: ctrl_ha_script_drift({ctrl_scripts})")
    ipa_canon = kv.get("IPA_CANON", "skip")
    if ipa_canon not in ("skip", "ok"):
        issues.append(f"{alias}: freeipa_canonname_drift({ipa_canon})")
    pool_mounts = kv.get("POOL_MOUNTS", "skip")
    if pool_mounts not in ("skip", "ok"):
        issues.append(f"{alias}: pool_fstab_unmounted({pool_mounts})")
    pcie_acs = kv.get("PCIE_ACS", "skip")
    if pcie_acs not in ("skip", "ok"):
        issues.append(f"{alias}: pcie_acs_drift({pcie_acs})")
    edge_ssd = kv.get("EDGE_SSD", "skip")
    if edge_ssd not in ("skip", "ok"):
        issues.append(f"{alias}: edge_ssd_offload_drift({edge_ssd})")
    edge_guard = kv.get("EDGE_GUARD", "skip")
    if edge_guard not in ("skip", "ok"):
        issues.append(f"{alias}: edge_login_guard_drift({edge_guard})")
    nfs_wb_hang = kv.get("NFS_WB_HANG", "skip")
    if nfs_wb_hang not in ("skip", "ok"):
        issues.append(f"{alias}: nfs_writeback_folio_hang({nfs_wb_hang})")
    return issues


def evaluate_ctrl_head_skew(ctrl_heads: Dict[str, str]) -> List[str]:
    """Detect Git HEAD divergence across control-plane HA peers."""
    if len(ctrl_heads) < 2 or len(set(ctrl_heads.values())) <= 1:
        return []
    detail = ",".join(f"{k}={v}" for k, v in sorted(ctrl_heads.items()))
    return [f"cluster: ctrl_git_head_skew({detail})"]


def evaluate_multi_vip_skew(
    vip_observations: Dict[str, List[str]],
    expected_vip_counts: Optional[Dict[str, int]] = None,
) -> List[str]:
    """Detect single-VIP hot-spotting or imbalance across multi-VIP RW NFS pools."""
    pool_vips = _MULTI_VIP_COUNTS if expected_vip_counts is None else expected_vip_counts
    issues: List[str] = []
    for pool_name, num_vips in sorted(pool_vips.items()):
        vips = [v for v in vip_observations.get(pool_name, []) if v and v != "none"]
        n = len(vips)
        if n < 6 or num_vips <= 1:
            continue
        counts: Dict[str, int] = {}
        for v in vips:
            counts[v] = counts.get(v, 0) + 1
        max_vip, max_cnt = max(counts.items(), key=lambda kv: kv[1])
        ideal_ceil = (n + num_vips - 1) // num_vips
        if len(counts) < min(2, num_vips) or max_cnt > ideal_ceil + 2:
            dist = ",".join(f"{k}:{c}" for k, c in sorted(counts.items()))
            issues.append(f"cluster: nfs_vip_skew_{pool_name}(max={max_vip}:{max_cnt}/{n},dist={dist})")
    return issues


def check_one_host_drift_raw(item: DriftHost, key_path: str) -> Tuple[List[str], Dict[str, str]]:
    probe = r"""
set +e
ring_low=""
for d in /sys/class/net/*; do
  [ -e "$d/device" ] || continue
  n=$(basename "$d")
  case "$n" in lo|bond*|docker*|br-*|veth*|cni*|virbr*|podman*) continue ;; esac
  [ "$(cat "$d/operstate" 2>/dev/null)" = "up" ] || continue
  cur=$(ethtool -g "$n" 2>/dev/null | awk '/Current/{s=1} s && $1=="RX:"{print $2; exit}')
  mx=$(ethtool -g "$n" 2>/dev/null | awk '/Pre-set/{s=1} s && $1=="RX:"{print $2; exit}')
  if [ -n "$cur" ] && [ -n "$mx" ] && [ "$mx" -ge 512 ] && [ "$cur" -lt "$mx" ]; then
    ring_low="${ring_low}${n}=${cur}/${mx},"
  fi
done
ring_low="${ring_low%,}"
ring_svc="ok"
systemctl is-enabled --quiet opl-nic-ring-tune.service 2>/dev/null || ring_svc="disabled"
_cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "?")
_qd=$(sysctl -n net.core.default_qdisc 2>/dev/null || echo "?")
_rm=$(sysctl -n net.core.rmem_max 2>/dev/null || echo 0)
_wm=$(sysctl -n net.core.wmem_max 2>/dev/null || echo 0)
net_sys="ok"
if [ "$_cc" != "bbr" ] || [ "$_qd" != "fq" ] || [ "${_rm:-0}" -lt __EXP_RMEM__ ] || [ "${_wm:-0}" -lt __EXP_RMEM__ ]; then
  net_sys="${_cc}/${_qd}/${_rm}/${_wm}"
fi
irq="ok"
if __IRQ__; then
  systemctl is-active --quiet irqbalance 2>/dev/null || irq="inactive"
fi
nfs_soft=$(grep -E '^[^#].*(/mnt/dfs_pool2|/mnt/dfs_pool1)' /etc/fstab 2>/dev/null | grep -c '\bsoft\b' || true)
nfs_v4_rw=$(grep -E '^[^#].*(/mnt/dfs_pool2|/mnt/dfs_pool1|/wai_dfs_pool2_share)' /etc/fstab 2>/dev/null | grep -Ec '\b(vers=4\.2|nfsvers=4\.2|nolock)\b' || true)
rw_nfs="skip"
vip_as="none"
vip_yd="none"
if __RW_NFS__; then
  _rw_err=""
  for _spec in "dfs_pool2:/mnt/dfs_pool2:/wai_dfs_pool2_share" "dfs_pool1:/mnt/dfs_pool1:/mnt/dfs_pool1"; do
    _tag="${_spec%%:*}"
    _rest="${_spec#*:}"
    _mp1="${_rest%%:*}"
    _mp2="${_rest#*:}"
    _fl=$(awk -v m1="$_mp1" -v m2="$_mp2" '$0 !~ /^[[:space:]]*#/ && ($2==m1 || $2==m2) {print $4; exit}' /etc/fstab 2>/dev/null)
    if [ -z "$_fl" ]; then
      _rw_err="${_rw_err}fstab_${_tag}_missing,"
    else
      echo "$_fl" | grep -Eq '(^|,)(vers=3|nfsvers=3)(,|$)' || _rw_err="${_rw_err}fstab_${_tag}_no3,"
      echo "$_fl" | grep -Eq '(^|,)nconnect=8(,|$)' || _rw_err="${_rw_err}fstab_${_tag}_nonc8,"
      echo "$_fl" | grep -Eq '(^|,)hard(,|$)' || _rw_err="${_rw_err}fstab_${_tag}_nohard,"
    fi
    _ml=$(awk -v m1="$_mp1" -v m2="$_mp2" '($2==m1 || $2==m2) && ($3=="nfs" || $3=="nfs4") {print $1"|"$4; exit}' /proc/mounts 2>/dev/null)
    if [ -z "$_ml" ]; then
      _rw_err="${_rw_err}live_${_tag}_unmounted,"
    else
      _msrc="${_ml%%|*}"
      _mopt="${_ml#*|}"
      _mvip="${_msrc%%:*}"
      [ "$_tag" = "dfs_pool2" ] && vip_as="$_mvip"
      [ "$_tag" = "dfs_pool1" ] && vip_yd="$_mvip"
      echo "$_mopt" | grep -Eq '(^|,)vers=3(,|$)' || _rw_err="${_rw_err}live_${_tag}_no3,"
      echo "$_mopt" | grep -Eq '(^|,)nconnect=8(,|$)' || _rw_err="${_rw_err}live_${_tag}_nonc8,"
      echo "$_mopt" | grep -Eq '(^|,)hard(,|$)' || _rw_err="${_rw_err}live_${_tag}_nohard,"
    fi
  done
  rw_nfs="${_rw_err%,}"
  [ -n "$rw_nfs" ] || rw_nfs="ok"
fi
nfs_ra="skip"
if __NFS_RA__; then
  _ra_err=""
  [ -f /etc/udev/rules.d/99-opl-nfs-readahead.rules ] || _ra_err="${_ra_err}udev_missing,"
  while read -r _dev _mp; do
    [ -n "$_dev" ] || continue
    _ra=$(cat "/sys/class/bdi/${_dev}/read_ahead_kb" 2>/dev/null || echo "?")
    if [ "$_ra" != "15360" ]; then
      _ra_err="${_ra_err}${_mp}:${_ra},"
    fi
  done < <(awk '{for(i=1;i<=NF;i++) if($i=="-"){fs=$(i+1); break}; if(fs=="nfs" || fs=="nfs4") print $3, $5}' /proc/self/mountinfo 2>/dev/null)
  nfs_ra="${_ra_err%,}"
  [ -n "$nfs_ra" ] || nfs_ra="ok"
fi
pam="ok"
if __PAM__; then
  grep -q 'pam_slurm_adopt\.so' /etc/pam.d/sshd 2>/dev/null || pam="missing"
fi
nhc="ok"
if __SLURM__; then
  [ -x /usr/local/sbin/opl-slurm-nhc.sh ] || nhc="missing"
fi
idmap="skip"
if __IDMAP__; then
  _dm=$(grep -E '^[[:space:]]*Domain[[:space:]]*=' /etc/idmapd.conf 2>/dev/null | tail -n 1 | awk -F= '{gsub(/[[:space:]]/,"",$2); print $2}')
  idmap="${_dm:-missing}"
fi
prolog="ok"
taskprolog="ok"
if __SLURM__; then
  [ -x /etc/slurm/prolog.d/05-mkhomedir.sh ] || prolog="missing"
  if [ ! -x /etc/slurm/task-prolog.sh ]; then
    taskprolog="missing"
  elif ! grep -Eq '^[[:space:]]*TaskProlog=/etc/slurm/task-prolog\.sh([[:space:]]|$)' /etc/slurm/slurm.conf 2>/dev/null; then
    taskprolog="unconfigured"
  fi
fi
storpol="ok"
if __SLURM__; then
  [ -r /etc/profile.d/opl-storage-policy.sh ] || storpol="missing"
fi
local_acct="skip"
tunnel_v="skip"
cron_linger="skip"
if __BOUNDARY__; then
  _la=$(awk -F: '$3>=1000 && $7!~/(nologin|false|sync|shutdown|halt)$/ && $1!~/^(nobody|nfsnobody|opsadmin|ubuntu|sysadmin|slurm|install)$/ {print $1}' /etc/passwd 2>/dev/null | paste -sd, -)
  local_acct="${_la:-ok}"
  _tun=$(ps -eo user=,args= 2>/dev/null | awk '
    $0 ~ /(awk|bash -s)/ {next}
    $0 ~ /(^|[[:space:]])(\/[^[:space:]]*\/)?(auto)?ssh[[:space:]].*[[:space:]]-R([[:space:]]|[0-9a-zA-Z.:_-])/ {print $1":ssh-R"; next}
    $0 ~ /(^|[[:space:]])(\/[^[:space:]]*\/)?(chisel|rathole|ngrok|cloudflared)([[:space:]]|$)/ {print $1":"$2; next}
    $1 != "root" && $0 ~ /(^|[[:space:]])(\/[^[:space:]]*\/)?frpc([[:space:]]|$)/ {print $1":frpc"; next}
  ' | sort -u | paste -sd, - | cut -c1-80)
  tunnel_v="${_tun:-ok}"
  _cl=""
  if [ ! -f /etc/cron.allow ]; then
    _cl="${_cl}cron_allow_missing,"
  else
    _extra_ca=$(awk '!/^[[:space:]]*(#|$)/ && $1!="root" {print $1}' /etc/cron.allow 2>/dev/null | paste -sd, -)
    [ -z "$_extra_ca" ] || _cl="${_cl}cron_allow:${_extra_ca},"
  fi
  _ucron=$((ls -A /var/spool/cron/crontabs 2>/dev/null; ls -A /var/spool/cron 2>/dev/null) | grep -vE '^(crontabs|root)$' | sort -u | paste -sd, -)
  [ -z "$_ucron" ] || _cl="${_cl}user_cron:${_ucron},"
  _lg=$(ls -A /var/lib/systemd/linger 2>/dev/null | sort -u | paste -sd, -)
  [ -z "$_lg" ] || _cl="${_cl}linger:${_lg},"
  cron_linger="${_cl%,}"
  [ -n "$cron_linger" ] || cron_linger="ok"
fi
_hw_err=""
if [ ! -x /usr/local/sbin/opl-hw-metrics-collector.sh ]; then
  _hw_err="collector_missing,"
fi
for _hm in __HW_MODES__; do
  systemctl is-enabled --quiet "opl-hw-metrics@${_hm}.timer" 2>/dev/null || _hw_err="${_hw_err}${_hm}:disabled,"
  systemctl is-active --quiet "opl-hw-metrics@${_hm}.timer" 2>/dev/null || _hw_err="${_hw_err}${_hm}:inactive,"
  if systemctl is-failed --quiet "opl-hw-metrics@${_hm}.service" 2>/dev/null; then
    _hw_err="${_hw_err}${_hm}:svc_failed,"
  fi
done
if systemctl is-active --quiet opl-pro6000-metrics.timer 2>/dev/null; then
  _hw_err="${_hw_err}legacy_pro6000_timer,"
fi
hw_timers="${_hw_err%,}"
[ -n "$hw_timers" ] || hw_timers="ok"
_oc_err=""
for _cd in /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly; do
  [ -d "$_cd" ] || continue
  _cb=$(basename "$_cd")
  for _cf in $(find "$_cd" -maxdepth 1 \( -type f -o -type l \) \( -name 'opl-*' -o -name '*.bak*' -o -name '*~' -o -name '*.old*' \) -printf '%f\n' 2>/dev/null | sort); do
    _oc_err="${_oc_err}${_cb}:${_cf},"
  done
done
for _rf in /etc/crontab /var/spool/cron/crontabs/root /var/spool/cron/root; do
  [ -r "$_rf" ] || continue
  if awk '!/^[[:space:]]*(#|$)/ && /opl-/' "$_rf" 2>/dev/null | grep -q .; then
    _oc_err="${_oc_err}$(basename "$_rf"):opl_line,"
  fi
done
opl_cron="${_oc_err%,}"
[ -n "$opl_cron" ] || opl_cron="ok"
nfs_mg="skip"
if __ARCH_NFS_MG__; then
  nfs_mg=$(awk -F= '/^[[:space:]]*manage-gids[[:space:]]*=/{gsub(/[[:space:]]/,"",$2); v=$2} END{print (v==""?"unset":v)}' /etc/nfs.conf 2>/dev/null || echo "err")
fi
cat_perm="skip"
arch_idx="skip"
if __EDGE_CAT__; then
  cat_perm=$(stat -c '%a:%u:%g' /pool/pool1p/shared/CATALOG 2>/dev/null || echo "missing")
  arch_idx=$(python3 -c 'import sqlite3; c=sqlite3.connect("file:/srv/archive-portal/archive_index.db?mode=ro",uri=True,timeout=2.0); print(c.execute("SELECT COUNT(*) FROM indexed_sources").fetchone()[0])' 2>/dev/null || echo "err")
  if [ "$arch_idx" = "0" ] || [ "$arch_idx" = "err" ]; then
    _idx_st=$(systemctl show -p ActiveState --value opl-archive-index.service 2>/dev/null || true)
    if [ "$_idx_st" = "active" ] || [ "$_idx_st" = "activating" ]; then
      arch_idx="building"
    fi
  fi
fi
ctrl_head="skip"
ctrl_dirty="skip"
ctrl_scripts="skip"
ipa_canon="skip"
if __CTRL_HA__; then
  _repo="/srv/opl-cluster"
  ctrl_head=$(git -c safe.directory="$_repo" -C "$_repo" rev-parse --short HEAD 2>/dev/null || echo "err")
  ctrl_dirty=$(git -c safe.directory="$_repo" -C "$_repo" status --porcelain --untracked-files=no 2>/dev/null | wc -l | tr -d ' ')
  _cs_bad=""
  for _pair in \
    "scripts/opl-bmc-redfish-metrics.py:/usr/local/sbin/opl-bmc-redfish-metrics.py" \
    "scripts/opl-slurm-metrics.py:/usr/local/sbin/opl-slurm-metrics.py" \
    "scripts/opl-weekly-digest.py:/usr/local/sbin/opl-weekly-digest.py" \
    "scripts/ha/opl-edge-watchdog.py:/usr/local/sbin/opl-edge-watchdog.py" \
    "scripts/ha/opl-cluster-slurmdbd-backup.sh:/usr/local/sbin/opl-cluster-slurmdbd-backup.sh" \
    "scripts/opl-cluster-control-backup.sh:/usr/local/sbin/opl-cluster-control-backup.sh" \
    "scripts/ha/opl-cluster-compute-collector-run.sh:/usr/local/bin/opl-cluster-compute-collector-run" \
    "scripts/ha/opl-cluster-disk-fleet-run.sh:/usr/local/bin/opl-cluster-disk-fleet-run" \
    "scripts/ha/opl-cluster-optical-fleet-run.sh:/usr/local/bin/opl-cluster-optical-fleet-run" \
    "scripts/ha/opl-data-catalog-sync.sh:/usr/local/sbin/opl-data-catalog-sync" \
    "scripts/opl-archive.py:/usr/local/sbin/opl-archive.py" \
    "scripts/opl-archive-ctl.py:/usr/local/sbin/opl-archive-ctl.py" \
    "scripts/opl-evict-autopurge.py:/usr/local/sbin/opl-evict-autopurge.py" \
    "scripts/opl-hw-metrics-collector.sh:/usr/local/sbin/opl-hw-metrics-collector.sh" \
    "scripts/opl-net-hub-sync.py:/usr/local/sbin/opl-net-hub-sync.py" \
    "scripts/opl-nic-ring-tune.sh:/usr/local/sbin/opl-nic-ring-tune.sh" \
    "scripts/opl-deid-cohort.py:/usr/local/sbin/opl-deid-cohort" \
    "scripts/opl-qos-boost.py:/usr/local/sbin/opl-qos-boost" \
    "scripts/opl-gpu-idle-patrol.py:/usr/local/sbin/opl-gpu-idle-patrol" \
    "scripts/ha/opl-cluster-mgt-ha-sync.sh:/usr/local/sbin/opl-cluster-mgt-ha-sync" \
    "configs/systemd/opl-qos-boost-reconcile.service:/etc/systemd/system/opl-qos-boost-reconcile.service" \
    "configs/systemd/opl-qos-boost-reconcile.timer:/etc/systemd/system/opl-qos-boost-reconcile.timer" \
    "configs/systemd/opl-gpu-idle-patrol.service:/etc/systemd/system/opl-gpu-idle-patrol.service" \
    "configs/systemd/opl-gpu-idle-patrol.timer:/etc/systemd/system/opl-gpu-idle-patrol.timer" \
    "configs/systemd/slurmctld.service.d/20-opl-state-ha-resilience.conf:/etc/systemd/system/slurmctld.service.d/20-opl-state-ha-resilience.conf" \
    "configs/containers/containers.conf.d/90-opl-no-host-hosts.conf:/etc/containers/containers.conf.d/90-opl-no-host-hosts.conf"; do
    _src="$_repo/${_pair%%:*}"
    _dst="${_pair#*:}"
    if [ ! -f "$_src" ] || [ ! -f "$_dst" ] || ! cmp -s "$_src" "$_dst"; then
      _cs_bad="${_cs_bad}$(basename "$_dst"),"
    fi
  done
  ctrl_scripts="${_cs_bad%,}"
  [ -n "$ctrl_scripts" ] || ctrl_scripts="ok"
  _cname=$(podman ps --format '{{.Names}}' 2>/dev/null | grep -E '^freeipa-0[12]$' | head -n 1 || true)
  if [ -z "$_cname" ]; then
    ipa_canon="container_down"
  else
    ipa_canon=$(podman exec "$_cname" python3 -c 'import os,socket; h=os.uname().nodename; r=socket.getaddrinfo(h,443,0,socket.SOCK_STREAM,0,socket.AI_CANONNAME); c=r[0][3]; ip=r[0][4][0]; print("ok" if (c==h and not ip.startswith("192.0.2.")) else f"{c}@{ip}")' 2>/dev/null || echo "probe_err")
  fi
fi
edge_guard="skip"
if __EDGE_CAT__; then
  _eg_err=""
  grep -qx 'MemorySwapMax=512M' /etc/systemd/system/user-.slice.d/50-opl-login-guard.conf 2>/dev/null || _eg_err="${_eg_err}per_user_swap_missing,"
  grep -qx 'MemorySwapMax=2G' /etc/systemd/system/user.slice.d/50-opl-login-total.conf 2>/dev/null || _eg_err="${_eg_err}total_swap_missing,"
  grep -qx 'MemorySwapMax=infinity' /etc/systemd/system/user-0.slice.d/99-opl-root-unlimited.conf 2>/dev/null || _eg_err="${_eg_err}root_swap_missing,"
  _live_uswap=$(cat /sys/fs/cgroup/user.slice/memory.swap.max 2>/dev/null || echo "?")
  [ "$_live_uswap" = "2147483648" ] || _eg_err="${_eg_err}live_total_swap:${_live_uswap},"
  grep -qx 'MaxStartups 64:30:256' /etc/ssh/sshd_config.d/20-opl-edge-ssh-guard.conf 2>/dev/null || _eg_err="${_eg_err}edge_sshd_guard_missing,"
  if [ ! -r /etc/pam.d/sshd ] || awk '{s=$0; sub(/#.*/, "", s); if (s ~ /pam_motd\.so/ && s ~ /motd=\/run\/motd\.dynamic/ && s !~ /(^|[[:space:]])noupdate([[:space:]]|$)/) found=1} END {exit(found?0:1)}' /etc/pam.d/sshd 2>/dev/null; then
    _eg_err="${_eg_err}pam_motd_dynamic_exec,"
  fi
  systemctl is-active --quiet opl-edge-login-guard.timer 2>/dev/null || _eg_err="${_eg_err}edge_login_guard_timer_inactive,"
  if [ ! -x /usr/local/bin/apptainer ] || ! grep -q 'OPL_ALLOW_EDGE_APPTAINER' /usr/local/bin/apptainer 2>/dev/null; then
    _eg_err="${_eg_err}edge_apptainer_guard_missing,"
  fi
  grep -qx 'Restart=on-failure' /etc/systemd/system/sssd.service.d/20-opl-sssd-resilience.conf 2>/dev/null || _eg_err="${_eg_err}edge_sssd_resilience_missing,"
  systemctl is-active --quiet sssd.service 2>/dev/null || _eg_err="${_eg_err}sssd_inactive,"
  if [ -r /etc/opl-primary-pools.map ]; then
    _ipa_samples=$(awk 'NR==FNR {loc[$1]=1; next} $0 !~ /^[[:space:]]*(#|$)/ && !($1 in loc) {u[++n]=$1} END {if (n>0) {print u[1]; if (n>2) print u[int((n+1)/2)]; if (n>1) print u[n]}}' FS=':' /etc/passwd FS=' ' /etc/opl-primary-pools.map 2>/dev/null)
    if [ -n "$_ipa_samples" ]; then
      _nss_ok=0
      for _su in $_ipa_samples; do
        if getent passwd "$_su" >/dev/null 2>&1; then
          _nss_ok=1
          break
        fi
      done
      [ "$_nss_ok" = "1" ] || _eg_err="${_eg_err}sssd_nss_unresolvable,"
    fi
  fi
  edge_guard="${_eg_err%,}"
  [ -n "$edge_guard" ] || edge_guard="ok"
fi
pool_mounts="skip"
nfs_wb_hang="skip"
if __RW_NFS__; then
  _pm_err=""
  while read -r _mp; do
    [ -n "$_mp" ] || continue
    mountpoint -q "$_mp" 2>/dev/null || _pm_err="${_pm_err}${_mp},"
  done < <(awk '$0 !~ /^[[:space:]]*#/ && $2 ~ /^\/pool\// {print $2}' /etc/fstab 2>/dev/null)
  pool_mounts="${_pm_err%,}"
  [ -n "$pool_mounts" ] || pool_mounts="ok"
  _wb_err=""
  while read -r _dpid _det _dcomm; do
    [ -n "$_dpid" ] || continue
    if [ "${_det:-0}" -ge 600 ] && grep -Eq 'nfs4_file_flush|nfs_wb_all|folio_wait_writeback' "/proc/${_dpid}/stack" 2>/dev/null; then
      _wb_err="${_wb_err}${_dcomm}:${_dpid}:${_det}s,"
    fi
  done < <(ps -eo pid=,etimes=,stat=,comm= 2>/dev/null | awk '$3 ~ /D/ {print $1, $2, $4}')
  nfs_wb_hang="${_wb_err%,}"
  [ -n "$nfs_wb_hang" ] || nfs_wb_hang="ok"
fi
pcie_acs="skip"
if __PCIE_ACS__; then
  _acs_err=""
  systemctl is-enabled --quiet disable-pcie-acs.service 2>/dev/null || _acs_err="svc_disabled,"
  for _dev in /sys/bus/pci/devices/*; do
    [ -e "$_dev/vendor" ] || continue
    if [ "$(cat "$_dev/vendor" 2>/dev/null)" = "0x10de" ] && [[ "$(cat "$_dev/class" 2>/dev/null)" == 0x03* ]]; then
      _rp=$(readlink -f "$_dev")
      IFS='/' read -ra _pts <<< "$_rp"
      for _cp in "${_pts[@]}"; do
        if [[ "$_cp" =~ ^[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-9a-f]$ ]] && [ "$_cp" != "$(basename "$_dev")" ]; then
          if lspci -vvv -s "$_cp" 2>/dev/null | grep -Eq 'ACSCtl:.*(SrcValid\+|ReqRedir\+|CmpltRedir\+|UpstreamFwd\+)'; then
            _acs_err="${_acs_err}${_cp},"
          fi
        fi
      done
    fi
  done
  pcie_acs="${_acs_err%,}"
  [ -n "$pcie_acs" ] || pcie_acs="ok"
fi
edge_ssd="skip"
if __EDGE_SSD__; then
  _essd_err=""
  _root_dev=$(stat -L -c '%d' / 2>/dev/null || echo "")
  _ssd_dev=$(stat -L -c '%d' /mnt/ssd 2>/dev/null || echo "")
  if ! mountpoint -q /mnt/ssd 2>/dev/null || [ -z "$_ssd_dev" ] || [ "$_ssd_dev" = "$_root_dev" ]; then
    _essd_err="${_essd_err}mnt_ssd_unmounted,"
  else
    awk '$0 !~ /^[[:space:]]*#/ && $1 == "/mnt/ssd/scratch" && $2 == "/scratch" {found=1} END{exit !found}' /etc/fstab 2>/dev/null || _essd_err="${_essd_err}fstab_scratch_missing,"
    _scr_rp=$(readlink -f /scratch 2>/dev/null || echo "")
    _scr_dev=$(stat -L -c '%d' /scratch 2>/dev/null || echo "")
    if [ ! -d /scratch ] || [ "$_scr_dev" != "$_ssd_dev" ] || { ! mountpoint -q /scratch 2>/dev/null && [[ "$_scr_rp" != /mnt/ssd/* ]]; }; then
      _essd_err="${_essd_err}scratch_not_on_mnt_ssd,"
    fi
    _ac_rp=$(readlink -f /var/cache/opl-archive-index 2>/dev/null || echo "")
    _ac_dev=$(stat -L -c '%d' /var/cache/opl-archive-index 2>/dev/null || echo "")
    if [ ! -d /var/cache/opl-archive-index ] || [ "$_ac_dev" != "$_ssd_dev" ] || { ! mountpoint -q /var/cache/opl-archive-index 2>/dev/null && [[ "$_ac_rp" != /mnt/ssd/* ]]; }; then
      _essd_err="${_essd_err}archive_cache_not_on_mnt_ssd,"
    fi
    _ap_rp=$(readlink -f /srv/archive-portal 2>/dev/null || echo "")
    _ap_dev=$(stat -L -c '%d' /srv/archive-portal 2>/dev/null || echo "")
    if [ ! -d /srv/archive-portal ] || [ "$_ap_dev" != "$_ssd_dev" ] || { ! mountpoint -q /srv/archive-portal 2>/dev/null && [[ "$_ap_rp" != /mnt/ssd/* ]]; }; then
      _essd_err="${_essd_err}archive_portal_not_on_mnt_ssd,"
    elif [ -f /var/cache/opl-archive-index/archive_index.pub.db ] && [ -f /srv/archive-portal/archive_index.db ]; then
      _pub_di=$(stat -L -c '%d:%i' /var/cache/opl-archive-index/archive_index.pub.db 2>/dev/null || echo "")
      _dst_di=$(stat -L -c '%d:%i' /srv/archive-portal/archive_index.db 2>/dev/null || echo "")
      if [ -n "$_pub_di" ] && [ -n "$_dst_di" ] && [ "$_pub_di" != "$_dst_di" ]; then
        _essd_err="${_essd_err}archive_index_not_hardlinked,"
      fi
    fi
  fi
  edge_ssd="${_essd_err%,}"
  [ -n "$edge_ssd" ] || edge_ssd="ok"
fi
echo "RING=${ring_low:-ok} RING_SVC=${ring_svc} NET_SYSCTL=${net_sys} IRQ=${irq} SOFT=${nfs_soft} NFSV4_RW=${nfs_v4_rw} RW_NFS=${rw_nfs} NFS_RA=${nfs_ra} VIP_AS=${vip_as} VIP_YD=${vip_yd} PAM=${pam} NHC=${nhc} IDMAP=${idmap} PROLOG=${prolog} TASKPROLOG=${taskprolog} STORPOL=${storpol} LOCAL_ACCT=${local_acct} TUNNEL=${tunnel_v} CRON_LINGER=${cron_linger} HW_TIMERS=${hw_timers} OPL_CRON=${opl_cron} NFS_MG=${nfs_mg} CATALOG_PERM=${cat_perm} ARCH_IDX=${arch_idx} CTRL_HEAD=${ctrl_head} CTRL_DIRTY=${ctrl_dirty} CTRL_SCRIPTS=${ctrl_scripts} IPA_CANON=${ipa_canon} POOL_MOUNTS=${pool_mounts} PCIE_ACS=${pcie_acs} EDGE_SSD=${edge_ssd} EDGE_GUARD=${edge_guard} NFS_WB_HANG=${nfs_wb_hang}"
"""
    probe = _render_drift_probe_sh(probe)
    probe = probe \
   .replace("__PCIE_ACS__", "true" if item.check_pcie_acs else "false") \
   .replace("__EDGE_SSD__", "true" if item.check_edge_ssd_offload else "false") \
   .replace("__IRQ__", "true" if item.check_irq else "false") \
   .replace("__PAM__", "true" if item.check_pam_adopt else "false") \
   .replace("__SLURM__", "true" if item.check_slurm else "false") \
   .replace("__IDMAP__", "true" if item.check_idmap else "false") \
   .replace("__BOUNDARY__", "true" if item.check_user_boundary else "false") \
   .replace("__EXP_RMEM__", str(item.expected_rmem)) \
   .replace("__RW_NFS__", "true" if item.check_rw_nfs else "false") \
   .replace("__NFS_RA__", "true" if item.check_nfs_ra else "false") \
   .replace("__HW_MODES__", " ".join(item.expected_hw_modes)) \
   .replace("__ARCH_NFS_MG__", "true" if item.check_archive_nfs_mg else "false") \
   .replace("__EDGE_CAT__", "true" if item.check_edge_catalog_rbac else "false") \
   .replace("__CTRL_HA__", "true" if item.check_ctrl_ha_sync else "false")

    ssh_cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new"]
    if Path(key_path).is_file():
        ssh_cmd.extend(["-i", key_path])
    ssh_cmd.extend([item.ip, "bash -s"])
    try:
        p = subprocess.run(ssh_cmd, input=probe, capture_output=True, text=True, timeout=15)
        if p.returncode != 0:
            return [f"{item.alias}: ssh_unreachable(rc={p.returncode})"], {}
        lines = [ln for ln in p.stdout.splitlines() if ln.strip()]
        if not lines:
            return [f"{item.alias}: empty_probe_output"], {}
        return parse_drift_probe_output(item.alias, lines[-1]), parse_drift_kv(lines[-1])
    except Exception as exc:
        return [f"{item.alias}: probe_err({str(exc)[:60]})"], {}


def check_one_host_drift(item: DriftHost, key_path: str) -> List[str]:
    issues, _ = check_one_host_drift_raw(item, key_path)
    return issues


def _rw_nfs_specs() -> List[Dict[str, str]]:
    raw = ((_DIGEST_POLICY.get("driftPatrol") or {}).get("rwNfsSpecs")) if isinstance(_DIGEST_POLICY, dict) else None
    if isinstance(raw, list) and raw:
        out = []
        for item in raw:
            if isinstance(item, dict) and item.get("tag") and item.get("mount"):
                out.append({
                    "tag": str(item["tag"]).strip(),
                    "mount": str(item["mount"]).strip(),
                    "altMount": str(item.get("altMount") or item["mount"]).strip(),
                })
        if out:
            return out
    return [
        {"tag": "dfs_pool2", "mount": "/mnt/dfs_pool2", "altMount": "/wai_dfs_pool2_share"},
        {"tag": "dfs_pool1", "mount": "/mnt/dfs_pool1", "altMount": "/mnt/dfs_pool1"},
    ]


def _render_drift_probe_sh(raw_sh: str) -> str:
    specs = _rw_nfs_specs()
    s0 = specs[0]
    s1 = specs[1] if len(specs) > 1 else specs[0]
    soft_alt = "|".join(s["mount"] for s in specs)
    v4_alt = "|".join(dict.fromkeys([x for s in specs for x in (s["mount"], s["altMount"])]))
    spec_tokens = " ".join(f'"{s["tag"]}:{s["mount"]}:{s["altMount"]}"' for s in specs)
    ssh_user = str((_CTRL_CFG.get("defaultSshUser") or "opsadmin")).strip()
    extra_users = list(((_DIGEST_POLICY.get("driftPatrol") or {}).get("allowedLocalUsers")) or [])
    allow_users = list(dict.fromkeys(["nobody", "nfsnobody", ssh_user, "ubuntu", "sysadmin", "slurm", "install", *[str(u).strip() for u in extra_users if str(u).strip()]]))
    allow_re = "|".join(re.escape(u) for u in allow_users if u)
    cat_dir = str((_CLUSTER_CFG.get("paths") or {}).get("catalogDir") or "/pool/pool1p/shared/CATALOG").rstrip("/")
    remote_repo = str(_CTRL_CFG.get("remoteRepoDir") or "/srv/opl-cluster").rstrip("/")
    mgd_pfx = str(((_CTRL_CFG.get("haSync") or {}).get("managedScriptPrefix")) or _CLUSTER_CFG.get("clusterId") or "opl-cluster").strip()
    lan_pfx = str((_CLUSTER_CFG.get("telemetry") or {}).get("lanSubnetPrefix") or "192.0.2.").strip()
    sh = raw_sh
    sh = sh.replace("(/mnt/dfs_pool2|/mnt/dfs_pool1)", f"({soft_alt})")
    sh = sh.replace("(/mnt/dfs_pool2|/mnt/dfs_pool1|/wai_dfs_pool2_share)", f"({v4_alt})")
    sh = sh.replace('"dfs_pool2:/mnt/dfs_pool2:/wai_dfs_pool2_share" "dfs_pool1:/mnt/dfs_pool1:/mnt/dfs_pool1"', spec_tokens)
    sh = sh.replace('[ "$_tag" = "dfs_pool2" ] && vip_as="$_mvip"', f'[ "$_tag" = "{s0["tag"]}" ] && vip_as="$_mvip"')
    sh = sh.replace('[ "$_tag" = "dfs_pool1" ] && vip_yd="$_mvip"', f'[ "$_tag" = "{s1["tag"]}" ] && vip_yd="$_mvip"')
    sh = sh.replace("nobody|nfsnobody|opsadmin|ubuntu|sysadmin|slurm|install", allow_re)
    sh = sh.replace("/pool/pool1p/shared/CATALOG", cat_dir)
    sh = sh.replace('"/srv/opl-cluster"', f'"{remote_repo}"')
    sh = sh.replace("opl-cluster-", f"{mgd_pfx}-")
    sh = sh.replace('ip.startswith("192.0.2.")', f'ip.startswith("{lan_pfx}")')
    return sh


def collect_drift_report(key_path: str = DEFAULT_KEY) -> Tuple[List[str], str]:
    drifts: List[str] = []
    specs = _rw_nfs_specs()
    tag0 = specs[0]["tag"]
    tag1 = specs[1]["tag"] if len(specs) > 1 else specs[0]["tag"]
    vip_obs: Dict[str, List[str]] = {tag0: [], tag1: []}
    ctrl_heads: Dict[str, str] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        for item, (host_issues, kv) in zip(DRIFT_HOSTS, ex.map(lambda it: check_one_host_drift_raw(it, key_path), DRIFT_HOSTS)):
            drifts.extend(host_issues)
            if kv.get("VIP_AS") and kv["VIP_AS"] != "none":
                vip_obs[tag0].append(kv["VIP_AS"])
            if kv.get("VIP_YD") and kv["VIP_YD"] != "none":
                vip_obs[tag1].append(kv["VIP_YD"])
            if kv.get("CTRL_HEAD") and kv["CTRL_HEAD"] not in ("skip", "err", "unknown"):
                ctrl_heads[item.alias] = kv["CTRL_HEAD"]

    drifts.extend(evaluate_multi_vip_skew(vip_obs))
    drifts.extend(evaluate_ctrl_head_skew(ctrl_heads))

    # Check Slurm HA & sync freshness locally on control host
    try:
        p_ping = subprocess.run(["scontrol", "ping"], capture_output=True, text=True, timeout=5)
        if "primary) at" in p_ping.stdout and "is UP" not in p_ping.stdout:
            drifts.append("slurmctld_primary_not_up")
        _ctrl_hosts = list(_CTRL_CFG.get("hosts") or [])
        _backup_host = str(_ctrl_hosts[1]).strip() if len(_ctrl_hosts) > 1 else "ctrl-02"
        if "backup)" in p_ping.stdout and f"backup) at {_backup_host} is UP" not in p_ping.stdout and "DOWN" in p_ping.stdout:
            drifts.append("slurmctld_backup_down")
    except Exception:
        pass

    now_str = dt.datetime.now(dt.timezone(dt.timedelta(hours=8))).strftime("%Y-%m-%d %H:%M CST")
    if not drifts:
        md = f"### ✅ {BRAND_SHORT} 每日配置防漂移巡检通过 ({now_str})\n\n全网 {len(DRIFT_HOSTS)} 台核心控制/算力/边缘/归档节点配置 100% 一致（网卡驱动满额 Ring + systemd 持久化、fq+BBR+32MiB/16MiB 缓冲、irqbalance、NFSv3+hard+nconnect=8+15MiB 预读与 udev 规则、多 VIP 负载均衡、idmapd 域、Slurm pam_slurm_adopt/NHC/Prolog、storage-policy、opl-hw-metrics@*.timer 存活与零 OPL Cron 残留、本地零残留账号/零外联隧道/cron.allow/linger 边界、HA 控制面 Git 与 16 脚本一致性、/pool/* 全量挂载在线、PRO 6000 PCIe P2P ACS 关闭、CATALOG 0750 / 归档 NFS manage-gids=n / 检索索引非空、edge-01 /scratch 与归档索引缓存挂载 /mnt/ssd、Slurm HA），0 漂移。"
    else:
        lines = [f"### ⚠️ {BRAND_SHORT} 发现配置漂移 ({len(drifts)} 项 · {now_str})", ""]
        for d in drifts:
            lines.append(f"- `{d}`")
        md = "\n".join(lines)
    return drifts, md


def _load_snapshot_json(snapshot_path: str) -> Optional[Dict[str, Any]]:
    candidates = [snapshot_path]
    if snapshot_path == COMPUTE_SNAPSHOT_PATH:
        for fb in (COST_LEDGER_SNAPSHOT_PATH, FALLBACK_COST_LEDGER_PATH, REAL_COMPUTE_SNAPSHOT_PATH, FALLBACK_SNAPSHOT_PATH):
            if fb and fb not in candidates:
                candidates.append(fb)
    for path in candidates:
        if not path or not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8") as fh:
                parsed = json.load(fh)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            continue
    return None


def _fmt_gib_human(gib: float) -> str:
    if gib >= 1024.0:
        return f"{gib / 1024.0:.2f} TiB"
    return f"{gib:.1f} GiB"


def _tier_label_zh(tier: str) -> str:
    if tier in ("admin", "internal"):
        return "课题组成员"
    if tier == "collab_trusted":
        return "联合课题合作者"
    if tier == "collab_ext":
        return "非本组课题成员"
    return tier or "成员"


def _fmt_tokens_human(n: float) -> str:
    val = float(n or 0.0)
    if val >= 1e9:
        return f"{val / 1e9:.2f}B"
    if val >= 1e6:
        return f"{val / 1e6:.2f}M"
    if val >= 1e3:
        return f"{val / 1e3:.1f}K"
    return f"{int(val)}"


def _fetch_member_rfiles(prom_url: str = PROM_URL) -> Dict[str, int]:
    """Fail-Open 查询各成员在 dfs 热池 projects/ext_projects 下的当前小文件总数。"""
    if not prom_url:
        return {}
    try:
        _fs_pfx = str(((_CLUSTER_CFG.get("telemetry") or {}).get("hwMetricsFsAdapter") or {}).get("metricPrefix") or "opl_dfs").strip() or "opl_dfs"
        rows = prom_query(f'sum by (member) ({_fs_pfx}_member_rfiles{{slot=~"projects|ext_projects"}})', base_url=prom_url)
        out: Dict[str, int] = {}
        for r in rows:
            m = str((r.get("metric") or {}).get("member") or "").strip().lower()
            val = float((r.get("value") or [0, "0"])[1] or 0)
            if m:
                out[m] = int(val)
        return out
    except Exception:
        return {}


_SACCT_NON_TERMINAL_STATES = frozenset({
    "RUNNING",
    "PENDING",
    "CONFIGURING",
    "SUSPENDED",
    "COMPLETING",
    "RESIZING",
    "SIGNALING",
    "STAGE_OUT",
    "REQUEUED",
    "REQUEUE_FED",
    "REQUEUE_HOLD",
})


def _parse_sacct_30d_stats_lines(lines: Iterable[str]) -> Dict[str, Dict[str, int]]:
    """解析 sacct `User|State` 行，分离取消/抢占状态以便计算真实非取消成功率。"""
    stats: Dict[str, Dict[str, int]] = {}
    for raw in lines:
        parts = raw.split("|")
        if len(parts) < 2:
            continue
        u = parts[0].strip().lower()
        st = parts[1].strip().upper().split()[0].rstrip("+") if parts[1].strip() else ""
        if not u or u == "root" or st in _SACCT_NON_TERMINAL_STATES:
            continue
        rec = stats.setdefault(u, {"total": 0, "completed": 0, "failed": 0, "oom": 0, "timeout": 0, "cancelled": 0, "preempted": 0})
        rec["total"] += 1
        if st == "COMPLETED":
            rec["completed"] += 1
        elif st == "OUT_OF_MEMORY":
            rec["oom"] += 1
            rec["failed"] += 1
        elif st == "TIMEOUT":
            rec["timeout"] += 1
            rec["failed"] += 1
        elif st.startswith("CANCEL"):
            rec["cancelled"] += 1
        elif st == "PREEMPTED":
            rec["preempted"] += 1
        elif st in ("FAILED", "NODE_FAIL", "BOOT_FAIL", "DEADLINE"):
            rec["failed"] += 1
    return stats


def _fetch_sacct_30d_stats(days: int = 30) -> Dict[str, Dict[str, int]]:
    """Fail-Open 调用本机 sacct 统计近 N 天每人作业总数/完成/失败/OOM/TIMEOUT/取消/抢占。"""
    start_str = (dt.datetime.now(dt.timezone(dt.timedelta(hours=8))) - dt.timedelta(days=days)).strftime("%Y-%m-%d")
    cmd = ["sacct", "-a", "-X", "-n", "-P", "-S", start_str, "-o", "User,State"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        if p.returncode != 0:
            return {}
        return _parse_sacct_30d_stats_lines(p.stdout.splitlines())
    except Exception:
        return {}


def _load_llm_cfg(llm_env_path: str = DEFAULT_LLM_ENV, enabled: bool = True) -> Dict[str, str]:
    if not enabled:
        return {}
    file_cfg = _parse_env_file(llm_env_path) if (llm_env_path and os.path.isfile(llm_env_path)) else {}
    url = (os.environ.get("OPL_DIGEST_LLM_URL") or file_cfg.get("OPL_DIGEST_LLM_URL") or DEFAULT_LLM_ENDPOINT).strip()
    key = (os.environ.get("OPL_DIGEST_LLM_API_KEY") or file_cfg.get("OPL_DIGEST_LLM_API_KEY") or "").strip()
    model = (os.environ.get("OPL_DIGEST_LLM_MODEL") or file_cfg.get("OPL_DIGEST_LLM_MODEL") or DEFAULT_LLM_MODEL).strip()
    if not url or not key:
        return {}
    return {"url": url, "api_key": key, "model": model}


def _clean_llm_tip_line(raw_line: str) -> str:
    # 仅剥离列表符号或 "1. "/"1) "/"1、" 类序号，保留句首独立数字（如 "675 个失败作业" / "47 万个小文件"）
    return re.sub(r"^(?:[-*•]+|\d+[.)、])\s*", "", (raw_line or "").strip()).strip()


def _load_precomputed_advice(
    advice_dir: str,
    cadence: str,
    period_tag: str,
    key: str,
    now_ts: Optional[float] = None,
) -> Optional[Dict[str, Any]]:
    """优先读取预生成建议 JSON（新鲜度守卫与跳过状态由 digest-policy.json 驱动）。"""
    if not advice_dir or not _ADVICE_KEY_RE.match(key):
        return None
    ts_now = time.time() if now_ts is None else float(now_ts)
    weekly_days = float(_PRECOMP_CFG.get("weeklyMaxAgeDays") or 6)
    monthly_days = float(_PRECOMP_CFG.get("monthlyMaxAgeDays") or 25)
    skip_statuses = {str(s).strip().lower() for s in (_PRECOMP_CFG.get("skipStatuses") or ["draft", "rejected"])}
    max_age_sec = weekly_days * 86400.0 if cadence == "weekly" else monthly_days * 86400.0
    base = Path(advice_dir)
    for cand in (base / cadence / f"{key}.json", base / period_tag / f"{key}.json"):
        if not cand.is_file():
            continue
        try:
            obj = json.loads(cand.read_text(encoding="utf-8"))
            if not isinstance(obj, dict):
                continue
            st = str(obj.get("status") or "approved").strip().lower()
            if st in skip_statuses:
                continue
            gen_raw = str(obj.get("generated_at") or "").strip()
            gen_ts = 0.0
            if gen_raw:
                try:
                    gen_ts = dt.datetime.fromisoformat(gen_raw.replace("Z", "+00:00")).timestamp()
                except Exception:
                    gen_ts = 0.0
            if gen_ts <= 0.0:
                gen_ts = cand.stat().st_mtime
            if (ts_now - gen_ts) > max_age_sec:
                continue
            tips: List[Any] = []
            for raw_tip in (obj.get("advice") or []):
                if isinstance(raw_tip, dict):
                    t_title = str(raw_tip.get("title") or "").strip()
                    t_ev = str(raw_tip.get("evidence") or "").strip()
                    t_act = str(raw_tip.get("action") or "").strip()
                    t_ben = str(raw_tip.get("benefit") or "").strip()
                    card: Dict[str, str] = {}
                    if t_title:
                        card["title"] = t_title
                    if t_ev:
                        card["evidence"] = t_ev
                    if t_act:
                        card["action"] = t_act
                    if t_ben:
                        card["benefit"] = t_ben
                    if card:
                        tips.append(card)
                else:
                    s_tip = str(raw_tip or "").strip()
                    if s_tip:
                        tips.append(s_tip)
            if not tips:
                continue
            return {
                "highlights": str(obj.get("highlights") or "").strip(),
                "advice": tips[:5],
                "pi_note": str(obj.get("pi_note") or "").strip(),
            }
        except Exception:
            continue
    return None


def _call_internal_llm_advice(
    facts: Dict[str, Any],
    scope: str,
    llm_cfg: Dict[str, str],
    timeout_sec: Optional[float] = None,
) -> Optional[List[str]]:
    """直连集群内网大模型生成 2-3 条中文提效建议（数据不出机房，任何失败均返回 None 触发规则兜底）。"""
    if not llm_cfg:
        return None
    eff_timeout = float(_LLM_ADVICE_CFG.get("timeoutSec") or 25.0) if timeout_sec is None else float(timeout_sec)
    role_hint = {
        "personal": "一位科研成员的月度用机与 Token 使用数据",
        "team": "一个外部合作团队（负责人及全部成员）的月度汇总数据",
        "pi": "全集群按团队聚合与 TOP 榜的月度治理总览数据",
    }.get(scope, "集群月度使用数据")
    bg_clause = (
        f"qos={'/'.join(OPS_BG_QOS_LIST)} 或 is_ops_bg=true"
        if OPS_BG_QOS_LIST
        else "is_ops_bg=true"
    )
    sys_prompt = (
        f"你是{REPORT_ORG_PHRASE} HPC 集群的运维效率顾问。请严格依据给定的 JSON 事实数据，"
        f"针对{role_hint}，给出 2 到 3 条简明、友好、可执行的中文提效与优化建议。"
        "铁律：1）严禁编造任何 JSON 中未出现的数字、文件路径、模型名或事件，严禁跨作业模式拼凑 OOM 或退出码；"
        f"2）若事实数据标注 {bg_clause}，须识别为{OPS_BG_NOTES}，不得按普通科研脚本建议小样本试跑、加断点续传或判定疑似挂死；"
        "3）若某作业模式 burst_then_recovered=true，不得将已恢复的早期联调秒退当作未解决主问题；"
        "4）优先关注低算力占显存(opl-dev down / sbatch --time)、异常或 OOM 作业、大模型 Token 高频消耗(前缀缓存与模型分级)、散碎小文件(opl-files / opl-pack)、热池转冷归档；"
        "5）直接输出 2-3 行纯文本条目，每行以 '- ' 开头，每条不超过 70 字，不要开场白或 Markdown 标题。"
    )
    body: Dict[str, Any] = {
        **_DEFAULT_LLM_BODY_OPTS,
        "model": llm_cfg["model"],
        "temperature": float(_LLM_ADVICE_CFG.get("temperature") if _LLM_ADVICE_CFG.get("temperature") is not None else 0.2),
        "max_tokens": int(_LLM_ADVICE_CFG.get("maxTokens") or 480),
        "reasoning_effort": str(_LLM_ADVICE_CFG.get("reasoningEffort") or "none"),
        "messages": [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": json.dumps(facts, ensure_ascii=False)},
        ],
    }
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(
        llm_cfg["url"],
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Authorization": f"Bearer {llm_cfg['api_key']}",
        },
        method="POST",
    )
    try:
        with opener.open(req, timeout=eff_timeout) as resp:
            raw = json.loads(resp.read().decode("utf-8"))
        content = str((((raw.get("choices") or [{}])[0]).get("message") or {}).get("content") or "").strip()
        # 去除 <think>...</think> 推理标签（如存在）
        content = re.sub(r"<think>.*?</think>", "", content, flags=re.S).strip()
        tips: List[str] = []
        for ln in content.splitlines():
            s = _clean_llm_tip_line(ln)
            if len(s) >= 8:
                tips.append(s[:160])
        return tips[:3] if tips else None
    except Exception:
        return None


def _build_rule_advice_personal(rec: Dict[str, Any]) -> List[str]:
    p_th = _RULE_THRESH.get("personal") or {}
    tips: List[str] = []
    if float(rec.get("idleGpuWasteYuan") or 0.0) >= float(p_th.get("idleGpuWasteYuan", 50.0)):
        tips.append(f"检测到低算力占显存 {float(rec.get('idleGpuHours') or 0.0):.1f} 卡时，调试结束后请及时执行 opl-dev down 或设置 sbatch --time。")
    if int(rec.get("oomJobs") or 0) >= int(p_th.get("oomJobs", 3)):
        tips.append(f"本周期出现 {int(rec['oomJobs'])} 笔 OOM 作业，建议开启梯度检查点或适当上调 --mem / 减小 batch size。")
    if int(rec.get("rfiles") or 0) >= int(p_th.get("smallFilesCount", 1000000)):
        tips.append(f"共享热池散碎小文件达 {int(rec['rfiles']):,} 个，请用 opl-files 定位后使用 opl-pack 无损容器化。")
    if float(rec.get("quotaPct") or 0.0) >= float(p_th.get("quotaUsedPct", 80.0)):
        tips.append(f"共享池配额已用 {float(rec['quotaPct']):.1f}%，建议清理中间产物或将冷数据迁入只读归档。")
    if float(rec.get("tokenYuan") or 0.0) >= float(p_th.get("tokenYuan", 1000.0)):
        tips.append(f"大模型 Token 本期折算 ¥{float(rec['tokenYuan']):,.0f}（{_fmt_tokens_human(float(rec.get('tokenTotalTokens') or 0.0))} tokens），建议复用稳定系统前缀以提升 KV 缓存命中率。")
    if float(rec.get("storageMonthlyYuan") or 0.0) >= float(p_th.get("storageMonthlyYuan", 2000.0)):
        tips.append("热池占盘月折算较高，低频历史数据可申请迁入只读冷归档（成本约降 90%）。")
    if not tips:
        tips.append("当前算力、存储与 Token 使用节奏良好，感谢规范用机。")
    return tips[:3]


def _build_rule_advice_team(team_facts: Dict[str, Any]) -> List[str]:
    t_th = _RULE_THRESH.get("team") or {}
    tips: List[str] = []
    idle_y = float(team_facts.get("idleGpuWasteYuan") or 0.0)
    if idle_y >= float(t_th.get("idleGpuWasteYuan", 100.0)):
        tips.append(f"团队存在低算力占显存折算约 ¥{idle_y:,.0f}，建议提醒相关成员调试后及时释放交互会话。")
    top_rf = sorted(team_facts.get("members") or [], key=lambda x: int(x.get("rfiles") or 0), reverse=True)
    if top_rf and int(top_rf[0].get("rfiles") or 0) >= int(t_th.get("smallFilesCount", 1000000)):
        tips.append(f"{top_rf[0]['displayName']} 热池小文件达 {int(top_rf[0]['rfiles']):,} 个，建议安排统一 opl-pack 容器化。")
    tok_y = float(team_facts.get("tokenYuan") or 0.0)
    if tok_y >= float(t_th.get("tokenYuan", 2000.0)):
        tips.append(f"团队本期大模型 Token 折算 ¥{tok_y:,.0f}，可指导成员合并批处理并复用长前缀缓存。")
    if not tips:
        tips.append("团队整体资源使用均衡高效，无明显浪费或小文件风险。")
    return tips[:3]


def _build_rule_advice_pi(pi_facts: Dict[str, Any]) -> List[str]:
    pi_th = _RULE_THRESH.get("pi") or {}
    tips: List[str] = []
    top_idle = pi_facts.get("topIdle") or []
    if top_idle:
        names = "、".join(f"{x['displayName']}(¥{x['idleGpuWasteYuan']:,.0f})" for x in top_idle[:3])
        tips.append(f"优先督导低算力占显存 TOP：{names}，鼓励使用交互租约上限与 sbatch 批处理。")
    top_rf = pi_facts.get("topRfiles") or []
    if top_rf and int(top_rf[0].get("rfiles") or 0) >= int(pi_th.get("smallFilesCount", 1000000)):
        tips.append(f"重点治理热池小文件：{top_rf[0]['displayName']} 当前 {int(top_rf[0]['rfiles']):,} 个，建议推进 opl-pack 打包。")
    top_tok = pi_facts.get("topToken") or []
    if top_tok and float(top_tok[0].get("tokenYuan") or 0.0) >= float(pi_th.get("tokenYuan", 1000.0)):
        tips.append(f"关注 Token 消耗主力：{top_tok[0]['displayName']}（{top_tok[0]['tokensHuman']} / ¥{top_tok[0]['tokenYuan']:,.0f}），可结合内网推理缓存降低外网开销。")
    if not tips:
        tips.append("本月全集群算力、存储与 Token 整体运行健康。")
    return tips[:3]


def _format_advice_text_lines(tips: List[Any]) -> List[str]:
    out: List[str] = []
    for idx, t in enumerate(tips, 1):
        if isinstance(t, dict):
            title = str(t.get("title") or f"建议 {idx}").strip()
            ev = str(t.get("evidence") or "").strip()
            act = str(t.get("action") or "").strip()
            ben = str(t.get("benefit") or "").strip()
            out.append(f"  {idx}. 【{title}】")
            if ev:
                out.append(f"     - 现象：{ev}")
            if act:
                out.append(f"     - 建议：{act}")
            if ben:
                out.append(f"     - 收益：{ben}")
        else:
            out.append(f"  - {t}")
    return out


def _render_advice_html(advice_lines: List[Any], accent: str, advice_source: str) -> str:
    has_cards = any(isinstance(t, dict) for t in advice_lines)
    if not has_cards:
        adv_li = "".join(f"<li style='margin:5px 0;font-size:13px;color:#243b53;'>{html.escape(str(t))}</li>" for t in advice_lines)
        body_inner = f"<ul style='margin:0;padding-left:18px;'>{adv_li}</ul>"
    else:
        blocks: List[str] = []
        for idx, t in enumerate(advice_lines, 1):
            sep = "border-top:1px solid #d9e9f5;padding-top:10px;margin-top:10px;" if idx > 1 else ""
            if isinstance(t, dict):
                title = html.escape(str(t.get("title") or f"建议 {idx}").strip())
                ev = html.escape(str(t.get("evidence") or "").strip())
                act = html.escape(str(t.get("action") or "").strip())
                ben = html.escape(str(t.get("benefit") or "").strip())
                ev_html = f"<div style='margin:4px 0 0;font-size:12.5px;color:#334e68;line-height:1.55;'><strong style='color:#486581;'>现象：</strong>{ev}</div>" if ev else ""
                act_html = f"<div style='margin:4px 0 0;font-size:12.5px;color:#102a43;line-height:1.55;'><strong style='color:{accent};'>建议：</strong>{act}</div>" if act else ""
                ben_html = f"<div style='margin:4px 0 0;font-size:12.5px;color:#1b5e20;line-height:1.55;'><strong style='color:#2e7d32;'>收益：</strong>{ben}</div>" if ben else ""
                blocks.append(
                    f"<div style='{sep}'>"
                    f"<div style='font-size:13px;font-weight:700;color:#102a43;'>{idx}. {title}</div>"
                    f"{ev_html}{act_html}{ben_html}</div>"
                )
            else:
                blocks.append(f"<div style='{sep}font-size:13px;color:#243b53;line-height:1.55;'>{idx}. {html.escape(str(t))}</div>")
        body_inner = "".join(blocks)
    return (
        f"<div style='margin-top:16px;padding:12px 14px;background:#f0f7fc;border-left:3px solid {accent};border-radius:4px;'>"
        f"<div style='font-size:13px;font-weight:600;color:#102a43;margin-bottom:6px;'>{html.escape(advice_source or '使用与优化建议')}</div>"
        f"{body_inner}</div>"
    )


def _render_monthly_html(
    title: str,
    badge: str,
    greeting: str,
    intro: str,
    kpis: List[Tuple[str, str]],
    table_title: str,
    headers: List[str],
    rows: List[List[str]],
    advice_lines: List[Any],
    advice_source: str,
    accent: str = "#0b69a3",
    header_label: str = "",
    highlights: str = "",
) -> str:
    eff_header_label = header_label or f"{STEWARD_TITLE} · 月度资源与效率账单"
    kpi_cells = "".join(
        f"<td style='padding:10px 12px;background:#f8fafc;border:1px solid #e4e7eb;text-align:center;'>"
        f"<div style='font-size:11px;color:#627d98;'>{html.escape(k)}</div>"
        f"<div style='font-size:15px;font-weight:700;color:#102a43;margin-top:2px;'>{html.escape(v)}</div></td>"
        for k, v in kpis
    )
    tbl_html = ""
    if headers and rows:
        th = "".join(
            f"<th style='padding:7px 8px;background:#f0f4f8;color:#334e68;font-size:12px;text-align:left;border-bottom:1px solid #d9e2ec;white-space:nowrap;'>{html.escape(h)}</th>"
            for h in headers
        )
        trs = []
        for idx, r in enumerate(rows):
            bg = "#ffffff" if idx % 2 == 0 else "#f9fbfd"
            tds = "".join(
                f"<td style='padding:6px 8px;font-size:12px;color:#243b53;border-bottom:1px solid #edf2f7;white-space:nowrap;'>{html.escape(c)}</td>"
                for c in r
            )
            trs.append(f"<tr style='background:{bg};'>{tds}</tr>")
        tbl_html = (
            f"<div style='margin-top:16px;font-size:13px;font-weight:600;color:#102a43;'>{html.escape(table_title)}</div>"
            f"<div style='overflow-x:auto;margin-top:6px;'><table style='width:100%;border-collapse:collapse;border:1px solid #e4e7eb;'><thead><tr>{th}</tr></thead><tbody>{''.join(trs)}</tbody></table></div>"
        )
    adv_html = _render_advice_html(advice_lines, accent, advice_source)
    hl_html = (
        f"<div style='margin:0 0 12px;padding:10px 12px;background:#f4f8fb;border-radius:4px;font-size:13px;color:#243b53;'>"
        f"<strong>本期进展脉络：</strong>{html.escape(highlights).replace(chr(10), '<br>')}</div>"
        if highlights
        else ""
    )
    sub_label = eff_header_label.split("·", 1)[1].strip() if "·" in eff_header_label else eff_header_label
    pill_text = f"{sub_label} · {badge}" if sub_label else badge
    cost_href = html.escape(COST_URL, quote=True)
    portal_href = html.escape(PORTAL_URL, quote=True)
    docs_href = html.escape(DOCS_URL, quote=True)
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<meta name='x-apple-disable-message-reformatting'>"
        "<style>a[x-apple-data-detectors]{color:inherit!important;text-decoration:none!important;}"
        ".hdr-title a{color:#102a43!important;text-decoration:none!important;}</style></head>"
        "<body style='margin:0;padding:20px 14px;background:#f1f5f9;font-family:-apple-system,BlinkMacSystemFont,\"PingFang SC\",\"Microsoft YaHei\",sans-serif;'>"
        f"<div style='max-width:760px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-top:4px solid {accent};border-radius:10px;overflow:hidden;'>"
        "<div style='padding:18px 24px 16px;background:#ffffff;border-bottom:1px solid #edf2f7;'>"
        "<div>"
        f"<span style='font-size:12px;font-weight:600;color:#486581;letter-spacing:.2px;'>{html.escape(STEWARD_TITLE)}</span>"
        f"<span style='display:inline-block;margin-left:8px;padding:2px 9px;font-size:11.5px;font-weight:600;color:#0b5394;background:#e8f4fd;border:1px solid #cfe6fa;border-radius:999px;'>{html.escape(pill_text)}</span>"
        "</div>"
        f"<h1 class='hdr-title' style='margin:10px 0 0;font-size:18px;line-height:1.4;font-weight:700;color:#102a43;'>{html.escape(title)}</h1>"
        "</div>"
        "<div style='padding:20px 24px;line-height:1.6;color:#243b53;'>"
        f"<p style='margin:0 0 8px;font-size:14px;font-weight:600;color:#102a43;'>{html.escape(greeting)}</p>"
        f"<p style='margin:0 0 14px;font-size:13px;color:#486581;'>{html.escape(intro).replace(chr(10), '<br>')}</p>"
        f"{hl_html}"
        f"<table style='width:100%;border-collapse:separate;border-spacing:6px 0;'><tr>{kpi_cells}</tr></table>"
        f"{tbl_html}{adv_html}"
        "</div>"
        "<div style='padding:14px 24px;background:#f8fafc;border-top:1px solid #edf2f7;'>"
        "<p style='margin:0;font-size:12.5px;color:#486581;'>"
        f"<a href='{cost_href}' style='color:#0b69a3;text-decoration:none;font-weight:600;'>成本与 Token 明细</a>"
        " &nbsp;·&nbsp; "
        f"<a href='{portal_href}' style='color:#0b69a3;text-decoration:none;font-weight:600;'>运维看板</a>"
        " &nbsp;·&nbsp; "
        f"<a href='{docs_href}' style='color:#0b69a3;text-decoration:none;font-weight:600;'>使用教程</a>"
        "</p><p style='margin:6px 0 0;font-size:11.5px;color:#7b8794;'>如有疑问或需申请冷归档/打包协助，请直接回复本邮件联系管理员。</p>"
        "</div></div></body></html>"
    )


def generate_monthly_personal_reports(
    snapshot_path: str = COMPUTE_SNAPSHOT_PATH,
    accounts_path: str = DEFAULT_ACCOUNTS_PATH,
    alias_path: str = DEFAULT_ALIAS_PATH,
    window_key: str = "month",
    out_dir: str = DEFAULT_MONTHLY_OUT_DIR,
    now_cst: Optional[dt.datetime] = None,
    llm_env_path: str = DEFAULT_LLM_ENV,
    enable_llm: bool = False,
    rfiles_map: Optional[Dict[str, int]] = None,
    sacct_stats_map: Optional[Dict[str, Dict[str, int]]] = None,
    only_user: str = "",
    cadence: str = "monthly",
    ai_advice_dir: str = DEFAULT_AI_ADVICE_DIR,
) -> Dict[str, Any]:
    """Generate 3-tier weekly/monthly cost/storage/LLM-token reconciliation & usage digests (personal + team lead + PI global)."""
    raw_snap = _load_snapshot_json(snapshot_path)
    if not raw_snap or not isinstance(raw_snap.get("cloudCost"), dict):
        raise RuntimeError(f"Missing valid cloudCost snapshot at {snapshot_path}")

    with open(accounts_path, "r", encoding="utf-8") as af:
        acct_cfg = json.load(af)
    id_cfg: Dict[str, Any] = {}
    if alias_path and os.path.isfile(alias_path):
        with open(alias_path, "r", encoding="utf-8") as al_f:
            id_cfg = json.load(al_f)
    disp_map = dict(id_cfg.get("userDisplayNames") or {})
    ops_excluded = {str(u).strip().lower() for u in (id_cfg.get("opsViewerOnlyUsers") or []) if str(u).strip()}
    teams_cfg = dict(id_cfg.get("teams") or {})

    is_weekly = (cadence == "weekly")
    sacct_days = 7 if is_weekly else 30
    if rfiles_map is None:
        rfiles_map = _fetch_member_rfiles() if enable_llm or out_dir in (DEFAULT_MONTHLY_OUT_DIR, DEFAULT_WEEKLY_OUT_DIR) else {}
    if sacct_stats_map is None:
        sacct_stats_map = _fetch_sacct_30d_stats(sacct_days) if enable_llm or out_dir in (DEFAULT_MONTHLY_OUT_DIR, DEFAULT_WEEKLY_OUT_DIR) else {}
    llm_cfg = _load_llm_cfg(llm_env_path, enabled=enable_llm)

    now_dt = now_cst or dt.datetime.now(dt.timezone(dt.timedelta(hours=8)))
    now_ts = now_dt.timestamp()
    if is_weekly:
        iso_y, iso_w, _ = now_dt.isocalendar()
        period_tag = f"{iso_y}-W{iso_w:02d}"
        rep_word = "周报"
        hdr_label = f"{STEWARD_TITLE} · 每周资源与效率简报"
    else:
        period_tag = now_dt.strftime("%Y-%m")
        rep_word = "月报"
        hdr_label = f"{STEWARD_TITLE} · 月度资源与效率账单"
    month_tag = period_tag
    cc = raw_snap.get("cloudCost") or {}
    sym = str(cc.get("currencySymbol") or "¥")
    win = (cc.get("windows") or {}).get(window_key) or (cc.get("windows") or {}).get("30d") or (cc.get("windows") or {}).get("7d") or {}
    win_label = str(win.get("label") or window_key)
    by_user = win.get("byUser") or {}
    ur_by_uid = {
        str(u.get("userId") or "").strip().lower(): u
        for u in (raw_snap.get("userResources") or [])
        if isinstance(u, dict) and u.get("userId")
    }

    active_accounts: Dict[str, Dict[str, Any]] = {}
    for acc in acct_cfg.get("accounts") or []:
        if (acc.get("state") or "active").strip().lower() != "active":
            continue
        uid = str(acc.get("username") or "").strip().lower()
        email = str(acc.get("email") or "").strip()
        role_val = str(acc.get("role") or "").strip().lower()
        if not uid or not email or uid in ops_excluded or role_val in EXCLUDED_ROLES:
            continue
        active_accounts[uid] = acc

    # 全员排名（仅计入在册活跃科研账号，排除运维只读号与系统服务账号）
    filtered_by_user = {k.lower(): v for k, v in by_user.items() if k.lower() in active_accounts}
    ranked = sorted(
        filtered_by_user.items(),
        key=lambda kv: (float(kv[1].get("totalYuan") or 0.0), float(kv[1].get("storageMonthlyYuan") or 0.0)),
        reverse=True,
    )
    rank_map = {uid: (idx + 1) for idx, (uid, _) in enumerate(ranked)}
    total_ranked = max(1, len(ranked))

    # 窗口存储积分天数（优先取账本实际覆盖天数，兜底 effectiveDays / 周期长度）
    win_stor_days = float(win.get("storageTrackedDays") or 0.0) + float(win.get("storageEstimatedDays") or 0.0)
    if win_stor_days < 0.25:
        win_stor_days = float(win.get("effectiveDays") or (7.0 if is_weekly else 30.0))
    win_stor_days = max(0.25, win_stor_days)

    # 汇总每个科研成员的结构化事实
    records: Dict[str, Dict[str, Any]] = {}
    for uid, acc in active_accounts.items():
        b = filtered_by_user.get(uid) or {}
        ur = ur_by_uid.get(uid) or {}
        tot_y = float(b.get("totalYuan") or 0.0)
        cpu_y = float(b.get("cpuYuan") or 0.0)
        gpu_y = float(b.get("gpuYuan") or 0.0)
        stor_y = float(b.get("storageYuan") or 0.0)
        tok_y = float(b.get("tokenYuan") or 0.0)
        tok_usd = float(b.get("tokenUsd") or 0.0)
        tok_reqs = int(b.get("tokenRequests") or 0)
        tok_total = float(b.get("tokenTotalTokens") or 0.0)
        stor_mo_y = float(b.get("storageMonthlyYuan") or 0.0)
        stor_gib = float(ur.get("storageUsedGib") or 0.0)
        stor_tib_days = float(b.get("storageTibDays") or 0.0)
        stor_avg_gib = round((stor_tib_days * 1024.0) / win_stor_days, 2) if stor_tib_days > 0.0 else 0.0
        waste_y = float(b.get("idleGpuWasteYuan") or 0.0)
        waste_h = float(b.get("idleGpuHours") or 0.0)
        gpu_h = float(b.get("gpuHoursTotal") or 0.0)
        cpu_h = float(b.get("cpuCoreHours") or 0.0)
        jobs_cnt = int(b.get("jobsCount") or 0)
        st_stat = sacct_stats_map.get(uid) or {}
        s_tot = int(st_stat.get("total") or jobs_cnt)
        s_ok = int(st_stat.get("completed") or 0)
        s_oom = int(st_stat.get("oom") or 0)
        s_fail = int(st_stat.get("failed") or 0)
        s_canc = int(st_stat.get("cancelled") or 0)
        s_decided = s_ok + s_fail
        ok_pct = round((s_ok / s_decided) * 100.0, 1) if (st_stat and s_decided > 0) else None
        rf_cnt = int(rfiles_map.get(uid) or 0)
        sq = ur.get("storageQuota") if isinstance(ur.get("storageQuota"), dict) else None
        q_pct = float(sq.get("usedPct") or 0.0) if (sq and float(sq.get("quotaGib") or 0.0) > 0.0) else 0.0
        dname = str(ur.get("displayName") or disp_map.get(uid) or uid)
        if tot_y < 0.01 and stor_mo_y < 0.01 and stor_gib < 0.1 and jobs_cnt == 0 and tok_reqs == 0:
            continue
        records[uid] = {
            "username": uid,
            "displayName": dname,
            "email": str(acc.get("email") or "").strip(),
            "tier": str(acc.get("tier") or ur.get("tier") or ""),
            "tierZh": _tier_label_zh(str(acc.get("tier") or ur.get("tier") or "")),
            "rank": rank_map.get(uid),
            "totalYuan": round(tot_y, 2),
            "gpuYuan": round(gpu_y, 2),
            "cpuYuan": round(cpu_y, 2),
            "storageYuan": round(stor_y, 2),
            "tokenYuan": round(tok_y, 2),
            "tokenUsd": round(tok_usd, 2),
            "tokenRequests": tok_reqs,
            "tokenTotalTokens": int(tok_total),
            "tokensHuman": _fmt_tokens_human(tok_total),
            "storageMonthlyYuan": round(stor_mo_y, 2),
            "storageGib": round(stor_gib, 2),
            "storageAvgGib": stor_avg_gib,
            "quotaLabel": str(sq.get("label") or sq.get("pool") or "dfs") if sq else "",
            "quotaUsedGib": float(sq.get("usedGib") or 0.0) if sq else 0.0,
            "quotaGib": float(sq.get("quotaGib") or 0.0) if sq else 0.0,
            "quotaPct": round(q_pct, 1),
            "idleGpuWasteYuan": round(waste_y, 2),
            "idleGpuHours": round(waste_h, 1),
            "gpuHoursTotal": round(gpu_h, 1),
            "cpuCoreHours": round(cpu_h, 1),
            "jobsCount": s_tot,
            "completedJobs": s_ok,
            "cancelledJobs": s_canc,
            "okPct": ok_pct,
            "oomJobs": s_oom,
            "failedJobs": s_fail,
            "rfiles": rf_cnt,
        }

    only_u = (only_user or "").strip().lower()
    llm_used = 0
    precomputed_used = 0
    collected_pi_notes: List[Tuple[str, str]] = []
    items: List[Dict[str, Any]] = []
    personal_items: List[Dict[str, Any]] = []
    team_items: List[Dict[str, Any]] = []
    pi_items: List[Dict[str, Any]] = []

    def _get_advice(
        facts: Dict[str, Any],
        scope: str,
        fallback_fn: Any,
        allow_llm_here: bool,
        advice_key: str,
    ) -> Tuple[List[str], str, str]:
        nonlocal llm_used, precomputed_used
        pre = _load_precomputed_advice(ai_advice_dir, cadence, period_tag, advice_key, now_ts=now_ts)
        if pre:
            precomputed_used += 1
            return pre["advice"], pre["highlights"], pre["pi_note"]
        if allow_llm_here and llm_cfg:
            llm_tips = _call_internal_llm_advice(facts, scope, llm_cfg)
            if llm_tips:
                llm_used += 1
                return llm_tips, "", ""
        return fallback_fn(facts), "", ""

    # 提前扫描全员预生成 pi_note（按周期总成本降序，避免字母序靠后的高消耗成员被截断）
    for _uid in sorted(records.keys(), key=lambda u: (-records[u]["totalYuan"], u)):
        _pre_p = _load_precomputed_advice(ai_advice_dir, cadence, period_tag, _uid, now_ts=now_ts)
        if _pre_p and _pre_p["pi_note"]:
            collected_pi_notes.append((f"{records[_uid]['displayName']} ({_uid})", _pre_p["pi_note"]))

    # 1) 个人对账单（不含团队汇总）
    for uid in sorted(records.keys()):
        rec = records[uid]
        allow_llm_p = (not only_u) or (only_u == uid)
        if only_u and only_u != uid:
            continue
        tips, highlights_txt, _ = _get_advice(rec, "personal", _build_rule_advice_personal, allow_llm_p, uid)
        rank_str = f"第 {rec['rank']} / {total_ranked} 名" if rec["rank"] else "活跃区间外"
        if rec["okPct"] is not None:
            if rec["cancelledJobs"] > 0:
                ok_detail = f"完成 {rec['completedJobs']} / 异常 {rec['failedJobs']} / OOM {rec['oomJobs']} / 取消 {rec['cancelledJobs']}，非取消成功率 {rec['okPct']:.1f}%"
            else:
                ok_detail = f"成功率 {rec['okPct']:.1f}%，异常 {rec['failedJobs']} / OOM {rec['oomJobs']}"
        elif rec["cancelledJobs"] > 0:
            ok_detail = f"取消 {rec['cancelledJobs']}"
        else:
            ok_detail = ""
        ok_str = f"（{ok_detail}）" if ok_detail else ""
        cpu_job_note = f"作业 {rec['jobsCount']} 笔；{ok_detail}" if ok_detail else f"作业 {rec['jobsCount']} 笔"
        show_stor_avg = bool(
            rec["storageAvgGib"] > 0.0
            and (
                rec["storageYuan"] > rec["storageMonthlyYuan"] + 0.01
                or abs(rec["storageAvgGib"] - rec["storageGib"]) >= max(20.0, rec["storageGib"] * 0.5)
            )
        )
        stor_avg_part = f"，周期均占 {_fmt_gib_human(rec['storageAvgGib'])}" if show_stor_avg else ""
        stor_usage_cell = (
            f"当前 {_fmt_gib_human(rec['storageGib'])}（周期均占 {_fmt_gib_human(rec['storageAvgGib'])}）"
            if show_stor_avg
            else f"当前 {_fmt_gib_human(rec['storageGib'])}"
        )
        stor_cost_cell = f"{sym}{rec['storageYuan']:,.2f}（周期积分；按当前占盘月折算 {sym}{rec['storageMonthlyYuan']:,.2f}/月）"
        rf_str = f"{rec['rfiles']:,} 个" if rec["rfiles"] > 0 else "未采集/0"
        subject = f"[{BRAND_SHORT} {rep_word}] {month_tag} 个人算力、存储与 Token 对账单 — {rec['displayName']} ({uid})"
        text_lines = [
            f"{rec['displayName']}（{uid} · {rec['tierZh']}），你好：",
            "",
        ]
        if highlights_txt:
            text_lines.extend([f"本期进展脉络：{highlights_txt}", ""])
        text_lines.extend([
            f"以下是你在{REPORT_ORG_PHRASE}集群 {month_tag}（统计周期：{win_label}）的资源与大模型 Token 使用小结：",
            f"- 全员排名：{rank_str}",
            f"- 等效总成本：{sym}{rec['totalYuan']:,.2f}（加速卡 {sym}{rec['gpuYuan']:,.2f} · CPU {sym}{rec['cpuYuan']:,.2f} · 存储 {sym}{rec['storageYuan']:,.2f} · 大模型 Token {sym}{rec['tokenYuan']:,.2f}）",
            f"- 大模型 Token：{rec['tokensHuman']} tokens / {rec['tokenRequests']:,} 次调用（约 ${rec['tokenUsd']:,.2f} / {sym}{rec['tokenYuan']:,.2f}）",
            f"- 算力与作业：Slurm {rec['jobsCount']} 笔{ok_str}，加速卡 {rec['gpuHoursTotal']:.1f} 卡时，CPU {rec['cpuCoreHours']:.1f} 核时",
            f"- 存储与小文件：当前占盘 {_fmt_gib_human(rec['storageGib'])}{stor_avg_part}（本期积分 {sym}{rec['storageYuan']:,.2f}；按当前占盘月折算约 {sym}{rec['storageMonthlyYuan']:,.2f}/月），散碎小文件 {rf_str}",
        ])
        if rec["quotaGib"] > 0:
            text_lines.append(f"- 共享池配额：{rec['quotaLabel']} 已用 {_fmt_gib_human(rec['quotaUsedGib'])} / {_fmt_gib_human(rec['quotaGib'])} ({rec['quotaPct']:.1f}%)")
        if rec["idleGpuWasteYuan"] >= float(_RULE_THRESH.get("weeklySummaryIdleWasteMinYuan", 20.0)):
            text_lines.append(f"- 低算力占显存：{rec['idleGpuHours']:.1f} 卡时（等效 {sym}{rec['idleGpuWasteYuan']:,.2f}）")
        text_lines.extend(["", "使用与优化建议：", *_format_advice_text_lines(tips), "", f"成本明细：{COST_URL}"])
        html_doc = _render_monthly_html(
            title=f"{month_tag} 个人资源与 Token 对账单 — {rec['displayName']} ({uid})",
            badge=f"个人{rep_word}",
            greeting=f"{rec['displayName']}（账号：{uid} · {rec['tierZh']}），你好：",
            intro=f"统计周期：{win_label}（等效公有云口径，全员排名：{rank_str}）。四项费用：加速卡 + CPU + 存储 + 大模型 Token。",
            kpis=[
                ("等效总成本", f"{sym}{rec['totalYuan']:,.2f}"),
                ("加速卡 / CPU", f"{rec['gpuHoursTotal']:.1f}卡时 / {rec['cpuCoreHours']:.0f}核时"),
                ("大模型 Token", f"{rec['tokensHuman']} ({sym}{rec['tokenYuan']:,.0f})"),
                ("占盘 / 小文件", f"{_fmt_gib_human(rec['storageGib'])} / {rf_str}"),
            ],
            table_title="分项明细",
            headers=["维度", "用量", "等效成本/备注"],
            rows=[
                ["加速卡 GPU", f"{rec['gpuHoursTotal']:.1f} 卡时", f"{sym}{rec['gpuYuan']:,.2f}（低算力浪费 {sym}{rec['idleGpuWasteYuan']:,.2f}）"],
                ["通用 CPU", f"{rec['cpuCoreHours']:.1f} 核时", f"{sym}{rec['cpuYuan']:,.2f}（{cpu_job_note}）"],
                ["存储占盘（共享+本地）", stor_usage_cell, stor_cost_cell],
                ["大模型 Token", f"{rec['tokensHuman']} / {rec['tokenRequests']:,} 次", f"{sym}{rec['tokenYuan']:,.2f}（约 ${rec['tokenUsd']:,.2f}）"],
            ],
            advice_lines=tips,
            advice_source="使用与优化建议",
            accent="#0b69a3",
            header_label=hdr_label,
            highlights=highlights_txt,
        )
        it = {
            "kind": "personal",
            "username": uid,
            "displayName": rec["displayName"],
            "email": rec["email"],
            "cc": [],
            "subject": subject,
            "body": "\n".join(text_lines),
            "bodyHtml": html_doc,
            "totalYuan": rec["totalYuan"],
            "tokenYuan": rec["tokenYuan"],
        }
        personal_items.append(it)
        items.append(it)

    # 2) 团队负责人汇总账单 + 3) PI 全局总账单
    assigned_members: set[str] = set()
    team_rollups: List[Dict[str, Any]] = []
    pi_team_key = ""
    for tk, tv in teams_cfg.items():
        if isinstance(tv, dict) and tv.get("isPiGlobal"):
            pi_team_key = tk
            continue
        if not isinstance(tv, dict):
            continue
        lead = str(tv.get("lead") or "").strip().lower()
        t_members = [str(m).strip().lower() for m in (tv.get("members") or []) if str(m).strip().lower() not in ops_excluded]
        assigned_members.update(t_members)
        if lead:
            assigned_members.add(lead)
        lead_acc = active_accounts.get(lead)
        m_recs = [records[m] for m in t_members if m in records]
        t_sum = {
            "teamKey": tk,
            "teamName": str(tv.get("name") or tk),
            "memberCount": len(t_members),
            "totalYuan": round(sum(x["totalYuan"] for x in m_recs), 2),
            "gpuYuan": round(sum(x["gpuYuan"] for x in m_recs), 2),
            "cpuYuan": round(sum(x["cpuYuan"] for x in m_recs), 2),
            "storageYuan": round(sum(x["storageYuan"] for x in m_recs), 2),
            "tokenYuan": round(sum(x["tokenYuan"] for x in m_recs), 2),
            "tokenTotalTokens": sum(x["tokenTotalTokens"] for x in m_recs),
            "tokenRequests": sum(x["tokenRequests"] for x in m_recs),
            "gpuHoursTotal": round(sum(x["gpuHoursTotal"] for x in m_recs), 1),
            "cpuCoreHours": round(sum(x["cpuCoreHours"] for x in m_recs), 1),
            "storageGib": round(sum(x["storageGib"] for x in m_recs), 2),
            "idleGpuWasteYuan": round(sum(x["idleGpuWasteYuan"] for x in m_recs), 2),
            "members": sorted(m_recs, key=lambda x: x["totalYuan"], reverse=True),
        }
        team_rollups.append(t_sum)
        if not m_recs:
            continue
        if not lead_acc:
            continue
        if only_u and only_u != lead:
            continue
        lead_name = disp_map.get(lead) or lead
        tips, team_hl, _ = _get_advice(t_sum, "team", _build_rule_advice_team, (not only_u) or (only_u == lead), f"team-{tk}")
        t_rows = [
            [
                f"{m['displayName']} ({m['username']})",
                f"{m['jobsCount']}" + (f" ({m['okPct']:.0f}%)" if m["okPct"] is not None else ""),
                f"{m['gpuHoursTotal']:.1f}",
                f"{m['cpuCoreHours']:.1f}",
                f"{m['tokensHuman']} / {m['tokenRequests']:,}",
                f"{_fmt_gib_human(m['storageGib'])}" + (f" ({m['rfiles']//10000}万)" if m["rfiles"] >= 10000 else ""),
                f"{sym}{m['idleGpuWasteYuan']:,.0f}",
                f"{sym}{m['totalYuan']:,.2f}",
            ]
            for m in t_sum["members"]
        ]
        subject = f"[{BRAND_SHORT} {rep_word}] {month_tag} 团队算力、存储与 Token 汇总（{t_sum['teamName']} · {len(m_recs)} 活跃）"
        text_lines = [
            f"{lead_name}老师（账号：{lead}），你好：",
            "",
        ]
        if team_hl:
            text_lines.extend([f"本期团队脉络：{team_hl}", ""])
        text_lines.extend([
            f"以下是 {t_sum['teamName']} {month_tag}（周期：{win_label}）全组成员资源与大模型 Token 汇总：",
            f"- 团队总成本：{sym}{t_sum['totalYuan']:,.2f}（GPU {sym}{t_sum['gpuYuan']:,.2f} · CPU {sym}{t_sum['cpuYuan']:,.2f} · 存储 {sym}{t_sum['storageYuan']:,.2f} · Token {sym}{t_sum['tokenYuan']:,.2f}）",
            f"- 算力/Token：GPU {t_sum['gpuHoursTotal']:.1f} 卡时 · CPU {t_sum['cpuCoreHours']:.1f} 核时 · Token {_fmt_tokens_human(t_sum['tokenTotalTokens'])}（{t_sum['tokenRequests']:,} 次）",
            f"- 存储与空占：总占盘 {_fmt_gib_human(t_sum['storageGib'])} · 低算力占显存浪费 {sym}{t_sum['idleGpuWasteYuan']:,.2f}",
            "",
            "成员明细：",
            *[f"  - {r[0]} | 作业 {r[1]} | GPU {r[2]}h | CPU {r[3]}h | Token {r[4]} | 占盘 {r[5]} | 浪费 {r[6]} | 总计 {r[7]}" for r in t_rows],
            "",
            "使用与优化建议：",
            *_format_advice_text_lines(tips),
        ])
        html_doc = _render_monthly_html(
            title=f"{month_tag} 团队资源汇总 — {t_sum['teamName']}",
            badge=f"团队负责人{rep_word}",
            greeting=f"{lead_name}老师（账号：{lead}），你好：",
            intro=f"以下汇总贵团队全部成员在 {win_label} 内的算力、存储与大模型 Token 消耗情况：",
            kpis=[
                ("团队总成本", f"{sym}{t_sum['totalYuan']:,.2f}"),
                ("GPU / CPU", f"{t_sum['gpuHoursTotal']:.1f}h / {t_sum['cpuCoreHours']:.0f}h"),
                ("大模型 Token", f"{_fmt_tokens_human(t_sum['tokenTotalTokens'])} ({sym}{t_sum['tokenYuan']:,.0f})"),
                ("占盘 / 低算力浪费", f"{_fmt_gib_human(t_sum['storageGib'])} / {sym}{t_sum['idleGpuWasteYuan']:,.0f}"),
            ],
            table_title="团队成员明细（按等效总成本降序）",
            headers=["成员", "作业(成功率)", "GPU卡时", "CPU核时", "Token/次", "占盘(小文件)", "空占浪费", "等效总计"],
            rows=t_rows,
            advice_lines=tips,
            advice_source="使用与优化建议",
            accent="#1e4e8c",
            header_label=hdr_label,
            highlights=team_hl,
        )
        it = {
            "kind": "team",
            "teamKey": tk,
            "username": lead,
            "displayName": f"{lead_name}（{t_sum['teamName']}）",
            "email": str(lead_acc.get("email") or "").strip(),
            "cc": [],
            "subject": subject,
            "body": "\n".join(text_lines),
            "bodyHtml": html_doc,
            "totalYuan": t_sum["totalYuan"],
            "tokenYuan": t_sum["tokenYuan"],
        }
        team_items.append(it)
        items.append(it)

    # 3) PI 全局总账单（含本组全员 + 各合作团队 + 独立合作者聚合 + TOP 榜单）
    if pi_team_key and isinstance(teams_cfg.get(pi_team_key), dict):
        pi_cfg = teams_cfg[pi_team_key]
        pi_lead = str(pi_cfg.get("lead") or DEFAULT_PI_LEAD).strip().lower()
        pi_acc = active_accounts.get(pi_lead)
        pi_cc_addrs = [
            str(active_accounts[c]["email"]).strip()
            for c in [str(x).strip().lower() for x in (pi_cfg.get("cc") or [])]
            if c in active_accounts and c != pi_lead
        ]
        pi_internal_members = [str(m).strip().lower() for m in (pi_cfg.get("members") or []) if str(m).strip().lower() not in ops_excluded]
        assigned_members.update(pi_internal_members)
        if pi_lead:
            assigned_members.add(pi_lead)
        indep_recs = [r for u, r in records.items() if u not in assigned_members]
        internal_recs = [records[u] for u in ([pi_lead] + pi_internal_members) if u and u in records]
        all_recs = list(records.values())
        if pi_acc and all_recs and ((not only_u) or only_u == pi_lead):
            group_summaries = [
                (PI_INTERNAL_GROUP_LABEL, internal_recs, True),
                *[(t["teamName"], t["members"], True) for t in team_rollups],
                ("独立外部合作者", indep_recs, False),
            ]
            g_rows = []
            for gname, gmem, always_show in group_summaries:
                if not gmem and not always_show:
                    continue
                g_rows.append([
                    gname,
                    f"{len(gmem)} 人",
                    f"{sum(x['gpuHoursTotal'] for x in gmem):.1f}",
                    f"{sum(x['cpuCoreHours'] for x in gmem):.0f}",
                    f"{_fmt_tokens_human(sum(x['tokenTotalTokens'] for x in gmem))} / {sym}{sum(x['tokenYuan'] for x in gmem):,.0f}",
                    _fmt_gib_human(sum(x["storageGib"] for x in gmem)),
                    f"{sym}{sum(x['idleGpuWasteYuan'] for x in gmem):,.0f}",
                    f"{sym}{sum(x['totalYuan'] for x in gmem):,.2f}",
                ])
            pi_facts = {
                "month": month_tag,
                "activeUsers": len(all_recs),
                "totalYuan": round(sum(x["totalYuan"] for x in all_recs), 2),
                "tokenYuan": round(sum(x["tokenYuan"] for x in all_recs), 2),
                "tokenTotalTokens": sum(x["tokenTotalTokens"] for x in all_recs),
                "idleGpuWasteYuan": round(sum(x["idleGpuWasteYuan"] for x in all_recs), 2),
                "groups": [
                    {"name": g[0], "members": len(g[1]), "totalYuan": round(sum(x["totalYuan"] for x in g[1]), 2), "tokenYuan": round(sum(x["tokenYuan"] for x in g[1]), 2)}
                    for g in group_summaries if g[1]
                ],
                "topIdle": [
                    {"displayName": x["displayName"], "username": x["username"], "idleGpuWasteYuan": x["idleGpuWasteYuan"]}
                    for x in sorted(all_recs, key=lambda r: r["idleGpuWasteYuan"], reverse=True)[:3] if x["idleGpuWasteYuan"] > 0
                ],
                "topToken": [
                    {"displayName": x["displayName"], "username": x["username"], "tokensHuman": x["tokensHuman"], "tokenYuan": x["tokenYuan"]}
                    for x in sorted(all_recs, key=lambda r: r["tokenYuan"], reverse=True)[:3] if x["tokenYuan"] > 0
                ],
                "topRfiles": [
                    {"displayName": x["displayName"], "username": x["username"], "rfiles": x["rfiles"]}
                    for x in sorted(all_recs, key=lambda r: r["rfiles"], reverse=True)[:3] if x["rfiles"] > 0
                ],
            }
            tips, pi_hl, _ = _get_advice(pi_facts, "pi", _build_rule_advice_pi, True, "pi-summary")
            pi_name = disp_map.get(pi_lead) or pi_lead
            subject = f"[{BRAND_SHORT} PI总账] {month_tag} 全集群与各团队算力/存储/Token {rep_word}汇总（{len(all_recs)} 活跃）"
            text_lines = [
                f"{pi_name}老师（PI），你好：",
                "",
            ]
            if pi_hl:
                text_lines.extend([f"本期总览：{pi_hl}", ""])
            text_lines.extend([
                f"以下是 {month_tag}（周期：{win_label}）全集群活跃科研账号与团队汇总：",
                f"- 全集群总成本：{sym}{pi_facts['totalYuan']:,.2f}｜Token：{_fmt_tokens_human(pi_facts['tokenTotalTokens'])}（{sym}{pi_facts['tokenYuan']:,.2f}）｜低算力浪费：{sym}{pi_facts['idleGpuWasteYuan']:,.2f}",
                "",
                "按团队聚合：",
                *[f"  - {r[0]} ({r[1]}) | GPU {r[2]}h | CPU {r[3]}h | Token {r[4]} | 占盘 {r[5]} | 空占 {r[6]} | 总计 {r[7]}" for r in g_rows],
                "",
            ])
            if collected_pi_notes:
                text_lines.append("成员关键观察：")
                for nm_lbl, note_txt in collected_pi_notes[:20]:
                    text_lines.append(f"  - {nm_lbl}：{note_txt}")
                text_lines.append("")
            text_lines.extend([
                "治理与优化建议：",
                *_format_advice_text_lines(tips),
            ])
            html_notes = ""
            if collected_pi_notes:
                li_n = "".join(
                    f"<li style='margin:4px 0;font-size:12px;color:#243b53;'><strong>{html.escape(nm_lbl)}：</strong>{html.escape(note_txt)}</li>"
                    for nm_lbl, note_txt in collected_pi_notes[:20]
                )
                html_notes = (
                    "<div style='margin-top:14px;padding:10px 14px;background:#fffaf0;border-left:3px solid #c05621;border-radius:4px;'>"
                    "<div style='font-size:13px;font-weight:600;color:#7b341e;margin-bottom:4px;'>成员关键观察</div>"
                    f"<ul style='margin:0;padding-left:18px;'>{li_n}</ul></div>"
                )
            html_doc = _render_monthly_html(
                title=f"{month_tag} 全集群与各团队{rep_word}总账单",
                badge=f"PI 全局{rep_word}",
                greeting=f"{pi_name}老师，你好：",
                intro=f"统计周期：{win_label}，共覆盖 {len(all_recs)} 位本期有活跃用量或占盘的科研成员。",
                kpis=[
                    ("全集群总成本", f"{sym}{pi_facts['totalYuan']:,.2f}"),
                    ("大模型 Token", f"{_fmt_tokens_human(pi_facts['tokenTotalTokens'])} ({sym}{pi_facts['tokenYuan']:,.0f})"),
                    ("总占盘", _fmt_gib_human(sum(x["storageGib"] for x in all_recs))),
                    ("低算力浪费", f"{sym}{pi_facts['idleGpuWasteYuan']:,.0f}"),
                ],
                table_title="按团队与独立合作者汇总",
                headers=["团队/分组", "活跃数", "GPU卡时", "CPU核时", "Token/成本", "占盘", "空占浪费", "等效总计"],
                rows=g_rows,
                advice_lines=tips,
                advice_source="治理与优化建议",
                accent="#7b341e",
                header_label=hdr_label,
                highlights=pi_hl,
            )
            if html_notes:
                html_doc = html_doc.replace("</div></div></body></html>", html_notes + "</div></div></body></html>", 1)
            it = {
                "kind": "pi",
                "username": pi_lead,
                "displayName": f"{pi_name} (PI 全局汇总)",
                "email": str(pi_acc.get("email") or "").strip(),
                "cc": pi_cc_addrs,
                "subject": subject,
                "body": "\n".join(text_lines),
                "bodyHtml": html_doc,
                "totalYuan": pi_facts["totalYuan"],
                "tokenYuan": pi_facts["tokenYuan"],
            }
            pi_items.append(it)
            items.append(it)

    written_dir = ""
    if out_dir:
        try:
            target_dir = Path(out_dir) / month_tag
            (target_dir / "personal").mkdir(parents=True, exist_ok=True)
            (target_dir / "team").mkdir(parents=True, exist_ok=True)
            for it in personal_items:
                _atomic_write_text(target_dir / "personal" / f"{it['username']}.md", f"# {it['subject']}\n\n{it['body']}\n")
            for it in team_items:
                _atomic_write_text(target_dir / "team" / f"{it.get('teamKey') or it['username']}.md", f"# {it['subject']}\n\n{it['body']}\n")
            for it in pi_items:
                _atomic_write_text(target_dir / "pi-summary.md", f"# {it['subject']}\n\n{it['body']}\n")
            atomic_write_json(
                target_dir / "summary.json",
                {
                    "month": month_tag,
                    "window": window_key,
                    "personalCount": len(personal_items),
                    "teamCount": len(team_items),
                    "piCount": len(pi_items),
                    "precomputedUsedCount": precomputed_used,
                    "llmUsedCount": llm_used,
                    "excludedOpsVendor": sorted(ops_excluded),
                },
            )
            written_dir = str(target_dir)
        except OSError as exc:
            sys.stderr.write(f"[monthly-personal] WARN: unable to write drafts to {out_dir}: {exc}\n")

    return {
        "month": month_tag,
        "period": period_tag,
        "cadence": cadence,
        "window": window_key,
        "writtenDir": written_dir,
        "items": items,
        "personalCount": len(personal_items),
        "teamCount": len(team_items),
        "piCount": len(pi_items),
        "precomputedUsedCount": precomputed_used,
        "llmUsedCount": llm_used,
    }


def _parse_env_file(path: str) -> Dict[str, str]:
    env_map: Dict[str, str] = {}
    with open(path, "r", encoding="utf-8") as fh:
        for ln in fh:
            s = ln.strip()
            if not s or s.startswith("#") or "=" not in s:
                continue
            k, v = s.split("=", 1)
            env_map[k.strip()] = v.strip().strip('"').strip("'")
    return env_map


def _send_via_alert_bridge(items: List[Dict[str, Any]], notify_url: str, include_cc: bool = True) -> Optional[Tuple[int, int]]:
    """若 alert-bridge 已配置邮件引擎，复用统一 /notify-user 发信，返回 None 表示未配置。"""
    if not notify_url:
        return None
    base = notify_url.rsplit("/", 1)[0]
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"{base}/healthz", timeout=4.0) as resp:
            hz = json.loads(resp.read().decode("utf-8"))
        if not (hz.get("email_providers_configured") or []):
            return None
    except Exception:
        return None
    sent = 0
    failed = 0
    for it in items:
        payload: Dict[str, Any] = {
            "username": it.get("username", ""),
            "to_email": it.get("email", ""),
            "subject": it.get("subject", ""),
            "body_text": it.get("body", ""),
            "severity": "info",
            "bypass_cooldown": True,
        }
        if it.get("bodyHtml"):
            payload["body_html"] = it["bodyHtml"]
        cc_list = it.get("cc") or []
        if include_cc and cc_list:
            payload["cc"] = ",".join(cc_list)
        req = urllib.request.Request(
            notify_url,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json; charset=utf-8"},
            method="POST",
        )
        try:
            with opener.open(req, timeout=15.0) as resp:
                if 200 <= resp.status < 300:
                    resp_obj = json.loads(resp.read().decode("utf-8"))
                    print(f"  [sent] kind={it.get('kind','personal')} to={it.get('email')} provider={resp_obj.get('provider')} detail={str(resp_obj.get('detail',''))[:100]}")
                    sent += 1
                else:
                    failed += 1
        except Exception as exc:
            failed += 1
            sys.stderr.write(f"[monthly-personal] WARN bridge notify failed for {it.get('username')}: {exc}\n")
    return sent, failed


def send_monthly_personal_emails(
    items: List[Dict[str, Any]],
    smtp_env_path: str,
    notify_url: str = BRIDGE_NOTIFY_USER_URL,
    include_cc: bool = True,
) -> Tuple[int, int]:
    """Fail-open sender for monthly personal reports: prefer unified alert-bridge, fallback to legacy SMTP env."""
    if not smtp_env_path or not os.path.isfile(smtp_env_path):
        bridge_res = _send_via_alert_bridge(items, notify_url, include_cc=include_cc)
        if bridge_res is not None:
            return bridge_res
        print(f"[monthly-personal] INFO: SMTP 凭据文件 {smtp_env_path} 与 alert-bridge 邮件引擎均未配置，仅完成草稿生成，跳过发信。")
        return 0, len(items)
    cfg = _parse_env_file(smtp_env_path)
    host = cfg.get("SMTP_HOST", "")
    from_addr = cfg.get("SMTP_FROM", "")
    if not host or not from_addr:
        bridge_res = _send_via_alert_bridge(items, notify_url, include_cc=include_cc)
        if bridge_res is not None:
            return bridge_res
        print(f"[monthly-personal] INFO: {smtp_env_path} 缺少 SMTP_HOST 或 SMTP_FROM，仅完成草稿生成，跳过发信。")
        return 0, len(items)

    port = int(cfg.get("SMTP_PORT", "465") or "465")
    user = cfg.get("SMTP_USER", "")
    password = cfg.get("SMTP_PASSWORD", "")
    use_ssl = cfg.get("SMTP_SSL", "true").lower() not in ("0", "false", "no")
    sent = 0
    failed = 0
    ctx = ssl.create_default_context()
    try:
        srv: Any = smtplib.SMTP_SSL(host, port, timeout=15, context=ctx) if use_ssl else smtplib.SMTP(host, port, timeout=15)
        with srv:
            if not use_ssl and cfg.get("SMTP_STARTTLS", "true").lower() not in ("0", "false", "no"):
                srv.starttls(context=ctx)
            if user and password:
                srv.login(user, password)
            for it in items:
                msg = EmailMessage()
                msg["Subject"] = it["subject"]
                msg["From"] = from_addr
                msg["To"] = it["email"]
                msg.set_content(it["body"])
                try:
                    srv.send_message(msg)
                    sent += 1
                except Exception as exc:
                    failed += 1
                    sys.stderr.write(f"[monthly-personal] WARN send failed for {it['username']}: {exc}\n")
    except Exception as exc:
        sys.stderr.write(f"[monthly-personal] WARN SMTP connection failed: {exc}\n")
        return sent, len(items) - sent
    return sent, failed


def post_digest(url: str, title: str, markdown: str, severity: str = "info", kind: str = "general") -> Tuple[int, str]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    body = json.dumps({"title": title, "markdown": markdown, "severity": severity, "kind": kind}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json; charset=utf-8"}, method="POST")
    try:
        with opener.open(req, timeout=8.0) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")[:200]
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", errors="replace")[:200]
    except Exception as exc:
        return 0, str(exc)[:150]


def self_test() -> int:
    tot, fail, top = parse_sacct_7d("COMPLETED 32 3600 alice\nFAILED 16 1800 bob\nCOMPLETED 16 3600 alice\n")
    assert tot == 3 and fail == 1 and top[0][0] == "alice" and abs(top[0][1] - 48.0) < 0.01
    sample_ldif = "\n".join([
        "dn: uid=admin,cn=users,cn=accounts,dc=opl-cluster,dc=internal",
        "uid: admin",
        "krbLoginFailedCount: 6",
        "",
        "dn: uid=alice,cn=users,cn=accounts,dc=opl-cluster,dc=internal",
        "uid: alice",
        "uidNumber: 2001",
        "nsAccountLock: FALSE",
        "krbLoginFailedCount: 1",
        "krbLastSuccessfulAuth: 20261214010101Z",
        "",
        "dn: uid=bob,cn=users,cn=accounts,dc=opl-cluster,dc=internal",
        "uid: bob",
        "uidNumber: 2002",
        "nsAccountLock: FALSE",
        "krbLoginFailedCount: 0",
        "krbLastSuccessfulAuth: 20260901010101Z",
        "krbPrincipalExpiration: 20261225000000Z",
        "",
        "dn: uid=pubkey_only,cn=users,cn=accounts,dc=opl-cluster,dc=internal",
        "uid: pubkey_only",
        "uidNumber: 2003",
        "nsAccountLock: FALSE",
    ])
    ldif_r2 = "\n".join([
        "dn: uid=alice,cn=users,cn=accounts,dc=opl-cluster,dc=internal",
        "uid: alice",
        "krbLoginFailedCount: 6",
        "",
        "dn: uid=bob,cn=users,cn=accounts,dc=opl-cluster,dc=internal",
        "uid: bob",
        "krbLoginFailedCount: 0",
    ])
    m_users = merge_freeipa_replicas([parse_freeipa_ldif(sample_ldif), parse_freeipa_ldif(ldif_r2)])
    assert "admin" not in m_users and m_users["alice"]["failed_logins"] == 6
    now_ref = dt.datetime(2026, 12, 15, 0, 0, 0, tzinfo=dt.timezone.utc)
    h_summary = evaluate_account_health(m_users, {"alice"}, now_utc=now_ref)
    assert h_summary["active_count"] == 3 and h_summary["disabled_count"] == 0
    assert h_summary["locked_risk"] == [("alice", 6)]
    assert h_summary["expiring_soon"] == [("bob", "2026-12-25", 10)]
    assert h_summary["dormant_60d"] == [("bob", "2026-09-01")]  # pubkey_only (None) must NOT trigger dormant!

    md = build_weekly_markdown(
        "2026-12-14 09:00 CST", 28, 28,
        [("cpu-compute-01", 1.2)], [("gpu-ws-01", 96.8, 94.1)],
        [("pool2p", "84%")], [("TestAlert", "node1", "warning")], (tot, fail, top),
        ipa_health=h_summary,
    )
    assert "gpu-ws-01" in md and "96.8%" in md and "alice" in md
    assert "6. FreeIPA 账号健康与休眠巡检" in md and "`alice` (6次)" in md and "`bob` (2026-12-25" in md
    md_weighted = build_weekly_markdown(
        "2026-12-28 09:00 CST", 31, 31,
        [("cpu-node-01", 50.0), ("cpu-bigmem-01", 20.0)],
        [("gpu-ws-01", 77.5, 80.0)],
        [("pool2p", "84%")], [], (tot, fail, top),
        cpu_cores_by_node={"cpu-node-01": 96, "cpu-bigmem-01": 256},
    )
    assert "352 核" in md_weighted and "28.2%" in md_weighted and "std 50.0% / epyc 20.0%" in md_weighted
    md_empty_cpu = build_weekly_markdown(
        "2026-12-28 09:00 CST", 31, 31,
        [], [("gpu-ws-01", 77.5, 80.0)],
        [("pool2p", "84%")], [], (tot, fail, top),
    )
    assert "数据暂缺" in md_empty_cpu and "最高 -" not in md_empty_cpu and "`0.0%`" not in md_empty_cpu

    assert load_weekly_cloud_cost("/tmp/definitely_missing_opl-cluster_snapshot.json") is None
    import tempfile
    with tempfile.NamedTemporaryFile("w", suffix=".json", encoding="utf-8", delete=False) as tf:
        json.dump({
            "userResources": [
                {
                    "userId": "bob",
                    "displayName": "Bob Sample",
                    "tier": "collab_trusted",
                    "storageUsedGib": 1200.0,
                    "storageQuota": {"pool": "pool2p", "label": "pool2p", "usedGib": 1200.0, "quotaGib": 2000.0, "usedPct": 60.0},
                },
                {
                    "userId": "alice",
                    "displayName": "Alice Example",
                    "tier": "internal",
                    "storageUsedGib": 500.0,
                },
                {
                    "userId": "carol",
                    "displayName": "Carol Demo",
                    "tier": "collab_ext",
                    "storageUsedGib": 800.0,
                },
            ],
            "cloudCost": {
                "currencySymbol": "¥",
                "publicPools": {"totalMonthlyYuan": 12000.0},
                "windows": {
                    "7d": {
                        "summary": {
                            "personalTotalYuan": 1800.0,
                            "cpuYuan": 200.0,
                            "gpuYuan": 900.0,
                            "storageYuan": 700.0,
                            "storageMonthlyYuan": 2900.0,
                        },
                        "byUser": {
                            "bob": {
                                "totalYuan": 900.0, "cpuYuan": 100.0, "gpuYuan": 500.0,
                                "storageYuan": 300.0, "storageMonthlyYuan": 1200.0,
                                "idleGpuWasteYuan": 55.0, "idleGpuHours": 2.0,
                                "jobsCount": 10, "gpuHoursTotal": 27.8, "cpuCoreHours": 400.0,
                            },
                            "alice": {
                                "totalYuan": 600.0, "cpuYuan": 100.0, "gpuYuan": 300.0,
                                "storageYuan": 200.0, "storageMonthlyYuan": 900.0,
                                "idleGpuWasteYuan": 0.0, "idleGpuHours": 0.0,
                                "jobsCount": 5, "gpuHoursTotal": 16.7, "cpuCoreHours": 400.0,
                            },
                            "carol": {
                                "totalYuan": 300.0, "cpuYuan": 0.0, "gpuYuan": 100.0,
                                "storageYuan": 200.0, "storageMonthlyYuan": 800.0,
                                "idleGpuWasteYuan": 0.0, "idleGpuHours": 0.0,
                                "jobsCount": 1, "gpuHoursTotal": 5.0, "cpuCoreHours": 0.0,
                            },
                        },
                    }
                },
            },
        }, tf, ensure_ascii=False)
        snap_tmp = tf.name
    try:
        loaded_cost = load_weekly_cloud_cost(snap_tmp)
        assert loaded_cost is not None and len(loaded_cost["top5"]) == 3
        assert abs(loaded_cost["tierBreakdown"]["collab_trusted"]["totalYuan"] - 900.0) < 0.01
        assert abs(loaded_cost["tierBreakdown"]["collab_ext"]["totalYuan"] - 300.0) < 0.01
        md_cost = build_weekly_markdown(
            "2026-12-16 09:00 CST", 6, 6,
            [("cpu-node-01", 1.2)], [("gpu-node-01", 96.8, 94.1)],
            [("pool2p", "84%")], [], (tot, fail, top),
            ipa_health=h_summary, cloud_cost_digest=loaded_cost,
        )
        assert "6. 近 7 天云计算成本 Top 5" in md_cost and "**Bob Sample** (`bob`)" in md_cost
        assert "身份结构占比：" in md_cost and "**Alice Example** (`alice`)" in md_cost
        assert "7. FreeIPA 账号健康与休眠巡检" in md_cost
        with tempfile.TemporaryDirectory(prefix="opl_monthly_test_") as td_m:
            m_res = generate_monthly_personal_reports(
                snapshot_path=snap_tmp,
                accounts_path=DEFAULT_ACCOUNTS_PATH,
                alias_path=DEFAULT_ALIAS_PATH,
                window_key="7d",
                out_dir=td_m,
                now_cst=dt.datetime(2026, 12, 17, 9, 0, tzinfo=dt.timezone(dt.timedelta(hours=8))),
                enable_llm=False,
                rfiles_map={},
                sacct_stats_map={},
            )
            assert m_res["personalCount"] >= 3 and Path(m_res["writtenDir"], "personal", "alice.md").is_file()
            assert m_res["piCount"] >= 1 and Path(m_res["writtenDir"], "pi-summary.md").is_file()
            for item_m in m_res["items"]:
                for forbidden in ("阿里云", "Alibaba", "AutoDL", "腾讯云", "AWS"):
                    assert forbidden not in item_m["body"]
        for forbidden in ("阿里云", "Alibaba", "AutoDL", "腾讯云", "AWS"):
            assert forbidden not in md_cost
    finally:
        try:
            os.unlink(snap_tmp)
        except OSError:
            pass
    assert len(DRIFT_HOSTS) >= 4, f"expected >=4 drift hosts, got {len(DRIFT_HOSTS)}"
    by_alias = {h.alias: h for h in DRIFT_HOSTS}
    assert by_alias["edge-01"].expected_rmem == 16777216 and by_alias["edge-01"].check_edge_catalog_rbac
    assert by_alias["ctrl-01"].expected_rmem == 33554432 and by_alias["ctrl-01"].check_ctrl_ha_sync
    assert by_alias["gpu-node-01"].check_slurm and by_alias["gpu-node-01"].expected_rmem == 33554432
    assert parse_drift_probe_output("gpu-node-01", "RING=ok RING_SVC=ok NET_SYSCTL=ok IRQ=ok SOFT=0 NFSV4_RW=0 RW_NFS=ok NFS_RA=ok PAM=ok NHC=ok IDMAP=localdomain PROLOG=ok STORPOL=ok LOCAL_ACCT=ok TUNNEL=ok CRON_LINGER=ok") == []
    assert parse_drift_probe_output("gpu-node-02", "RING=ens5f1np1=1024/8192 RING_SVC=disabled NET_SYSCTL=bbr/fq/8388608/8388608 IRQ=ok SOFT=0 NFSV4_RW=0 RW_NFS=live_dfs_pool2_nonc8 NFS_RA=/mnt/dfs_pool2:128 PAM=ok NHC=ok IDMAP=localdomain PROLOG=ok STORPOL=ok LOCAL_ACCT=ok TUNNEL=ok CRON_LINGER=ok") == [
        "gpu-node-02: nic_ring_drift(ens5f1np1=1024/8192)",
        "gpu-node-02: nic_ring_service_disabled",
        "gpu-node-02: net_sysctl_drift(bbr/fq/8388608/8388608)",
        "gpu-node-02: rw_nfs_option_drift(live_dfs_pool2_nonc8)",
        "gpu-node-02: nfs_readahead_drift(/mnt/dfs_pool2:128)",
    ]
    assert evaluate_multi_vip_skew({
        "dfs_pool2": ["192.0.2.34"] * 5 + ["192.0.2.35"] * 6,
        "dfs_pool1": ["192.0.2.38"] * 5 + ["192.0.2.39"] * 5,
    }) == []
    skew = evaluate_multi_vip_skew({"dfs_pool2": ["192.0.2.35"] * 12 + ["192.0.2.34"] * 4, "dfs_pool1": []})
    assert len(skew) == 1 and "nfs_vip_skew_dfs_pool2" in skew[0]
    bad = parse_drift_probe_output(
        "gpu-node-01",
        "RING=ok IRQ=ok SOFT=0 PAM=ok NHC=missing IDMAP=cluster.example.test PROLOG=missing TASKPROLOG=unconfigured STORPOL=missing LOCAL_ACCT=alice TUNNEL=alice:ssh-R CRON_LINGER=cron_allow_missing,linger:alice",
    )
    assert bad == [
        "gpu-node-01: slurm_nhc_missing",
        "gpu-node-01: idmapd_domain_drift(cluster.example.test)",
        "gpu-node-01: slurm_mkhomedir_prolog_missing",
        "gpu-node-01: slurm_task_prolog_unconfigured",
        "gpu-node-01: storage_policy_profile_missing",
        "gpu-node-01: unexpected_local_accounts(alice)",
        "gpu-node-01: unauthorized_tunnel(alice:ssh-R)",
        "gpu-node-01: cron_linger_drift(cron_allow_missing,linger:alice)",
    ], f"unexpected drift parse: {bad}"
    assert evaluate_ctrl_head_skew({"ctrl-01": "75bad22", "ctrl-02": "75bad22"}) == []
    assert evaluate_ctrl_head_skew({"ctrl-01": "b4065ee", "ctrl-02": "75bad22"}) == [
        "cluster: ctrl_git_head_skew(ctrl-01=b4065ee,ctrl-02=75bad22)"
    ]
    assert parse_drift_probe_output("edge-01", "RING=ok CATALOG_PERM=750:0:60020 ARCH_IDX=64 EDGE_SSD=ok EDGE_GUARD=ok NFS_WB_HANG=ok") == []
    assert parse_drift_probe_output(
        "edge-01",
        "RING=ok EDGE_SSD=archive_portal_not_on_mnt_ssd,archive_index_not_hardlinked",
    ) == ["edge-01: edge_ssd_offload_drift(archive_portal_not_on_mnt_ssd,archive_index_not_hardlinked)"]
    assert parse_drift_probe_output("edge-01", "RING=ok CATALOG_PERM=755:0:0 ARCH_IDX=0") == [
        "edge-01: catalog_rbac_perm_drift(755:0:0)",
        "edge-01: archive_index_empty(0)",
    ]
    assert parse_drift_probe_output(
        "edge-01",
        "RING=ok EDGE_GUARD=edge_sssd_resilience_missing,sssd_inactive,sssd_nss_unresolvable",
    ) == ["edge-01: edge_login_guard_drift(edge_sssd_resilience_missing,sssd_inactive,sssd_nss_unresolvable)"]
    assert send_monthly_personal_emails([], "", notify_url="") == (0, 0)
    # Regression: TASKPROLOG typo fix (must use taskprolog variable)
    src_text = Path(__file__).read_text(encoding="utf-8")
    assert "TASKPROLOG=${taskprolog}" in src_text and ("$" + "{task_prolog}") not in src_text
    # Regression: 3-tier monthly digest (personal + team lead + PI global), Token inclusion, ops_vendor exclusion & LLM Fail-Open
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        snap_p = tdir / "snap.json"
        acct_p = tdir / "acct.json"
        id_p = tdir / "id.json"
        snap_p.write_text(json.dumps({
            "cloudCost": {
                "currencySymbol": "¥",
                "windows": {
                    "month": {
                        "label": "本月",
                        "byUser": {
                            "opsadmin": {"totalYuan": 1000.0, "gpuYuan": 0.0, "cpuYuan": 200.0, "storageYuan": 100.0, "tokenYuan": 700.0, "tokenUsd": 97.2, "tokenRequests": 1200, "tokenTotalTokens": 50000000, "storageMonthlyYuan": 100.0, "idleGpuWasteYuan": 0.0, "idleGpuHours": 0.0, "gpuHoursTotal": 0.0, "cpuCoreHours": 100.0, "jobsCount": 10},
                            "member10": {"totalYuan": 500.0, "gpuYuan": 100.0, "cpuYuan": 0.0, "storageYuan": 100.0, "tokenYuan": 300.0, "tokenUsd": 41.6, "tokenRequests": 500, "tokenTotalTokens": 12000000, "storageMonthlyYuan": 100.0, "idleGpuWasteYuan": 0.0, "idleGpuHours": 0.0, "gpuHoursTotal": 10.0, "cpuCoreHours": 0.0, "jobsCount": 5},
                            "member02": {"totalYuan": 800.0, "gpuYuan": 400.0, "cpuYuan": 200.0, "storageYuan": 100.0, "tokenYuan": 100.0, "tokenUsd": 13.8, "tokenRequests": 100, "tokenTotalTokens": 2000000, "storageMonthlyYuan": 100.0, "idleGpuWasteYuan": 150.0, "idleGpuHours": 6.0, "gpuHoursTotal": 20.0, "cpuCoreHours": 50.0, "jobsCount": 8},
                            "member17": {"totalYuan": 9999.0, "tokenYuan": 9999.0, "tokenRequests": 99},
                        },
                    }
                },
            },
            "userResources": [
                {"userId": "opsadmin", "displayName": "PI Admin", "storageUsedGib": 100.0},
                {"userId": "member10", "displayName": "研究员-MEMBER10", "storageUsedGib": 200.0},
                {"userId": "member02", "displayName": "研究员-MEMBER02", "storageUsedGib": 300.0},
                {"userId": "member17", "displayName": "研究员-MEMBER17", "storageUsedGib": 50.0},
            ],
        }), encoding="utf-8")
        acct_p.write_text(json.dumps({"accounts": [
            {"username": "opsadmin", "email": "pi@example.org", "tier": "admin", "role": "admin", "state": "active"},
            {"username": "coadminfull", "email": "co@example.org", "tier": "admin", "role": "admin", "state": "active"},
            {"username": "member10", "email": "retired21@example.org", "tier": "collab_trusted", "role": "member", "state": "active"},
            {"username": "member02", "email": "cjy@example.org", "tier": "collab_trusted", "role": "member", "state": "active"},
            {"username": "member17", "email": "msw@example.org", "tier": "collab_ext", "role": "ops_vendor", "state": "active"},
        ]}), encoding="utf-8")
        id_p.write_text(json.dumps({
            "userDisplayNames": {"opsadmin": "PI Admin", "coadminfull": "联合管理员", "member10": "研究员-MEMBER10", "member02": "研究员-MEMBER02", "member17": "研究员-MEMBER17"},
            "opsViewerOnlyUsers": ["member17"],
            "teams": {
                "pi_internal": {"name": "科研计算集群", "lead": "opsadmin", "cc": ["coadminfull"], "isPiGlobal": True, "members": []},
                "member10": {"name": "研究员-MEMBER10合作团队", "lead": "member10", "members": ["member10", "member02"]},
                "member13": {"name": "研究员-MEMBER13合作团队", "lead": "member13", "members": ["member13"]},
            },
        }), encoding="utf-8")
        res3 = generate_monthly_personal_reports(
            snapshot_path=str(snap_p),
            accounts_path=str(acct_p),
            alias_path=str(id_p),
            out_dir=str(tdir / "out"),
            enable_llm=False,
            rfiles_map={"member02": 1200000},
            sacct_stats_map={"member02": {"total": 10, "completed": 6, "failed": 4, "oom": 3}},
        )
        assert res3["personalCount"] == 3 and res3["teamCount"] == 1 and res3["piCount"] == 1
        assert all(it["username"] != "member17" for it in res3["items"])
        cjy_it = next(it for it in res3["items"] if it["kind"] == "personal" and it["username"] == "member02")
        assert "Token" in cjy_it["body"] and "OOM" in cjy_it["body"] and "opl-pack" in cjy_it["body"]
        assert "bodyHtml" in cjy_it and "2.00M" in cjy_it["bodyHtml"]
        team_it = next(it for it in res3["items"] if it["kind"] == "team")
        assert team_it["username"] == "member10" and "研究员-MEMBER02" in team_it["body"] and abs(team_it["totalYuan"] - 1300.0) < 0.01
        pi_it = next(it for it in res3["items"] if it["kind"] == "pi")
        assert pi_it["username"] == "opsadmin" and pi_it["cc"] == ["co@example.org"] and "研究员-MEMBER10合作团队" in pi_it["body"]
        assert "研究员-MEMBER13合作团队" in pi_it["body"]
        for it_chk in res3["items"]:
            for banned in ("已剔除", "已排除", "deepseek", "规则自动分析"):
                assert banned not in it_chk["body"].lower() and banned not in it_chk["bodyHtml"].lower(), (it_chk["kind"], banned)
        only_res = generate_monthly_personal_reports(
            snapshot_path=str(snap_p),
            accounts_path=str(acct_p),
            alias_path=str(id_p),
            out_dir="",
            enable_llm=False,
            only_user="opsadmin",
            rfiles_map={},
            sacct_stats_map={},
        )
        assert {it["kind"] for it in only_res["items"]} == {"personal", "pi"}
    # Regression: deployed REPO_ROOT fallback & non-thinking DeepSeek parameter
    assert '"reasoning_effort": "none"' in src_text and "/srv/opl-cluster/inventory/managed-accounts.json" in src_text
    # Regression: leading digits must NOT be stripped by _clean_llm_tip_line
    assert _clean_llm_tip_line("675 个失败作业，建议排查脚本") == "675 个失败作业，建议排查脚本"
    assert _clean_llm_tip_line("47 万个散碎小文件，建议 opl-pack") == "47 万个散碎小文件，建议 opl-pack"
    assert _clean_llm_tip_line("1. 建议开启前缀缓存") == "建议开启前缀缓存"
    assert _clean_llm_tip_line("- 建议用 opl-dev") == "建议用 opl-dev"
    # Regression: weekly cadence + precomputed ai-advice slot + stale/draft skip + pi_note aggregation
    with tempfile.TemporaryDirectory() as td_w:
        tw = Path(td_w)
        (tw / "snap.json").write_text(json.dumps({
            "cloudCost": {"currencySymbol": "¥", "windows": {"7d": {"label": "近7天", "byUser": {
                "opsadmin": {"totalYuan": 300.0, "tokenYuan": 100.0, "tokenTotalTokens": 1000000, "tokenRequests": 10},
                "alice": {"totalYuan": 500.0, "tokenYuan": 200.0, "tokenTotalTokens": 2000000, "tokenRequests": 20},
                "zara": {"totalYuan": 900.0, "tokenYuan": 300.0, "tokenTotalTokens": 3000000, "tokenRequests": 30},
                "staleu": {"totalYuan": 100.0},
                "clinical_meta": {"totalYuan": 0.03},
            }}}},
            "userResources": [
                {"userId": "opsadmin", "displayName": "PI Admin", "storageUsedGib": 10.0},
                {"userId": "alice", "displayName": "爱丽丝", "storageUsedGib": 20.0},
                {"userId": "zara", "displayName": "扎拉", "storageUsedGib": 30.0},
                {"userId": "staleu", "displayName": "过期", "storageUsedGib": 5.0},
            ],
        }), encoding="utf-8")
        (tw / "acct.json").write_text(json.dumps({"accounts": [
            {"username": "opsadmin", "email": "pi@example.org", "tier": "admin", "state": "active"},
            {"username": "alice", "email": "alice@example.org", "tier": "internal", "state": "active"},
            {"username": "zara", "email": "zara@example.org", "tier": "internal", "state": "active"},
            {"username": "staleu", "email": "s@example.org", "tier": "internal", "state": "active"},
        ]}), encoding="utf-8")
        (tw / "id.json").write_text(json.dumps({
            "userDisplayNames": {"opsadmin": "PI Admin", "alice": "爱丽丝", "zara": "扎拉", "staleu": "过期"},
            "teams": {"pi_internal": {"name": "本组", "lead": "opsadmin", "isPiGlobal": True, "members": ["alice", "zara", "staleu"]}},
        }), encoding="utf-8")
        adv_dir = tw / "advice" / "weekly"
        adv_dir.mkdir(parents=True)
        now_dt_t = dt.datetime(2026, 12, 28, 9, 30, tzinfo=dt.timezone(dt.timedelta(hours=8)))
        (adv_dir / "alice.json").write_text(json.dumps({
            "username": "alice",
            "status": "approved",
            "generated_at": "2026-12-27T13:00:00Z",
            "highlights": "本周完成核心训练验证。",
            "advice": [{"title": "合并碎作业", "evidence": "42 个作业不足 1 分钟", "action": "改用 sbatch --array", "benefit": "排队等待显著缩短"}],
            "pi_note": "本周推进顺利。",
        }, ensure_ascii=False), encoding="utf-8")
        (adv_dir / "zara.json").write_text(json.dumps({
            "username": "zara",
            "status": "approved",
            "generated_at": "2026-12-27T13:00:00Z",
            "highlights": "高消耗训练稳步推进。",
            "advice": ["建议收敛空占并整理权重目录。"],
            "pi_note": "高消耗需优先关注。",
        }, ensure_ascii=False), encoding="utf-8")
        (adv_dir / "staleu.json").write_text(json.dumps({
            "username": "staleu",
            "generated_at": "2026-12-10T00:00:00Z",
            "advice": ["过期建议不应命中"],
        }, ensure_ascii=False), encoding="utf-8")
        (adv_dir / "opsadmin.json").write_text(json.dumps({
            "username": "opsadmin",
            "status": "draft",
            "generated_at": "2026-12-27T13:00:00Z",
            "advice": ["草稿不应命中"],
        }, ensure_ascii=False), encoding="utf-8")
        wres = generate_monthly_personal_reports(
            snapshot_path=str(tw / "snap.json"),
            accounts_path=str(tw / "acct.json"),
            alias_path=str(tw / "id.json"),
            window_key="7d",
            out_dir=str(tw / "out"),
            now_cst=now_dt_t,
            enable_llm=False,
            rfiles_map={},
            sacct_stats_map={},
            cadence="weekly",
            ai_advice_dir=str(tw / "advice"),
        )
        assert wres["cadence"] == "weekly" and wres["period"] == "2026-W53" and wres["precomputedUsedCount"] == 2
        alice_w = next(x for x in wres["items"] if x["kind"] == "personal" and x["username"] == "alice")
        assert "周报" in alice_w["subject"] and "本周完成核心训练验证" in alice_w["body"]
        assert " / 4 名" in alice_w["body"] and " / 5 名" not in alice_w["body"]
        assert "【合并碎作业】" in alice_w["body"] and "现象：42 个作业不足 1 分钟" in alice_w["body"] and "建议：改用 sbatch --array" in alice_w["body"] and "收益：排队等待显著缩短" in alice_w["body"]
        assert "合并碎作业" in alice_w["bodyHtml"] and "现象：" in alice_w["bodyHtml"] and "建议：" in alice_w["bodyHtml"] and "收益：" in alice_w["bodyHtml"]
        assert "{'title'" not in alice_w["body"] and "{'title'" not in alice_w["bodyHtml"]
        assert "本周完成核心训练验证" in alice_w["bodyHtml"]
        zara_w = next(x for x in wres["items"] if x["kind"] == "personal" and x["username"] == "zara")
        assert "建议收敛空占并整理权重目录。" in zara_w["body"] and "建议收敛空占并整理权重目录。" in zara_w["bodyHtml"]
        stale_w = next(x for x in wres["items"] if x["kind"] == "personal" and x["username"] == "staleu")
        assert "过期建议不应命中" not in stale_w["body"]
        gf_w = next(x for x in wres["items"] if x["kind"] == "personal" and x["username"] == "opsadmin")
        assert "草稿不应命中" not in gf_w["body"]
        pi_w = next(x for x in wres["items"] if x["kind"] == "pi")
        assert "周报" in pi_w["subject"] and "本周推进顺利" in pi_w["body"] and "高消耗需优先关注" in pi_w["body"]
        assert pi_w["body"].index("高消耗需优先关注") < pi_w["body"].index("本周推进顺利")
        assert pi_w["bodyHtml"].index("高消耗需优先关注") < pi_w["bodyHtml"].index("本周推进顺利")
        for it_w in wres["items"]:
            for banned in ("已剔除", "已排除", "deepseek", "规则自动分析", "gemini", "antigravity", "ai-advice"):
                assert banned not in it_w["body"].lower() and banned not in it_w["bodyHtml"].lower(), (it_w["kind"], banned)
    # Regression: non-cancelled job success rate + storage (shared+local) display & period average
    parsed_s = _parse_sacct_30d_stats_lines([
        "opsadmin|COMPLETED",
        "opsadmin|FAILED",
        "opsadmin|OUT_OF_MEMORY",
        "opsadmin|TIMEOUT",
        "opsadmin|CANCELLED by 0",
        "opsadmin|CANCELLED by 2002",
        "opsadmin|CANCELLED+",
        "opsadmin|PREEMPTED",
        "opsadmin|REQUEUED",
        "opsadmin|REQUEUE_FED",
        "opsadmin|REQUEUE_HOLD",
        "opsadmin|RUNNING",
        "opsadmin|PENDING",
        "opsadmin|COMPLETING",
        "root|FAILED",
    ])
    assert parsed_s == {
        "opsadmin": {"total": 8, "completed": 1, "failed": 3, "oom": 1, "timeout": 1, "cancelled": 3, "preempted": 1}
    }, f"unexpected sacct parse: {parsed_s}"
    with tempfile.TemporaryDirectory() as td_b:
        tb = Path(td_b)
        (tb / "snap.json").write_text(json.dumps({
            "cloudCost": {"currencySymbol": "¥", "windows": {"7d": {
                "label": "近 7 天",
                "effectiveDays": 7.0,
                "storageTrackedDays": 7.0,
                "storageEstimatedDays": 0.0,
                "byUser": {
                    "opsadmin": {
                        "totalYuan": 34189.46, "gpuYuan": 0.0, "cpuYuan": 33590.49,
                        "storageYuan": 11.26, "storageMonthlyYuan": 1.38, "storageTibDays": 0.86,
                        "tokenYuan": 587.71, "tokenUsd": 81.63, "tokenRequests": 2640, "tokenTotalTokens": 288810000,
                        "cpuCoreHours": 117998.5, "jobsCount": 371,
                    },
                    "allcanc": {
                        "totalYuan": 100.0, "gpuYuan": 0.0, "cpuYuan": 50.0,
                        "storageYuan": 5.0, "storageMonthlyYuan": 20.0, "storageTibDays": 0.4,
                        "tokenYuan": 0.0, "jobsCount": 10,
                    },
                    "steady": {
                        "totalYuan": 200.0, "gpuYuan": 0.0, "cpuYuan": 100.0,
                        "storageYuan": 16.33, "storageMonthlyYuan": 70.0, "storageTibDays": 1.37,
                        "tokenYuan": 0.0, "jobsCount": 5,
                    },
                },
            }}},
            "userResources": [
                {"userId": "opsadmin", "displayName": "PI Admin", "storageUsedGib": 2.75},
                {"userId": "allcanc", "displayName": "全取消", "storageUsedGib": 58.5},
                {"userId": "steady", "displayName": "平稳", "storageUsedGib": 200.0},
            ],
        }), encoding="utf-8")
        (tb / "acct.json").write_text(json.dumps({"accounts": [
            {"username": "opsadmin", "email": "gf@example.org", "tier": "internal", "state": "active"},
            {"username": "allcanc", "email": "ac@example.org", "tier": "internal", "state": "active"},
            {"username": "steady", "email": "st@example.org", "tier": "internal", "state": "active"},
        ]}), encoding="utf-8")
        (tb / "id.json").write_text(json.dumps({
            "userDisplayNames": {"opsadmin": "PI Admin", "allcanc": "全取消", "steady": "平稳"},
            "teams": {},
        }), encoding="utf-8")
        bres = generate_monthly_personal_reports(
            snapshot_path=str(tb / "snap.json"),
            accounts_path=str(tb / "acct.json"),
            alias_path=str(tb / "id.json"),
            window_key="7d",
            out_dir="",
            now_cst=dt.datetime(2026, 12, 28, 9, 30, tzinfo=dt.timezone(dt.timedelta(hours=8))),
            enable_llm=False,
            rfiles_map={},
            sacct_stats_map={
                "opsadmin": {"total": 371, "completed": 59, "failed": 27, "oom": 3, "cancelled": 284},
                "allcanc": {"total": 10, "completed": 0, "failed": 0, "oom": 0, "cancelled": 10},
                "steady": {"total": 5, "completed": 4, "failed": 1, "oom": 0, "cancelled": 0},
            },
            cadence="weekly",
        )
        gf_b = next(x for x in bres["items"] if x["kind"] == "personal" and x["username"] == "opsadmin")
        assert "非取消成功率 68.6%" in gf_b["body"] and "取消 284" in gf_b["body"]
        assert "非取消成功率 68.6%" in gf_b["bodyHtml"] and "取消 284" in gf_b["bodyHtml"]
        assert "15.9%" not in gf_b["body"] and "15.9%" not in gf_b["bodyHtml"]
        assert "（作业 371 笔（" not in gf_b["bodyHtml"]
        assert "存储占盘（共享+本地）" in gf_b["bodyHtml"]
        assert "周期积分；按当前占盘月折算 ¥1.38/月" in gf_b["bodyHtml"]
        assert "周期均占" in gf_b["body"] and "周期均占" in gf_b["bodyHtml"]
        ac_b = next(x for x in bres["items"] if x["kind"] == "personal" and x["username"] == "allcanc")
        assert "取消 10" in ac_b["body"] and "成功率" not in ac_b["body"] and "成功率" not in ac_b["bodyHtml"]
        st_b = next(x for x in bres["items"] if x["kind"] == "personal" and x["username"] == "steady")
        assert "周期均占" not in st_b["body"] and "周期均占" not in st_b["bodyHtml"]
        assert "成功率 80.0%" in st_b["body"] and "存储占盘（共享+本地）" in st_b["bodyHtml"]
        for it_b in bres["items"]:
            for banned in ("已剔除", "已排除", "deepseek", "规则自动分析", "gemini", "antigravity", "ai-advice"):
                assert banned not in it_b["body"].lower() and banned not in it_b["bodyHtml"].lower(), (it_b["username"], banned)
    print("PASS opl-weekly-digest self-test: sacct aggregation, FreeIPA health, 25-host drift matrix, taskprolog fix, weekly/monthly 3-tier digest w/ ai-advice slot & digit fix verified.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["weekly", "drift", "monthly-personal", "weekly-personal"], default="weekly")
    parser.add_argument("--window", choices=["month", "30d", "7d"], default="")
    parser.add_argument("--snapshot", default=COMPUTE_SNAPSHOT_PATH)
    parser.add_argument("--accounts-config", default=DEFAULT_ACCOUNTS_PATH)
    parser.add_argument("--alias-config", default=DEFAULT_ALIAS_PATH)
    parser.add_argument("--smtp-env", default=DEFAULT_SMTP_ENV)
    parser.add_argument("--llm-env", default=DEFAULT_LLM_ENV)
    parser.add_argument("--ai-advice-dir", default=DEFAULT_AI_ADVICE_DIR)
    parser.add_argument("--no-llm", action="store_true")
    parser.add_argument("--only-user", default="")
    parser.add_argument("--include-cc", action="store_true")
    parser.add_argument("--notify-url", default=BRIDGE_NOTIFY_USER_URL)
    parser.add_argument("--out-dir", default="")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--send", action="store_true")
    parser.add_argument("--ignore-vip", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return self_test()
    if args.send and not args.ignore_vip and not has_vip():
        print("[standby] VIP not local, skip digest send.")
        return 0

    if args.mode in ("monthly-personal", "weekly-personal"):
        cadence = "weekly" if args.mode == "weekly-personal" else "monthly"
        win_key = args.window or ("7d" if cadence == "weekly" else "month")
        out_dir = args.out_dir or (DEFAULT_WEEKLY_OUT_DIR if cadence == "weekly" else DEFAULT_MONTHLY_OUT_DIR)
        m_res = generate_monthly_personal_reports(
            snapshot_path=args.snapshot,
            accounts_path=args.accounts_config,
            alias_path=args.alias_config,
            window_key=win_key,
            out_dir=out_dir,
            llm_env_path=args.llm_env,
            enable_llm=not args.no_llm,
            only_user=args.only_user,
            cadence=cadence,
            ai_advice_dir=args.ai_advice_dir,
        )
        print(
            f"[{args.mode}] period={m_res['period']} window={m_res['window']} "
            f"personal={m_res['personalCount']} team={m_res['teamCount']} pi={m_res['piCount']} "
            f"precomputed_used={m_res['precomputedUsedCount']} llm_used={m_res['llmUsedCount']} dir={m_res['writtenDir'] or '-'}"
        )
        for it in m_res["items"][:8]:
            print(f"  - [{it.get('kind','personal')}] {it['displayName']} ({it['username']} <{it['email']}>): ¥{it['totalYuan']:,.2f} (token ¥{it.get('tokenYuan', 0):,.2f})")
        if args.send:
            send_items = list(m_res["items"])
            if args.only_user:
                pi_only = [x for x in send_items if x.get("kind") == "pi"]
                if pi_only:
                    send_items = pi_only
            eff_cc = bool(args.include_cc) if args.only_user else True
            sent_n, skipped_or_err = send_monthly_personal_emails(
                send_items,
                args.smtp_env,
                notify_url=args.notify_url,
                include_cc=eff_cc,
            )
            print(f"[{args.mode}] email_send_summary sent={sent_n} skipped_or_failed={skipped_or_err}")
        return 0

    if args.mode == "weekly":
        title, md = collect_weekly_report()
        sev = "info"
        should_send = bool(args.send)
    else:
        drifts, md = collect_drift_report()
        title = f"⚠️ {BRAND_SHORT} 配置漂移巡检 ({len(drifts)} 项)" if drifts else f"✅ {BRAND_SHORT} 配置巡检无漂移"
        sev = "warning" if drifts else "info"
        # drift 模式仅在确实存在漂移时才主动推送，避免每日刷屏
        should_send = bool(args.send and drifts)

    print(md)
    try:
        _atomic_write_text(REPORT_DIR / f"latest-{args.mode}-digest.md", md + "\n")
    except OSError:
        pass

    if should_send:
        st, resp = post_digest(BRIDGE_DIGEST_URL, title, md, severity=sev, kind=args.mode)
        print(f"\n[digest-send] http={st} resp={resp}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
