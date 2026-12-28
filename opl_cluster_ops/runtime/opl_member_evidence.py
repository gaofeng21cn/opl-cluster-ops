#!/usr/bin/env python3
"""OplCluster 成员级只读 4 维取证 + 外部 AI 建议原子写回助手。

供 Gemini App / Antigravity 每周定时任务调用（零破坏、零 du/递归 find、零隐私正文读取）：
1. 只读取证：
   /usr/local/sbin/opl-member-evidence.py --days 7
   /usr/local/sbin/opl-member-evidence.py --days 7 --user member05,member09
   输出精简 JSON（cost_7d / cost_month / token_daily_7d / slurm_stats / storage_hotspots / team）。
2. 原子写回：
   /usr/local/sbin/opl-member-evidence.py --write-advice-batch --cadence weekly < advice.json
   原子写入 /var/lib/opl-cluster-digest/ai-advice/{cadence}/{key}.json（0644），
   并归档副本至 /var/lib/opl-cluster-digest/ai-advice/history/YYYY-MM-DD/{key}.json。
3. 离线自测：
   python3 scripts/opl-member-evidence.py --self-test
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import datetime as dt
import json
import os
import re
import sqlite3
import statistics
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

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
_PATHS_CFG = _CLUSTER_CFG.get("paths") or {}
_DIGEST_PATHS = _DIGEST_POLICY.get("paths") or {}
_BG_EXEMPT = _DIGEST_POLICY.get("backgroundWorkloadExemptions") or {}

REPO_ROOT = resolve_instance_root(_CLUSTER_CFG)
OPS_BG_QOS_SET = frozenset(
    str(x).strip() for x in (_BG_EXEMPT.get("opsBackgroundQos") or []) if str(x).strip()
)
EXCLUDED_ROLES = frozenset(
    str(x).strip().lower() for x in (_BG_EXEMPT.get("excludedRoles") or ["ops_vendor"]) if str(x).strip()
)

DEFAULT_ACCOUNTS = str(resolve_instance_path(_PATHS_CFG.get("managedAccountsFile") or "inventory/managed-accounts.json", _CLUSTER_CFG))
DEFAULT_IDENTITY = str(resolve_instance_path(_PATHS_CFG.get("identityDirectoryFile") or "inventory/identity-directory.json", _CLUSTER_CFG))
DEFAULT_COST_LEDGER = os.environ.get(
    "OPL_COST_LEDGER_PATH",
    str(_DIGEST_PATHS.get("costLedgerSnapshot") or "/run/opl-cluster-cost-ledger.json"),
)
DEFAULT_METERING_DB = str(_DIGEST_PATHS.get("meteringDb") or "/var/lib/opl-cluster-metering/usage-ledger.db")
DEFAULT_ADVICE_DIR = str(_DIGEST_PATHS.get("aiAdviceDir") or "/var/lib/opl-cluster-digest/ai-advice")
DEFAULT_RFILES_ROOTS: Tuple[Tuple[str, str], ...] = tuple(
    (str(k), str(v))
    for k, v in (_DIGEST_PATHS.get("rfilesRoots") or {}).items()
    if str(k).strip() and str(v).strip()
)
DEFAULT_PROJECT_ROOTS: Tuple[Tuple[str, str], ...] = tuple(
    (str(k), str(v))
    for k, v in (_DIGEST_PATHS.get("projectRoots") or {}).items()
    if str(k).strip() and str(v).strip()
)
_EDGE_CFG = _CLUSTER_CFG.get("edge") or {}
DEFAULT_EDGE_HOST = str(_EDGE_CFG.get("ip") or _EDGE_CFG.get("host") or "127.0.0.1")
DEFAULT_COLLECTOR_KEY = str((_CLUSTER_CFG.get("controlPlane") or {}).get("collectorKeyPath") or "")
_VALID_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,47}$")
_SUSPECT_DIR_RE = re.compile(r"(abandoned|invalid|tmp|temp|old|bak|backup|trash|deprecated|unused|legacy|cache|before_)", re.I)
_FAIL_STATES = ("FAILED", "TIMEOUT", "OUT_OF_MEMORY", "NODE_FAIL", "BOOT_FAIL", "DEADLINE")
_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$")


def parse_timelimit_hours(raw: str) -> Optional[float]:
    s = (raw or "").strip()
    if s.isdigit():
        return round(int(s) / 60.0, 1)
    return None


def parse_mem_gib(s: str) -> Optional[float]:
    raw = (s or "").strip().rstrip("cnCN")
    if not raw:
        return None
    m = re.match(r"^([0-9.]+)([KMGTP]?)$", raw, re.I)
    if not m:
        return None
    val, unit = float(m.group(1)), m.group(2).upper()
    mult = {"": 1.0 / (1024 ** 3), "K": 1.0 / (1024 ** 2), "M": 1.0 / 1024.0, "G": 1.0, "T": 1024.0, "P": 1024.0 ** 2}
    return val * mult.get(unit, 0.0)


def normalize_job_pattern(name: str) -> str:
    nm = re.sub(r"[_\-]?[0-9]{2,}$", "", (name or "").strip())
    nm = re.sub(r"[0-9]+$", "N", nm)
    return (nm or "unnamed")[:34]


def aggregate_sacct_text(
    sacct_text: str,
    target_users: Optional[set[str]] = None,
    ops_bg_qos: Optional[set[str] | frozenset[str]] = None,
) -> Dict[str, Dict[str, Any]]:
    """按用户聚合 sacct 明细（含父作业与 batch MaxRSS 合并，兼容 11 列旧格式与 14 列含 Account/QOS/TimelimitRaw 格式）。"""
    bg_qos_set = OPS_BG_QOS_SET if ops_bg_qos is None else frozenset(ops_bg_qos)
    bg_break_key = "ops_bg" if "ops_bg" in bg_qos_set else "ops_bg"
    jobs: Dict[str, Dict[str, Any]] = {}
    maxrss_by_base: Dict[str, float] = defaultdict(float)

    for raw in sacct_text.splitlines():
        parts = raw.split("|")
        if len(parts) < 11:
            continue
        jid, user, jname, part, st, ec, cpus, reqm, mrss, elap, start = parts[:11]
        account = parts[11].strip() if len(parts) >= 14 else ""
        qos = parts[12].strip() if len(parts) >= 14 else ""
        timelimit_h = parse_timelimit_hours(parts[13]) if len(parts) >= 14 else None
        base = jid.split(".")[0].strip()
        u = user.strip().lower()
        if not base or (target_users is not None and "." not in jid and u not in target_users):
            continue
        rss = parse_mem_gib(mrss)
        if rss is not None and rss > maxrss_by_base[base]:
            maxrss_by_base[base] = rss
        if "." not in jid:
            if not u or u == "root":
                continue
            st_full = st.strip()
            start_ts_raw = start.strip()[:19]
            jobs[base] = {
                "user": u,
                "name": jname.strip(),
                "part": part.strip(),
                "state": st_full.split()[0] if st_full else "",
                "state_full": st_full,
                "ec": ec.strip(),
                "cpus": int(cpus) if cpus.strip().isdigit() else 0,
                "reqm": parse_mem_gib(reqm) or 0.0,
                "elap": int(elap) if elap.strip().isdigit() else 0,
                "day": start[:10],
                "start_ts": start_ts_raw if _ISO_TS_RE.match(start_ts_raw) else "",
                "account": account,
                "qos": qos,
                "timelimit_h": timelimit_h,
            }

    by_user_jobs: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for base, j in jobs.items():
        j["maxrss"] = maxrss_by_base.get(base, 0.0)
        by_user_jobs[j["user"]].append(j)

    result: Dict[str, Dict[str, Any]] = {}
    for u, lst in by_user_jobs.items():
        st_cnt = Counter(x["state"] for x in lst)
        ec_cnt = Counter(x["ec"] for x in lst if x["state"] in _FAIL_STATES)
        sub_min = sum(1 for x in lst if x["elap"] < 60)
        groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        qos_groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        daily_map: Dict[str, Dict[str, int]] = defaultdict(lambda: {"n": 0, "fail": 0, "sub_min": 0})
        canc_total = 0
        canc_bg = 0
        canc_res = 0
        canc_by_root = 0
        canc_by_user = 0
        for x in lst:
            groups[normalize_job_pattern(x["name"])].append(x)
            qos_groups[x["qos"] or "default"].append(x)
            dkey = x["day"] or ""
            if len(dkey) == 10:
                daily_map[dkey]["n"] += 1
                if x["state"] in _FAIL_STATES:
                    daily_map[dkey]["fail"] += 1
                if x["elap"] < 60:
                    daily_map[dkey]["sub_min"] += 1
            if x["state"].startswith("CANCEL"):
                canc_total += 1
                if x["qos"] in bg_qos_set:
                    canc_bg += 1
                else:
                    canc_res += 1
                sf_low = x["state_full"].lower()
                if sf_low.endswith("by 0"):
                    canc_by_root += 1
                elif " by " in sf_low:
                    canc_by_user += 1
        by_qos: Dict[str, Dict[str, Any]] = {}
        for qk, ql in sorted(qos_groups.items(), key=lambda kv: -len(kv[1])):
            by_qos[qk] = {
                "n": len(ql),
                "ok": sum(1 for x in ql if x["state"] == "COMPLETED"),
                "running": sum(1 for x in ql if x["state"] == "RUNNING"),
                "canc": sum(1 for x in ql if x["state"].startswith("CANCEL")),
                "fail": sum(1 for x in ql if x["state"] in _FAIL_STATES),
                "oom": sum(1 for x in ql if x["state"] == "OUT_OF_MEMORY"),
                "timeout": sum(1 for x in ql if x["state"] == "TIMEOUT"),
                "is_ops_bg": qk in bg_qos_set,
            }
        top_patterns = []
        for nm, gl in sorted(groups.items(), key=lambda kv: -len(kv[1]))[:12]:
            ok = sum(1 for x in gl if x["state"] == "COMPLETED")
            fl = sum(1 for x in gl if x["state"] in _FAIL_STATES)
            ca = sum(1 for x in gl if x["state"].startswith("CANCEL"))
            oom_c = sum(1 for x in gl if x["state"] == "OUT_OF_MEMORY")
            tmo_c = sum(1 for x in gl if x["state"] == "TIMEOUT")
            run_c = sum(1 for x in gl if x["state"] == "RUNNING")
            pat_ecs = dict(Counter(x["ec"] for x in gl if x["state"] in _FAIL_STATES).most_common(3))
            qos_vals = [x["qos"] for x in gl if x["qos"]]
            acct_vals = [x["account"] for x in gl if x["account"]]
            dom_qos = Counter(qos_vals).most_common(1)[0][0] if qos_vals else ""
            dom_acct = Counter(acct_vals).most_common(1)[0][0] if acct_vals else ""
            days_seen = [x["day"] for x in gl if len(x["day"] or "") == 10]
            last_day = max(days_seen) if days_seen else ""
            submin_fails = [x for x in gl if x["state"] in _FAIL_STATES and x["elap"] < 60]
            comp_ts = [x["start_ts"] for x in gl if x["state"] == "COMPLETED" and x["start_ts"]]
            submin_fail_ts = [x["start_ts"] for x in submin_fails if x["start_ts"]]
            burst_recovered = bool(
                submin_fails
                and comp_ts
                and submin_fail_ts
                and len(submin_fail_ts) == len(submin_fails)
                and max(submin_fail_ts) < min(comp_ts)
            )
            post_rec_fail = 0
            if burst_recovered:
                first_ok_ts = min(comp_ts)
                post_rec_fail = sum(
                    1 for x in gl
                    if x["state"] in _FAIL_STATES and x["elap"] >= 60 and x["start_ts"] and x["start_ts"] >= first_ok_ts
                )
            req_vals = [x["reqm"] for x in gl if x["reqm"] > 0]
            rss_vals = sorted([x["maxrss"] for x in gl if x["maxrss"] > 0])
            req_med = round(statistics.median(req_vals), 1) if req_vals else 0.0
            rss_p90 = round(rss_vals[int((len(rss_vals) - 1) * 0.9)], 2) if rss_vals else 0.0
            mem_eff_pct = round((rss_p90 / req_med) * 100.0, 1) if (req_med > 0 and rss_p90 > 0) else None
            top_patterns.append({
                "pattern": nm,
                "n": len(gl),
                "ok": ok,
                "fail": fl,
                "fail_pct": round((fl / len(gl)) * 100.0, 1) if gl else 0.0,
                "canc": ca,
                "running": run_c,
                "oom": oom_c,
                "timeout": tmo_c,
                "exit_codes": pat_ecs,
                "qos": dom_qos,
                "account": dom_acct,
                "is_ops_bg": dom_qos in bg_qos_set,
                "last_day": last_day,
                "burst_then_recovered": burst_recovered,
                "submin_fail": len(submin_fails),
                "post_recovery_fail": post_rec_fail,
                "cpu_med": round(statistics.median([x["cpus"] for x in gl]), 1),
                "req_mem_gib": req_med,
                "rss_p90_gib": rss_p90,
                "mem_eff_pct": mem_eff_pct,
                "med_elap_s": int(statistics.median([x["elap"] for x in gl])),
                "part": Counter(x["part"] for x in gl).most_common(1)[0][0] if gl else "",
            })
        daily_jobs = [
            {"day": dk, **daily_map[dk]}
            for dk in sorted(daily_map.keys(), reverse=True)[:7]
        ]
        longest = [
            {
                "name": x["name"][:40],
                "hours": round(x["elap"] / 3600.0, 2),
                "state": x["state"],
                "part": x["part"],
                "qos": x["qos"],
                "account": x["account"],
                "time_limit_hours": x["timelimit_h"],
                "is_ops_bg": x["qos"] in bg_qos_set,
                "cpus": x["cpus"],
                "req_mem_gib": round(x["reqm"], 1),
                "day": x["day"],
            }
            for x in sorted(lst, key=lambda r: -r["elap"])[:3]
            if x["elap"] >= 600
        ]
        result[u] = {
            "total_jobs": len(lst),
            "states": dict(st_cnt.most_common(6)),
            "by_qos": by_qos,
            "cancelled_breakdown": {
                "total": canc_total,
                bg_break_key: canc_bg,
                "research": canc_res,
                "by_root": canc_by_root,
                "by_user": canc_by_user,
            },
            "fail_exitcodes": dict(ec_cnt.most_common(5)),
            "sub_minute_count": sub_min,
            "sub_minute_pct": round((sub_min / len(lst)) * 100.0, 1) if lst else 0.0,
            "daily_jobs": daily_jobs,
            "top_patterns": top_patterns,
            "longest_jobs": longest,
        }
    return result


def parse_rfiles_user_json(raw: Dict[str, Any], pool_name: str, limit: int = 15) -> Dict[str, Any]:
    entries = raw.get("entries") or []
    flat_items: List[Dict[str, Any]] = []
    for e in entries:
        if not isinstance(e, dict):
            continue
        hs_list = e.get("hotspots")
        if isinstance(hs_list, list) and hs_list:
            for h in hs_list:
                if isinstance(h, dict):
                    flat_items.append(h)
        else:
            flat_items.append(e)
    cleaned = []
    for e in flat_items:
        p = str(e.get("path") or "").strip()
        nf = int(e.get("files") or 0)
        nb = int(e.get("bytes") or 0)
        if not p or (nf <= 0 and nb <= 0):
            continue
        cleaned.append({
            "path": p if p.startswith("/pool/") else f"/pool/{pool_name}/{p}",
            "files": nf,
            "gib": round(nb / float(1024 ** 3), 2),
            "avg_kib": round((nb / float(nf)) / 1024.0, 1) if nf > 0 else 0.0,
        })
    by_files = sorted(cleaned, key=lambda x: -x["files"])[:10]
    by_gib = sorted(cleaned, key=lambda x: -x["gib"])[:5]
    seen: set[str] = set()
    hotspots = []
    for item in by_files + by_gib:
        if item["path"] in seen:
            continue
        seen.add(item["path"])
        hotspots.append(item)
    return {
        "pool": pool_name,
        "total_files": int(raw.get("total_files") or 0),
        "total_gib": round(float(raw.get("total_bytes") or 0) / float(1024 ** 3), 2),
        "updated_at": str(raw.get("generated_at") or raw.get("ts") or ""),
        "hotspots": hotspots[:limit],
    }


def _load_rfiles_all_local(
    users: List[str],
    rfiles_roots: Tuple[Tuple[str, str], ...] = DEFAULT_RFILES_ROOTS,
) -> Dict[str, List[Dict[str, Any]]]:
    out: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    any_root = any(os.path.isdir(d) for _, d in rfiles_roots)
    if not any_root:
        return {}
    for pool_name, udir in rfiles_roots:
        if not os.path.isdir(udir):
            continue
        for u in users:
            fp = os.path.join(udir, f"{u}.json")
            if not os.path.isfile(fp):
                continue
            try:
                raw = json.loads(Path(fp).read_text(encoding="utf-8"))
                out[u].append(parse_rfiles_user_json(raw, pool_name))
            except Exception:
                continue
    return dict(out)


def _build_edge_ssh_cmd(edge_host: str, collector_key: str, b64_code: str) -> List[str]:
    cmd = [
        "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=6",
        "-o", "ControlMaster=no", "-o", "ControlPath=none",
    ]
    remote_py = f"python3 -c \"import base64; exec(base64.b64decode('{b64_code}').decode())\""
    if collector_key and os.path.isfile(collector_key):
        cmd.extend(["-i", collector_key, "-o", "StrictHostKeyChecking=no", edge_host, remote_py])
    else:
        cmd.extend([edge_host, f"sudo -n {remote_py}"])
    return cmd


def _scan_one_user_layout(
    username: str,
    project_roots: Tuple[Tuple[str, str], ...] = DEFAULT_PROJECT_ROOTS,
    max_top: int = 12,
    max_subdir_scan: int = 150,
) -> Dict[str, Any]:
    import time as _time
    u_info: Dict[str, Any] = {}
    for pn, root in project_roots:
        udir = os.path.join(root, username)
        if not os.path.isdir(udir):
            continue
        entries = []
        try:
            with os.scandir(udir) as it:
                for i, e in enumerate(it):
                    if i >= max_subdir_scan:
                        break
                    try:
                        st = e.stat(follow_symlinks=False)
                        entries.append((st.st_mtime, e.name, e.path, e.is_dir(follow_symlinks=False)))
                    except OSError:
                        continue
        except OSError:
            continue
        entries.sort(key=lambda r: -r[0])
        top_dirs: List[str] = []
        recent_sub_candidates: List[Tuple[float, str]] = []
        sqsh_files: List[str] = []
        suspect_dirs: List[str] = []
        dir_idx = 0
        for mt, nm, full_p, is_d in entries[:30]:
            day_s = _time.strftime("%Y-%m-%d", _time.localtime(mt))
            if nm.endswith(".sqsh"):
                sqsh_files.append(f"{nm} ({day_s})")
                continue
            if not is_d:
                continue
            top_dirs.append(f"{nm} ({day_s})")
            if _SUSPECT_DIR_RE.search(nm):
                suspect_dirs.append(f"{pn}/{nm}")
            inspect_recent = nm.startswith("from-") or dir_idx < 3
            dir_idx += 1
            sub_entries = []
            try:
                with os.scandir(full_p) as sit:
                    for j, se in enumerate(sit):
                        if j >= max_subdir_scan:
                            break
                        try:
                            sst = se.stat(follow_symlinks=False)
                            sub_entries.append((sst.st_mtime, se.name, se.is_dir(follow_symlinks=False)))
                        except OSError:
                            continue
            except OSError:
                continue
            sub_entries.sort(key=lambda r: -r[0])
            for smt, snm, sis_d in sub_entries:
                if snm.endswith(".sqsh"):
                    sqsh_files.append(f"{nm}/{snm}")
                elif sis_d:
                    if _SUSPECT_DIR_RE.search(snm):
                        suspect_dirs.append(f"{pn}/{nm}/{snm}")
                    if inspect_recent:
                        sday = _time.strftime("%Y-%m-%d", _time.localtime(smt))
                        recent_sub_candidates.append((smt, f"{nm}/{snm} ({sday})"))
        recent_sub_candidates.sort(key=lambda r: -r[0])
        if top_dirs or sqsh_files or suspect_dirs:
            u_info[pn] = {
                "top_dirs": top_dirs[:max_top],
                "recent_subdirs": [x[1] for x in recent_sub_candidates[:8]],
                "sqsh": sqsh_files[:15],
                "suspect_dirs": suspect_dirs[:12],
            }
    return u_info


def _scan_project_layout_local(
    users: List[str],
    project_roots: Tuple[Tuple[str, str], ...] = DEFAULT_PROJECT_ROOTS,
) -> Dict[str, Dict[str, Any]]:
    if not any(os.path.isdir(d) for _, d in project_roots):
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    for u in users:
        info = _scan_one_user_layout(u, project_roots=project_roots)
        if info:
            out[u] = info
    return out


def _load_edge_storage_via_ssh(
    users: List[str],
    edge_host: str = DEFAULT_EDGE_HOST,
    collector_key: str = DEFAULT_COLLECTOR_KEY,
    rfiles_roots: Tuple[Tuple[str, str], ...] = DEFAULT_RFILES_ROOTS,
    project_roots: Tuple[Tuple[str, str], ...] = DEFAULT_PROJECT_ROOTS,
) -> Tuple[Dict[str, List[Dict[str, Any]]], Dict[str, Dict[str, Any]]]:
    if not users or (not rfiles_roots and not project_roots):
        return {}, {}
    import base64
    remote_code = (
        "import json, os, re, sys, time\n"
        "req = json.loads(sys.stdin.read())\n"
        "users = req.get('users') or []\n"
        "rf_roots = [tuple(x) for x in (req.get('rf_roots') or [])]\n"
        "proj_roots = [tuple(x) for x in (req.get('proj_roots') or [])]\n"
        "kw_re = re.compile(r'(abandoned|invalid|tmp|temp|old|bak|backup|trash|deprecated|unused|legacy|cache|before_)', re.I)\n"
        "rfiles = {}\n"
        "for pn, rd in rf_roots:\n"
        "    if not os.path.isdir(rd):\n"
        "        continue\n"
        "    for u in users:\n"
        "        fp = os.path.join(rd, u + '.json')\n"
        "        if os.path.isfile(fp):\n"
        "            try:\n"
        "                rfiles.setdefault(u, []).append([pn, json.load(open(fp, encoding='utf-8'))])\n"
        "            except Exception:\n"
        "                pass\n"
        "layout = {}\n"
        "for u in users:\n"
        "    ui = {}\n"
        "    for pn, root in proj_roots:\n"
        "        udir = os.path.join(root, u)\n"
        "        if not os.path.isdir(udir):\n"
        "            continue\n"
        "        entries = []\n"
        "        try:\n"
        "            with os.scandir(udir) as it:\n"
        "                for i, e in enumerate(it):\n"
        "                    if i >= 150: break\n"
        "                    try:\n"
        "                        st = e.stat(follow_symlinks=False)\n"
        "                        entries.append((st.st_mtime, e.name, e.path, e.is_dir(follow_symlinks=False)))\n"
        "                    except OSError:\n"
        "                        pass\n"
        "        except OSError:\n"
        "            continue\n"
        "        entries.sort(key=lambda r: -r[0])\n"
        "        top_dirs, recent_sub, sqsh, suspect = [], [], [], []\n"
        "        d_idx = 0\n"
        "        for mt, nm, fp, is_d in entries[:30]:\n"
        "            day_s = time.strftime('%Y-%m-%d', time.localtime(mt))\n"
        "            if nm.endswith('.sqsh'):\n"
        "                sqsh.append(f'{nm} ({day_s})')\n"
        "                continue\n"
        "            if not is_d: continue\n"
        "            top_dirs.append(f'{nm} ({day_s})')\n"
        "            if kw_re.search(nm): suspect.append(f'{pn}/{nm}')\n"
        "            want_rec = nm.startswith('from-') or d_idx < 3\n"
        "            d_idx += 1\n"
        "            subs = []\n"
        "            try:\n"
        "                with os.scandir(fp) as sit:\n"
        "                    for j, se in enumerate(sit):\n"
        "                        if j >= 150: break\n"
        "                        try:\n"
        "                            sst = se.stat(follow_symlinks=False)\n"
        "                            subs.append((sst.st_mtime, se.name, se.is_dir(follow_symlinks=False)))\n"
        "                        except OSError:\n"
        "                            pass\n"
        "            except OSError:\n"
        "                continue\n"
        "            subs.sort(key=lambda r: -r[0])\n"
        "            for smt, snm, sis_d in subs:\n"
        "                if snm.endswith('.sqsh'):\n"
        "                    sqsh.append(f'{nm}/{snm}')\n"
        "                elif sis_d:\n"
        "                    if kw_re.search(snm): suspect.append(f'{pn}/{nm}/{snm}')\n"
        "                    if want_rec:\n"
        "                        sday = time.strftime('%Y-%m-%d', time.localtime(smt))\n"
        "                        recent_sub.append((smt, f'{nm}/{snm} ({sday})'))\n"
        "        recent_sub.sort(key=lambda r: -r[0])\n"
        "        if top_dirs or sqsh or suspect:\n"
        "            ui[pn] = {'top_dirs': top_dirs[:12], 'recent_subdirs': [x[1] for x in recent_sub[:8]], 'sqsh': sqsh[:15], 'suspect_dirs': suspect[:12]}\n"
        "    if ui:\n"
        "        layout[u] = ui\n"
        "print(json.dumps({'rfiles': rfiles, 'layout': layout}, ensure_ascii=False))\n"
    )
    b64 = base64.b64encode(remote_code.encode("utf-8")).decode("ascii")
    try:
        proc = subprocess.run(
            _build_edge_ssh_cmd(edge_host, collector_key, b64),
            input=json.dumps({
                "users": users,
                "rf_roots": [list(x) for x in rfiles_roots],
                "proj_roots": [list(x) for x in project_roots],
            }),
            capture_output=True,
            text=True,
            timeout=20,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return {}, {}
        payload = json.loads(proc.stdout)
        raw_rf = payload.get("rfiles") or {}
        rf_out: Dict[str, List[Dict[str, Any]]] = {}
        for u, plist in raw_rf.items():
            rf_out[u] = [parse_rfiles_user_json(raw_d, pn) for pn, raw_d in plist]
        return rf_out, (payload.get("layout") or {})
    except Exception:
        return {}, {}


def _load_rfiles_via_edge_ssh(
    users: List[str],
    edge_host: str = DEFAULT_EDGE_HOST,
    collector_key: str = DEFAULT_COLLECTOR_KEY,
) -> Dict[str, List[Dict[str, Any]]]:
    rf_out, _ = _load_edge_storage_via_ssh(users, edge_host=edge_host, collector_key=collector_key)
    return rf_out


def _fetch_token_daily(db_path: str, days: int, users: set[str]) -> Dict[str, List[Dict[str, Any]]]:
    if not db_path or not os.path.isfile(db_path):
        return {}
    cutoff = (dt.datetime.now(dt.timezone(dt.timedelta(hours=8))) - dt.timedelta(days=days)).strftime("%Y-%m-%d")
    out: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        rows = conn.execute(
            "SELECT day_cst, lower(user_id), cost_usd, requests, total_tokens "
            "FROM gateway_token_daily WHERE day_cst >= ? ORDER BY day_cst DESC",
            (cutoff,),
        ).fetchall()
        conn.close()
        for day_s, uid, usd, reqs, toks in rows:
            if uid in users:
                out[uid].append({
                    "day": day_s,
                    "usd": round(float(usd or 0.0), 2),
                    "requests": int(reqs or 0),
                    "tokens": int(toks or 0),
                })
    except Exception:
        return {}
    return dict(out)


def _atomic_write_json(path: Path, obj: Dict[str, Any]) -> None:
    atomic_write_json(path, obj, mode=0o644)


def normalize_advice_item(raw: Any) -> Optional[Any]:
    if isinstance(raw, dict):
        title = str(raw.get("title") or "").strip()[:120]
        evidence = str(raw.get("evidence") or "").strip()[:500]
        action = str(raw.get("action") or "").strip()[:500]
        benefit = str(raw.get("benefit") or "").strip()[:300]
        obj: Dict[str, str] = {}
        if title:
            obj["title"] = title
        if evidence:
            obj["evidence"] = evidence
        if action:
            obj["action"] = action
        if benefit:
            obj["benefit"] = benefit
        return obj if obj else None
    s = str(raw or "").strip()[:900]
    return s if s else None


def write_advice_batch(payload: Any, cadence: str, advice_dir: str) -> Dict[str, Any]:
    if cadence not in ("weekly", "monthly"):
        raise ValueError(f"invalid cadence: {cadence}")
    raw_items = payload.get("items") if isinstance(payload, dict) else payload
    if not isinstance(raw_items, list):
        raise ValueError("input JSON must be a list or an object containing 'items' list")
    now_dt = dt.datetime.now(dt.timezone.utc)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    day_tag = dt.datetime.now(dt.timezone(dt.timedelta(hours=8))).strftime("%Y-%m-%d")
    base = Path(advice_dir)
    written: List[str] = []
    skipped: List[str] = []

    for item in raw_items:
        if not isinstance(item, dict):
            skipped.append("non_dict")
            continue
        key = str(item.get("key") or item.get("username") or "").strip().lower()
        if not _VALID_KEY_RE.match(key):
            skipped.append(f"invalid_key:{key[:24]}")
            continue
        advice_list = [n for n in (normalize_advice_item(x) for x in (item.get("advice") or [])) if n is not None]
        if not advice_list:
            skipped.append(f"empty_advice:{key}")
            continue
        clean_obj = {
            "username": str(item.get("username") or key).strip().lower(),
            "key": key,
            "cadence": cadence,
            "period": str(item.get("period") or item.get("week") or item.get("month") or ""),
            "status": str(item.get("status") or "approved").strip().lower(),
            "generated_at": str(item.get("generated_at") or now_iso),
            "highlights": str(item.get("highlights") or "").strip()[:800],
            "advice": advice_list[:5],
            "pi_note": str(item.get("pi_note") or "").strip()[:500],
        }
        _atomic_write_json(base / cadence / f"{key}.json", clean_obj)
        _atomic_write_json(base / "history" / day_tag / f"{key}.json", clean_obj)
        written.append(key)

    return {"ok": True, "cadence": cadence, "advice_dir": str(base / cadence), "written_count": len(written), "written": written, "skipped": skipped}


def collect_evidence(
    days: int,
    user_filter: Optional[List[str]],
    accounts_path: str,
    identity_path: str,
    cost_ledger_path: str,
    metering_db_path: str,
    skip_edge_ssh: bool = False,
    edge_host: str = DEFAULT_EDGE_HOST,
    collector_key: str = DEFAULT_COLLECTOR_KEY,
) -> Dict[str, Any]:
    acct_cfg = json.loads(Path(accounts_path).read_text(encoding="utf-8"))
    id_cfg = json.loads(Path(identity_path).read_text(encoding="utf-8")) if os.path.isfile(identity_path) else {}
    disp_map = {str(k).lower(): str(v) for k, v in (id_cfg.get("userDisplayNames") or {}).items()}
    ops_excl = {str(u).strip().lower() for u in (id_cfg.get("opsViewerOnlyUsers") or [])}
    teams_cfg = id_cfg.get("teams") or {}

    team_of: Dict[str, str] = {}
    for tk, tv in teams_cfg.items():
        if not isinstance(tv, dict):
            continue
        lead = str(tv.get("lead") or "").strip().lower()
        if lead:
            team_of[lead] = tk
        for m in tv.get("members") or []:
            team_of[str(m).strip().lower()] = tk

    want_set = {u.strip().lower() for u in user_filter if u.strip()} if user_filter else None
    active_meta: Dict[str, Dict[str, Any]] = {}
    for acc in acct_cfg.get("accounts") or []:
        if (acc.get("state") or "active").strip().lower() != "active":
            continue
        u = str(acc.get("username") or "").strip().lower()
        if not u or u in ops_excl or str(acc.get("role") or "").lower() in EXCLUDED_ROLES:
            continue
        if want_set is not None and u not in want_set:
            continue
        active_meta[u] = {
            "username": u,
            "display_name": disp_map.get(u, u),
            "tier": str(acc.get("tier") or ""),
            "primary_pool": str(acc.get("primaryPool") or ""),
            "team": team_of.get(u, "independent"),
        }

    target_users = sorted(active_meta.keys())
    target_set = set(target_users)

    # 1. Cost ledger (7d + month)
    cl = json.loads(Path(cost_ledger_path).read_text(encoding="utf-8")) if os.path.isfile(cost_ledger_path) else {}
    windows = (cl.get("cloudCost") or {}).get("windows") or {}
    bu_7d = (windows.get("7d") or {}).get("byUser") or {}
    bu_mo = (windows.get("month") or {}).get("byUser") or {}
    ur_map = {str(x.get("userId") or "").lower(): x for x in (cl.get("userResources") or []) if isinstance(x, dict)}

    # 2. Daily token trend
    tok_daily = _fetch_token_daily(metering_db_path, days, target_set)

    # 3. Single sacct call
    start_str = (dt.datetime.now(dt.timezone(dt.timedelta(hours=8))) - dt.timedelta(days=days)).strftime("%Y-%m-%d")
    sacct_txt = ""
    try:
        cmd = [
            "sacct", "-a", "-n", "-P", "-S", start_str,
            "-o", "JobID,User,JobName%50,Partition,State,ExitCode,AllocCPUS,ReqMem,MaxRSS,ElapsedRaw,Start,Account,QOS,TimelimitRaw",
        ]
        if want_set is not None and len(target_users) <= 10:
            cmd.extend(["-u", ",".join(target_users)])
        sacct_txt = subprocess.check_output(cmd, text=True, timeout=25)
    except Exception:
        sacct_txt = ""
    sacct_map = aggregate_sacct_text(sacct_txt, target_users=target_set)

    # 4. Storage hotspots & 5. Shallow project layout (single SSH round-trip)
    rf_map = _load_rfiles_all_local(target_users, rfiles_roots=DEFAULT_RFILES_ROOTS)
    layout_map = _scan_project_layout_local(target_users, project_roots=DEFAULT_PROJECT_ROOTS)
    if (not rf_map or not layout_map) and not skip_edge_ssh:
        ssh_rf, ssh_layout = _load_edge_storage_via_ssh(
            target_users,
            edge_host=edge_host,
            collector_key=collector_key,
            rfiles_roots=DEFAULT_RFILES_ROOTS,
            project_roots=DEFAULT_PROJECT_ROOTS,
        )
        if not rf_map:
            rf_map = ssh_rf
        if not layout_map:
            layout_map = ssh_layout

    def _compact_cost(bu_dict: Dict[str, Any]) -> Dict[str, Any]:
        if not bu_dict:
            return {}
        toks = int(bu_dict.get("tokenTotalTokens") or 0)
        reqs = int(bu_dict.get("tokenRequests") or 0)
        return {
            "total_yuan": round(float(bu_dict.get("totalYuan") or 0.0), 2),
            "gpu_yuan": round(float(bu_dict.get("gpuYuan") or 0.0), 2),
            "cpu_yuan": round(float(bu_dict.get("cpuYuan") or 0.0), 2),
            "storage_yuan": round(float(bu_dict.get("storageYuan") or 0.0), 2),
            "token_yuan": round(float(bu_dict.get("tokenYuan") or 0.0), 2),
            "token_usd": round(float(bu_dict.get("tokenUsd") or 0.0), 2),
            "token_requests": reqs,
            "token_total": toks,
            "avg_tok_per_req": int(toks / reqs) if reqs > 0 else 0,
            "gpu_hours": round(float(bu_dict.get("gpuHoursTotal") or 0.0), 1),
            "cpu_core_hours": round(float(bu_dict.get("cpuCoreHours") or 0.0), 1),
            "idle_gpu_hours": round(float(bu_dict.get("idleGpuHours") or 0.0), 1),
            "idle_gpu_waste_yuan": round(float(bu_dict.get("idleGpuWasteYuan") or 0.0), 2),
            "storage_monthly_yuan": round(float(bu_dict.get("storageMonthlyYuan") or 0.0), 2),
        }

    members_out = []
    for u in target_users:
        meta = active_meta[u]
        c7 = _compact_cost(bu_7d.get(u) or {})
        cmo = _compact_cost(bu_mo.get(u) or {})
        ur = ur_map.get(u) or {}
        sq = ur.get("storageQuota") if isinstance(ur.get("storageQuota"), dict) else None
        sl = sacct_map.get(u) or {}
        sh = rf_map.get(u) or []
        pl = layout_map.get(u) or {}
        td = tok_daily.get(u) or []
        # 仅保留近 N 天有算力/Token/作业/占盘记录的成员
        if not c7 and not cmo and not sl and not sh and not td and float(ur.get("storageUsedGib") or 0.0) < 0.1:
            continue
        members_out.append({
            **meta,
            "storage_used_gib": round(float(ur.get("storageUsedGib") or 0.0), 2),
            "quota_pct": round(float(sq.get("usedPct") or 0.0), 1) if sq else None,
            "cost_7d": c7,
            "cost_month": cmo,
            "token_daily": td[:7],
            "slurm": sl,
            "storage_hotspots": sh,
            "project_layout": pl,
        })

    return {
        "schema_version": 1,
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "days": days,
        "member_count": len(members_out),
        "teams": {k: {"name": v.get("name"), "lead": v.get("lead"), "members": v.get("members")} for k, v in teams_cfg.items() if isinstance(v, dict)},
        "members": members_out,
    }


def self_test() -> int:
    sample_sacct = "\n".join([
        "101|alice|run_v1|cpu-bigmem|COMPLETED|0:0|4|16G||12|2026-12-25T10:00:00",
        "101.batch||||||||2048M||",
        "102|alice|run_v2|cpu-bigmem|FAILED|1:0|4|16G||5|2026-12-25T10:01:00",
        "103|member17|ops|cpu|COMPLETED|0:0|1|1G||3|2026-12-25T10:02:00",
    ])
    agg = aggregate_sacct_text(sample_sacct, target_users={"alice"})
    assert set(agg.keys()) == {"alice"}
    assert agg["alice"]["total_jobs"] == 2 and agg["alice"]["sub_minute_count"] == 2
    assert agg["alice"]["top_patterns"][0]["rss_p90_gib"] == 2.0
    assert agg["alice"]["top_patterns"][0]["fail_pct"] == 50.0
    assert agg["alice"]["top_patterns"][0]["mem_eff_pct"] == 12.5
    assert agg["alice"]["daily_jobs"] == [{"day": "2026-12-25", "n": 2, "fail": 1, "sub_min": 2}]
    assert agg["alice"]["fail_exitcodes"] == {"1:0": 1}

    sample_14col = "\n".join([
        "201|admin01|bc-bam-demo|cpu|OUT_OF_MEMORY|0:125|10|8G|8192M|15000|2026-12-22T13:11:00|lab_admin|ops_bg|20160",
        "202|admin01|bc-bam-demo|cpu|CANCELLED by 0|0:0|10|8G||3600|2026-12-22T15:00:00|lab_admin|ops_bg|20160",
        "203|admin01|bc-bam-demo|cpu|RUNNING|0:0|10|8G||400000|2026-12-23T08:00:00|lab_admin|ops_bg|20160",
        "301|admin01|mirdeep2-spring|cpu|FAILED|1:0|16|48G||1|2026-12-25T21:28:16|lab_admin|admin|1440",
        "302|admin01|mirdeep2-spring|cpu|FAILED|1:0|16|48G||0|2026-12-25T21:28:44|lab_admin|admin|1440",
        "303|admin01|mirdeep2-spring|cpu|COMPLETED|0:0|16|48G||1089|2026-12-25T21:30:11|lab_admin|admin|1440",
        "304|admin01|mirdeep2-spring|cpu|COMPLETED|0:0|16|48G||20000|2026-12-25T21:30:12|lab_admin|admin|1440",
        "305|admin01|mirdeep2-spring|cpu|FAILED|1:0|16|48G||22085|2026-12-25T21:30:11|lab_admin|admin|1440",
    ])
    agg14 = aggregate_sacct_text(sample_14col, target_users={"admin01"})["admin01"]
    assert "0:0" not in agg14["fail_exitcodes"]
    assert agg14["fail_exitcodes"] == {"1:0": 3, "0:125": 1}
    assert agg14["by_qos"]["ops_bg"]["is_ops_bg"] is True and agg14["by_qos"]["ops_bg"]["oom"] == 1
    assert agg14["by_qos"]["admin"]["is_ops_bg"] is False and agg14["by_qos"]["admin"]["oom"] == 0
    assert agg14["cancelled_breakdown"] == {"total": 1, "ops_bg": 1, "research": 0, "by_root": 1, "by_user": 0}
    pats14 = {p["pattern"]: p for p in agg14["top_patterns"]}
    assert pats14["bc-bam-demo"]["oom"] == 1 and pats14["bc-bam-demo"]["exit_codes"] == {"0:125": 1} and pats14["bc-bam-demo"]["is_ops_bg"] is True
    assert pats14["mirdeep2-spring"]["oom"] == 0 and pats14["mirdeep2-spring"]["burst_then_recovered"] is True
    assert pats14["mirdeep2-spring"]["submin_fail"] == 2 and pats14["mirdeep2-spring"]["post_recovery_fail"] == 1
    assert agg14["longest_jobs"][0]["qos"] == "ops_bg" and agg14["longest_jobs"][0]["time_limit_hours"] == 336.0 and agg14["longest_jobs"][0]["is_ops_bg"] is True

    rf = parse_rfiles_user_json({
        "total_files": 50000,
        "total_bytes": 10 * 1024 ** 3,
        "entries": [
            {
                "path": "projects/alice",
                "files": 50000,
                "bytes": 10 * 1024 ** 3,
                "hotspots": [
                    {"path": "projects/alice/tmp", "files": 40000, "bytes": 512 * 1024 ** 2},
                    {"path": "projects/alice/big", "files": 10, "bytes": 9 * 1024 ** 3},
                ],
            }
        ],
    }, "pool2p")
    assert rf["total_files"] == 50000 and len(rf["hotspots"]) == 2
    assert rf["hotspots"][0]["path"] == "/pool/pool2p/projects/alice/tmp" and rf["hotspots"][0]["files"] == 40000

    with tempfile.TemporaryDirectory() as td:
        long_hl = "亮" * 700
        long_ev = "现" * 400
        long_ac = "建" * 400
        long_note = "注" * 420
        res = write_advice_batch(
            [
                {
                    "username": "alice",
                    "highlights": long_hl,
                    "advice": [
                        {"title": "合并碎作业", "evidence": long_ev, "action": long_ac, "benefit": "预计节省 50% 排队开销"},
                        "兼容纯字符串建议2",
                    ],
                    "pi_note": long_note,
                },
                {"username": "../bad", "advice": ["nope"]},
                {"username": "empty_u", "advice": []},
            ],
            cadence="weekly",
            advice_dir=td,
        )
        assert res["written"] == ["alice"] and len(res["skipped"]) == 2
        saved = json.loads((Path(td) / "weekly" / "alice.json").read_text(encoding="utf-8"))
        assert saved["status"] == "approved" and len(saved["highlights"]) == 700 and len(saved["pi_note"]) == 420
        assert len(saved["advice"]) == 2 and isinstance(saved["advice"][0], dict)
        assert saved["advice"][0]["title"] == "合并碎作业" and len(saved["advice"][0]["evidence"]) == 400 and len(saved["advice"][0]["action"]) == 400 and saved["advice"][0]["benefit"] == "预计节省 50% 排队开销"
        assert saved["advice"][1] == "兼容纯字符串建议2"
        proj_root = Path(td) / "proj"
        (proj_root / "alice" / "from-epyc").mkdir(parents=True)
        (proj_root / "alice" / "from-epyc" / "run_20261224_invalid").mkdir()
        (proj_root / "alice" / "from-epyc" / "R.sqsh").write_bytes(b"sq")
        (proj_root / "alice" / "top_old_bak").mkdir()
        lay = _scan_project_layout_local(["alice"], project_roots=(("pool2p", str(proj_root)),))
        assert "pool2p" in lay["alice"]
        assert any("from-epyc/R.sqsh" in x for x in lay["alice"]["pool2p"]["sqsh"])
        assert any("run_20261224_invalid" in x for x in lay["alice"]["pool2p"]["suspect_dirs"])
        assert any("top_old_bak" in x for x in lay["alice"]["pool2p"]["suspect_dirs"])
        assert any("from-epyc/run_20261224_invalid" in x for x in lay["alice"]["pool2p"]["recent_subdirs"])
        fake_key = Path(td) / "id_test"
        fake_key.write_text("dummy", encoding="utf-8")
        cmd_key = _build_edge_ssh_cmd("192.0.2.29", str(fake_key), "cHJpbnQoMSk=")
        assert "-i" in cmd_key and str(fake_key) in cmd_key and not any("sudo -n" in c for c in cmd_key)
        cmd_fb = _build_edge_ssh_cmd("192.0.2.29", str(Path(td) / "missing_key"), "cHJpbnQoMSk=")
        assert "-i" not in cmd_fb and any("sudo -n" in c for c in cmd_fb)
    print("PASS opl-member-evidence self-test: sacct daily/mem_eff, rfiles hotspots, project_layout, ssh cmd builder, structured advice & atomic batch write verified.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only member evidence collector & AI advice batch writer")
    parser.add_argument("--days", type=int, default=7)
    parser.add_argument("--user", default="", help="Comma-separated canonical usernames")
    parser.add_argument("--accounts", default=DEFAULT_ACCOUNTS)
    parser.add_argument("--identity", default=DEFAULT_IDENTITY)
    parser.add_argument("--cost-ledger", default=DEFAULT_COST_LEDGER)
    parser.add_argument("--metering-db", default=DEFAULT_METERING_DB)
    parser.add_argument("--skip-edge-ssh", action="store_true")
    parser.add_argument("--edge-host", default=DEFAULT_EDGE_HOST)
    parser.add_argument("--collector-key", default=DEFAULT_COLLECTOR_KEY)
    parser.add_argument("--write-advice-batch", action="store_true")
    parser.add_argument("--cadence", choices=["weekly", "monthly"], default="weekly")
    parser.add_argument("--advice-dir", default=DEFAULT_ADVICE_DIR)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    if args.write_advice_batch:
        raw_in = sys.stdin.read()
        data = json.loads(raw_in)
        res = write_advice_batch(data, cadence=args.cadence, advice_dir=args.advice_dir)
        print(json.dumps(res, ensure_ascii=False))
        return 0

    uf = [x.strip() for x in args.user.split(",") if x.strip()] if args.user else None
    ev = collect_evidence(
        days=max(1, min(60, args.days)),
        user_filter=uf,
        accounts_path=args.accounts,
        identity_path=args.identity,
        cost_ledger_path=args.cost_ledger,
        metering_db_path=args.metering_db,
        skip_edge_ssh=args.skip_edge_ssh,
        edge_host=args.edge_host,
        collector_key=args.collector_key,
    )
    print(json.dumps(ev, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
