#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Plane D (15-minute Accounting Plane): Cost Ledger & Token Usage Aggregator.

Sole writer (`SM-R2`) of `/var/lib/opl-cluster-metering/usage-ledger.db` (SQLite WAL)
and `/run/opl-cluster-cost-ledger.json` (`/data/iso-repo/cost-ledger.json`).

Decouples Slurm `sacct`, SQLite metering rollups, and external Gateway Token HTTP sync
from the real-time `compute-live` hot path. External Gateway sync timeouts or HTTP
errors gracefully degrade `domains.tokenSync.status = "stale"` without blocking
either `compute-live` or the local `cost-ledger` snapshot.
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import datetime as dt
import importlib.util
import json
import os
import re
import socket
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence, Tuple

import urllib.parse

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import opl_cloud_cost  # noqa: E402
import opl_cluster_config  # noqa: E402
import opl_compute_contract_v2 as contract_v2  # noqa: E402

_CLUSTER_CFG = opl_cluster_config.load_cluster_config()
_EDGE_CFG = _CLUSTER_CFG.get("edge") or {}
_TELEM_PATHS = ((_CLUSTER_CFG.get("telemetry") or {}).get("paths")) or {}
DEFAULT_STORAGE_FACTS_FILE = str(_TELEM_PATHS.get("storageFacts") or "/var/cache/opl-storage-facts.json")
FALLBACK_STORAGE_FACTS_FILE = str(_TELEM_PATHS.get("fallbackStorageFacts") or DEFAULT_STORAGE_FACTS_FILE)
DEFAULT_COMPUTE_SNAPSHOT_FILE = str(
    _TELEM_PATHS.get("fallbackComputeSnapshot") or _TELEM_PATHS.get("computeSnapshot") or "/run/opl-compute-status.json"
)
FALLBACK_COMPUTE_SNAPSHOT_FILE = str(_TELEM_PATHS.get("computeSnapshot") or DEFAULT_COMPUTE_SNAPSHOT_FILE)
_GOV_POLICY_DOC = opl_cluster_config.load_policy("governance", _CLUSTER_CFG) or {}
_BG_POL = _GOV_POLICY_DOC.get("budgetGuard") or {}
DEFAULT_BUDGET_STATUS_FILE = str(
    _BG_POL.get("statusJsonOut") or _TELEM_PATHS.get("budgetStatusSnapshot") or "/run/opl-budget-status.json"
)
FALLBACK_BUDGET_STATUS_FILE = str(
    _BG_POL.get("fallbackStatusJsonOut")
    or _TELEM_PATHS.get("fallbackBudgetStatusSnapshot")
    or "/data/iso-repo/budget-status.json"
)
DEFAULT_QOS_BOOST_STATE_FILE = str(
    os.path.join(
        str(((_GOV_POLICY_DOC.get("qosBoost") or {}).get("stateDir")) or "/var/lib/opl-qos-boost"),
        "state.json",
    )
)
DEFAULT_OUTBOUND_PROXY_URL = str(_EDGE_CFG.get("outboundProxyUrl") or "").strip()


def _load_compute_module():
    target_path = os.path.join(SCRIPT_DIR, "collect_compute_status.py")
    spec = importlib.util.spec_from_file_location("collect_compute_status_mod", target_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Unable to load collect-compute-status.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _read_json_if_exists(path_str: str) -> Optional[Dict[str, Any]]:
    if not path_str or not os.path.isfile(path_str):
        return None
    try:
        with open(path_str, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _extract_gpu_observations_from_snapshot(
    compute_snap: Optional[Dict[str, Any]],
    cleaner: Any,
) -> Tuple[Dict[Tuple[str, str], float], Dict[Tuple[str, str], float], List[Dict[str, Any]]]:
    hold_obs: Dict[Tuple[str, str], float] = {}
    obs_obs: Dict[Tuple[str, str], float] = {}
    if not compute_snap:
        return hold_obs, obs_obs, []
    nodes = compute_snap.get("nodes") or compute_snap.get("pveHosts") or []
    for node in nodes:
        if not node.get("ok"):
            continue
        if node.get("nodeMode") == "inference_service":
            continue
        nid = str(node.get("nodeId") or node.get("id") or "")
        for g in node.get("gpus") or []:
            gst = str(g.get("state") or "")
            if gst in ("service", "resident_service"):
                continue
            gmodel = opl_cloud_cost.classify_gpu_model(g.get("name", ""), "", nid)
            owner_details = g.get("ownerDetails") or []
            member_users = []
            for od in owner_details:
                if od.get("serviceName") or od.get("source") == "service" or od.get("kind") in ("service", "shared_unattributed"):
                    continue
                raw_uid = str(od.get("userId") or od.get("account") or od.get("userKey") or "").strip()
                if not raw_uid or " (" in raw_uid or raw_uid == "service":
                    continue
                u = cleaner.normalize_username(raw_uid)
                if u and not cleaner.is_ignored(u) and not cleaner.is_retired_excluded(u) and u not in cleaner.shared_accounts:
                    member_users.append(u)
            if not member_users:
                continue
            share = 1.0 / float(len(member_users))
            if gst == "hold":
                for u in member_users:
                    hold_obs[(u, gmodel)] = hold_obs.get((u, gmodel), 0.0) + share
            if gst in ("active", "hold"):
                for u in member_users:
                    obs_obs[(u, gmodel)] = obs_obs.get((u, gmodel), 0.0) + share
    return hold_obs, obs_obs, nodes


def _parse_boost_tres_summary(raw_tres: Any) -> str:
    txt = str(raw_tres or "").strip()
    if not txt:
        return ""
    parts: List[str] = []
    for tok in txt.split(","):
        if "=" not in tok:
            continue
        k, v = tok.split("=", 1)
        k = k.strip().lower()
        v = v.strip()
        if k.startswith("gres/gpu") and v:
            parts.append(f"{v}卡")
    if parts:
        return " ".join(parts)
    for tok in txt.split(","):
        if "=" not in tok:
            continue
        k, v = tok.split("=", 1)
        k = k.strip().lower()
        v = v.strip()
        if k == "cpu" and v:
            parts.append(f"{v}核")
        elif k == "mem" and v:
            parts.append(v)
    return " ".join(parts) or txt


def _parse_tres_counts(tres_str: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {"gpus": None, "cpus": None, "mem": ""}
    txt = str(tres_str or "").strip()
    if not txt:
        return out
    for tok in txt.split(","):
        if "=" not in tok:
            continue
        k, v = tok.split("=", 1)
        k = k.strip().lower()
        v = v.strip()
        if not v:
            continue
        if k.startswith("gres/gpu"):
            try:
                out["gpus"] = int(v)
            except Exception:
                pass
        elif k == "cpu":
            try:
                out["cpus"] = int(v)
            except Exception:
                pass
        elif k == "mem":
            out["mem"] = v
    return out


def _load_active_qos_boosts(state_path: str) -> Dict[str, Dict[str, Any]]:
    doc = _read_json_if_exists(state_path)
    if not isinstance(doc, dict):
        return {}
    raw_items = (
        doc.get("records")
        if isinstance(doc.get("records"), dict)
        else (
            doc.get("grants")
            if isinstance(doc.get("grants"), dict)
            else (doc.get("boosts") if isinstance(doc.get("boosts"), dict) else {})
        )
    )
    if not isinstance(raw_items, dict):
        return {}
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for _k, item in raw_items.items():
        if not isinstance(item, dict):
            continue
        st = str(item.get("state") or item.get("status") or "").strip().lower()
        if st not in ("active", "draining"):
            continue
        uname = str(item.get("user") or item.get("username") or "").strip()
        if not uname:
            continue
        bp = item.get("boost_params") if isinstance(item.get("boost_params"), dict) else {}
        boost_spec = item.get("boost") if isinstance(item.get("boost"), dict) else {}
        max_tres = str(
            bp.get("MaxTRESPerUser")
            or bp.get("max_tres_per_user")
            or item.get("applied_grp_tres")
            or boost_spec.get("max_tres_per_user")
            or boost_spec.get("MaxTRESPerUser")
            or item.get("max_tres_per_user")
            or item.get("maxTres")
            or ""
        ).strip()
        base_qos_spec = ((item.get("baseline") or {}).get("base_qos_spec") or {}) if isinstance(item.get("baseline"), dict) else {}
        base_max_tres = str(base_qos_spec.get("max_tres_pu") or "").strip()
        summary = _parse_boost_tres_summary(max_tres) or str(item.get("boost_qos") or item.get("qos") or "临时提权")
        gpu_grant_label = str(item.get("gpu_grant_label") or "").strip()
        if gpu_grant_label:
            summary = f"{summary}·{gpu_grant_label}"
        cand = {
            "qos": str(item.get("boost_qos") or item.get("qos") or ""),
            "summary": summary,
            "maxTres": max_tres,
            "baseMaxTres": base_max_tres,
            "partition": str(item.get("partition") or "").strip(),
            "gpuGrantMode": str(item.get("gpu_grant_mode") or "").strip(),
            "gpuGrantLabel": gpu_grant_label,
            "allowedGpuLabel": str(item.get("allowed_gpu_label") or "").strip(),
            "deniedPartitions": [str(p).strip() for p in (item.get("denied_partitions") or []) if str(p).strip()],
            "allowedPartitions": [str(p).strip() for p in (item.get("allowed_partitions") or []) if str(p).strip()],
            "expiresAt": str(item.get("expires_at") or item.get("expiresAt") or ""),
            "reason": str(item.get("reason") or ""),
            "state": st,
        }
        grouped.setdefault(uname, []).append(cand)
    out: Dict[str, Dict[str, Any]] = {}
    for uname, cands in grouped.items():
        cands.sort(key=lambda c: (c["partition"] == "", c["expiresAt"]), reverse=True)
        primary = dict(cands[0])
        cap_cands = [c for c in cands if c["gpuGrantMode"] or c["deniedPartitions"] or c["allowedPartitions"]]
        if cap_cands:
            denied_sets = [set(c["deniedPartitions"]) for c in cap_cands]
            primary["deniedPartitions"] = sorted(set.intersection(*denied_sets)) if denied_sets else []
            allowed_sets = [set(c["allowedPartitions"]) for c in cap_cands]
            primary["allowedPartitions"] = sorted(set.union(*allowed_sets)) if (allowed_sets and all(allowed_sets)) else []
        out[uname] = primary
    return out


_CUDA_SUBPARTS = ("gpu-3090", "gpu-a100", "gpu-pro6000")
_DEFAULT_TIER_QOS: Dict[str, Tuple[str, bool, Optional[int], Optional[int]]] = {
    "admin": ("admin", True, None, None),
    "internal": ("internal", False, 8, 768),
    "collab_trusted": ("collab_trusted", False, 4, 384),
    "collab_ext": ("collab_ext", False, 1, 32),
}


def _collect_live_access_facts() -> Optional[Dict[str, Any]]:
    """Collect live Slurm partition AllowGroups, FreeIPA group members, and QoS caps (Fail-Open)."""
    def _run(cmd: List[str]) -> Optional[str]:
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
            return res.stdout if res.returncode == 0 else None
        except Exception:
            return None

    part_txt = _run(["scontrol", "show", "partition", "-o"])
    qos_txt = _run(["sacctmgr", "-n", "-P", "show", "qos", "format=Name,Priority,MaxTRESPU,MaxJobsPU,MaxWall"])
    if not part_txt or not qos_txt:
        return None

    partitions: Dict[str, Optional[set]] = {}
    all_groups: set = set()
    for ln in part_txt.splitlines():
        pname = ""
        allow_raw = "ALL"
        for tok in ln.split():
            if tok.startswith("PartitionName="):
                pname = tok.split("=", 1)[1].strip()
            elif tok.startswith("AllowGroups="):
                allow_raw = tok.split("=", 1)[1].strip()
        if not pname:
            continue
        if not allow_raw or allow_raw.upper() == "ALL":
            partitions[pname] = None
        else:
            gs = {g.strip() for g in allow_raw.split(",") if g.strip()}
            partitions[pname] = gs
            all_groups.update(gs)
    if not partitions:
        return None

    group_members: Dict[str, set] = {}
    if all_groups:
        grp_txt = _run(["getent", "group", *sorted(all_groups)])
        if grp_txt:
            for ln in grp_txt.splitlines():
                parts = ln.split(":")
                if len(parts) >= 4 and parts[0].strip():
                    group_members[parts[0].strip()] = {m.strip() for m in parts[3].split(",") if m.strip()}

    default_accounts: Dict[str, str] = {}
    user_txt = _run(["sacctmgr", "-n", "-P", "show", "user", "format=User,DefaultAccount"])
    if user_txt:
        for ln in user_txt.splitlines():
            parts = ln.split("|")
            if len(parts) >= 2 and parts[0].strip():
                default_accounts[parts[0].strip()] = parts[1].strip()

    base_assoc: Dict[str, Dict[str, str]] = {}
    part_assocs: Dict[str, Dict[str, Dict[str, str]]] = {}
    assoc_txt = _run(["sacctmgr", "-n", "-P", "show", "assoc", "format=Account,User,Partition,DefaultQOS,GrpTRES"])
    if assoc_txt:
        raw_base_by_user: Dict[str, List[Dict[str, str]]] = {}
        for ln in assoc_txt.splitlines():
            parts = ln.split("|")
            if len(parts) < 5:
                continue
            acct, usr, part, dqos, gt = [p.strip() for p in parts[:5]]
            if not usr:
                continue
            row = {"account": acct, "default_qos": dqos, "grp_tres": gt}
            if part:
                part_assocs.setdefault(usr, {})[part] = row
            else:
                raw_base_by_user.setdefault(usr, []).append(row)
        for usr, rows in raw_base_by_user.items():
            def_acct = default_accounts.get(usr, "")
            chosen = next((r for r in rows if def_acct and r["account"] == def_acct), rows[0])
            base_assoc[usr] = chosen

    qos_specs: Dict[str, Dict[str, Any]] = {}
    for ln in qos_txt.splitlines():
        parts = ln.split("|")
        if len(parts) < 5 or not parts[0].strip():
            continue
        qname, qprio, qmt, qmj, qmw = [p.strip() for p in parts[:5]]
        tc = _parse_tres_counts(qmt)
        qos_specs[qname] = {
            "name": qname,
            "priority": qprio,
            "max_tres_pu": qmt,
            "max_gpus": tc["gpus"],
            "max_cpus": tc["cpus"],
            "max_mem": tc["mem"],
            "is_unlimited": (qname == "admin" and not qmt),
        }

    return {
        "partitions": partitions,
        "group_members": group_members,
        "default_accounts": default_accounts,
        "base_assoc": base_assoc,
        "part_assocs": part_assocs,
        "qos_specs": qos_specs,
    }


def _compute_days_left(date_str: str, now_dt: dt.datetime) -> Optional[int]:
    s = str(date_str or "").strip()[:10]
    if not re.match(r"^\d{4}-\d{2}-\d{2}$", s):
        return None
    try:
        y, m, d = [int(x) for x in s.split("-")]
        cst = dt.timezone(dt.timedelta(hours=8))
        today_cst = now_dt.astimezone(cst).date()
        return (dt.date(y, m, d) - today_cst).days
    except Exception:
        return None


def _derive_compute_access(
    uname: str,
    tier: str,
    acct_meta: Dict[str, Any],
    boost_obj: Optional[Dict[str, Any]],
    live_access_facts: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Derive unified '<hardware scope> · <concurrency cap>' access profile."""
    groups_list = [str(g).strip() for g in (acct_meta.get("groups") or ()) if str(g).strip()]
    gset = set(groups_list)
    b_obj = boost_obj if isinstance(boost_obj, dict) else None
    grant_mode = str((b_obj or {}).get("gpuGrantMode") or "").strip().lower()

    # Step A: reachable GPU partitions (live Slurm AllowGroups intersected with effective groups, or inventory fallback)
    if isinstance(live_access_facts, dict) and live_access_facts.get("partitions"):
        source = "live_slurm"
        user_groups = {
            g for g, members in (live_access_facts.get("group_members") or {}).items() if uname in members
        }
        if tier == "admin" or "lab_all_admin" in gset:
            user_groups.add("grp-admin")
        if tier == "internal":
            user_groups.add("grp-internal")
        if tier == "collab_trusted":
            user_groups.add("grp-collab-trusted")
        gpu_parts = {
            p: allow
            for p, allow in (live_access_facts.get("partitions") or {}).items()
            if p == "gpu" or p.startswith("gpu-")
        }
        reachable = {
            p for p, allow in gpu_parts.items() if allow is None or bool(user_groups & allow)
        }
    else:
        source = "inventory_fallback"
        reachable = set()
        if tier in ("admin", "internal") or "lab_all_admin" in gset:
            reachable = {"gpu", "gpu-3090", "gpu-a100", "gpu-pro6000", "gpu-ppu"}
        else:
            if gset & {"pool_ai_a100", "pool_ai_3090", "pool_ai_pro6000"}:
                reachable |= {"gpu", "gpu-3090", "gpu-a100", "gpu-pro6000"}
            if "pool_ai_ppu" in gset:
                reachable.add("gpu-ppu")
        if grant_mode in ("cuda", "3090", "a100", "pro6000"):
            reachable |= {"gpu", "gpu-3090", "gpu-a100", "gpu-pro6000"}
        elif grant_mode == "ppu":
            reachable.add("gpu-ppu")

    # Step B: effective QoS & base concurrency caps
    default_qos = ""
    is_unlimited = False
    base_gpus: Optional[int] = None
    base_cpus: Optional[int] = None
    if isinstance(live_access_facts, dict):
        u_base = (live_access_facts.get("base_assoc") or {}).get(uname) or {}
        default_qos = str(u_base.get("default_qos") or "").strip()
        qspec = (live_access_facts.get("qos_specs") or {}).get(default_qos) or {}
        if default_qos:
            is_unlimited = bool(qspec.get("is_unlimited") or default_qos == "admin")
            base_gpus = qspec.get("max_gpus")
            base_cpus = qspec.get("max_cpus")
    if not default_qos:
        override_qos = str(acct_meta.get("slurmDefaultQos") or "").strip()
        eff_key = override_qos if override_qos in _DEFAULT_TIER_QOS else tier
        default_qos, is_unlimited, base_gpus, base_cpus = _DEFAULT_TIER_QOS.get(eff_key, ("", False, None, None))

    # Apply card-type / partition locks for non-unlimited accounts
    if not is_unlimited and b_obj is not None:
        denied = {str(p).strip() for p in (b_obj.get("deniedPartitions") or []) if str(p).strip()}
        allowed = {str(p).strip() for p in (b_obj.get("allowedPartitions") or []) if str(p).strip()}
        reachable -= denied
        if allowed:
            reachable &= allowed

    # Step C: format unified "<hardware scope> · <concurrency cap>"
    cuda_parts = sorted(p for p in _CUDA_SUBPARTS if p in reachable)
    has_mixed_gpu = "gpu" in reachable
    if len(cuda_parts) == 1 and not has_mixed_gpu:
        cuda_scope = {"gpu-3090": "3090", "gpu-a100": "A100", "gpu-pro6000": "Pro6000"}[cuda_parts[0]]
    elif cuda_parts or has_mixed_gpu:
        cuda_scope = "CUDA"
    else:
        cuda_scope = ""
    has_ppu = "gpu-ppu" in reachable

    b_tres = _parse_tres_counts(str((b_obj or {}).get("maxTres") or ""))
    orig_tres = _parse_tres_counts(str((b_obj or {}).get("baseMaxTres") or ""))
    b_part = str((b_obj or {}).get("partition") or "").strip()
    b_exp = str((b_obj or {}).get("expiresAt") or "").strip()[:10]
    orig_gpus = orig_tres.get("gpus")

    if not cuda_scope and not has_ppu:
        cap = "不限" if is_unlimited else (f"{base_cpus}核" if base_cpus else "")
        label = f"CPU · {cap}" if cap else "CPU"
        base_detail = f"CPU（无加速卡）· 上限 {base_cpus}核" if base_cpus else "CPU（无加速卡）"
        return {
            "label": label,
            "chips": [{"text": label, "kind": "unlimited" if is_unlimited else "cpu", "temp": False}],
            "hasGpu": False,
            "isUnlimited": is_unlimited,
            "source": source,
            "baseDetail": base_detail,
            "specialDetail": "",
            "tempDetail": "",
        }

    cuda_gpus = base_gpus
    ppu_gpus = base_gpus
    cuda_is_temp = False
    ppu_is_temp = False
    special_detail = ""
    temp_detail = ""

    if b_obj is not None:
        is_gen_boost = b_part == ""
        is_cuda_boost = is_gen_boost or b_part in ("gpu", "gpu-3090", "gpu-a100", "gpu-pro6000")
        is_ppu_boost = is_gen_boost or b_part == "gpu-ppu"
        if b_tres.get("gpus") is not None:
            if is_cuda_boost and cuda_scope:
                cuda_gpus = b_tres["gpus"]
                cuda_is_temp = True
            if is_ppu_boost and has_ppu and (b_part == "gpu-ppu" or grant_mode == "ppu"):
                ppu_gpus = b_tres["gpus"]
                ppu_is_temp = True
        if grant_mode in ("cuda", "3090", "a100", "pro6000") and cuda_scope:
            cuda_is_temp = True
        if grant_mode == "ppu" and has_ppu:
            ppu_is_temp = True
        if cuda_is_temp or ppu_is_temp:
            if grant_mode:
                g_cnt = b_tres.get("gpus")
                g_name = {"3090": "RTX 3090", "a100": "A100", "pro6000": "Pro6000", "cuda": "CUDA", "ppu": "PPU"}.get(grant_mode, grant_mode.upper())
                temp_detail = f"临时授权 {g_name}" + (f" · {g_cnt}卡" if g_cnt is not None else "")
            elif orig_gpus is not None and b_tres.get("gpus") is not None and orig_gpus != b_tres["gpus"]:
                temp_detail = f"通用 GPU {orig_gpus}→{b_tres['gpus']}卡"
            else:
                temp_detail = f"临时提权 {b_obj.get('summary') or '已启用'}"
            if b_exp:
                temp_detail = f"{temp_detail}（至 {b_exp}）"

    if has_ppu and isinstance(live_access_facts, dict):
        ppu_assoc = ((live_access_facts.get("part_assocs") or {}).get(uname) or {}).get("gpu-ppu")
        if isinstance(ppu_assoc, dict):
            ppu_qos = str(ppu_assoc.get("default_qos") or "").strip()
            ppu_qspec = (live_access_facts.get("qos_specs") or {}).get(ppu_qos) or {}
            if ppu_qspec.get("max_gpus") is not None:
                ppu_gpus = ppu_qspec["max_gpus"]
                if ppu_qos.startswith("boost_"):
                    ppu_is_temp = True
                elif ppu_qos and ppu_qos != default_qos and ppu_gpus != base_gpus:
                    special_detail = f"gpu-ppu 专项上限 {ppu_gpus}卡（{ppu_qos}）"

    def _cap_lbl(gpus: Optional[int], is_temp: bool) -> str:
        if is_unlimited and not is_temp:
            return "不限"
        if gpus is None:
            return "临时" if is_temp else "不限"
        return f"{gpus}卡(临)" if is_temp else f"{gpus}卡"

    cuda_cap = _cap_lbl(cuda_gpus, cuda_is_temp)
    ppu_cap = _cap_lbl(ppu_gpus, ppu_is_temp)
    chips: List[Dict[str, Any]] = []
    if cuda_scope and has_ppu:
        if cuda_cap == ppu_cap and cuda_is_temp == ppu_is_temp:
            txt = f"{cuda_scope}+PPU · {cuda_cap}"
            chips.append({"text": txt, "kind": "unlimited" if is_unlimited else "gpu", "temp": cuda_is_temp})
            label = txt
        else:
            c_txt = f"{cuda_scope} · {cuda_cap}"
            p_txt = f"PPU · {ppu_cap}"
            chips.append({"text": c_txt, "kind": "unlimited" if (is_unlimited and not cuda_is_temp) else "gpu", "temp": cuda_is_temp})
            chips.append({"text": p_txt, "kind": "unlimited" if (is_unlimited and not ppu_is_temp) else "gpu", "temp": ppu_is_temp})
            label = f"{c_txt} / {p_txt}"
    elif cuda_scope:
        txt = f"{cuda_scope} · {cuda_cap}"
        chips.append({"text": txt, "kind": "unlimited" if (is_unlimited and not cuda_is_temp) else "gpu", "temp": cuda_is_temp})
        label = txt
    else:
        txt = f"PPU · {ppu_cap}"
        chips.append({"text": txt, "kind": "unlimited" if (is_unlimited and not ppu_is_temp) else "gpu", "temp": ppu_is_temp})
        label = txt

    disp_base_gpus = orig_gpus if (orig_gpus is not None and not grant_mode) else base_gpus
    if is_unlimited:
        base_detail = "全分区（CUDA+PPU，含 CPU）· 无卡数上限（门禁豁免）"
    elif grant_mode:
        base_cpu_txt = f"（{base_cpus}核）" if base_cpus else ""
        base_detail = f"基础 CPU{base_cpu_txt} + 临时授权 {cuda_scope or 'PPU'}"
    else:
        hw_txt = f"{cuda_scope}+PPU" if (cuda_scope and has_ppu) else (cuda_scope or "PPU")
        cap_bits = []
        if disp_base_gpus is not None:
            cap_bits.append(f"{disp_base_gpus}卡")
        if base_cpus is not None:
            cap_bits.append(f"{base_cpus}核")
        base_detail = f"基础 {hw_txt}（含 CPU）" + (f" · 上限 {' / '.join(cap_bits)}" if cap_bits else "")

    return {
        "label": label,
        "chips": chips,
        "hasGpu": True,
        "isUnlimited": is_unlimited,
        "source": source,
        "baseDetail": base_detail,
        "specialDetail": special_detail,
        "tempDetail": temp_detail,
    }


def _build_governance_obj(
    *,
    uname: str,
    tier: str,
    acct_meta: Dict[str, Any],
    budget_obj: Optional[Dict[str, Any]],
    boost_obj: Optional[Dict[str, Any]],
    now_utc: dt.datetime,
    live_access_facts: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    hard_exp = str(acct_meta.get("expiresAt") or "").strip()[:10]
    review_d = str(acct_meta.get("reviewDate") or "").strip()[:10]
    bud_end = str((budget_obj or {}).get("endDate") or "").strip()[:10] if isinstance(budget_obj, dict) else ""

    if hard_exp:
        expiry_mode = "hard_expiry"
        expires_at: Optional[str] = hard_exp
        days_left = _compute_days_left(hard_exp, now_utc)
        expiry_label = f"至 {hard_exp}"
    elif review_d:
        expiry_mode = "review"
        expires_at = review_d
        days_left = _compute_days_left(review_d, now_utc)
        expiry_label = f"复核 {review_d}"
    elif bud_end:
        expiry_mode = "review"
        expires_at = bud_end
        days_left = _compute_days_left(bud_end, now_utc)
        expiry_label = f"复核 {bud_end}"
    else:
        expiry_mode = "long_term"
        expires_at = None
        days_left = None
        expiry_label = "长期"

    if isinstance(budget_obj, dict) and float(budget_obj.get("budgetYuan") or 0.0) > 0.0:
        b_mode = str(budget_obj.get("action") or "warn_only")
        b_spent = float(budget_obj.get("spentYuan") or 0.0)
        b_lim = float(budget_obj.get("budgetYuan") or 0.0)
        budget_label = f"¥{b_spent:,.0f} / ¥{b_lim:,.0f}"
        bud_out: Optional[Dict[str, Any]] = dict(budget_obj)
    else:
        b_mode = "unlimited"
        budget_label = "预算不限"
        bud_out = None

    access_obj = _derive_compute_access(uname, tier, acct_meta, boost_obj, live_access_facts=live_access_facts)
    clean_boost: Optional[Dict[str, Any]] = None
    if isinstance(boost_obj, dict):
        clean_boost = {
            k: boost_obj[k]
            for k in ("qos", "summary", "maxTres", "gpuGrantMode", "gpuGrantLabel", "expiresAt", "reason", "state")
            if k in boost_obj
        }

    return {
        "expiryMode": expiry_mode,
        "expiresAt": expires_at,
        "daysLeft": days_left,
        "expiryLabel": expiry_label,
        "gpuCapability": access_obj["label"],
        "computeAccess": access_obj,
        "budgetMode": b_mode,
        "budgetLabel": budget_label,
        "budget": bud_out,
        "qosBoost": clean_boost,
    }


def build_cost_ledger_payload(
    *,
    cfg: Dict[str, Any],
    cleaner: Any,
    cmod: Any,
    storage_facts: Optional[Dict[str, Any]],
    compute_snap: Optional[Dict[str, Any]],
    ledger_db_path: Optional[str],
    record_metering: bool,
    rates_cfg: Dict[str, Any],
    identity_map: Dict[str, str],
    gateway_env_file: str,
    account_meta: Optional[Dict[str, Dict[str, Any]]] = None,
    budget_status_override: Optional[Dict[str, Any]] = None,
    qos_boost_state_file: str = DEFAULT_QOS_BOOST_STATE_FILE,
    qos_boosts_override: Optional[Dict[str, Dict[str, Any]]] = None,
    live_access_facts: Optional[Dict[str, Any]] = None,
    now_dt: Optional[dt.datetime] = None,
    sacct_text: Optional[str] = None,
) -> Dict[str, Any]:
    now_utc = now_dt or dt.datetime.now(dt.timezone.utc)
    now_epoch = now_utc.timestamp()
    now_iso = now_utc.replace(microsecond=0).isoformat().replace("+00:00", "Z")

    sf = storage_facts or {}
    sf_ts = sf.get("collectedAt")
    sf_age = None
    if sf_ts:
        parsed_sf = contract_v2.parse_iso_utc_epoch(sf_ts)
        if parsed_sf is not None:
            sf_age = max(0, int(round(now_epoch - parsed_sf)))
    if not storage_facts:
        storage_domain = contract_v2.build_domain_status("unavailable", None, now_epoch, "storage_facts_missing", stale_after_sec=1200)
    elif sf_age is not None and sf_age > 1800:
        storage_domain = contract_v2.build_domain_status("stale", sf_ts, now_epoch, "storage_facts_stale", stale_after_sec=1200)
    else:
        storage_domain = contract_v2.build_domain_status("ok", sf_ts, now_epoch, stale_after_sec=1200)

    shared_volumes = [contract_v2.enrich_storage_volume_v2(v) for v in (sf.get("sharedVolumes") or [])]
    extra_user_storage = list(sf.get("extraUserStorage") or [])
    public_dfs_items = list(sf.get("publicIcfsItems") or [])

    st_targets = cfg.get("storageTargets") or {}
    warm_pkeys: List[str] = []
    for k_sf in sf.keys():
        if k_sf.endswith("UserStorage") and k_sf != "extraUserStorage":
            pk = k_sf[: -len("UserStorage")]
            if pk and pk not in warm_pkeys:
                warm_pkeys.append(pk)
    for pk, pv in st_targets.items():
        if pk not in ("zfsPools", "dellArchiveGroup") and isinstance(pv, dict) and pk not in warm_pkeys:
            warm_pkeys.append(pk)
    warm_pkeys.sort(key=lambda k: (0 if "2" in k else 1, k))

    # Merge any local ZFS user storage items from latest compute snapshot
    live_users_by_id: Dict[str, Dict[str, Any]] = {}
    local_vols_from_compute: List[Dict[str, Any]] = []
    if compute_snap:
        for urec in compute_snap.get("userResources") or []:
            uid = str(urec.get("account") or urec.get("userId") or "").strip()
            if uid:
                live_users_by_id[uid] = urec
        for sv in compute_snap.get("storageVolumes") or []:
            if sv.get("poolRole") == "local_scratch":
                local_vols_from_compute.append(contract_v2.enrich_storage_volume_v2(sv))

    all_volumes = shared_volumes + local_vols_from_compute

    # Build per-user collapsed storage breakdown & (shared_gib, local_gib) split
    raw_user_storage: Dict[str, List[Dict[str, Any]]] = {}
    pools_cfg = (cmod._CLUSTER_CFG.get("storagePools") or {}) if hasattr(cmod, "_CLUSTER_CFG") else {}
    warm_pool_records: List[Tuple[str, str, Dict[str, float], Dict[str, float]]] = []
    for pk in warm_pkeys:
        t_spec = st_targets.get(pk) if isinstance(st_targets.get(pk), dict) else {}
        p_spec = pools_cfg.get(pk) if isinstance(pools_cfg.get(pk), dict) else {}
        p_label = str(t_spec.get("label") or p_spec.get("fullTitle") or p_spec.get("shortTitle") or pk)
        p_short = str(p_spec.get("shortTitle") or t_spec.get("shortTitle") or re.sub(r"\s*\([^)]*\)", "", p_label).strip() or pk)
        p_skey_base = str(t_spec.get("sharedKey") or f"shared:{pk}")
        u_stor = dict(sf.get(f"{pk}UserStorage") or {})
        u_quot = dict(sf.get(f"{pk}UserQuotas") or {})
        warm_pool_records.append((pk, p_label, u_stor, u_quot))
        for uname, gib in u_stor.items():
            norm_u = cleaner.normalize_username(uname)
            if not norm_u or cleaner.is_ignored(norm_u) or cleaner.is_retired_excluded(norm_u) or norm_u in cleaner.shared_accounts:
                continue
            item: Dict[str, Any] = {
                "volumeId": f"vol-shared-{pk}",
                "shortTitle": p_short,
                "label": p_label,
                "usedGib": round(float(gib), 2),
                "sharedKey": f"{p_skey_base}:{norm_u}",
                "tier": "shared",
            }
            if float(u_quot.get(norm_u) or 0.0) > 0.0:
                item["quotaGib"] = round(float(u_quot[norm_u]), 2)
            raw_user_storage.setdefault(norm_u, []).append(item)

    def _is_local_storage_item(item_dict: Dict[str, Any], skey_val: str) -> bool:
        if item_dict.get("tier") == "local" or item_dict.get("nodeId"):
            return True
        if skey_val.startswith(("local:", "zfs:ai-", "zfs:cpu-", "zfs:app-")):
            return True
        lbl_val = str(item_dict.get("label") or "")
        return bool(re.match(r"^(?:ai|cpu|app)-[a-z0-9-]+:/", lbl_val))

    for s_extra in extra_user_storage:
        norm_eu = cleaner.normalize_username(s_extra.get("user") or "")
        if not norm_eu or cleaner.is_ignored(norm_eu) or cleaner.is_retired_excluded(norm_eu) or norm_eu in cleaner.shared_accounts:
            continue
        skey_e = str(s_extra.get("sharedKey") or f"extra:{s_extra.get('label')}:{norm_eu}")
        tier_e = "local" if _is_local_storage_item(s_extra, skey_e) else "shared"
        raw_user_storage.setdefault(norm_eu, []).append(
            {
                "label": s_extra["label"],
                "shortTitle": str(s_extra.get("shortTitle") or s_extra["label"]),
                "usedGib": round(float(s_extra["usedGib"]), 2),
                "sharedKey": skey_e,
                "tier": tier_e,
            }
        )

    # Deduplicate-merge any local ZFS / storageBreakdown items from compute_snap so shared + local ZFS never overwrite each other
    for live_uid, live_urec in live_users_by_id.items():
        norm_lu = cleaner.normalize_username(live_uid)
        if not norm_lu or cleaner.is_ignored(norm_lu) or cleaner.is_retired_excluded(norm_lu) or norm_lu in cleaner.shared_accounts:
            continue
        existing_keys = {str(x.get("sharedKey") or x.get("label") or "") for x in raw_user_storage.get(norm_lu, [])}
        for sb in live_urec.get("storageBreakdown") or []:
            if not isinstance(sb, dict) or float(sb.get("usedGib") or 0.0) <= 0.0:
                continue
            sb_skey = str(sb.get("sharedKey") or "")
            # Skip shared dfs items when storage_facts already provided authoritative readings
            _sp_shared_pfx = tuple(
                str(x).strip()
                for x in (((_CLUSTER_CFG.get("telemetry") or {}).get("storageProbe") or {}).get("sharedKeyPrefixes") or ("dfs:dfs_pool2", "nfs:dfs_pool1"))
                if str(x).strip()
            )
            _warm_vol_ids = {f"vol-shared-{pk}" for pk in warm_pkeys} | {"vol-shared-pool1p", "vol-shared-pool2p"}
            if storage_facts and (sb_skey.startswith(_sp_shared_pfx) or sb.get("volumeId") in _warm_vol_ids):
                continue
            dedup_k = sb_skey or str(sb.get("label") or "")
            if not dedup_k or dedup_k in existing_keys:
                continue
            existing_keys.add(dedup_k)
            tier_sb = "local" if _is_local_storage_item(sb, sb_skey) else str(sb.get("tier") or "shared")
            raw_user_storage.setdefault(norm_lu, []).append(
                {
                    **sb,
                    "shortTitle": str(sb.get("shortTitle") or sb.get("label") or ""),
                    "usedGib": round(float(sb["usedGib"]), 2),
                    "sharedKey": sb_skey or f"snap:{sb.get('label')}:{norm_lu}",
                    "tier": tier_sb,
                }
            )

    user_collapsed_storage: Dict[str, List[Dict[str, Any]]] = {}
    user_storage_split: Dict[str, Tuple[float, float]] = {}
    for uname, items in raw_user_storage.items():
        collapsed = cmod._collapse_user_storage_items(items)
        user_collapsed_storage[uname] = collapsed
        sh_g = round(sum(float(x["usedGib"]) for x in collapsed if x.get("tier") != "local"), 2)
        lo_g = round(sum(float(x["usedGib"]) for x in collapsed if x.get("tier") == "local"), 2)
        if sh_g > 0.0 or lo_g > 0.0:
            user_storage_split[uname] = (sh_g, lo_g)

    # Bounded external Gateway Token sync (isolated into domains.tokenSync)
    token_domain = contract_v2.build_domain_status("ok", now_iso, now_epoch, stale_after_sec=1800)
    if record_metering and ledger_db_path and identity_map:
        if gateway_env_file and os.path.isfile(gateway_env_file):
            cmod.load_env_file(gateway_env_file)
        gw_url = os.environ.get("GATEWAY_METERING_URL", "").strip()
        gw_token = os.environ.get("GATEWAY_METERING_TOKEN", "").strip()
        gw_proxy = os.environ.get("GATEWAY_METERING_PROXY", "").strip()
        if not gw_proxy and gw_url and DEFAULT_OUTBOUND_PROXY_URL:
            try:
                parsed_px = urllib.parse.urlsplit(DEFAULT_OUTBOUND_PROXY_URL)
                if parsed_px.hostname and parsed_px.port:
                    sock = socket.create_connection((parsed_px.hostname, int(parsed_px.port)), timeout=1.0)
                    sock.close()
                    gw_proxy = DEFAULT_OUTBOUND_PROXY_URL
            except Exception:
                gw_proxy = ""
        if gw_url and gw_token:
            sync_res = opl_cloud_cost.sync_gateway_token_usage(
                db_path=ledger_db_path,
                now_epoch=now_epoch,
                identity_map=identity_map,
                gateway_url=gw_url,
                gateway_token=gw_token,
                proxy_url=gw_proxy,
                min_interval_sec=300,
                timeout_sec=6.0,
                aliases=cleaner.aliases,
                excluded_users=cleaner.retired_excluded_users,
            )
            if not sync_res.get("synced") and sync_res.get("reason") not in ("throttled", "ok", None):
                token_domain = contract_v2.build_domain_status(
                    "stale",
                    sync_res.get("syncedAt"),
                    now_epoch,
                    str(sync_res.get("reason") or "gateway_sync_skipped"),
                    stale_after_sec=1800,
                )
        else:
            token_domain = contract_v2.build_domain_status("unavailable", None, now_epoch, "gateway_credentials_unconfigured", stale_after_sec=1800)

    gpu_hold_obs, gpu_obs_obs, snap_nodes = _extract_gpu_observations_from_snapshot(compute_snap, cleaner)
    cloud_cost = opl_cloud_cost.compute_cloud_cost_report(
        now_epoch=now_epoch,
        user_storage_split=user_storage_split,
        sacct_text=sacct_text,
        ledger_db_path=ledger_db_path,
        rates=rates_cfg,
        aliases=cleaner.aliases,
        excluded_users=cleaner.cost_excluded_users,
        public_dfs_items=public_dfs_items,
        shared_volumes=all_volumes,
        pve_hosts=snap_nodes,
        gpu_hold_observations=gpu_hold_obs,
        gpu_observed_observations=gpu_obs_obs,
        record_db=bool(record_metering and ledger_db_path),
        gateway_linked_users=set(identity_map.values()) if identity_map else None,
        max_gpu_interval_sec=1200.0,
    )

    win_keys = ("7d", "month", "30d", "all")
    windows_map = cloud_cost.get("windows") or {}
    billed_users = set()
    for wk in win_keys:
        billed_users.update(((windows_map.get(wk) or {}).get("byUser") or {}).keys())

    all_candidate_users = sorted(set(user_collapsed_storage.keys()) | set(live_users_by_id.keys()) | billed_users)
    budget_by_user: Dict[str, Any] = {}
    budget_doc = (
        budget_status_override
        if isinstance(budget_status_override, dict)
        else (_read_json_if_exists(DEFAULT_BUDGET_STATUS_FILE) or _read_json_if_exists(FALLBACK_BUDGET_STATUS_FILE))
    )
    if isinstance(budget_doc, dict):
        b_gen_ep = float(budget_doc.get("generatedEpoch") or 0.0)
        b_max_age = float(budget_doc.get("staleMaxAgeSec") or 3600.0)
        if b_gen_ep > 0.0 and abs(now_epoch - b_gen_ep) <= b_max_age * 2.0 and isinstance(budget_doc.get("byUser"), dict):
            budget_by_user = budget_doc["byUser"]
    acct_meta_map = account_meta if isinstance(account_meta, dict) else {}
    boost_by_user = qos_boosts_override if isinstance(qos_boosts_override, dict) else _load_active_qos_boosts(qos_boost_state_file)
    user_resources: List[Dict[str, Any]] = []
    for uname in all_candidate_users:
        if not uname or cleaner.is_ignored(uname) or cleaner.is_retired_excluded(uname) or cleaner.is_ops_viewer_only(uname) or uname in cleaner.shared_accounts:
            continue
        live_u = live_users_by_id.get(uname) or {}
        s_items = list(user_collapsed_storage.get(uname) or [])
        storage_gib = round(sum(float(x.get("usedGib") or 0.0) for x in s_items), 2) if s_items else (0.0 if storage_facts else None)

        billing_by_win: Dict[str, Any] = {}
        has_nonzero_billing = False
        for wk in win_keys:
            ub = ((windows_map.get(wk) or {}).get("byUser") or {}).get(uname)
            if ub:
                billing_by_win[wk] = ub
                if (ub.get("totalYuan") or 0.0) > 0.0 or (ub.get("storageMonthlyYuan") or 0.0) > 0.0 or (ub.get("tokenRequests") or 0) > 0:
                    has_nonzero_billing = True

        cpu_cores = float(live_u.get("cpuCoresUsed") or 0.0)
        mem_gib = float(live_u.get("memUsedGib") or 0.0)
        gpu_cards = int(live_u.get("gpuCards") or live_u.get("aiCardCount") or 0)
        gpu_vram_gib = float(live_u.get("gpuVramGib") or live_u.get("aiVramUsedGib") or 0.0)

        if gpu_cards == 0 and gpu_vram_gib == 0.0 and cpu_cores < 0.05 and mem_gib < 0.2 and not s_items and not has_nonzero_billing:
            continue

        tier = cleaner.get_tier(uname)
        display_u = cleaner.format_display_user(uname)
        display_name = cleaner.get_display_name(uname) or uname
        entry: Dict[str, Any] = {
            "userKey": uname,
            "account": uname,
            "user": display_u,
            "userId": uname,
            "displayName": display_name,
            "tier": tier,
            "isDormant": uname in cleaner.dormant_users,
            "roleTag": cmod._build_role_tag(uname, tier, cleaner),
            "cpuCoresUsed": cpu_cores,
            "cpuPct": round(cpu_cores * 100.0, 1),
            "memUsedGib": mem_gib,
            "gpuCards": gpu_cards,
            "aiCardCount": gpu_cards,
            "gpuVramGib": gpu_vram_gib,
            "aiVramUsedGib": gpu_vram_gib,
            "storageUsedGib": storage_gib,
            "procCount": int(live_u.get("procCount") or 0),
            "activeHosts": list(live_u.get("activeHosts") or []),
            "hostUsage": dict(live_u.get("hostUsage") or {}),
            "billing": billing_by_win,
        }
        if s_items:
            entry["storageBreakdown"] = s_items
        quota_candidates = []
        for pool_k, pool_lbl, pool_stor, pool_q in warm_pool_records:
            q_val = float(pool_q.get(uname) or 0.0)
            if q_val > 0.0:
                u_val_s = float(pool_stor.get(uname) or 0.0)
                pct_val = round(min(999.0, (u_val_s / q_val) * 100.0), 1)
                quota_candidates.append((pct_val, q_val, pool_k, pool_lbl, u_val_s))
        if quota_candidates:
            quota_candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)
            best_pct, best_q, best_pool, best_lbl, best_used = quota_candidates[0]
            entry["storageQuota"] = {
                "pool": best_pool,
                "label": best_lbl,
                "usedGib": round(best_used, 2),
                "quotaGib": round(best_q, 2),
                "usedPct": best_pct,
            }
            entry["storageQuotaGib"] = round(best_q, 2)
            entry["storageQuotaPct"] = best_pct
        if live_u.get("topCommand"):
            entry["topCommand"] = live_u["topCommand"]
        u_budget = budget_by_user.get(uname) if isinstance(budget_by_user.get(uname), dict) else None
        if u_budget is not None:
            entry["budget"] = u_budget
        entry["governance"] = _build_governance_obj(
            uname=uname,
            tier=tier,
            acct_meta=acct_meta_map.get(uname) or {},
            budget_obj=u_budget,
            boost_obj=boost_by_user.get(uname),
            now_utc=now_utc,
            live_access_facts=live_access_facts,
        )
        user_resources.append(entry)

    user_resources.sort(
        key=lambda r: (
            ((r.get("billing") or {}).get("7d") or {}).get("totalYuan") or 0.0,
            ((r.get("billing") or {}).get("7d") or {}).get("storageMonthlyYuan") or 0.0,
            r["aiVramUsedGib"],
            r["aiCardCount"],
            r["cpuCoresUsed"],
            r["storageUsedGib"] or 0.0,
        ),
        reverse=True,
    )

    local_short_host = socket.gethostname().split(".")[0] or "ctrl-01"
    raw_cfg_collector = str(cfg.get("collectorHost") or "").strip()
    active_collector = local_short_host if raw_cfg_collector in ("", "auto") else raw_cfg_collector

    return {
        "schemaVersion": 2,
        "collectedAt": now_iso,
        "collectorHost": active_collector,
        "domains": {
            "ledger": contract_v2.build_domain_status("ok", now_iso, now_epoch, stale_after_sec=1800),
            "storageFacts": storage_domain,
            "tokenSync": token_domain,
        },
        "cloudCost": cloud_cost,
        "storageVolumes": all_volumes,
        "userResources": user_resources,
    }


def run_self_test(cmod: Any, cfg: Dict[str, Any], cleaner: Any) -> Dict[str, Any]:
    fake_sf = {
        "schemaVersion": 2,
        "collectedAt": "2026-12-22T00:00:00Z",
        "status": "ok",
        "sharedVolumes": [
            {
                "id": "vol-shared-pool1p",
                "mount": "/pool/pool1p",
                "label": "Pool #1 AI区 (698.5 TiB)",
                "usedGib": 240000.0,
                "totalGib": 715264.0,
                "usedPct": 33.6,
                "poolRole": "ai_primary",
                "sharedKey": "nfs:dfs_pool1",
            }
        ],
        "pool1pUserStorage": {"bob": 1024.0, "ops_viewer_demo": 250.0},
        "pool2pUserStorage": {},
        "pool1pUserQuotas": {"bob": 10240.0},
        "pool2pUserQuotas": {},
        "extraUserStorage": [
            {
                "user": "bob",
                "nodeId": "gpu-tier1-01",
                "label": "gpu-tier1-01:/cache",
                "usedGib": 200.0,
                "sharedKey": "zfs:gpu-tier1-01:cache",
                "tier": "local",
            }
        ],
        "publicIcfsItems": [],
    }
    fake_snap = {
        "userResources": [
            {
                "account": "bob",
                "userId": "bob",
                "storageBreakdown": [
                    {
                        "label": "gpu-tier1-01:/cache",
                        "usedGib": 200.0,
                        "sharedKey": "zfs:gpu-tier1-01:cache",
                    },
                    {
                        "label": "cpu-node-01:/data",
                        "usedGib": 56.0,
                        "sharedKey": "zfs:cpu-node-01:data",
                    },
                ],
            }
        ]
    }
    import tempfile as _tempfile
    rates = opl_cloud_cost.load_rates(cmod.DEFAULT_RATES_PATH)
    now_ref = dt.datetime(2026, 12, 22, 0, 5, 0, tzinfo=dt.timezone.utc)
    fake_budget = {
        "generatedEpoch": now_ref.timestamp(),
        "staleMaxAgeSec": 3600,
        "byUser": {
            "bob": {
                "policyId": "demo-bob",
                "label": "demo-bob",
                "cycle": "monthly",
                "periodLabel": "2026-12 月度",
                "budgetYuan": 5000.0,
                "spentYuan": 1200.0,
                "remainingYuan": 3800.0,
                "usedPct": 24.0,
                "includeToken": False,
                "action": "warn_only",
                "state": "ok",
                "blocked": False,
                "endDate": "2027-06-30",
            }
        },
    }
    with _tempfile.TemporaryDirectory(prefix="opl_cost_boost_test_") as td:
        bp_file = os.path.join(td, "state.json")
        with open(bp_file, "w", encoding="utf-8") as bf:
            json.dump(
                {
                    "schema": 1,
                    "records": {
                        "demo:bob:": {
                            "user": "bob",
                            "state": "active",
                            "boost_qos": "boost_bob",
                            "boost_params": {"MaxTRESPerUser": "cpu=384,gres/gpu=6,mem=1T"},
                            "expires_at": "2027-01-20T12:00:00Z",
                            "reason": "demo boost",
                        }
                    },
                },
                bf,
            )
        parsed_boosts = _load_active_qos_boosts(bp_file)
    assert parsed_boosts["bob"]["summary"] == "6卡", parsed_boosts
    out = build_cost_ledger_payload(
        cfg=cfg,
        cleaner=cleaner,
        cmod=cmod,
        storage_facts=fake_sf,
        compute_snap=fake_snap,
        ledger_db_path=None,
        record_metering=False,
        rates_cfg=rates,
        identity_map={},
        gateway_env_file="",
        account_meta={"bob": {"reviewDate": "2027-06-30", "groups": ["pool_ai_3090"]}},
        budget_status_override=fake_budget,
        qos_boosts_override=parsed_boosts,
        now_dt=now_ref,
        sacct_text="",
    )
    assert out["schemaVersion"] == 2
    assert out["domains"]["ledger"]["status"] == "ok"
    assert "windows" in out["cloudCost"]
    bob_u = next(u for u in out["userResources"] if u["account"] == "bob")
    assert bob_u["governance"]["expiryLabel"] == "复核 2027-06-30"
    assert bob_u["governance"]["gpuCapability"] == "CUDA · 6卡(临)", bob_u["governance"]
    assert bob_u["governance"]["computeAccess"]["chips"][0]["temp"] is True

    # Verify unified '<hardware scope> · <concurrency cap>' profiles incl. PI vs co-admin
    fake_live_facts = {
        "partitions": {
            "cpu": None,
            "gpu": {"grp-admin", "grp-internal", "grp-gpu-cuda"},
            "gpu-3090": {"grp-admin", "grp-internal", "grp-gpu-cuda"},
            "gpu-a100": {"grp-admin", "grp-internal", "grp-gpu-cuda"},
            "gpu-pro6000": {"grp-admin", "grp-internal", "grp-gpu-cuda"},
            "gpu-ppu": {"grp-admin", "grp-internal", "grp-gpu-ppu"},
        },
        "group_members": {
            "grp-admin": {"coadmin"},
            "grp-internal": {"coadmin", "member_int"},
            "grp-gpu-cuda": {"member_tr", "ext_3090"},
            "grp-gpu-ppu": {"member_tr"},
        },
        "base_assoc": {
            "pi_user": {"account": "lab_admin", "default_qos": "admin", "grp_tres": ""},
            "coadmin": {"account": "lab_internal", "default_qos": "internal", "grp_tres": ""},
            "member_int": {"account": "lab_internal", "default_qos": "internal", "grp_tres": ""},
            "member_tr": {"account": "lab_trusted", "default_qos": "boost_tr", "grp_tres": "cpu=384,gres/gpu=6,mem=1T"},
            "ext_cpu": {"account": "lab_external", "default_qos": "collab_ext", "grp_tres": ""},
            "ext_3090": {"account": "lab_external", "default_qos": "boost_ext3090", "grp_tres": "cpu=32,gres/gpu=2,mem=64G"},
        },
        "part_assocs": {
            "member_tr": {"gpu-ppu": {"account": "lab_trusted", "default_qos": "ppu_16g", "grp_tres": ""}},
        },
        "qos_specs": {
            "admin": {"name": "admin", "max_gpus": None, "max_cpus": None, "is_unlimited": True},
            "internal": {"name": "internal", "max_gpus": 8, "max_cpus": 768, "is_unlimited": False},
            "collab_ext": {"name": "collab_ext", "max_gpus": 1, "max_cpus": 32, "is_unlimited": False},
            "ppu_16g": {"name": "ppu_16g", "max_gpus": 16, "max_cpus": 384, "is_unlimited": False},
            "boost_tr": {"name": "boost_tr", "max_gpus": 6, "max_cpus": 384, "is_unlimited": False},
            "boost_ext3090": {"name": "boost_ext3090", "max_gpus": 2, "max_cpus": 32, "is_unlimited": False},
        },
    }
    assert _derive_compute_access("pi_user", "admin", {"groups": ["lab_all_admin"]}, None, fake_live_facts)["label"] == "CUDA+PPU · 不限"
    assert _derive_compute_access("coadmin", "admin", {"groups": ["lab_all_admin"]}, None, fake_live_facts)["label"] == "CUDA+PPU · 8卡"
    assert _derive_compute_access("coadmin", "admin", {"groups": ["lab_all_admin"], "slurmDefaultQos": "internal"}, None, None)["label"] == "CUDA+PPU · 8卡"
    assert _derive_compute_access("member_int", "internal", {"groups": ["pool_ai_3090"]}, None, fake_live_facts)["label"] == "CUDA+PPU · 8卡"
    tr_acc = _derive_compute_access(
        "member_tr",
        "collab_trusted",
        {"groups": []},
        {"summary": "6卡", "maxTres": "cpu=384,gres/gpu=6,mem=1T", "baseMaxTres": "cpu=384,gres/gpu=4,mem=1T", "partition": "", "expiresAt": "2027-01-20T00:00:00Z"},
        fake_live_facts,
    )
    assert tr_acc["label"] == "CUDA · 6卡(临) / PPU · 16卡", tr_acc
    assert _derive_compute_access("ext_cpu", "collab_ext", {"groups": []}, None, fake_live_facts)["label"] == "CPU · 32核"
    ext_acc = _derive_compute_access(
        "ext_3090",
        "collab_ext",
        {"groups": []},
        {"summary": "2卡·仅3090", "maxTres": "cpu=32,gres/gpu=2,mem=64G", "partition": "", "gpuGrantMode": "3090", "deniedPartitions": ["gpu", "gpu-a100", "gpu-pro6000"], "expiresAt": "2027-01-30T00:00:00Z"},
        fake_live_facts,
    )
    assert ext_acc["label"] == "3090 · 2卡(临)", ext_acc
    assert bob_u["governance"]["budgetMode"] == "warn_only" and bob_u["budget"]["budgetYuan"] == 5000.0
    assert bob_u["governance"]["qosBoost"]["summary"] == "6卡"
    assert all(u["account"] != "ops_viewer_demo" for u in out["userResources"]), "ops_viewer_demo must be excluded from cost ledger"
    assert "ops_viewer_demo" not in (((out["cloudCost"].get("windows") or {}).get("month") or {}).get("byUser") or {})
    assert abs(bob_u["storageUsedGib"] - 1280.0) < 0.01, bob_u
    assert len(bob_u["storageBreakdown"]) == 3, bob_u["storageBreakdown"]
    return out


def main() -> int:
    cmod = _load_compute_module()
    parser = argparse.ArgumentParser(description="15m Cost Ledger & Gateway Token Aggregator (Contract v2)")
    parser.add_argument("--config", default=cmod.DEFAULT_CONFIG_PATH)
    parser.add_argument("--accounts-config", default=cmod.DEFAULT_ACCOUNTS_PATH)
    parser.add_argument("--rates-config", default=cmod.DEFAULT_RATES_PATH)
    parser.add_argument("--identity-map", default=cmod.DEFAULT_IDENTITY_MAP_PATH)
    parser.add_argument("--gateway-metering-env", default="")
    parser.add_argument("--metering-db", default=cmod.DEFAULT_METERING_DB)
    parser.add_argument("--no-metering-db", action="store_true")
    parser.add_argument("--storage-facts-file", default=DEFAULT_STORAGE_FACTS_FILE)
    parser.add_argument("--compute-snapshot-file", default=DEFAULT_COMPUTE_SNAPSHOT_FILE)
    parser.add_argument("--qos-boost-state", default=DEFAULT_QOS_BOOST_STATE_FILE)
    parser.add_argument("--out", default="")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    cfg = contract_v2.load_inventory_config(args.config)
    user_tiers = {}
    account_meta: Dict[str, Dict[str, Any]] = {}
    if args.accounts_config and os.path.isfile(args.accounts_config):
        try:
            with open(args.accounts_config, "r", encoding="utf-8") as af:
                for acc in json.load(af).get("accounts") or []:
                    u = str(acc.get("username") or "").strip()
                    t = str(acc.get("tier") or "").strip()
                    if u and t:
                        user_tiers[u] = t
                    if u:
                        account_meta[u] = {
                            "tier": t,
                            "expiresAt": str(acc.get("expiresAt") or "").strip(),
                            "reviewDate": str(acc.get("reviewDate") or "").strip(),
                            "slurmDefaultQos": str(acc.get("slurmDefaultQos") or "").strip(),
                            "groups": list(acc.get("groups") or []),
                        }
        except Exception:
            pass
    cleaner = cmod.AccountCleaner(cfg, user_tiers=user_tiers)

    if args.self_test:
        payload = run_self_test(cmod, cfg, cleaner)
        sys.stderr.write("[collect-cost-ledger] SELF-TEST PASSED.\n")
    else:
        sf = _read_json_if_exists(args.storage_facts_file)
        if sf is None and FALLBACK_STORAGE_FACTS_FILE and args.storage_facts_file != FALLBACK_STORAGE_FACTS_FILE:
            sf = _read_json_if_exists(FALLBACK_STORAGE_FACTS_FILE)
        csnap = _read_json_if_exists(args.compute_snapshot_file)
        if csnap is None and FALLBACK_COMPUTE_SNAPSHOT_FILE and args.compute_snapshot_file != FALLBACK_COMPUTE_SNAPSHOT_FILE:
            csnap = _read_json_if_exists(FALLBACK_COMPUTE_SNAPSHOT_FILE)
        rates = opl_cloud_cost.load_rates(args.rates_config or cmod.DEFAULT_RATES_PATH)
        id_map = opl_cloud_cost.load_identity_map(args.identity_map or cmod.DEFAULT_IDENTITY_MAP_PATH)
        ledger_db = None if args.no_metering_db else (args.metering_db or cmod.DEFAULT_METERING_DB)
        live_access = _collect_live_access_facts()
        payload = build_cost_ledger_payload(
            cfg=cfg,
            cleaner=cleaner,
            cmod=cmod,
            storage_facts=sf,
            compute_snap=csnap,
            ledger_db_path=ledger_db,
            record_metering=bool(ledger_db),
            rates_cfg=rates,
            identity_map=id_map or {},
            gateway_env_file=args.gateway_metering_env,
            account_meta=account_meta,
            qos_boost_state_file=args.qos_boost_state,
            live_access_facts=live_access,
        )

    rendered = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        cmod.atomic_write_text(args.out, rendered)
        cmod.maybe_sync_file_to_ha_peer(args.out)
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    sys.exit(main())
