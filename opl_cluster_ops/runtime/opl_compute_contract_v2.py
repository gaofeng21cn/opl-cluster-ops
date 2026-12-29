#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Shared Compute Snapshot v2 & Cost Ledger v2 contract builders and validators.

Implements the authoritative Contract v2 rules defined in:
- docs/compute-observability-decoupling-ssot.md
- ADR-09 (Four-Plane Decoupled Compute Observability & Contract v2)

Pure Python 3 standard library only.
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import datetime as dt
import json
import os
import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

IDENTITY_DIRECTORY_FILENAME = "identity-directory.json"
COMPUTE_ASSET_METADATA_FILENAME = "compute-asset-metadata.json"
LEGACY_ALIAS_MAP_FILENAME = "account-alias-map.json"
RETIRED_V1_TOP_LEVEL_KEYS = (
    "cloudCost",
    "pveHosts",
    "nodeSlurm",
    "slurm",
    "localNodes",
    "wan",
    "sites",
    "backups",
)


def load_inventory_config(path: Optional[str] = None, repo_root: Optional[str] = None) -> Dict[str, Any]:
    """Loads merged identity directory + compute/storage asset metadata from inventory/."""
    base_repo = repo_root or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    inv_dir = os.path.dirname(os.path.abspath(path)) if path else os.path.join(base_repo, "inventory")
    base_name = os.path.basename(path) if path else ""

    merged: Dict[str, Any] = {}
    if (
        path
        and os.path.isfile(path)
        and base_name not in (IDENTITY_DIRECTORY_FILENAME, COMPUTE_ASSET_METADATA_FILENAME, LEGACY_ALIAS_MAP_FILENAME)
    ):
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            merged.update(data)
        return merged

    found_any = False
    for fname in (IDENTITY_DIRECTORY_FILENAME, COMPUTE_ASSET_METADATA_FILENAME):
        sp = os.path.join(inv_dir, fname)
        if os.path.isfile(sp):
            with open(sp, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                merged.update(data)
                found_any = True

    if not found_any and path and os.path.isfile(path):
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            merged.update(data)
            found_any = True

    if not found_any:
        legacy_p = os.path.join(inv_dir, LEGACY_ALIAS_MAP_FILENAME)
        if os.path.isfile(legacy_p):
            with open(legacy_p, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                merged.update(data)
                found_any = True

    if not found_any:
        target_desc = path or os.path.join(inv_dir, IDENTITY_DIRECTORY_FILENAME)
        raise FileNotFoundError(f"Inventory config not found: {target_desc}")
    return merged

GPU_FREE_UTIL_MAX_PCT = 15.0
GPU_FREE_VRAM_MAX_PCT = 15.0
GPU_HOLD_UTIL_MAX_PCT = 5.0
GPU_HOLD_VRAM_MIN_MIB = 2048.0

HARDWARE_GROUP_SPECS = (
    ("hw-accel", "AI 加速服务器", "accelerator"),
    ("hw-cpu-bigmem", "1TB 大内存 CPU 节点", "cpu"),
    ("hw-cpu-node", "通用高密 CPU 节点", "cpu"),
)

PARTITION_DISPLAY_LABELS = {
    "cpu": "CPU 通用计算队列",
    "cpu-bigmem": "1TB 大内存 CPU 子队列",
    "gpu": "GPU 通用加速队列",
    "gpu-3090": "RTX 3090 队列",
    "gpu-a100": "A100 40GB 队列",
    "gpu-ppu": "PPU 96GB 队列",
    "gpu-pro6000": "RTX PRO 6000 队列",
    "ext-share": "外部共享队列",
}

NON_RESOURCE_PENDING_REASONS = frozenset(
    {
        "dependency",
        "dependencyneversatisfied",
        "jobhelduser",
        "jobheldadmin",
        "begintime",
        "cleaning",
    }
)

USER_THROTTLED_REASON_PREFIXES = (
    "assocmax",
    "qosmax",
    "assocgrpmem",
    "assocgrpcpu",
    "assocgrpgres",
    "maxcpuperaccount",
    "maxgresperaccount",
    "maxjobsperaccount",
    "maxjobsperuser",
)


def parse_iso_utc_epoch(iso_str: Optional[str]) -> Optional[float]:
    if not iso_str or not isinstance(iso_str, str):
        return None
    s = iso_str.strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        parsed = dt.datetime.fromisoformat(s)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.timestamp()
    except Exception:
        return None


def build_domain_status(
    status: str,
    collected_at: Optional[str],
    now_epoch: float,
    error: str = "",
    *,
    stale_after_sec: int = 180,
) -> Dict[str, Any]:
    age_sec: Optional[int] = None
    ts = parse_iso_utc_epoch(collected_at)
    if ts is not None and now_epoch >= 0:
        age_sec = max(0, int(round(now_epoch - ts)))
    return {
        "status": status,
        "collectedAt": collected_at,
        "staleAfterSec": int(stale_after_sec),
        "error": str(error or ""),
        "ageSec": age_sec,
    }


def format_capacity_label(total_gib: float) -> str:
    gib = max(0.0, float(total_gib or 0.0))
    if gib >= 1024.0 * 1024.0:
        return "%.2f PiB" % (gib / (1024.0 * 1024.0))
    if gib >= 1024.0:
        tib = gib / 1024.0
        return ("%.0f TiB" % tib) if tib >= 500.0 and abs(tib - round(tib)) < 0.15 else ("%.1f TiB" % tib)
    return "%.1f GiB" % gib


def parse_gres_gpu_count(gres_raw: str) -> int:
    """Extracts total GPU count from Slurm GRES/TRES string like 'gpu:a100:8(S:0-1)' or 'gres/gpu:a100:2'."""
    if not gres_raw or gres_raw in ("(null)", "N/A", "n/a"):
        return 0
    total = 0
    for token in str(gres_raw).split(","):
        t = token.strip()
        if t.lower().startswith(("gres/", "gres:")):
            t = t[5:]
        if not t.lower().startswith("gpu"):
            continue
        base = t.split("(", 1)[0].replace("=", ":")
        segs = [s.strip() for s in base.split(":") if s.strip()]
        for cand in reversed(segs[1:]):
            if cand.isdigit():
                total += int(cand)
                break
    return total


def expand_slurm_nodelist(expr: str) -> List[str]:
    """Expands compact Slurm nodelist expressions like 'gpu-node-[01-03],gpu-node-05'."""
    if not expr or expr in ("(null)", "N/A", "n/a"):
        return []
    tokens: List[str] = []
    buf: List[str] = []
    depth = 0
    for ch in str(expr).strip():
        if ch == "[":
            depth += 1
            buf.append(ch)
        elif ch == "]":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            tok = "".join(buf).strip()
            if tok:
                tokens.append(tok)
            buf = []
        else:
            buf.append(ch)
    last = "".join(buf).strip()
    if last:
        tokens.append(last)

    out: List[str] = []
    for tok in tokens:
        m = re.match(r"^([^\[]+)\[([^\]]+)\](.*)$", tok)
        if not m:
            out.append(tok)
            continue
        prefix, body, suffix = m.group(1), m.group(2), m.group(3)
        for rng in body.split(","):
            rng = rng.strip()
            if "-" in rng:
                lo_s, hi_s = rng.split("-", 1)
                if lo_s.isdigit() and hi_s.isdigit():
                    lo_i, hi_i = int(lo_s), int(hi_s)
                    if lo_i <= hi_i and (hi_i - lo_i) <= 512:
                        width = len(lo_s)
                        for val in range(lo_i, hi_i + 1):
                            out.append(f"{prefix}{str(val).zfill(width)}{suffix}")
                        continue
            out.append(f"{prefix}{rng}{suffix}")
    return out


def parse_gres_gpu_indices(gres_raw: str) -> List[int]:
    """Extracts allocated physical GPU indices from Slurm GRES string like 'gpu:rtx3090:2(IDX:4-5)'."""
    if not gres_raw or gres_raw in ("(null)", "N/A", "n/a"):
        return []
    indices: Set[int] = set()
    for m in re.finditer(r"gpu[^)\s]*?\(IDX:([0-9,\-]+)\)", str(gres_raw), flags=re.IGNORECASE):
        idx_expr = m.group(1).strip()
        for part in idx_expr.split(","):
            p = part.strip()
            if not p:
                continue
            if "-" in p:
                lo_s, hi_s = p.split("-", 1)
                if lo_s.isdigit() and hi_s.isdigit():
                    lo_i, hi_i = int(lo_s), int(hi_s)
                    if 0 <= lo_i <= hi_i <= 64:
                        indices.update(range(lo_i, hi_i + 1))
            elif p.isdigit():
                val = int(p)
                if 0 <= val <= 64:
                    indices.add(val)
    return sorted(indices)


def parse_scontrol_job_gpu_slots(scontrol_text: str) -> Dict[str, Dict[int, List[Dict[str, str]]]]:
    """Parses `scontrol show job -d` output into node_id -> {gpu_idx -> [{userId, jobId, jobName}]}."""
    out: Dict[str, Dict[int, List[Dict[str, str]]]] = {}
    if not scontrol_text or "JobId=" not in scontrol_text:
        return out
    blocks = re.split(r"(?m)^(?=JobId=)", str(scontrol_text).strip())
    for block in blocks:
        b = block.strip()
        if not b.startswith("JobId="):
            continue
        m_jid = re.search(r"\bJobId=(\S+)", b)
        m_state = re.search(r"\bJobState=(\S+)", b)
        m_user = re.search(r"\bUserId=([^\s(]+)", b)
        if not (m_jid and m_state and m_user):
            continue
        st_up = m_state.group(1).strip().upper()
        if st_up not in ("RUNNING", "R", "COMPLETING", "CG"):
            continue
        job_id = m_jid.group(1).strip()
        user_id = m_user.group(1).strip()
        if not user_id:
            continue
        m_jname = re.search(r"\bJobName=(\S+)", b)
        job_name = m_jname.group(1).strip() if m_jname else ""
        for ln in b.splitlines():
            s = ln.strip()
            if not s.startswith("Nodes="):
                continue
            m_ng = re.match(r"^Nodes=(\S+)\s+.*?\bGRES=(\S+)", s)
            if not m_ng:
                continue
            g_indices = parse_gres_gpu_indices(m_ng.group(2))
            if not g_indices:
                continue
            for nid in expand_slurm_nodelist(m_ng.group(1)):
                node_slots = out.setdefault(nid, {})
                for gidx in g_indices:
                    slot_list = node_slots.setdefault(gidx, [])
                    if not any(x.get("userId") == user_id and x.get("jobId") == job_id for x in slot_list):
                        slot_list.append({"userId": user_id, "jobId": job_id, "jobName": job_name})
    return out


def infer_hardware_group(target_or_node: Dict[str, Any], gpus_count: int = 0, mem_total_gib: float = 0.0) -> str:
    explicit = str(target_or_node.get("hardwareGroup") or "").strip()
    if explicit in ("hw-accel", "hw-cpu-bigmem", "hw-cpu-node"):
        return explicit
    nid = str(target_or_node.get("nodeId") or target_or_node.get("id") or "").lower()
    if gpus_count > 0 or nid.startswith(("ai-", "gpu-")):
        return "hw-accel"
    if mem_total_gib >= 512.0 or "epyc" in nid or "bigmem" in nid:
        return "hw-cpu-bigmem"
    return "hw-cpu-node"


def classify_gpu_slot_state(
    *,
    node_ok: bool,
    is_resident_service_slot: bool,
    util_pct: Optional[float],
    mem_used_mib: Optional[float],
    mem_total_mib: Optional[float] = None,
    util_10m_avg_pct: Optional[float] = None,
    mem_used_10m_min_mib: Optional[float] = None,
    mem_pct_10m_min: Optional[float] = None,
    window_10m_ready: Optional[bool] = None,
    has_active_owner_pid: bool = False,
    is_slurm_reserved_slot: bool = False,
) -> str:
    if not node_ok:
        return "offline"
    if is_resident_service_slot:
        return "service"
    u_val = float(util_pct) if isinstance(util_pct, (int, float)) else 0.0
    m_val = float(mem_used_mib) if isinstance(mem_used_mib, (int, float)) else 0.0
    t_val = float(mem_total_mib) if isinstance(mem_total_mib, (int, float)) and float(mem_total_mib) > 0 else 0.0
    vpct = (m_val / t_val * 100.0) if t_val > 0.0 else (100.0 if m_val >= GPU_HOLD_VRAM_MIN_MIB else 0.0)
    is_free = (u_val < GPU_FREE_UTIL_MAX_PCT) and (vpct < GPU_FREE_VRAM_MAX_PCT) and (not has_active_owner_pid)
    if is_free:
        if is_slurm_reserved_slot:
            return "reserved"
        return "free"
    if window_10m_ready is False:
        return "active"
    eff_hold_util = float(util_10m_avg_pct) if isinstance(util_10m_avg_pct, (int, float)) else u_val
    eff_min_mib = float(mem_used_10m_min_mib) if isinstance(mem_used_10m_min_mib, (int, float)) else m_val
    if isinstance(mem_pct_10m_min, (int, float)):
        eff_min_vpct = float(mem_pct_10m_min)
    elif isinstance(mem_used_10m_min_mib, (int, float)) and t_val > 0.0:
        eff_min_vpct = float(mem_used_10m_min_mib) / t_val * 100.0
    else:
        eff_min_vpct = vpct
    if eff_hold_util <= GPU_HOLD_UTIL_MAX_PCT and (
        eff_min_vpct >= GPU_FREE_VRAM_MAX_PCT or eff_min_mib >= GPU_HOLD_VRAM_MIN_MIB
    ):
        return "hold"
    return "active"


STORAGE_ELEVATED_PCT = 75.0
STORAGE_HIGH_WATERMARK_PCT = 85.0
STORAGE_CRITICAL_PCT = 92.0
VALID_STORAGE_CAPACITY_STATES = frozenset({"healthy", "elevated", "high_watermark", "critical", "readonly"})


def classify_storage_capacity_state(
    *,
    used_pct: float,
    read_only: bool = False,
    pool_role: str = "",
    near_full_osds: int = 0,
    health_tag: str = "",
) -> str:
    """Authoritative 4-tier writable pool capacity state machine (decoupled from poolRole mission identity)."""
    if read_only or pool_role == "cold_archive":
        return "readonly"
    pct = float(used_pct or 0.0)
    if pct >= STORAGE_CRITICAL_PCT:
        return "critical"
    tag_l = str(health_tag or "").lower()
    if pct >= STORAGE_HIGH_WATERMARK_PCT or int(near_full_osds or 0) > 0 or "nearfull" in tag_l or "near_full" in tag_l:
        return "high_watermark"
    if pct >= STORAGE_ELEVATED_PCT:
        return "elevated"
    return "healthy"


def build_storage_guidance(capacity_state: str, mission_summary: str, fallback_guidance: str = "") -> str:
    summary = str(mission_summary or "").strip()
    fallback = str(fallback_guidance or "").strip()
    if capacity_state == "readonly":
        return fallback or summary
    if not summary:
        return fallback
    if capacity_state == "critical":
        return "临界禁写保护（≥92%）：冻结常规大体积写入，仅允许清理、压缩与归档迁出，直至水位回落至 85% 以下。" + summary
    if capacity_state == "high_watermark":
        return "高水位限写（≥85%）：暂停本区非紧急大体积新数据导入，仅保留在研任务增量产出；请优先向冷归档疏散或无损压缩，勿跨区写入另一业务池。" + summary
    if capacity_state == "elevated":
        return "容量偏高（仍可正常写入）：建议及时推进本区冷数据归档与无损压缩，避免逼近 85% 限写线。" + summary
    return summary


def enrich_storage_volume_v2(vol: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(vol)
    vol_id = str(out.get("id") or "").strip()
    raw_label = str(out.get("label") or vol_id or out.get("mount") or "").strip()
    total_gib = float(out.get("totalGib") or 0.0)
    used_gib = float(out.get("usedGib") or 0.0)
    used_pct = float(out.get("usedPct") or (round((used_gib / total_gib) * 100.0, 1) if total_gib > 0 else 0.0))
    out["totalGib"] = round(total_gib, 1)
    out["usedGib"] = round(used_gib, 1)
    out["usedPct"] = round(used_pct, 1)

    health_tag = str(out.get("healthTag") or "").strip()
    m_tag = re.search(r"\[([^\]]+)\]", raw_label)
    if m_tag and not health_tag:
        health_tag = m_tag.group(1).strip()

    online_nodes = out.get("onlineNodes")
    total_nodes = out.get("totalNodes")
    m_nodes = re.search(r"\((\d+)\s*/\s*(\d+)\s*台在线\)", raw_label)
    if m_nodes:
        if online_nodes is None:
            online_nodes = int(m_nodes.group(1))
        if total_nodes is None:
            total_nodes = int(m_nodes.group(2))

    # Strip bracketed health tags and parenthetical size/node suffixes to derive clean base title if not explicit
    clean_base = re.sub(r"\s*\[[^\]]+\]", "", raw_label)
    clean_base = re.sub(r"\s*\(\d+\s*/\s*\d+\s*台在线\)", "", clean_base)
    clean_base = re.sub(r"\s*\([^)]*(?:TiB|PiB|GiB|T\b|G\b)[^)]*\)", "", clean_base, flags=re.IGNORECASE).strip()

    short_title = str(out.get("shortTitle") or "").strip()
    full_title = str(out.get("fullTitle") or "").strip()

    if not short_title or not full_title:
        if vol_id.startswith("vol-stor-") and ("z01" in vol_id or "zfs-01" in vol_id):
            short_title = short_title or "ZFS 冷归档 #1"
            full_title = full_title or "ZFS 冷归档库 #1"
        elif vol_id.startswith("vol-stor-") and ("z02" in vol_id or "zfs-02" in vol_id):
            short_title = short_title or "ZFS 冷归档 #2"
            full_title = full_title or "ZFS 冷归档库 #2"
        elif "dell-arch" in vol_id:
            short_title = short_title or "RAID6 历史归档组"
            full_title = full_title or "RAID6 历史归档组 (6×230 TiB)"
        if not short_title or not full_title:
            try:
                import opl_cluster_config as _cc_bus
                _sp_map = (_cc_bus.load_cluster_config().get("storagePools") or {})
            except Exception:
                _sp_map = {}
            for _pid, _pspec in (_sp_map.items() if isinstance(_sp_map, dict) else ()):
                if not isinstance(_pspec, dict):
                    continue
                if vol_id in (f"vol-shared-{_pid}", f"vol-{_pid}") or (out.get("mount") and out.get("mount") == _pspec.get("mount")):
                    short_title = short_title or str(_pspec.get("shortTitle") or "")
                    full_title = full_title or str(_pspec.get("fullTitle") or _pspec.get("shortTitle") or "")
                    break
        if not short_title or not full_title:
            if "z01" in vol_id or "zfs-01" in vol_id:
                short_title = short_title or "ZFS 冷归档 #1"
                full_title = full_title or "ZFS 冷归档库 #1"
            elif "z02" in vol_id or "zfs-02" in vol_id:
                short_title = short_title or "ZFS 冷归档 #2"
                full_title = full_title or "ZFS 冷归档库 #2"
            else:
                short_title = short_title or (clean_base or raw_label)
                full_title = full_title or (clean_base or raw_label)

    cap_label = str(out.get("capacityLabel") or "").strip() or format_capacity_label(total_gib)
    pool_role = str(out.get("poolRole") or "").strip()
    if not pool_role:
        if out.get("hostName") and out.get("hostName") != "共享存储池":
            pool_role = "local_scratch"
        else:
            pool_role = "shared_pool"

    out["shortTitle"] = short_title
    out["fullTitle"] = full_title
    out["capacityLabel"] = cap_label
    out["healthTag"] = health_tag
    out["onlineNodes"] = int(online_nodes) if isinstance(online_nodes, (int, float)) else None
    out["totalNodes"] = int(total_nodes) if isinstance(total_nodes, (int, float)) else None
    out["poolRole"] = pool_role
    read_only = bool(out.get("readOnly", pool_role == "cold_archive"))
    out["readOnly"] = read_only

    mission_tag = str(out.get("missionTag") or "").strip()
    mission_summary = str(out.get("missionSummary") or "").strip()
    if mission_tag:
        out["missionTag"] = mission_tag
    if mission_summary:
        out["missionSummary"] = mission_summary

    near_full_raw = out.get("nearFullOsds")
    near_full_osds = int(near_full_raw) if isinstance(near_full_raw, (int, float)) and not isinstance(near_full_raw, bool) and int(near_full_raw) >= 0 else 0
    if near_full_raw is not None:
        out["nearFullOsds"] = near_full_osds

    cap_state = classify_storage_capacity_state(
        used_pct=out["usedPct"],
        read_only=read_only,
        pool_role=pool_role,
        near_full_osds=near_full_osds,
        health_tag=health_tag,
    )
    out["capacityState"] = cap_state

    raw_guidance = str(out.get("guidance") or "").strip()
    computed_guidance = build_storage_guidance(cap_state, mission_summary, fallback_guidance=raw_guidance)
    if computed_guidance:
        out["guidance"] = computed_guidance

    if not out.get("label"):
        out["label"] = "%s (%s)" % (short_title, cap_label)
    return out


def _is_node_online_slurm_state(st: str) -> bool:
    s = (st or "").lower().rstrip("*~$#+@")
    if not s:
        return False
    return not any(tok in s for tok in ("down", "fail", "unk", "not_responding", "power_down"))


def _is_node_drained_or_down_slurm_state(st: str) -> bool:
    s = (st or "").lower().rstrip("*~$#+@")
    return any(tok in s for tok in ("down", "drain", "drng", "fail", "maint", "unk"))


def build_scheduler_v2(
    slurm_data: Optional[Dict[str, Any]],
    targets: Sequence[Dict[str, Any]],
    nodes_by_id: Dict[str, Dict[str, Any]],
) -> Dict[str, Any]:
    raw = slurm_data or {}
    raw_nodes: Dict[str, Dict[str, Any]] = dict(raw.get("nodes") or {})
    raw_parts: Dict[str, Dict[str, Any]] = dict(raw.get("partitions") or {})
    raw_summary: Dict[str, Any] = dict(raw.get("summary") or {})

    # Reconstruct partition records from raw_nodes if raw_parts was not pre-populated
    if not raw_parts and raw_nodes:
        default_parts: Set[str] = set(raw.get("defaultPartitions") or [])
        for nid, ninfo in raw_nodes.items():
            for pid in ninfo.get("partitions") or []:
                prec = raw_parts.setdefault(
                    pid,
                    {
                        "id": pid,
                        "isDefault": (pid in default_parts) or (pid == "cpu"),
                        "nodeIds": [],
                        "runningJobs": 0,
                        "pendingJobs": 0,
                    },
                )
                if nid not in prec["nodeIds"]:
                    prec["nodeIds"].append(nid)

    # Build normalized per-node scheduler dict across all Slurm-known nodes + slurmManaged targets
    sched_nodes: Dict[str, Dict[str, Any]] = {}
    all_node_order: List[str] = [t["id"] for t in targets if t.get("enabled", True)]
    for nid in sorted(raw_nodes.keys()):
        if nid not in all_node_order:
            all_node_order.append(nid)

    for nid in all_node_order:
        rnode = raw_nodes.get(nid)
        nhost = nodes_by_id.get(nid) or {}
        t_cfg = next((t for t in targets if t.get("id") == nid), {})
        if not rnode and not t_cfg.get("slurmManaged"):
            continue
        tot_c = int((rnode or {}).get("totalCores") or nhost.get("cpuCores") or nhost.get("cpuCoresTotal") or 0)
        alloc_c = int((rnode or {}).get("allocCores") or 0)
        idle_c = int((rnode or {}).get("idleCores") or 0)
        other_c = int((rnode or {}).get("otherCores") or max(0, tot_c - alloc_c - idle_c))
        if alloc_c + idle_c + other_c != tot_c:
            other_c = max(0, tot_c - alloc_c - idle_c)
            if alloc_c + idle_c + other_c != tot_c:
                idle_c = max(0, tot_c - alloc_c - other_c)

        host_gpus = nhost.get("gpus") or []
        tot_g = int((rnode or {}).get("totalGpus") or len(host_gpus) or 0)
        alloc_g = min(tot_g, max(0, int((rnode or {}).get("allocGpus") or 0)))
        st_str = str((rnode or {}).get("state") or ("idle" if nhost.get("ok", True) else "down")).lower()
        if _is_node_drained_or_down_slurm_state(st_str) and tot_g > 0:
            down_g = max(0, tot_g - alloc_g)
            idle_g = 0
        else:
            down_g = 0
            idle_g = max(0, tot_g - alloc_g)

        tot_mem_gib = round(
            float((rnode or {}).get("totalMemGib") or nhost.get("memoryTotalGib") or ((nhost.get("memTotalMib") or 0.0) / 1024.0)),
            1,
        )
        alloc_mem_gib = round(float((rnode or {}).get("allocMemGib") or 0.0), 1)
        n_parts = list((rnode or {}).get("partitions") or [])
        sched_nodes[nid] = {
            "managed": True,
            "state": st_str,
            "partitions": n_parts,
            "primaryPartition": n_parts[0] if n_parts else None,
            "allocCores": alloc_c,
            "idleCores": idle_c,
            "downCores": other_c,
            "totalCores": tot_c,
            "allocMemGib": alloc_mem_gib,
            "totalMemGib": tot_mem_gib,
            "allocGpus": alloc_g,
            "idleGpus": idle_g,
            "downGpus": down_g,
            "totalGpus": tot_g,
            "runningJobs": int((rnode or {}).get("runningJobs") or 0),
        }

    # Determine partition node sets & automatic subset hierarchy (`isSubsetOf`)
    part_node_sets: Dict[str, Set[str]] = {}
    for pid, prec in raw_parts.items():
        nset = set(n for n in (prec.get("nodeIds") or []) if n in sched_nodes)
        if nset:
            part_node_sets[pid] = nset

    def _detect_parent_partition(pid: str, nset: Set[str]) -> Optional[str]:
        candidates: List[Tuple[int, int, str]] = []
        for other_id, other_set in part_node_sets.items():
            if other_id == pid:
                continue
            if nset < other_set:
                # Strict subset: prefer the smallest containing superset (or default partition on tie)
                is_def_rank = 0 if raw_parts.get(other_id, {}).get("isDefault") or other_id in ("cpu", "gpu") else 1
                candidates.append((len(other_set), is_def_rank, other_id))
            elif nset == other_set:
                # Identical node set: canonical/default partition wins as parent
                p_is_canon = bool(raw_parts.get(pid, {}).get("isDefault")) or pid in ("cpu", "gpu")
                o_is_canon = bool(raw_parts.get(other_id, {}).get("isDefault")) or other_id in ("cpu", "gpu")
                if o_is_canon and not p_is_canon:
                    candidates.append((len(other_set), 0, other_id))
                elif o_is_canon == p_is_canon and other_id < pid:
                    candidates.append((len(other_set), 1, other_id))
        if not candidates:
            return None
        candidates.sort()
        return candidates[0][2]

    partitions_out: List[Dict[str, Any]] = []
    part_order_priority = {"cpu": 0, "cpu-bigmem": 1, "gpu": 2, "gpu-pro6000": 3, "gpu-ppu": 4, "gpu-a100": 5, "gpu-3090": 6}
    sorted_pids = sorted(part_node_sets.keys(), key=lambda x: (part_order_priority.get(x, 50), x))

    for pid in sorted_pids:
        prec = raw_parts[pid]
        ordered_nids = [nid for nid in all_node_order if nid in part_node_sets[pid]]
        parent_id = _detect_parent_partition(pid, part_node_sets[pid])
        alloc_c = sum(sched_nodes[n]["allocCores"] for n in ordered_nids)
        idle_c = sum(sched_nodes[n]["idleCores"] for n in ordered_nids)
        down_c = sum(sched_nodes[n]["downCores"] for n in ordered_nids)
        tot_c = sum(sched_nodes[n]["totalCores"] for n in ordered_nids)
        alloc_g = sum(sched_nodes[n]["allocGpus"] for n in ordered_nids)
        idle_g = sum(sched_nodes[n]["idleGpus"] for n in ordered_nids)
        down_g = sum(sched_nodes[n]["downGpus"] for n in ordered_nids)
        tot_g = sum(sched_nodes[n]["totalGpus"] for n in ordered_nids)
        online_n = sum(
            1
            for n in ordered_nids
            if _is_node_online_slurm_state(sched_nodes[n]["state"]) and (nodes_by_id.get(n) or {}).get("ok", True)
        )
        partitions_out.append(
            {
                "id": pid,
                "label": PARTITION_DISPLAY_LABELS.get(pid, pid),
                "isDefault": bool(prec.get("isDefault") or pid == "cpu"),
                "isSubsetOf": parent_id,
                "nodeIds": ordered_nids,
                "totalNodes": len(ordered_nids),
                "onlineNodes": online_n,
                "allocCores": alloc_c,
                "idleCores": idle_c,
                "downCores": down_c,
                "totalCores": tot_c,
                "allocGpus": alloc_g,
                "idleGpus": idle_g,
                "downGpus": down_g,
                "totalGpus": tot_g,
                "runningJobs": int(prec.get("runningJobs") or 0),
                "pendingJobs": int(prec.get("pendingJobs") or 0),
            }
        )

    # Set each node's primaryPartition to its most specific Slurm partition (smallest totalNodes)
    part_size_by_id = {p["id"]: p["totalNodes"] for p in partitions_out}
    for nid, srec in sched_nodes.items():
        if srec["partitions"]:
            ordered_p = sorted(srec["partitions"], key=lambda p: (part_size_by_id.get(p, 999), p))
            srec["primaryPartition"] = ordered_p[0]

    # Compute scheduler.summary strictly over non-subset pure-CPU partitions so KPI totalCores == 1824 (never double-counting cpu-bigmem or GPU host CPUs)
    non_subset_parts = [p for p in partitions_out if p["isSubsetOf"] is None]
    pure_cpu_parts = [p for p in non_subset_parts if p["totalGpus"] == 0]
    kpi_cpu_parts = pure_cpu_parts if pure_cpu_parts else non_subset_parts

    kpi_cpu_nids: Set[str] = set()
    for p in kpi_cpu_parts:
        kpi_cpu_nids.update(n for n in p["nodeIds"] if n in sched_nodes)
    if not kpi_cpu_nids:
        pure_cpu_nids = {n for n, s in sched_nodes.items() if s["totalGpus"] == 0}
        kpi_cpu_nids = pure_cpu_nids if pure_cpu_nids else set(sched_nodes.keys())
    sum_alloc_c = sum(sched_nodes[n]["allocCores"] for n in kpi_cpu_nids)
    sum_idle_c = sum(sched_nodes[n]["idleCores"] for n in kpi_cpu_nids)
    sum_down_c = sum(sched_nodes[n]["downCores"] for n in kpi_cpu_nids)
    sum_tot_c = sum(sched_nodes[n]["totalCores"] for n in kpi_cpu_nids)

    all_cluster_nids: Set[str] = set()
    for p in non_subset_parts:
        all_cluster_nids.update(n for n in p["nodeIds"] if n in sched_nodes)
    if not all_cluster_nids:
        all_cluster_nids = set(sched_nodes.keys())
    all_cluster_cores = sum(sched_nodes[n]["totalCores"] for n in all_cluster_nids)

    total_slurm_nodes = len(raw_nodes) if raw_nodes else len(sched_nodes)
    online_slurm_nodes = sum(
        1
        for nid in (raw_nodes.keys() if raw_nodes else sched_nodes.keys())
        if _is_node_online_slurm_state(sched_nodes[nid]["state"]) and (nodes_by_id.get(nid) or {}).get("ok", True)
    )
    slurm_ok = len(raw_nodes) > 0
    if not slurm_ok:
        slurm_state = "unavailable"
    elif online_slurm_nodes == 0:
        slurm_state = "outage"
    elif online_slurm_nodes < total_slurm_nodes:
        slurm_state = "degraded"
    else:
        slurm_state = "operational"

    return {
        "kind": "slurm" if (slurm_ok or sched_nodes) else "none",
        "ok": slurm_ok,
        "state": "outage" if slurm_state == "unavailable" else slurm_state,
        "summary": {
            "totalNodes": total_slurm_nodes,
            "onlineNodes": online_slurm_nodes,
            "nodeCount": total_slurm_nodes,
            "allocCores": sum_alloc_c,
            "idleCores": sum_idle_c,
            "downCores": sum_down_c,
            "totalCores": sum_tot_c,
            "allClusterCores": all_cluster_cores,
            "extShareCores": int(raw_summary.get("extShareCores") or 0),
            "runningJobs": int(raw_summary.get("runningJobs") or 0),
            "pendingJobs": int(raw_summary.get("pendingJobs") or 0),
            "preemptibleJobs": int(raw_summary.get("preemptibleJobs") or 0),
            "userThrottledJobs": int(raw_summary.get("userThrottledJobs") or 0),
        },
        "partitions": partitions_out,
        "nodes": sched_nodes,
    }


def build_hardware_groups_v2(nodes: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    buckets: Dict[str, List[Dict[str, Any]]] = {gid: [] for gid, _lbl, _k in HARDWARE_GROUP_SPECS}
    for n in nodes:
        gid = str(n.get("hardwareGroup") or "")
        if gid not in buckets:
            gid = infer_hardware_group(n, len(n.get("gpus") or []), float(n.get("memoryTotalGib") or 0.0))
        buckets[gid].append(n)

    groups_out: List[Dict[str, Any]] = []
    for gid, label, kind in HARDWARE_GROUP_SPECS:
        g_nodes = buckets[gid]
        if not g_nodes:
            continue
        node_ids = [str(n["nodeId"]) for n in g_nodes]
        tot_cores = sum(int(n.get("cpuCores") or 0) for n in g_nodes)
        used_cores = round(
            sum((int(n.get("cpuCores") or 0) * float(n.get("cpuUtilPct1m") or 0.0) / 100.0) for n in g_nodes if n.get("ok")),
            1,
        )
        tot_mem = round(sum(float(n.get("memoryTotalGib") or 0.0) for n in g_nodes), 1)
        used_mem = round(sum(float(n.get("memoryUsedGib") or 0.0) for n in g_nodes if n.get("ok")), 1)
        slurm_alloc_c = sum(int((n.get("scheduler") or {}).get("allocCores") or 0) for n in g_nodes)
        slurm_idle_c = sum(int((n.get("scheduler") or {}).get("idleCores") or 0) for n in g_nodes)

        tot_gpus = 0
        state_counts = {
            "active": 0,
            "hold": 0,
            "service": 0,
            "reserved": 0,
            "offline": 0,
            "free": 0,
        }
        for n in g_nodes:
            for g in n.get("gpus") or []:
                tot_gpus += 1
                gst = str(g.get("state") or "free")
                state_counts[gst if gst in state_counts else "free"] += 1

        groups_out.append(
            {
                "id": gid,
                "label": label,
                "kind": kind,
                "displayName": label,
                "nodeIds": node_ids,
                "totalNodes": len(g_nodes),
                "onlineNodes": sum(1 for n in g_nodes if n.get("ok")),
                "totalCores": tot_cores,
                "usedCores": used_cores,
                "slurmAllocCores": slurm_alloc_c,
                "slurmIdleCores": slurm_idle_c,
                "totalMemGib": tot_mem,
                "usedMemGib": used_mem,
                "totalGpus": tot_gpus,
                "activeGpus": state_counts["active"],
                "holdGpus": state_counts["hold"],
                "serviceGpus": state_counts["service"],
                "residentGpus": state_counts["service"],
                "reservedGpus": state_counts["reserved"],
                "offlineGpus": state_counts["offline"],
                "freeGpus": state_counts["free"],
                "idleGpus": state_counts["free"],
            }
        )
    return groups_out


ENGINE_DISPLAY_NAMES: Dict[str, str] = {
    "helios": "Helios",
    "vllm": "vLLM",
    "sglang": "SGLang",
    "llama.cpp": "llama.cpp",
    "ollama": "Ollama",
    "triton": "Triton",
    "tgi": "TGI",
    "hyperflare": "HyperFlare 引擎编译",
}

_MODEL_BRAND_CANON: Dict[str, str] = {
    "deepseek": "DeepSeek",
    "qwen": "Qwen",
    "qwen2": "Qwen2",
    "qwen2.5": "Qwen2.5",
    "qwen3": "Qwen3",
    "llama": "Llama",
    "glm": "GLM",
    "gemma": "Gemma",
    "mistral": "Mistral",
    "mixtral": "Mixtral",
    "internlm": "InternLM",
    "yi": "Yi",
    "phi": "Phi",
    "claude": "Claude",
    "gpt": "GPT",
    "minimax": "MiniMax",
    "kimi": "Kimi",
    "baichuan": "Baichuan",
    "vl": "VL",
    "coder": "Coder",
    "flash": "Flash",
    "pro": "Pro",
    "mini": "Mini",
    "turbo": "Turbo",
    "instruct": "Instruct",
    "chat": "Chat",
    "base": "Base",
    "r1": "R1",
    "fp8": "FP8",
    "fp4": "FP4",
    "bf16": "BF16",
    "int4": "INT4",
    "int8": "INT8",
    "awq": "AWQ",
    "gptq": "GPTQ",
    "gguf": "GGUF",
}

_LEGACY_TOKEN_LABELS: Dict[str, str] = {
    "helios": "Helios 推理",
    "llmv1": "DeepSeek-V4.1 · vLLM",
    "hyperflare": "HyperFlare 引擎编译",
    "glm": "GLM 推理",
    "vllm": "vLLM 推理",
    "sglang": "SGLang 推理",
    "llama.cpp": "llama.cpp 推理",
    "ollama": "Ollama 推理",
    "triton": "Triton 推理",
    "tgi": "TGI 推理",
}

_MODEL_COMPACT_DROP_SUFFIXES = frozenset({"flash", "instruct", "chat", "base", "fp8", "fp4", "bf16", "int4", "int8", "awq", "gptq", "gguf"})


def format_engine_display_name(raw_engine: str) -> str:
    low = str(raw_engine or "").strip().lower()
    if not low:
        return ""
    if low in ENGINE_DISPLAY_NAMES:
        return ENGINE_DISPLAY_NAMES[low]
    return raw_engine.strip()


def format_model_display_name(raw_model: str, compact: bool = False) -> str:
    s = str(raw_model or "").strip().strip("/")
    if not s:
        return ""
    # Drop org prefix if path/repo style like org/model
    if "/" in s:
        s = s.rsplit("/", 1)[-1].strip()
    parts = [p for p in re.split(r"[-_]+", s) if p]
    if not parts:
        return s
    # Drop trailing 4-digit MMDD snapshot tag (e.g. -1214) only in compact slot display
    if compact and len(parts) >= 3 and re.match(r"^\d{4}$", parts[-1]):
        parts = parts[:-1]
    if compact:
        while len(parts) >= 3 and parts[-1].lower() in _MODEL_COMPACT_DROP_SUFFIXES:
            parts = parts[:-1]
    formatted: List[str] = []
    for p in parts:
        low = p.lower()
        if low in _MODEL_BRAND_CANON:
            formatted.append(_MODEL_BRAND_CANON[low])
        elif re.match(r"^v\d+(?:\.\d+)*$", low):
            formatted.append("V" + low[1:])
        elif re.match(r"^\d+(?:\.\d+)?[bkm]$", low):
            formatted.append(low.upper())
        elif re.match(r"^a\d+(?:\.\d+)?b$", low):
            formatted.append("A" + low[1:].upper())
        elif re.match(r"^[a-z]+\d+(?:\.\d+)*$", low):
            m_pre = re.match(r"^([a-z]+)(\d+(?:\.\d+)*)$", low)
            pre = m_pre.group(1)
            ver = m_pre.group(2)
            formatted.append((_MODEL_BRAND_CANON.get(pre) or pre.capitalize()) + ver)
        else:
            formatted.append(p[:1].upper() + p[1:] if p.islower() else p)
    return "-".join(formatted)


NON_SERVING_ENGINES = frozenset({"hyperflare", "build"})
SERVING_ENGINE_NAMES = frozenset({"helios", "vllm", "sglang", "llama.cpp", "ollama", "triton", "tgi"})


def format_inference_slot_label(meta: Optional[Dict[str, str]], fallback_token: str = "") -> str:
    m = meta or {}
    eng_raw = str(m.get("engine") or "").strip().lower()
    mod_raw = str(m.get("model") or "").strip()
    port_raw = str(m.get("public_port") or m.get("port") or "").strip()
    if eng_raw == "hyperflare":
        return "HyperFlare 引擎编译"
    if eng_raw == "build":
        return "离线模型构建"
    eng_disp = format_engine_display_name(eng_raw)
    mod_compact = format_model_display_name(mod_raw, compact=True)
    if mod_compact and eng_disp:
        return f"{mod_compact} · {eng_disp}"
    if mod_compact:
        return mod_compact
    if eng_disp:
        return f"{eng_disp} :{port_raw}" if port_raw else f"{eng_disp} 推理"
    tok_low = str(fallback_token or "").strip().lower()
    if tok_low in _LEGACY_TOKEN_LABELS:
        return _LEGACY_TOKEN_LABELS[tok_low]
    if tok_low:
        return tok_low
    return "公共推理服务"


def derive_node_inference_summary(slot_bindings: Sequence[Dict[str, Any]]) -> str:
    """Derives a human-readable inference summary strictly from per-GPU live bindings.

    Each item in slot_bindings should carry:
      - instance: str (container/instance identifier; groups GPUs into TP replicas)
      - gpuIndex: int
      - engine: str (e.g. 'helios', 'vllm', 'sglang', 'hyperflare')
      - model: str (e.g. 'deepseek-v4.1-flash')
      - port: str (internal port, optional)
      - publicPort: str (router/public port, optional)
      - label: str (fallback slot label if structured fields absent)
    """
    if not slot_bindings:
        return ""
    instances: Dict[str, Dict[str, Any]] = {}
    for idx_fb, item in enumerate(slot_bindings):
        if not isinstance(item, dict):
            continue
        inst = str(item.get("instance") or item.get("container") or item.get("label") or f"inst-{idx_fb}").strip()
        rec = instances.setdefault(
            inst,
            {
                "gpus": set(),
                "engine": str(item.get("engine") or "").strip().lower(),
                "model": str(item.get("model") or "").strip(),
                "port": str(item.get("port") or "").strip(),
                "publicPort": str(item.get("publicPort") or item.get("public_port") or "").strip(),
                "label": str(item.get("label") or "").strip(),
            },
        )
        gidx = item.get("gpuIndex")
        if isinstance(gidx, int):
            rec["gpus"].add(gidx)
        else:
            rec["gpus"].add(idx_fb)
        if not rec["engine"] and item.get("engine"):
            rec["engine"] = str(item["engine"]).strip().lower()
        if not rec["model"] and item.get("model"):
            rec["model"] = str(item["model"]).strip()
        if not rec["publicPort"] and (item.get("publicPort") or item.get("public_port")):
            rec["publicPort"] = str(item.get("publicPort") or item.get("public_port")).strip()

    # Group non-build inference replicas by (model_full, public_port), then count identical (engine_disp, tp_size)
    model_groups: Dict[Tuple[str, str], Dict[Tuple[str, int], int]] = {}
    model_order: List[Tuple[str, str]] = []
    special_groups: Dict[str, int] = {}
    special_order: List[str] = []

    for rec in instances.values():
        card_cnt = len(rec["gpus"])
        eng_raw = rec["engine"]
        if eng_raw in NON_SERVING_ENGINES:
            lbl = "HyperFlare 引擎编译" if eng_raw == "hyperflare" else "离线模型构建"
            if lbl not in special_groups:
                special_groups[lbl] = 0
                special_order.append(lbl)
            special_groups[lbl] += card_cnt
            continue
        mod_full = format_model_display_name(rec["model"], compact=False)
        eng_disp = format_engine_display_name(eng_raw)
        pub_p = rec["publicPort"]
        if not mod_full and not eng_disp:
            lbl = rec["label"] or "公共推理服务"
            if lbl not in special_groups:
                special_groups[lbl] = 0
                special_order.append(lbl)
            special_groups[lbl] += card_cnt
            continue
        gk = (mod_full, pub_p)
        if gk not in model_groups:
            model_groups[gk] = {}
            model_order.append(gk)
        tk = (eng_disp, card_cnt)
        model_groups[gk][tk] = model_groups[gk].get(tk, 0) + 1

    parts_out: List[str] = []
    for mod_full, pub_p in model_order:
        topo_map = model_groups[(mod_full, pub_p)]
        topo_parts: List[str] = []
        for (eng_disp, tp_size), rep_cnt in sorted(
            topo_map.items(),
            key=lambda kv: (-kv[1] * kv[0][1], kv[0][0]),
        ):
            tp_tok = f"TP{tp_size}" if tp_size >= 1 else ""
            if rep_cnt > 1 and tp_tok:
                core = f"{rep_cnt}×{tp_tok}"
            elif rep_cnt > 1:
                core = f"{rep_cnt} 实例"
            else:
                core = tp_tok
            if core and eng_disp:
                topo_parts.append(f"{core} {eng_disp}")
            else:
                topo_parts.append(core or eng_disp)
        topo_str = " + ".join(p for p in topo_parts if p)
        port_tail = f" (:{pub_p})" if pub_p else ""
        if mod_full and topo_str:
            parts_out.append(f"{mod_full} · {topo_str}{port_tail}")
        elif mod_full:
            parts_out.append(f"{mod_full}{port_tail}")
        else:
            parts_out.append(f"{topo_str}{port_tail}")

    for lbl in special_order:
        parts_out.append(f"{lbl} ({special_groups[lbl]}卡)")
    return " + ".join(parts_out)


def derive_live_api_summary(slot_bindings: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Splits per-GPU bindings into active online serving replicas vs offline build/maintenance jobs."""
    serving_bindings: List[Dict[str, Any]] = []
    maintenance_bindings: List[Dict[str, Any]] = []
    ports: List[str] = []
    for item in slot_bindings or []:
        if not isinstance(item, dict):
            continue
        eng_raw = str(item.get("engine") or "").strip().lower()
        pub_p = str(item.get("publicPort") or item.get("public_port") or "").strip()
        int_p = str(item.get("port") or "").strip()
        is_serving = (
            eng_raw not in NON_SERVING_ENGINES
            and (bool(pub_p or int_p) or eng_raw in SERVING_ENGINE_NAMES)
        )
        if is_serving:
            serving_bindings.append(item)
            eff_p = pub_p or int_p
            if eff_p.isdigit() and eff_p not in ports:
                ports.append(eff_p)
        else:
            maintenance_bindings.append(item)
    return {
        "servingSummary": derive_node_inference_summary(serving_bindings) if serving_bindings else "",
        "maintenanceSummary": derive_node_inference_summary(maintenance_bindings) if maintenance_bindings else "",
        "servingCards": len(serving_bindings),
        "maintenanceCards": len(maintenance_bindings),
        "ports": ports,
    }


def format_owner_details_tokens(owner_details: Sequence[Dict[str, Any]]) -> List[str]:
    tokens: List[str] = []
    for od in (owner_details or [])[:4]:
        svc = str(od.get("serviceName") or "").strip()
        if svc:
            tokens.append(svc)
            continue
        uid = str(od.get("userId") or "").strip()
        disp = str(od.get("displayName") or uid).strip()
        base = f"{disp}·{uid}" if (disp and uid and disp != uid) else (disp or uid)
        mib = float(od.get("vramMib") or 0.0)
        tokens.append(f"{base} ({mib / 1024.0:.1f}G)" if mib >= 100.0 else base)
    return [t for t in tokens if t]


def validate_compute_snapshot_v2(payload: Dict[str, Any]) -> None:
    """Deterministic conservation & structural assertion suite (§4.2 & §6)."""
    if payload.get("schemaVersion") != 2:
        raise AssertionError(f"Expected schemaVersion == 2, got {payload.get('schemaVersion')!r}")
    for retired_k in RETIRED_V1_TOP_LEVEL_KEYS:
        if retired_k in payload:
            raise AssertionError(f"compute-snapshot.v2.json MUST NOT embed retired v1 field {retired_k!r}")
    for req_key in ("collectedAt", "collectorHost", "derivedState", "domains", "scheduler", "hardwareGroups", "nodes", "storageVolumes", "userResources"):
        if req_key not in payload:
            raise AssertionError(f"Missing required top-level field: {req_key}")

    domains = payload["domains"]
    for dk in ("compute", "scheduler", "storage"):
        d_obj = domains.get(dk)
        if not isinstance(d_obj, dict) or d_obj.get("status") not in ("ok", "stale", "degraded", "unavailable"):
            raise AssertionError(f"Invalid domain status for {dk}: {d_obj!r}")
        if not isinstance(d_obj.get("staleAfterSec"), int) or d_obj["staleAfterSec"] <= 0:
            raise AssertionError(f"Domain {dk} missing positive int staleAfterSec: {d_obj!r}")
        if not isinstance(d_obj.get("error"), str):
            raise AssertionError(f"Domain {dk} missing str error field: {d_obj!r}")

    nodes = payload["nodes"]
    node_ids = [n["nodeId"] for n in nodes]
    if len(node_ids) != len(set(node_ids)):
        raise AssertionError("Duplicate nodeId in nodes[]")

    # HardwareGroup mutual exclusivity & completeness
    hw_groups = payload["hardwareGroups"]
    grouped_ids: List[str] = []
    for g in hw_groups:
        grouped_ids.extend(g["nodeIds"])
        gpu_sum = (
            g["activeGpus"]
            + g["holdGpus"]
            + g["serviceGpus"]
            + g.get("reservedGpus", 0)
            + g.get("offlineGpus", 0)
            + g["freeGpus"]
        )
        if gpu_sum != g["totalGpus"]:
            raise AssertionError(f"Hardware group {g['id']} GPU state sum {gpu_sum} != totalGpus {g['totalGpus']}")
    if sorted(grouped_ids) != sorted(node_ids):
        raise AssertionError(f"hardwareGroups node partition mismatch: {sorted(grouped_ids)} vs {sorted(node_ids)}")

    # GPU slot state & ownerDetails SSOT completeness
    valid_gpu_states = {"free", "active", "hold", "service", "reserved", "offline"}
    for n in nodes:
        for g in n.get("gpus") or []:
            if "owners" in g:
                raise AssertionError(f"GPU slot {n['nodeId']}#{g.get('index')} MUST NOT carry retired v1 'owners' array")
            if g.get("state") not in valid_gpu_states:
                raise AssertionError(f"Invalid GPU state on {n['nodeId']}#{g.get('index')}: {g.get('state')!r}")
            od_list = g.get("ownerDetails")
            if not isinstance(od_list, list):
                raise AssertionError(f"Missing ownerDetails list on {n['nodeId']}#{g.get('index')}")
            for od in od_list:
                for req_od in ("userId", "displayName", "vramMib", "source"):
                    if req_od not in od:
                        raise AssertionError(f"ownerDetails missing {req_od} on {n['nodeId']}#{g.get('index')}: {od!r}")
                if "kind" in od:
                    raise AssertionError(f"ownerDetails must not carry divergent 'kind' field: {od!r}")

    # Scheduler partition conservation & set-deduplicated pure-CPU KPI alignment
    sched = payload["scheduler"]
    parts = sched.get("partitions") or []
    sched_nodes_map = sched.get("nodes") or {}
    for p in parts:
        c_sum = int(p["allocCores"]) + int(p["idleCores"]) + int(p["downCores"])
        if c_sum != int(p["totalCores"]):
            raise AssertionError(
                f"Partition {p['id']} core conservation failed: {p['allocCores']}+{p['idleCores']}+{p['downCores']}={c_sum} != {p['totalCores']}"
            )
        g_sum = int(p["allocGpus"]) + int(p["idleGpus"]) + int(p.get("downGpus", 0))
        if g_sum != int(p["totalGpus"]):
            raise AssertionError(f"Partition {p['id']} GPU conservation failed: {g_sum} != {p['totalGpus']}")

    if sched.get("ok") and parts:
        pure_cpu_primary = [p for p in parts if p["isSubsetOf"] is None and p["totalGpus"] == 0]
        if pure_cpu_primary:
            dedup_cpu_nids = {nid for p in pure_cpu_primary for nid in p["nodeIds"] if nid in sched_nodes_map}
            expected_cpu_total = sum(int(sched_nodes_map[nid]["totalCores"]) for nid in dedup_cpu_nids)
            got_cpu_total = int(sched["summary"]["totalCores"])
            if got_cpu_total != expected_cpu_total:
                raise AssertionError(f"scheduler.summary.totalCores {got_cpu_total} != pure CPU primary total {expected_cpu_total}")
            s_sum = int(sched["summary"]["allocCores"]) + int(sched["summary"]["idleCores"]) + int(sched["summary"].get("downCores", 0))
            if s_sum != got_cpu_total:
                raise AssertionError(f"scheduler.summary core sum {s_sum} != totalCores {got_cpu_total}")

    # Storage volume structured metadata
    for vol in payload["storageVolumes"]:
        for vk in ("shortTitle", "fullTitle", "capacityLabel", "poolRole"):
            if not isinstance(vol.get(vk), str) or not vol[vk]:
                raise AssertionError(f"Volume {vol.get('id')} missing structured field {vk}")
