#!/usr/bin/env python3
"""VIP-guarded Slurm & Keepalived Prometheus textfile collector for ctrl-01/02.

Runs only on the active Keepalived VIP (192.0.2.86) node under flock single-flight.
Removes any stale opl_slurm.prom when running on the standby peer so metrics never duplicate.

Phase 2 upgrades (docs/compute-observability-decoupling-ssot.md §5 Phase 2.2):
  - Preserves all cluster-level Slurm & Keepalived HA metrics for Alertmanager & Grafana;
  - Adds structured per-node & per-partition Prometheus metrics:
      * opl_slurm_node_state{node,state}
      * opl_slurm_node_cpus{node,state}
      * opl_slurm_node_gpus{node,state}
      * opl_slurm_node_mem_mib{node}
      * opl_slurm_node_running_jobs{node}
      * opl_slurm_partition_info{partition,is_default}
      * opl_slurm_partition_node_member{partition,node}
      * opl_slurm_partition_nodes{partition,state}
      * opl_slurm_partition_cpus{partition,state}
      * opl_slurm_partition_gpus{partition,state}
      * opl_slurm_partition_jobs{partition,state}
  - Strictly excludes non-resource holds (Dependency, DependencyNeverSatisfied, BeginTime,
    JobHeldUser, JobHeldAdmin, Cleaning) from partition pending resource queues & max wait age.
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import datetime as dt
import fcntl
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import opl_cluster_config  # noqa: E402

_CLUSTER_CFG = opl_cluster_config.load_cluster_config()
_CTRL_CFG = _CLUSTER_CFG.get("controlPlane") or {}
_TELEM_CFG = _CLUSTER_CFG.get("telemetry") or {}
VIP_ADDR = str(_CTRL_CFG.get("vip") or "").strip()
CTRL_HOSTS = [str(h).strip() for h in (_CTRL_CFG.get("hosts") or []) if str(h).strip()]
CTRL_HOST_IPS = [str(ip).strip() for ip in ((_CTRL_CFG.get("hostIps") or {}).values()) if str(ip).strip()]
PREEMPTIBLE_QOS = tuple(
    str(q).strip().lower() for q in (_TELEM_CFG.get("preemptibleQos") or []) if str(q).strip()
)
NON_RESOURCE_HOLD_REASONS = {
    "dependency",
    "dependencyneversatisfied",
    "begintime",
    "jobhelduser",
    "jobheldadmin",
    "jobrequeuedinheldstate",
    "requeuedinheldstate",
    "cleaning",
}
USER_THROTTLE_HOLD_REASONS = {
    "qosmaxgresperuser",
    "qosmaxcpuperuserlimit",
    "qosmaxjobsperuserlimit",
    "qosmaxmemoryperuser",
    "qosmaxnodesperuserlimit",
    "qosmaxwalldurationperjoblimit",
    "assocmaxgresperuser",
    "assocmaxcpuperuserlimit",
    "assocmaxjobsperuserlimit",
    "assocmaxnodesperuserlimit",
    "assocmaxwalldurationperjoblimit",
    "assocgrpmem",
    "assocgrpcpu",
    "assocgrpgres",
    "maxcpuperaccount",
    "maxgresperaccount",
    "maxjobsperaccount",
    "maxjobsperuser",
    "jobarraytasklimit",
}
DEFAULT_OUT = "/var/lib/node_exporter/textfile_collector/opl_slurm.prom"
DEFAULT_LOCK = "/run/opl-slurm-metrics.lock"


def has_vip(vip: str = VIP_ADDR) -> bool:
    if not vip:
        return True
    try:
        p = subprocess.run(["ip", "-4", "addr", "show"], capture_output=True, text=True, timeout=5)
        return f" {vip}/" in p.stdout
    except Exception:
        return False


def cleanup_standby(out_path: Path) -> bool:
    try:
        if out_path.exists():
            out_path.unlink()
            return True
    except OSError:
        pass
    return False


def atomic_write(out_path: Path, text: str) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = out_path.with_name(f".{out_path.name}.tmp.{os.getpid()}")
    with tmp.open("w", encoding="utf-8") as fh:
        fh.write(text)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, out_path)


def parse_scontrol_ping(txt: str) -> Tuple[int, int]:
    """Return (primary_up, backup_up) from `scontrol ping` output."""
    primary_up = 0
    backup_up = 0
    if re.search(r"Slurmctld\(primary\)\s+at\s+\S+\s+is\s+UP", txt, re.I):
        primary_up = 1
    if re.search(r"Slurmctld\(backup\)\s+at\s+\S+\s+is\s+UP", txt, re.I):
        backup_up = 1
    return primary_up, backup_up


def canonicalize_slurm_node_state(raw_state: str, reason: str = "") -> str:
    raw_st = (raw_state or "").strip().lower().rstrip("*~$@#!")
    if raw_st in ("idle", "allocated", "alloc", "mixed", "mix", "completing", "comp"):
        if raw_st in ("alloc", "allocated"):
            return "allocated"
        if raw_st in ("mix", "mixed"):
            return "mixed"
        return "idle"
    if "drain" in raw_st or raw_st == "drng":
        if (reason or "").strip().lower().startswith("reserved:"):
            return "reserved"
        return "drained"
    if "down" in raw_st or "fail" in raw_st or "not_responding" in raw_st or "unk" in raw_st:
        return "down"
    return "other"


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
    if not expr or expr in ("(null)", "n/a"):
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
                    width = len(lo_s)
                    for val in range(int(lo_s), int(hi_s) + 1):
                        out.append(f"{prefix}{str(val).zfill(width)}{suffix}")
                    continue
            out.append(f"{prefix}{rng}{suffix}")
    return out


def parse_sinfo_nodes(txt: str) -> Dict[str, int]:
    """Count unique Slurm nodes by canonical state (compatible with 2/3/7-column sinfo formats)."""
    structured = parse_sinfo_structured(txt)
    return structured["stateCounts"]


def parse_sinfo_structured(txt: str) -> Dict[str, Any]:
    """Parse `sinfo -a -h -N -o '%N|%P|%T|%C|%G|%m|%E'` (and backward-compatible 2/3-col formats)."""
    nodes: Dict[str, Dict[str, Any]] = {}
    partitions: Dict[str, Dict[str, Any]] = {}

    for line in (txt or "").splitlines():
        s = line.strip()
        if not s:
            continue
        if "|" in s:
            parts = [p.strip() for p in s.split("|")]
            if len(parts) >= 4 and "/" in parts[3]:
                # 4..7 column format: %N|%P|%T|%C[|%G[|%m[|%E]]]
                node = parts[0]
                part_raw = parts[1]
                raw_st = parts[2]
                cpu_quad = parts[3]
                gres_raw = parts[4] if len(parts) > 4 else ""
                mem_raw = parts[5] if len(parts) > 5 else ""
                reason = parts[6] if len(parts) > 6 else ""
            else:
                # Legacy 2/3 column format: %N|%T[|%E]
                node = parts[0]
                part_raw = ""
                raw_st = parts[1] if len(parts) > 1 else ""
                cpu_quad = ""
                gres_raw = ""
                mem_raw = ""
                reason = parts[2] if len(parts) > 2 else ""
        else:
            wparts = s.split()
            if len(wparts) < 2:
                continue
            node, raw_st = wparts[0], wparts[1]
            part_raw = ""
            cpu_quad = ""
            gres_raw = ""
            mem_raw = ""
            reason = ""

        if not node:
            continue
        canon_st = canonicalize_slurm_node_state(raw_st, reason)
        is_def = part_raw.endswith("*")
        part_id = part_raw.rstrip("*")

        alloc_c, idle_c, other_c, tot_c = 0, 0, 0, 0
        if cpu_quad:
            cparts = cpu_quad.split("/")
            if len(cparts) == 4 and all(x.isdigit() for x in cparts):
                alloc_c, idle_c, other_c, tot_c = (int(x) for x in cparts)
        tot_g = parse_gres_gpu_count(gres_raw)
        mem_mib = int(mem_raw) if mem_raw.isdigit() else 0

        nrec = nodes.setdefault(
            node,
            {
                "node": node,
                "rawState": raw_st.lower(),
                "state": canon_st,
                "partitions": [],
                "allocCores": alloc_c,
                "idleCores": idle_c,
                "otherCores": other_c,
                "totalCores": tot_c,
                "totalGpus": tot_g,
                "allocGpus": 0,
                "memMib": mem_mib,
                "runningJobs": 0,
            },
        )
        nrec["state"] = canon_st
        nrec["rawState"] = raw_st.lower()
        if tot_c >= nrec["totalCores"]:
            nrec["allocCores"] = alloc_c
            nrec["idleCores"] = idle_c
            nrec["otherCores"] = other_c
            nrec["totalCores"] = tot_c
        if tot_g > nrec["totalGpus"]:
            nrec["totalGpus"] = tot_g
        if mem_mib > nrec["memMib"]:
            nrec["memMib"] = mem_mib
        if part_id and part_id not in nrec["partitions"]:
            nrec["partitions"].append(part_id)

        if part_id:
            prec = partitions.setdefault(
                part_id,
                {
                    "id": part_id,
                    "isDefault": is_def or (part_id == "cpu"),
                    "nodeIds": [],
                    "runningJobs": 0,
                    "pendingJobs": 0,
                    "preemptibleJobs": 0,
                    "userThrottledJobs": 0,
                },
            )
            if is_def:
                prec["isDefault"] = True
            if node not in prec["nodeIds"]:
                prec["nodeIds"].append(node)

    state_counts = {"idle": 0, "allocated": 0, "mixed": 0, "drained": 0, "reserved": 0, "down": 0, "other": 0}
    for nrec in nodes.values():
        st = nrec["state"]
        state_counts[st] = state_counts.get(st, 0) + 1

    return {
        "nodes": nodes,
        "partitions": partitions,
        "stateCounts": state_counts,
    }


def _normalize_hold_reason(reason: str) -> str:
    raw = reason.strip().strip("()").split(",", 1)[0].split(":", 1)[0].strip().lower()
    return re.sub(r"[^a-z0-9]+", "", raw)


def _is_user_throttle_reason(norm_reason: str) -> bool:
    if norm_reason in USER_THROTTLE_HOLD_REASONS:
        return True
    return norm_reason.startswith(("qosmax", "assocmax", "assocgrp", "maxcpuper", "maxgresper", "maxjobsper"))


def _is_non_resource_hold(reason: str) -> bool:
    cleaned = _normalize_hold_reason(reason)
    return cleaned in NON_RESOURCE_HOLD_REASONS or _is_user_throttle_reason(cleaned)


def parse_squeue_jobs(
    txt: str,
    now_epoch: Optional[int] = None,
    sinfo_struct: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, int], int]:
    """Parse `squeue -h -o '%t|%V|%r|%P|%q|%N|%b'` or 8-col format with trailing EligibleTime."""
    now = now_epoch if now_epoch is not None else int(time.time())
    counts = {
        "running": 0,
        "pending": 0,
        "resource_pending": 0,
        "other": 0,
        "user_throttled": 0,
        "invalid_depend": 0,
        "preemptible": 0,
    }
    max_wait = 0
    nodes_map = (sinfo_struct or {}).get("nodes") or {}
    parts_map = (sinfo_struct or {}).get("partitions") or {}

    for line in (txt or "").splitlines():
        if "|" not in line:
            continue
        parts = [x.strip() for x in line.split("|")]
        st_code = parts[0].upper()
        submit_str = parts[1] if len(parts) > 1 else ""
        reason = parts[2] if len(parts) > 2 else ""
        part_raw = parts[3] if len(parts) > 3 else ""
        qos_raw = parts[4] if len(parts) > 4 else ""
        nodelist_s = parts[5] if len(parts) > 5 else ""
        tres_s = parts[6] if len(parts) > 6 else ""
        eligible_str = parts[7] if len(parts) > 7 else ""

        part_id = part_raw.rstrip("*").split(",", 1)[0].strip()
        qos_l = qos_raw.lower()
        is_preempt = (
            (part_id == "ext-share")
            or ("ext" in qos_l)
            or ("preempt" in qos_l)
            or any(pq in qos_l for pq in PREEMPTIBLE_QOS)
        )

        if st_code in ("R", "RUNNING", "CG", "COMPLETING"):
            counts["running"] += 1
            if is_preempt:
                counts["preemptible"] += 1
            if part_id and part_id in parts_map:
                parts_map[part_id]["runningJobs"] += 1
                if is_preempt:
                    parts_map[part_id]["preemptibleJobs"] += 1
            if nodelist_s and nodes_map:
                job_gpus = parse_gres_gpu_count(tres_s)
                for jn in expand_slurm_nodelist(nodelist_s):
                    if jn in nodes_map:
                        nodes_map[jn]["runningJobs"] += 1
                        if job_gpus > 0:
                            nodes_map[jn]["allocGpus"] = min(
                                nodes_map[jn]["totalGpus"],
                                nodes_map[jn]["allocGpus"] + job_gpus,
                            )
        elif st_code in ("PD", "PENDING"):
            counts["pending"] += 1
            norm_reason = _normalize_hold_reason(reason)
            if norm_reason == "dependencyneversatisfied":
                counts["invalid_depend"] += 1
            if norm_reason in NON_RESOURCE_HOLD_REASONS:
                # Excluded from resource pending queue & max_wait per SSOT
                continue
            if _is_user_throttle_reason(norm_reason):
                counts["user_throttled"] += 1
                counts["resource_pending"] += 1
                if part_id and part_id in parts_map:
                    parts_map[part_id]["pendingJobs"] += 1
                    parts_map[part_id]["userThrottledJobs"] += 1
                continue

            counts["resource_pending"] += 1
            if part_id and part_id in parts_map:
                parts_map[part_id]["pendingJobs"] += 1
            if is_preempt:
                continue
            wait_anchor = eligible_str if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", eligible_str) else submit_str
            try:
                sub_dt = dt.datetime.strptime(wait_anchor[:19], "%Y-%m-%dT%H:%M:%S")
                sub_epoch = int(sub_dt.timestamp())
                age = max(0, now - sub_epoch)
                if age > max_wait:
                    max_wait = age
            except Exception:
                pass
        else:
            counts["other"] += 1
    return counts, max_wait


def check_tcp(host: str, port: int, timeout: float = 2.0) -> int:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return 1
    except Exception:
        return 0


def _esc(val: str) -> str:
    return str(val or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").strip()


def format_metrics(
    holder: str,
    primary_up: int,
    backup_up: int,
    dbd_up: int,
    node_counts: Dict[str, int],
    job_counts: Dict[str, int],
    max_pending_sec: int,
    now_epoch: int,
    sinfo_struct: Optional[Dict[str, Any]] = None,
) -> str:
    lines = [
        "# HELP opl_slurm_ctld_up Slurmctld daemon reachability by role (1=UP, 0=DOWN)",
        "# TYPE opl_slurm_ctld_up gauge",
        f'opl_slurm_ctld_up{{role="primary"}} {primary_up}',
        f'opl_slurm_ctld_up{{role="backup"}} {backup_up}',
        "# HELP opl_slurm_dbd_up Slurmdbd accounting daemon status (1=UP, 0=DOWN)",
        "# TYPE opl_slurm_dbd_up gauge",
        f"opl_slurm_dbd_up {dbd_up}",
        "# HELP opl_slurm_nodes Number of Slurm nodes by state",
        "# TYPE opl_slurm_nodes gauge",
    ]
    for st, cnt in sorted(node_counts.items()):
        lines.append(f'opl_slurm_nodes{{state="{st}"}} {cnt}')
    lines.extend(
        [
            "# HELP opl_slurm_jobs Number of Slurm jobs by state",
            "# TYPE opl_slurm_jobs gauge",
        ]
    )
    for st in ("other", "pending", "resource_pending", "running", "preemptible"):
        if st in ("resource_pending", "preemptible") and st not in job_counts:
            continue
        lines.append(f'opl_slurm_jobs{{state="{st}"}} {job_counts.get(st, 0)}')

    nodes_map: Dict[str, Dict[str, Any]] = (sinfo_struct or {}).get("nodes") or {}
    parts_map: Dict[str, Dict[str, Any]] = (sinfo_struct or {}).get("partitions") or {}

    if nodes_map:
        lines.extend(
            [
                "# HELP opl_slurm_node_state Per-node canonical Slurm state indicator (1 for active state)",
                "# TYPE opl_slurm_node_state gauge",
            ]
        )
        for nid in sorted(nodes_map.keys()):
            st = _esc(nodes_map[nid]["state"])
            lines.append(f'opl_slurm_node_state{{node="{_esc(nid)}",state="{st}"}} 1')

        lines.extend(
            [
                "# HELP opl_slurm_node_cpus Per-node Slurm CPU core counts by allocation state",
                "# TYPE opl_slurm_node_cpus gauge",
            ]
        )
        for nid in sorted(nodes_map.keys()):
            nr = nodes_map[nid]
            en = _esc(nid)
            lines.append(f'opl_slurm_node_cpus{{node="{en}",state="allocated"}} {nr["allocCores"]}')
            lines.append(f'opl_slurm_node_cpus{{node="{en}",state="idle"}} {nr["idleCores"]}')
            lines.append(f'opl_slurm_node_cpus{{node="{en}",state="other"}} {nr["otherCores"]}')
            lines.append(f'opl_slurm_node_cpus{{node="{en}",state="total"}} {nr["totalCores"]}')

        lines.extend(
            [
                "# HELP opl_slurm_node_gpus Per-node Slurm GRES GPU counts by allocation state",
                "# TYPE opl_slurm_node_gpus gauge",
            ]
        )
        for nid in sorted(nodes_map.keys()):
            nr = nodes_map[nid]
            en = _esc(nid)
            tot_g = int(nr["totalGpus"])
            alloc_g = min(tot_g, int(nr["allocGpus"]))
            is_unavailable = nr["state"] in ("down", "drained", "reserved")
            down_g = max(0, tot_g - alloc_g) if (is_unavailable and tot_g > 0) else 0
            idle_g = 0 if is_unavailable else max(0, tot_g - alloc_g)
            lines.append(f'opl_slurm_node_gpus{{node="{en}",state="allocated"}} {alloc_g}')
            lines.append(f'opl_slurm_node_gpus{{node="{en}",state="idle"}} {idle_g}')
            lines.append(f'opl_slurm_node_gpus{{node="{en}",state="down"}} {down_g}')
            lines.append(f'opl_slurm_node_gpus{{node="{en}",state="total"}} {tot_g}')

        lines.extend(
            [
                "# HELP opl_slurm_node_mem_mib Per-node Slurm configured memory in MiB",
                "# TYPE opl_slurm_node_mem_mib gauge",
            ]
        )
        for nid in sorted(nodes_map.keys()):
            lines.append(f'opl_slurm_node_mem_mib{{node="{_esc(nid)}"}} {nodes_map[nid]["memMib"]}')

        lines.extend(
            [
                "# HELP opl_slurm_node_running_jobs Active running Slurm job count on node",
                "# TYPE opl_slurm_node_running_jobs gauge",
            ]
        )
        for nid in sorted(nodes_map.keys()):
            lines.append(f'opl_slurm_node_running_jobs{{node="{_esc(nid)}"}} {nodes_map[nid]["runningJobs"]}')

    if parts_map:
        lines.extend(
            [
                "# HELP opl_slurm_partition_info Slurm partition metadata (is_default=1/0)",
                "# TYPE opl_slurm_partition_info gauge",
            ]
        )
        for pid in sorted(parts_map.keys()):
            is_def = 1 if parts_map[pid].get("isDefault") else 0
            lines.append(f'opl_slurm_partition_info{{partition="{_esc(pid)}",is_default="{is_def}"}} 1')

        lines.extend(
            [
                "# HELP opl_slurm_partition_node_member N:M membership mapping between Slurm partition and node",
                "# TYPE opl_slurm_partition_node_member gauge",
            ]
        )
        for pid in sorted(parts_map.keys()):
            ep = _esc(pid)
            for nid in sorted(parts_map[pid].get("nodeIds") or []):
                lines.append(f'opl_slurm_partition_node_member{{partition="{ep}",node="{_esc(nid)}"}} 1')

        lines.extend(
            [
                "# HELP opl_slurm_partition_nodes Node count in Slurm partition by state (total/online)",
                "# TYPE opl_slurm_partition_nodes gauge",
            ]
        )
        for pid in sorted(parts_map.keys()):
            ep = _esc(pid)
            nids = [n for n in (parts_map[pid].get("nodeIds") or []) if n in nodes_map]
            online_n = sum(1 for n in nids if nodes_map[n]["state"] not in ("down",))
            lines.append(f'opl_slurm_partition_nodes{{partition="{ep}",state="total"}} {len(nids)}')
            lines.append(f'opl_slurm_partition_nodes{{partition="{ep}",state="online"}} {online_n}')

        lines.extend(
            [
                "# HELP opl_slurm_partition_cpus CPU core count in Slurm partition by state",
                "# TYPE opl_slurm_partition_cpus gauge",
            ]
        )
        for pid in sorted(parts_map.keys()):
            ep = _esc(pid)
            nids = [n for n in (parts_map[pid].get("nodeIds") or []) if n in nodes_map]
            alloc_c = sum(nodes_map[n]["allocCores"] for n in nids)
            idle_c = sum(nodes_map[n]["idleCores"] for n in nids)
            other_c = sum(nodes_map[n]["otherCores"] for n in nids)
            tot_c = sum(nodes_map[n]["totalCores"] for n in nids)
            lines.append(f'opl_slurm_partition_cpus{{partition="{ep}",state="allocated"}} {alloc_c}')
            lines.append(f'opl_slurm_partition_cpus{{partition="{ep}",state="idle"}} {idle_c}')
            lines.append(f'opl_slurm_partition_cpus{{partition="{ep}",state="other"}} {other_c}')
            lines.append(f'opl_slurm_partition_cpus{{partition="{ep}",state="total"}} {tot_c}')

        lines.extend(
            [
                "# HELP opl_slurm_partition_gpus GPU count in Slurm partition by state",
                "# TYPE opl_slurm_partition_gpus gauge",
            ]
        )
        for pid in sorted(parts_map.keys()):
            ep = _esc(pid)
            nids = [n for n in (parts_map[pid].get("nodeIds") or []) if n in nodes_map]
            alloc_g = 0
            idle_g = 0
            down_g = 0
            tot_g = 0
            for n in nids:
                nr = nodes_map[n]
                tg = int(nr["totalGpus"])
                ag = min(tg, int(nr["allocGpus"]))
                is_unavail = nr["state"] in ("down", "drained", "reserved")
                dg = max(0, tg - ag) if (is_unavail and tg > 0) else 0
                ig = 0 if is_unavail else max(0, tg - ag)
                tot_g += tg
                alloc_g += ag
                idle_g += ig
                down_g += dg
            lines.append(f'opl_slurm_partition_gpus{{partition="{ep}",state="allocated"}} {alloc_g}')
            lines.append(f'opl_slurm_partition_gpus{{partition="{ep}",state="idle"}} {idle_g}')
            lines.append(f'opl_slurm_partition_gpus{{partition="{ep}",state="down"}} {down_g}')
            lines.append(f'opl_slurm_partition_gpus{{partition="{ep}",state="total"}} {tot_g}')

        lines.extend(
            [
                "# HELP opl_slurm_partition_jobs Job count in Slurm partition by state (pending excludes Dependency/JobHeldUser)",
                "# TYPE opl_slurm_partition_jobs gauge",
            ]
        )
        for pid in sorted(parts_map.keys()):
            ep = _esc(pid)
            pr = parts_map[pid]
            lines.append(f'opl_slurm_partition_jobs{{partition="{ep}",state="running"}} {pr["runningJobs"]}')
            lines.append(f'opl_slurm_partition_jobs{{partition="{ep}",state="pending"}} {pr["pendingJobs"]}')
            lines.append(f'opl_slurm_partition_jobs{{partition="{ep}",state="preemptible"}} {pr["preemptibleJobs"]}')
            lines.append(f'opl_slurm_partition_jobs{{partition="{ep}",state="user_throttled"}} {pr["userThrottledJobs"]}')

    holder_id = (CTRL_HOSTS.index(holder) + 1) if holder in CTRL_HOSTS else 0
    vip_lbl = VIP_ADDR or "single"
    lines.extend(
        [
            "# HELP opl_slurm_jobs_user_throttled Pending Slurm jobs throttled by per-user QoS or association cap",
            "# TYPE opl_slurm_jobs_user_throttled gauge",
            f'opl_slurm_jobs_user_throttled {job_counts.get("user_throttled", 0)}',
            "# HELP opl_slurm_jobs_invalid_depend Pending Slurm jobs stuck in DependencyNeverSatisfied",
            "# TYPE opl_slurm_jobs_invalid_depend gauge",
            f'opl_slurm_jobs_invalid_depend {job_counts.get("invalid_depend", 0)}',
            "# HELP opl_slurm_longest_pending_seconds Age in seconds of the longest cluster-resource-blocked pending job",
            "# TYPE opl_slurm_longest_pending_seconds gauge",
            f"opl_slurm_longest_pending_seconds {max_pending_sec}",
            f"# HELP opl_keepalived_vip_holder Current holder of management HA VIP {vip_lbl}",
            "# TYPE opl_keepalived_vip_holder gauge",
            f'opl_keepalived_vip_holder{{node="{holder}"}} 1',
            f"# HELP opl_keepalived_vip_holder_id Numeric holder ID of HA VIP {vip_lbl}",
            "# TYPE opl_keepalived_vip_holder_id gauge",
            f"opl_keepalived_vip_holder_id {holder_id}",
            "# HELP opl_slurm_collector_timestamp_seconds Unix timestamp when Slurm metrics were collected",
            "# TYPE opl_slurm_collector_timestamp_seconds gauge",
            f"opl_slurm_collector_timestamp_seconds {now_epoch}",
        ]
    )
    return "\n".join(lines) + "\n"


def run_cmd(cmd: List[str], timeout: int = 6) -> str:
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return (p.stdout or "") + "\n" + (p.stderr or "")


def self_test() -> int:
    import tempfile

    p_up, b_up = parse_scontrol_ping("Slurmctld(primary) at ctrl-01 is UP\nSlurmctld(backup) at ctrl-02 is UP\n")
    assert (p_up, b_up) == (1, 1)

    nc = parse_sinfo_nodes("cpu-compute-01 idle\ncpu-compute-02 drain*\ngpu-tier2-01 mixed\ngpu-tier1-01 down\n")
    assert nc["idle"] == 1 and nc["drained"] == 1 and nc["mixed"] == 1 and nc["down"] == 1 and nc["reserved"] == 0

    nc2 = parse_sinfo_nodes("cpu-compute-01|idle|(null)\ncpu-compute-02|drain*|Disk failure\ngpu-ws-01|drain|Reserved: active LLM\ngpu-xpu-01|drain|reserved: active PPU\n")
    assert nc2["idle"] == 1 and nc2["drained"] == 1 and nc2["reserved"] == 2, f"unexpected nc2: {nc2}"

    sinfo_full = (
        "cpu-bigmem-01|cpu*|mixed|80/176/0/256|(null)|1031520|none\n"
        "cpu-bigmem-01|cpu-bigmem|mixed|80/176/0/256|(null)|1031520|none\n"
        "cpu-node-01|cpu*|idle|0/96/0/96|(null)|256000|none\n"
        "gpu-tier1-01|gpu-a100|mixed|32/224/0/256|gpu:a100:8(S:0-1)|1031000|none\n"
        "gpu-ws-01|gpu-pro6000|drain|0/0/128/128|gpu:pro6000:8(S:0-1)|770000|Reserved: active LLM\n"
    )
    st_full = parse_sinfo_structured(sinfo_full)
    now = int(dt.datetime(2026, 12, 14, 10, 0, 0).timestamp())
    jc, wait_s = parse_squeue_jobs(
        "R|2026-12-14T09:50:00|None|cpu|ops_bg|cpu-bigmem-01|N/A\n"
        "R|2026-12-14T09:55:00|None|gpu-a100|normal|gpu-tier1-01|gres/gpu:a100:2\n"
        "PD|2026-12-14T09:00:00|Resources|cpu|normal||N/A\n"
        "PD|2026-12-14T05:00:00|(Dependency)|cpu|normal||N/A\n"
        "PD|2026-12-14T04:00:00|JobHeldUser|cpu|normal||N/A\n"
        "PD|2026-12-13T01:00:00|(QOSMaxGRESPerUser)|gpu-a100|normal||gres/gpu:a100:4\n"
        "PD|2026-12-13T02:00:00|(DependencyNeverSatisfied)|cpu|normal||N/A\n",
        now_epoch=now,
        sinfo_struct=st_full,
    )
    assert (
        jc["running"] == 2
        and jc["pending"] == 5
        and jc["resource_pending"] == 2
        and jc["user_throttled"] == 1
        and jc["invalid_depend"] == 1
        and jc["preemptible"] == 1
        and wait_s == 3600
    ), (jc, wait_s)
    # Partition 'cpu' has 1 real resource-pending job (Dependency, DependencyNeverSatisfied, JobHeldUser excluded!)
    assert st_full["partitions"]["cpu"]["pendingJobs"] == 1, st_full["partitions"]["cpu"]
    assert st_full["partitions"]["cpu"]["runningJobs"] == 1
    assert st_full["partitions"]["gpu-a100"]["pendingJobs"] == 1 and st_full["partitions"]["gpu-a100"]["userThrottledJobs"] == 1
    assert st_full["nodes"]["gpu-tier1-01"]["allocGpus"] == 2

    # Regression: job_requeued_in_held_state filtered, EligibleTime preferred over SubmitTime, preemptible excluded from max_wait
    jc_reg, wait_reg = parse_squeue_jobs(
        "PD|2026-12-10T00:00:00|job_requeued_in_held_state|cpu|normal||N/A|2026-12-10T00:02:00\n"
        "PD|2026-12-10T00:00:00|Priority|gpu-a100|normal||gres/gpu:a100:1|2026-12-14T09:30:00\n"
        "PD|2026-12-10T00:00:00|Resources|cpu|ext_bg||N/A|2026-12-10T00:02:00\n"
        "PD|2026-12-10T00:00:00|Resources|ext-share|normal||N/A|2026-12-10T00:02:00\n",
        now_epoch=now,
    )
    assert jc_reg["pending"] == 4 and jc_reg["resource_pending"] == 3 and wait_reg == 1800, (jc_reg, wait_reg)

    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "opl_slurm.prom"
        txt = format_metrics("ctrl-01", p_up, b_up, 1, st_full["stateCounts"], jc, wait_s, now, sinfo_struct=st_full)
        atomic_write(out, txt)
        rendered = out.read_text()
        assert 'opl_slurm_ctld_up{role="backup"} 1' in rendered
        assert 'opl_slurm_node_state{node="cpu-bigmem-01",state="mixed"} 1' in rendered
        assert 'opl_slurm_node_state{node="gpu-ws-01",state="reserved"} 1' in rendered
        assert 'opl_slurm_node_cpus{node="cpu-bigmem-01",state="total"} 256' in rendered
        assert 'opl_slurm_partition_cpus{partition="cpu",state="total"} 352' in rendered
        assert 'opl_slurm_partition_cpus{partition="cpu-bigmem",state="total"} 256' in rendered
        assert 'opl_slurm_partition_nodes{partition="cpu",state="total"} 2' in rendered
        assert 'opl_slurm_partition_jobs{partition="cpu",state="pending"} 1' in rendered
        assert 'opl_slurm_partition_gpus{partition="gpu-a100",state="allocated"} 2' in rendered
        assert cleanup_standby(out) is True and not out.exists()
    print("PASS opl-slurm-metrics self-test: scontrol ping, structured node/partition metrics, squeue hold filtering & VIP cleanup verified.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=DEFAULT_OUT)
    parser.add_argument("--lock-file", default=DEFAULT_LOCK)
    parser.add_argument("--vip", default=VIP_ADDR)
    parser.add_argument("--ignore-vip", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return self_test()

    out_path = Path(args.out)
    if not args.ignore_vip and not has_vip(args.vip):
        cleanup_standby(out_path)
        return 0

    lock_fd = None
    try:
        lp = Path(args.lock_file)
        lp.parent.mkdir(parents=True, exist_ok=True)
        lock_fd = lp.open("w")
        fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return 0
    except OSError:
        lock_fd = None

    try:
        ping_txt = run_cmd(["scontrol", "ping"], timeout=6)
        p_up, b_up = parse_scontrol_ping(ping_txt)
        dbd_up = 0
        dbd_targets = CTRL_HOST_IPS or ["127.0.0.1"]
        if any(check_tcp(ip_s, 6819, 2.0) for ip_s in dbd_targets):
            try:
                p_sacct = subprocess.run(["sacctmgr", "-n", "show", "cluster"], capture_output=True, text=True, timeout=6)
                dbd_up = 1 if p_sacct.returncode == 0 else 0
            except Exception:
                dbd_up = 1
        sinfo_txt = run_cmd(["sinfo", "-a", "-h", "-N", "-o", "%N|%P|%T|%C|%G|%m|%E"], timeout=6)
        squeue_txt = run_cmd(
            ["squeue", "-h", "-O", "StateCompact:|,SubmitTime:|,Reason:|,Partition:|,QOS:|,NodeList:|,tres-per-node:|,EligibleTime"],
            timeout=6,
        )
        now = int(time.time())
        sinfo_struct = parse_sinfo_structured(sinfo_txt)
        jc, max_w = parse_squeue_jobs(squeue_txt, now_epoch=now, sinfo_struct=sinfo_struct)
        holder = socket.gethostname().split(".")[0]
        atomic_write(
            out_path,
            format_metrics(
                holder,
                p_up,
                b_up,
                dbd_up,
                sinfo_struct["stateCounts"],
                jc,
                max_w,
                now,
                sinfo_struct=sinfo_struct,
            ),
        )
        return 0
    finally:
        if lock_fd is not None:
            try:
                lock_fd.close()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())
