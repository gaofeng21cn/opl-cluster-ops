#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Layer 2 Prometheus Projection Aggregator for Compute Snapshot Contract v2 (Phase 2).

Replaces 14-node concurrent SSH bash polling in normal collection cycles by querying Prometheus
on edge-01 (:9090) and joining numeric uid / jobid series with the control-plane identity
directory and Slurm job table.

Implements docs/compute-observability-decoupling-ssot.md §3 & §5 Phase 2.3:
  - True physical CPU utilization: `1 - avg(rate(node_cpu_seconds_total{mode="idle"}[1m]))`
    (strictly decoupled from `load1/cores` so NFS/dfs I/O wait never inflates CPU%);
  - Per-user real-time CPU cores: `rate(opl_cgroup_cpu_usage_usec_total[1m]) / 1e6`
    (strictly replacing lifetime-average `ps %cpu`);
  - Per-user resident/cgroup memory: `opl_cgroup_memory_current_bytes`;
  - GPU `hold` 10-minute sliding-window debounce:
    `avg_over_time(opl_gpu_util_ratio[10m]) <= 0.05` AND 10m continuous VRAM hold
    (`min_over_time(opl_gpu_mem_used_bytes[10m])` >= 15% of total VRAM or >= 2048 MiB);
  - Structured Slurm node & partition metrics fallback (`opl_slurm_node_*`, `opl_slurm_partition_*`).
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import concurrent.futures
import json
import os
import posixpath
import pwd
import re
import sys
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

import opl_cloud_cost
import opl_cluster_config
import opl_compute_contract_v2 as contract_v2

_CLUSTER_CFG = opl_cluster_config.load_cluster_config()
_CLUSTER_ID = str(_CLUSTER_CFG.get("clusterId") or "opl-cluster").strip()
_EDGE_CFG = _CLUSTER_CFG.get("edge") or {}
EDGE_HOST = str(_EDGE_CFG.get("host") or "edge-01").strip()
DEFAULT_PROM_URL = os.environ.get("OPL_PROM_URL") or str(_EDGE_CFG.get("prometheusUrl") or "http://127.0.0.1:9090")

# Minimum sample count in a 10m window before declaring a GPU slot in `hold` state.
# With 30s..60s GPU collection & 30s Prometheus scrape, 10m yields ~18..20 samples; >=10 samples
# proves >=5..9 minutes of continuous VRAM hold and prevents 1-minute cold-start/spike false holds.
MIN_GPU_10M_WINDOW_SAMPLES = 10

# Auto-discovered service metadata is joined from `opl_inference_service_info`.
# Static mapping of engines/models to a single hardcoded label is intentionally forbidden.

# Fallback mapping for legacy pre-FreeIPA local UIDs still held by long-running processes on specific hosts
_TELEM_CFG = _CLUSTER_CFG.get('telemetry') if isinstance(_CLUSTER_CFG.get('telemetry'), dict) else {}
HOST_LEGACY_LOCAL_UIDS: Dict[Tuple[str, str], str] = {
    (str(k).split(':', 1)[0].strip(), str(k).split(':', 1)[1].strip()): str(v).strip()
    for k, v in ((_TELEM_CFG.get('hostLegacyLocalUids') or {}).items())
    if ':' in str(k) and str(v).strip()
}
DEFAULT_GPU_MODEL_BY_NODE: Dict[str, Tuple[str, str]] = {
    str(k).strip(): (str(v[0]).strip(), str(v[1]).strip())
    for k, v in ((_TELEM_CFG.get('defaultGpuModelByNode') or {}).items())
    if isinstance(v, (list, tuple)) and len(v) == 2
}

PROM_QUERIES: Dict[str, str] = {
    "up": 'up{job="cluster_nodes"}',
    "cores": 'count by (node) (node_cpu_seconds_total{job="cluster_nodes",role=~"cpu|gpu",mode="idle"})',
    "cpu_util_1m": (
        '100 * (1 - ('
        'avg by (node) (rate(node_cpu_seconds_total{job="cluster_nodes",role=~"cpu|gpu",mode="idle"}[1m])) '
        'or avg by (node) (rate(node_cpu_seconds_total{job="cluster_nodes",role=~"cpu|gpu",mode="idle"}[2m]))'
        "))"
    ),
    "load1": 'node_load1{job="cluster_nodes",role=~"cpu|gpu"}',
    "load5": 'node_load5{job="cluster_nodes",role=~"cpu|gpu"}',
    "load15": 'node_load15{job="cluster_nodes",role=~"cpu|gpu"}',
    "mem_total": 'node_memory_MemTotal_bytes{job="cluster_nodes",role=~"cpu|gpu"}',
    "mem_avail": 'node_memory_MemAvailable_bytes{job="cluster_nodes",role=~"cpu|gpu"}',
    "swap_total": 'node_memory_SwapTotal_bytes{job="cluster_nodes",role=~"cpu|gpu"}',
    "swap_free": 'node_memory_SwapFree_bytes{job="cluster_nodes",role=~"cpu|gpu"}',
    "uptime": 'time() - node_boot_time_seconds{job="cluster_nodes",role=~"cpu|gpu"}',
    "temp": 'max by (node) (node_thermal_zone_temp{job="cluster_nodes",role=~"cpu|gpu"})',
    "fs_size": (
        'node_filesystem_size_bytes{job="cluster_nodes",role=~"cpu|gpu",'
        'fstype!~"nfs.*|cifs|smb.*|ceph|dfs|fuse.*|tmpfs|devtmpfs|overlay|squashfs|iso9660|autofs|vfat"}'
    ),
    "fs_avail": (
        'node_filesystem_avail_bytes{job="cluster_nodes",role=~"cpu|gpu",'
        'fstype!~"nfs.*|cifs|smb.*|ceph|dfs|fuse.*|tmpfs|devtmpfs|overlay|squashfs|iso9660|autofs|vfat"}'
    ),
    "zfs_size": 'opl_zfs_pool_size_bytes{job="cluster_nodes",role=~"cpu|gpu"}',
    "zfs_alloc": 'opl_zfs_pool_alloc_bytes{job="cluster_nodes",role=~"cpu|gpu"}',
    "gpu_util": 'opl_gpu_util_ratio{job="cluster_nodes",role="gpu"}',
    "gpu_util_10m": 'avg_over_time(opl_gpu_util_ratio{job="cluster_nodes",role="gpu"}[10m])',
    "gpu_mem_used": 'opl_gpu_mem_used_bytes{job="cluster_nodes",role="gpu"}',
    "gpu_mem_total": 'opl_gpu_mem_total_bytes{job="cluster_nodes",role="gpu"}',
    "gpu_mem_min_10m": 'min_over_time(opl_gpu_mem_used_bytes{job="cluster_nodes",role="gpu"}[10m])',
    "gpu_mem_samples_10m": 'count_over_time(opl_gpu_mem_used_bytes{job="cluster_nodes",role="gpu"}[10m])',
    "gpu_temp": 'opl_gpu_temp_celsius{job="cluster_nodes",role="gpu"}',
    "gpu_power": 'opl_gpu_power_watts{job="cluster_nodes",role="gpu"}',
    "gpu_info": 'opl_gpu_info{job="cluster_nodes",role="gpu"}',
    "gpu_active_procs": 'opl_gpu_active_procs{job="cluster_nodes",role="gpu"}',
    "gpu_proc_mem": 'opl_gpu_process_mem_bytes{job="cluster_nodes",role="gpu"}',
    "vllm_up": 'opl_vllm_engine_up{job="cluster_nodes",role="gpu"}',
    "cgroup_ver": 'opl_compute_attr_cgroup_version{job="cluster_nodes",role=~"cpu|gpu"}',
    "infer_active": 'opl_compute_attr_inference_active{job="cluster_nodes",role=~"cpu|gpu"}',
    "infer_svc_info": 'opl_inference_service_info{job="cluster_nodes",role=~"cpu|gpu"}',
    "cgroup_cpu_cores": (
        "("
        'rate(opl_cgroup_cpu_usage_usec_total{job="cluster_nodes",role=~"cpu|gpu"}[1m]) '
        'or rate(opl_cgroup_cpu_usage_usec_total{job="cluster_nodes",role=~"cpu|gpu"}[2m])'
        ") / 1e6"
    ),
    "cgroup_mem": 'opl_cgroup_memory_current_bytes{job="cluster_nodes",role=~"cpu|gpu"}',
    "cgroup_procs": 'opl_cgroup_processes{job="cluster_nodes",role=~"cpu|gpu"}',
    "slurm_node_state": "opl_slurm_node_state",
    "slurm_node_cpus": "opl_slurm_node_cpus",
    "slurm_node_gpus": "opl_slurm_node_gpus",
    "slurm_node_mem": "opl_slurm_node_mem_mib",
    "slurm_node_jobs": "opl_slurm_node_running_jobs",
    "slurm_part_info": "opl_slurm_partition_info",
    "slurm_part_member": "opl_slurm_partition_node_member",
    "slurm_part_jobs": "opl_slurm_partition_jobs",
    "slurm_jobs": "opl_slurm_jobs",
    "slurm_throttled": "opl_slurm_jobs_user_throttled",
    "slurm_dbd_up": "opl_slurm_dbd_up",
}


def query_prometheus_instant(expr: str, prom_url: str = DEFAULT_PROM_URL, timeout: float = 5.0) -> List[Dict[str, Any]]:
    url = prom_url.rstrip("/") + "/api/v1/query?query=" + urllib.parse.quote(expr)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=timeout) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    if body.get("status") != "success":
        raise RuntimeError(f"Prometheus query non-success for {expr}: {body.get('status')}")
    return list((body.get("data") or {}).get("result") or [])


def fetch_all_prom_vectors(
    prom_url: str = DEFAULT_PROM_URL,
    query_fn: Optional[Callable[[str], List[Dict[str, Any]]]] = None,
    timeout: float = 5.0,
) -> Dict[str, List[Dict[str, Any]]]:
    fn = query_fn or (lambda q: query_prometheus_instant(q, prom_url=prom_url, timeout=timeout))
    # Ensure `up` query succeeds first (fail fast if Prometheus is unreachable)
    up_vec = fn(PROM_QUERIES["up"])
    out: Dict[str, List[Dict[str, Any]]] = {"up": up_vec}
    remaining = [(k, q) for k, q in PROM_QUERIES.items() if k != "up"]

    def _safe_q(item: Tuple[str, str]) -> Tuple[str, List[Dict[str, Any]]]:
        k, expr = item
        try:
            return k, fn(expr)
        except Exception:
            return k, []

    if query_fn is not None:
        for item in remaining:
            k, res = _safe_q(item)
            out[k] = res
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            for k, res in ex.map(_safe_q, remaining):
                out[k] = res
    return out


def _vec_by_node(vec: Sequence[Dict[str, Any]]) -> Dict[str, float]:
    out: Dict[str, float] = {}
    for row in vec or []:
        node = (row.get("metric") or {}).get("node")
        val = row.get("value")
        if node and isinstance(val, (list, tuple)) and len(val) >= 2:
            try:
                fval = float(val[1])
                if fval == fval:  # Exclude NaN
                    out[str(node)] = fval
            except (ValueError, TypeError):
                pass
    return out


def _vec_by_node_gpu(vec: Sequence[Dict[str, Any]]) -> Dict[Tuple[str, int], float]:
    out: Dict[Tuple[str, int], float] = {}
    for row in vec or []:
        m = row.get("metric") or {}
        node = m.get("node")
        gpu_s = str(m.get("gpu", ""))
        val = row.get("value")
        if node and gpu_s.isdigit() and isinstance(val, (list, tuple)) and len(val) >= 2:
            try:
                fval = float(val[1])
                if fval == fval:
                    out[(str(node), int(gpu_s))] = fval
            except (ValueError, TypeError):
                pass
    return out


def build_uid_directory(accounts_path: Optional[str] = None, cleaner: Any = None) -> Dict[str, str]:
    """Builds numeric UID string -> canonical username map from managed-accounts.json & NSS."""
    uid_map: Dict[str, str] = {}
    if accounts_path and os.path.isfile(accounts_path):
        try:
            with open(accounts_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            for acc in data.get("accounts") or []:
                u = str(acc.get("username") or "").strip()
                uid = acc.get("uid")
                if u and isinstance(uid, int) and uid >= 1000:
                    uid_map[str(uid)] = cleaner.normalize_username(u) if cleaner else u
        except Exception:
            pass
    try:
        for entry in pwd.getpwall():
            if 1000 <= entry.pw_uid < 65000 and entry.pw_name:
                key = str(entry.pw_uid)
                if key not in uid_map:
                    uid_map[key] = cleaner.normalize_username(entry.pw_name) if cleaner else entry.pw_name
    except Exception:
        pass
    return uid_map


def resolve_prom_identity(
    *,
    node_id: str,
    kind: str,
    jobid: str,
    uid_str: str,
    container_tok: str,
    cleaner: Any,
    uid_map: Dict[str, str],
    slurm_job_owners: Dict[str, str],
    allow_nss_lookup: bool = True,
) -> Tuple[str, str, str]:
    """Returns (canonical_user_or_service, top_command_hint, source_kind)."""
    if kind == "service":
        svc_lbl = contract_v2.format_inference_slot_label(None, fallback_token=container_tok)
        return svc_lbl, f"docker:{container_tok or 'vllm'}", "service"

    if kind == "slurm" and jobid:
        j_owner = slurm_job_owners.get(jobid)
        if j_owner:
            norm_j = cleaner.normalize_username(j_owner)
            if norm_j and not cleaner.is_ignored(norm_j) and norm_j not in cleaner.shared_accounts:
                return norm_j, f"slurm:{jobid}", "slurm"

    uname = ""
    if uid_str and uid_str.isdigit() and int(uid_str) >= 1000:
        uname = uid_map.get(uid_str, "")
        if not uname:
            uname = HOST_LEGACY_LOCAL_UIDS.get((node_id, uid_str), "")
        if not uname and allow_nss_lookup:
            try:
                pw = pwd.getpwuid(int(uid_str))
                if pw and pw.pw_name:
                    uname = cleaner.normalize_username(pw.pw_name)
                    uid_map[uid_str] = uname
            except KeyError:
                pass

    norm_u = cleaner.normalize_username(uname) if uname else ""
    if norm_u and not cleaner.is_ignored(norm_u) and norm_u not in cleaner.shared_accounts:
        cmd_hint = (
            f"slurm:{jobid}"
            if (kind == "slurm" and jobid)
            else (f"docker:{container_tok}" if (kind == "docker" and container_tok) else "cgroup")
        )
        src = "slurm" if kind == "slurm" else ("docker" if kind == "docker" else "cgroup")
        return norm_u, cmd_hint, src

    return "", "", kind


def reconstruct_slurm_from_prom(vectors: Dict[str, List[Dict[str, Any]]], base_job_owners: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Reconstructs structured `slurm_data` directly from `opl_slurm_*` Prometheus series."""
    nodes: Dict[str, Dict[str, Any]] = {}
    partitions: Dict[str, Dict[str, Any]] = {}
    default_partitions: List[str] = []

    for row in vectors.get("slurm_node_state") or []:
        m = row.get("metric") or {}
        val = row.get("value")
        if m.get("node") and m.get("state") and val and float(val[1]) >= 0.5:
            nid = str(m["node"])
            nodes.setdefault(
                nid,
                {
                    "partitions": [],
                    "state": str(m["state"]).lower(),
                    "allocCores": 0,
                    "idleCores": 0,
                    "otherCores": 0,
                    "totalCores": 0,
                    "totalGpus": 0,
                    "allocGpus": 0,
                    "totalMemGib": 0.0,
                    "allocMemGib": 0.0,
                    "runningJobs": 0,
                },
            )["state"] = str(m["state"]).lower()

    for row in vectors.get("slurm_node_cpus") or []:
        m = row.get("metric") or {}
        nid = m.get("node")
        st = m.get("state")
        val = row.get("value")
        if not (nid and st and val):
            continue
        rec = nodes.setdefault(
            str(nid),
            {
                "partitions": [],
                "state": "idle",
                "allocCores": 0,
                "idleCores": 0,
                "otherCores": 0,
                "totalCores": 0,
                "totalGpus": 0,
                "allocGpus": 0,
                "totalMemGib": 0.0,
                "allocMemGib": 0.0,
                "runningJobs": 0,
            },
        )
        ival = int(round(float(val[1])))
        if st == "allocated":
            rec["allocCores"] = ival
        elif st == "idle":
            rec["idleCores"] = ival
        elif st == "other":
            rec["otherCores"] = ival
        elif st == "total":
            rec["totalCores"] = ival

    for row in vectors.get("slurm_node_gpus") or []:
        m = row.get("metric") or {}
        nid, st, val = m.get("node"), m.get("state"), row.get("value")
        if nid and st and val and str(nid) in nodes:
            ival = int(round(float(val[1])))
            if st == "allocated":
                nodes[str(nid)]["allocGpus"] = ival
            elif st == "total":
                nodes[str(nid)]["totalGpus"] = ival

    for row in vectors.get("slurm_node_mem") or []:
        m = row.get("metric") or {}
        nid, val = m.get("node"), row.get("value")
        if nid and val and str(nid) in nodes:
            nodes[str(nid)]["totalMemGib"] = round(float(val[1]) / 1024.0, 1)

    for row in vectors.get("slurm_node_jobs") or []:
        m = row.get("metric") or {}
        nid, val = m.get("node"), row.get("value")
        if nid and val and str(nid) in nodes:
            nodes[str(nid)]["runningJobs"] = int(round(float(val[1])))

    for row in vectors.get("slurm_part_info") or []:
        m = row.get("metric") or {}
        pid = m.get("partition")
        if not pid:
            continue
        is_def = str(m.get("is_default")) == "1"
        if is_def and str(pid) not in default_partitions:
            default_partitions.append(str(pid))
        partitions.setdefault(
            str(pid),
            {
                "id": str(pid),
                "isDefault": is_def or (str(pid) == "cpu"),
                "nodeIds": [],
                "runningJobs": 0,
                "pendingJobs": 0,
            },
        )["isDefault"] = is_def or (str(pid) == "cpu")

    for row in vectors.get("slurm_part_member") or []:
        m = row.get("metric") or {}
        pid, nid, val = m.get("partition"), m.get("node"), row.get("value")
        if pid and nid and val and float(val[1]) >= 0.5:
            prec = partitions.setdefault(
                str(pid),
                {"id": str(pid), "isDefault": str(pid) == "cpu", "nodeIds": [], "runningJobs": 0, "pendingJobs": 0},
            )
            if str(nid) not in prec["nodeIds"]:
                prec["nodeIds"].append(str(nid))
            if str(nid) in nodes and str(pid) not in nodes[str(nid)]["partitions"]:
                nodes[str(nid)]["partitions"].append(str(pid))

    for row in vectors.get("slurm_part_jobs") or []:
        m = row.get("metric") or {}
        pid, st, val = m.get("partition"), m.get("state"), row.get("value")
        if pid and st and val and str(pid) in partitions:
            ival = int(round(float(val[1])))
            if st == "running":
                partitions[str(pid)]["runningJobs"] = ival
            elif st == "pending":
                partitions[str(pid)]["pendingJobs"] = ival

    running_jobs = 0
    pending_jobs = 0
    preemptible_jobs = 0
    for row in vectors.get("slurm_jobs") or []:
        m = row.get("metric") or {}
        st, val = m.get("state"), row.get("value")
        if not (st and val):
            continue
        ival = int(round(float(val[1])))
        if st == "running":
            running_jobs = ival
        elif st == "resource_pending":
            pending_jobs = ival
        elif st == "pending" and pending_jobs == 0:
            pending_jobs = ival
        elif st == "preemptible":
            preemptible_jobs = ival

    user_throttled = 0
    for row in vectors.get("slurm_throttled") or []:
        val = row.get("value")
        if val:
            user_throttled = int(round(float(val[1])))

    pure_cpu_nodes = [v for v in nodes.values() if v.get("totalGpus", 0) == 0]
    kpi_nodes = pure_cpu_nodes if pure_cpu_nodes else list(nodes.values())
    ext_share_cores = sum(
        nodes[n]["totalCores"] for n in (partitions.get("ext-share", {}).get("nodeIds") or []) if n in nodes
    )

    return {
        "nodes": nodes,
        "partitions": partitions,
        "defaultPartitions": default_partitions,
        "jobOwners": dict(base_job_owners or {}),
        "gpuSlotOwners": {},
        "summary": {
            "nodeCount": len(nodes),
            "totalCores": sum(v["totalCores"] for v in kpi_nodes),
            "allocCores": sum(v["allocCores"] for v in kpi_nodes),
            "idleCores": sum(v["idleCores"] for v in kpi_nodes),
            "extShareCores": ext_share_cores,
            "runningJobs": running_jobs,
            "pendingJobs": pending_jobs,
            "preemptibleJobs": preemptible_jobs,
            "userThrottledJobs": user_throttled,
        },
    }


def build_nodes_from_prometheus(
    *,
    targets: Sequence[Dict[str, Any]],
    vectors: Dict[str, List[Dict[str, Any]]],
    cleaner: Any,
    uid_map: Dict[str, str],
    slurm_data: Dict[str, Any],
    allow_nss_lookup: bool = True,
) -> Tuple[List[Dict[str, Any]], bool, str]:
    """Projects Prometheus vectors into `node_results` compatible with `aggregate_cluster_payload`."""
    up_map = _vec_by_node(vectors.get("up") or [])
    cores_map = _vec_by_node(vectors.get("cores") or [])
    cpu_util_map = _vec_by_node(vectors.get("cpu_util_1m") or [])
    load1_map = _vec_by_node(vectors.get("load1") or [])
    load5_map = _vec_by_node(vectors.get("load5") or [])
    load15_map = _vec_by_node(vectors.get("load15") or [])
    mem_tot_map = _vec_by_node(vectors.get("mem_total") or [])
    mem_avail_map = _vec_by_node(vectors.get("mem_avail") or [])
    swap_tot_map = _vec_by_node(vectors.get("swap_total") or [])
    swap_free_map = _vec_by_node(vectors.get("swap_free") or [])
    uptime_map = _vec_by_node(vectors.get("uptime") or [])
    temp_map = _vec_by_node(vectors.get("temp") or [])
    cg_ver_map = _vec_by_node(vectors.get("cgroup_ver") or [])
    infer_act_map = _vec_by_node(vectors.get("infer_active") or [])

    # Auto-discovered public inference metadata per (node, container) from opl_inference_service_info
    infer_svc_meta_map: Dict[Tuple[str, str], Dict[str, str]] = {}
    infer_svc_by_node: Dict[str, List[Tuple[str, Dict[str, str]]]] = {}
    for row in vectors.get("infer_svc_info") or []:
        m = row.get("metric") or {}
        val = row.get("value")
        nid_s = str(m.get("node") or "").strip()
        ctok_s = str(m.get("container") or "").strip()
        if not (nid_s and ctok_s and val):
            continue
        try:
            if float(val[1]) < 0.5:
                continue
        except (ValueError, TypeError):
            continue
        meta_obj = {
            "container": ctok_s,
            "engine": str(m.get("engine") or "").strip(),
            "model": str(m.get("model") or "").strip(),
            "port": str(m.get("port") or "").strip(),
            "public_port": str(m.get("public_port") or "").strip(),
        }
        infer_svc_meta_map[(nid_s, ctok_s)] = meta_obj
        infer_svc_by_node.setdefault(nid_s, []).append((ctok_s, meta_obj))

    # Detect active vLLM/Helios probes per node as additional signal for `nodeMode == "auto"`
    vllm_up_nodes: Set[str] = set()
    vllm_probes_by_node: Dict[str, List[int]] = {}
    for row in vectors.get("vllm_up") or []:
        m = row.get("metric") or {}
        val = row.get("value")
        nid_v = str(m.get("node") or "").strip()
        if not (nid_v and val):
            continue
        try:
            up_ok = float(val[1]) >= 0.5
        except (ValueError, TypeError):
            up_ok = False
        cnt = vllm_probes_by_node.setdefault(nid_v, [0, 0])
        cnt[1] += 1
        if up_ok:
            cnt[0] += 1
            vllm_up_nodes.add(nid_v)

    # Filesystem volumes by node
    fs_avail_lookup: Dict[Tuple[str, str, str], float] = {}
    for row in vectors.get("fs_avail") or []:
        m = row.get("metric") or {}
        val = row.get("value")
        if m.get("node") and m.get("mountpoint") and val:
            fs_avail_lookup[(str(m["node"]), str(m.get("device") or ""), str(m["mountpoint"]))] = float(val[1])

    fs_by_node: Dict[str, List[Tuple[str, str, float, float]]] = {}
    for row in vectors.get("fs_size") or []:
        m = row.get("metric") or {}
        val = row.get("value")
        nid = str(m.get("node") or "")
        mp = str(m.get("mountpoint") or "")
        dev = str(m.get("device") or "")
        if not (nid and mp and val):
            continue
        tot_b = float(val[1])
        if tot_b <= 0:
            continue
        avail_b = fs_avail_lookup.get((nid, dev, mp), 0.0)
        used_b = max(0.0, tot_b - avail_b)
        fs_by_node.setdefault(nid, []).append((dev, mp, tot_b, used_b))

    zfs_alloc_lookup: Dict[Tuple[str, str], float] = {}
    for row in vectors.get("zfs_alloc") or []:
        m = row.get("metric") or {}
        val = row.get("value")
        if m.get("node") and m.get("pool") and val:
            zfs_alloc_lookup[(str(m["node"]), str(m["pool"]))] = float(val[1])
    for row in vectors.get("zfs_size") or []:
        m = row.get("metric") or {}
        val = row.get("value")
        nid = str(m.get("node") or "")
        pool = str(m.get("pool") or "")
        if nid and pool and val:
            tot_b = float(val[1])
            used_b = zfs_alloc_lookup.get((nid, pool), 0.0)
            if tot_b > 0:
                fs_by_node.setdefault(nid, []).append((f"zfs:{pool}", f"/{pool}", tot_b, used_b))

    # GPU metrics by (node, gpu_idx)
    gpu_util_map = _vec_by_node_gpu(vectors.get("gpu_util") or [])
    gpu_util10_map = _vec_by_node_gpu(vectors.get("gpu_util_10m") or [])
    gpu_mused_map = _vec_by_node_gpu(vectors.get("gpu_mem_used") or [])
    gpu_mtot_map = _vec_by_node_gpu(vectors.get("gpu_mem_total") or [])
    gpu_mmin10_map = _vec_by_node_gpu(vectors.get("gpu_mem_min_10m") or [])
    gpu_msamp10_map = _vec_by_node_gpu(vectors.get("gpu_mem_samples_10m") or [])
    gpu_temp_map = _vec_by_node_gpu(vectors.get("gpu_temp") or [])
    gpu_pwr_map = _vec_by_node_gpu(vectors.get("gpu_power") or [])
    gpu_aprocs_map = _vec_by_node_gpu(vectors.get("gpu_active_procs") or [])

    gpu_meta_map: Dict[Tuple[str, int], Tuple[str, str]] = {}
    for row in vectors.get("gpu_info") or []:
        m = row.get("metric") or {}
        nid = str(m.get("node") or "")
        gs = str(m.get("gpu") or "")
        if nid and gs.isdigit():
            gpu_meta_map[(nid, int(gs))] = (str(m.get("vendor") or "nvidia"), str(m.get("model") or "GPU"))

    node_gpu_indices: Dict[str, Set[int]] = {}
    for (nid, gidx) in (set(gpu_util_map.keys()) | set(gpu_mused_map.keys()) | set(gpu_mtot_map.keys()) | set(gpu_meta_map.keys())):
        node_gpu_indices.setdefault(nid, set()).add(gidx)

    # GPU PID attribution series by (node, gpu_idx)
    gpu_proc_rows_by_ng: Dict[Tuple[str, int], List[Tuple[str, str, str, str, float]]] = {}
    for row in vectors.get("gpu_proc_mem") or []:
        m = row.get("metric") or {}
        val = row.get("value")
        nid = str(m.get("node") or "")
        gs = str(m.get("gpu") or "")
        if not (nid and gs.isdigit() and val):
            continue
        mem_mib = max(0.0, float(val[1]) / (1024.0 * 1024.0))
        if mem_mib <= 0.0:
            continue
        gpu_proc_rows_by_ng.setdefault((nid, int(gs)), []).append(
            (
                str(m.get("kind") or "user"),
                str(m.get("jobid") or ""),
                str(m.get("uid") or "0"),
                str(m.get("container") or ""),
                mem_mib,
            )
        )

    # Cgroup CPU/Mem/Procs series by node
    cg_series_by_node: Dict[str, Dict[Tuple[str, str, str, str], Dict[str, float]]] = {}
    for key_name, vec_name in (("cpuCores", "cgroup_cpu_cores"), ("memBytes", "cgroup_mem"), ("procs", "cgroup_procs")):
        for row in vectors.get(vec_name) or []:
            m = row.get("metric") or {}
            val = row.get("value")
            nid = str(m.get("node") or "")
            if not (nid and val):
                continue
            try:
                fval = max(0.0, float(val[1]))
                if fval != fval:
                    continue
            except (ValueError, TypeError):
                continue
            skey = (
                str(m.get("kind") or "user"),
                str(m.get("jobid") or ""),
                str(m.get("uid") or "0"),
                str(m.get("container") or ""),
            )
            cg_series_by_node.setdefault(nid, {}).setdefault(skey, {"cpuCores": 0.0, "memBytes": 0.0, "procs": 0.0})[key_name] = fval

    slurm_nodes_map = slurm_data.get("nodes") or {}
    slurm_job_owners = slurm_data.get("jobOwners") or {}
    slurm_gpu_slots_map = slurm_data.get("gpuSlotOwners") or {}

    ignored_mount_prefixes = (
        posixpath.join(os.sep, "boot"),
        posixpath.join(os.sep, "var", "lib", "docker"),
        posixpath.join(os.sep, "snap"),
        posixpath.join(os.sep, "run"),
    )

    node_results: List[Dict[str, Any]] = []
    any_v2 = False
    for target in targets:
        nid = target["id"]
        is_up = up_map.get(nid, 0.0) >= 0.5
        if not is_up and nid not in cores_map and nid not in mem_tot_map:
            node_results.append({"target": target, "ok": False, "error": "prometheus_node_down"})
            continue

        slurm_node_info = slurm_nodes_map.get(nid)
        cores = max(1, int(round(cores_map.get(nid) or (slurm_node_info or {}).get("totalCores") or 1)))
        loads = [
            round(load1_map.get(nid, 0.0), 2),
            round(load5_map.get(nid, 0.0), 2),
            round(load15_map.get(nid, 0.0), 2),
        ]
        # Pure node_cpu_seconds_total idle rate — strictly decoupled from load1!
        cpu_pct = round(max(0.0, min(100.0, cpu_util_map.get(nid, 0.0))), 1)

        mem_total_mib = round(mem_tot_map.get(nid, 0.0) / (1024.0 * 1024.0), 1)
        mem_avail_mib = round(mem_avail_map.get(nid, 0.0) / (1024.0 * 1024.0), 1)
        mem_used_mib = max(0.0, mem_total_mib - mem_avail_mib)
        mem_pct = round((mem_used_mib / mem_total_mib) * 100.0, 1) if mem_total_mib > 0 else 0.0

        swap_tot_b = swap_tot_map.get(nid, 0.0)
        swap_free_b = swap_free_map.get(nid, 0.0)
        swap_total_gib = round(swap_tot_b / (1024.0 ** 3), 1)
        swap_used_gib = round(max(0.0, swap_tot_b - swap_free_b) / (1024.0 ** 3), 1)

        uptime_sec = int(round(uptime_map[nid])) if nid in uptime_map and uptime_map[nid] >= 0 else None
        temp_c = round(temp_map[nid], 1) if nid in temp_map and 5.0 <= temp_map[nid] <= 120.0 else None

        cg_ver = int(round(cg_ver_map.get(nid, 2)))
        if cg_ver == 2:
            any_v2 = True
        node_attr_src = "cgroup_v2" if cg_ver == 2 else "cgroup_v1"

        raw_mode = target.get("nodeMode") or "interactive"
        if raw_mode == "auto":
            has_svc = (infer_act_map.get(nid, 0.0) >= 0.5) or (nid in vllm_up_nodes)
            effective_node_mode = "inference_service" if has_svc else "interactive"
        else:
            effective_node_mode = raw_mode
        is_inference_service = effective_node_mode == "inference_service"
        is_slurm_managed = bool(target.get("slurmManaged")) or bool(slurm_node_info)
        service_summary = ""

        # Local filesystems
        root_used_pct = 0.0
        local_volumes: List[Dict[str, Any]] = []
        seen_devs: Set[str] = set()
        seen_mps: Set[str] = set()
        for dev, mp, tot_b, used_b in sorted(fs_by_node.get(nid, []), key=lambda x: (0 if x[1] == "/" else 1, x[1])):
            if mp in seen_mps:
                continue
            pct = round((used_b / tot_b) * 100.0, 1) if tot_b > 0 else 0.0
            tot_gib = round(tot_b / (1024.0 ** 3), 1)
            used_gib = round(used_b / (1024.0 ** 3), 1)
            if mp == os.sep:
                root_used_pct = pct
                seen_devs.add(dev)
                seen_mps.add(mp)
                if tot_gib >= 1000.0:
                    local_volumes.append(
                        contract_v2.enrich_storage_volume_v2(
                            {
                                "id": f"vol-{nid}-root",
                                "mount": mp,
                                "label": f"{nid} 系统与本地盘",
                                "usedGib": used_gib,
                                "totalGib": tot_gib,
                                "usedPct": pct,
                                "hostName": nid,
                                "poolRole": "local_scratch",
                            }
                        )
                    )
                continue
            if mp.startswith(ignored_mount_prefixes) or dev in seen_devs or tot_gib < 50.0:
                continue
            seen_devs.add(dev)
            seen_mps.add(mp)
            vol_id = f"vol-{nid}-{re.sub(r'[^a-zA-Z0-9_-]+', '-', mp).strip('-')}"[:48]
            local_volumes.append(
                contract_v2.enrich_storage_volume_v2(
                    {
                        "id": vol_id,
                        "mount": mp,
                        "label": f"{nid}:{posixpath.basename(mp) or mp}",
                        "usedGib": used_gib,
                        "totalGib": tot_gib,
                        "usedPct": pct,
                        "hostName": nid,
                        "poolRole": "local_scratch",
                    }
                )
            )

        # User cgroup CPU & memory aggregation on this node
        user_proc: Dict[str, Dict[str, Any]] = {}
        for (kind, jobid, uid_s, ctok), cvals in (cg_series_by_node.get(nid) or {}).items():
            eff_user, cmd_hint, _src = resolve_prom_identity(
                node_id=nid,
                kind=kind,
                jobid=jobid,
                uid_str=uid_s,
                container_tok=ctok,
                cleaner=cleaner,
                uid_map=uid_map,
                slurm_job_owners=slurm_job_owners,
                allow_nss_lookup=allow_nss_lookup,
            )
            if not eff_user or kind == "service" or cleaner.is_ignored(eff_user):
                continue
            cpu_cores_val = float(cvals.get("cpuCores") or 0.0)
            mem_bytes_val = float(cvals.get("memBytes") or 0.0)
            procs_val = int(round(float(cvals.get("procs") or 0.0)))
            rec = user_proc.setdefault(
                eff_user,
                {"cpuPct": 0.0, "rssKib": 0, "procCount": 0, "topCpu": -1.0, "topCommand": "", "source": node_attr_src},
            )
            pcpu_equiv = cpu_cores_val * 100.0
            rec["cpuPct"] += pcpu_equiv
            rec["rssKib"] += int(round(mem_bytes_val / 1024.0))
            rec["procCount"] += procs_val
            if pcpu_equiv > rec["topCpu"] and cmd_hint:
                rec["topCpu"] = pcpu_equiv
                rec["topCommand"] = cmd_hint[:32]

        # GPUs / PPUs + 10m sliding window hold classification
        gpus: List[Dict[str, Any]] = []
        user_ai: Dict[str, Dict[str, Any]] = {}
        per_gpu_owners_valid: Dict[int, List[str]] = {}
        node_svc_slot_bindings: List[Dict[str, Any]] = []
        def_vendor, def_model = DEFAULT_GPU_MODEL_BY_NODE.get(nid, ("nvidia", "GPU"))
        slurm_alloc_g_on_node = int((slurm_node_info or {}).get("allocGpus") or 0)
        node_slurm_gpu_slots: Dict[int, List[Dict[str, str]]] = slurm_gpu_slots_map.get(nid) or {}
        occupied_non_svc_count = 0
        node_active_svcs = infer_svc_by_node.get(nid, [])

        for gidx in sorted(node_gpu_indices.get(nid, set())):
            vendor, model = gpu_meta_map.get((nid, gidx), (def_vendor, def_model))
            util_pct = round(max(0.0, min(100.0, gpu_util_map.get((nid, gidx), 0.0) * 100.0)), 1)
            util_10m_pct: Optional[float] = (
                round(max(0.0, min(100.0, gpu_util10_map[(nid, gidx)] * 100.0)), 1)
                if (nid, gidx) in gpu_util10_map
                else None
            )
            vram_used_mib = round(gpu_mused_map.get((nid, gidx), 0.0) / (1024.0 * 1024.0), 1)
            vram_tot_mib = round(gpu_mtot_map.get((nid, gidx), 0.0) / (1024.0 * 1024.0), 1)
            vram_min10_mib: Optional[float] = (
                round(gpu_mmin10_map[(nid, gidx)] / (1024.0 * 1024.0), 1)
                if (nid, gidx) in gpu_mmin10_map
                else None
            )
            samp10 = int(round(gpu_msamp10_map.get((nid, gidx), 0.0))) if (nid, gidx) in gpu_msamp10_map else None
            win10_ready: Optional[bool] = (samp10 >= MIN_GPU_10M_WINDOW_SAMPLES) if samp10 is not None else None

            g_temp = round(gpu_temp_map[(nid, gidx)], 1) if (nid, gidx) in gpu_temp_map else None
            g_pwr = round(gpu_pwr_map[(nid, gidx)], 1) if (nid, gidx) in gpu_pwr_map else None

            proc_rows = gpu_proc_rows_by_ng.get((nid, gidx), [])
            active_procs = int(round(gpu_aprocs_map.get((nid, gidx), len(proc_rows))))

            omap: Dict[str, float] = {}
            ometa: Dict[str, Dict[str, str]] = {}
            slot_svc_entries: List[Tuple[str, Dict[str, str]]] = []
            for p_kind, p_jobid, p_uid, p_ctok, p_mib in proc_rows:
                if p_kind == "service":
                    smeta = infer_svc_meta_map.get((nid, p_ctok), {})
                    slot_svc_entries.append((p_ctok, smeta))
                    continue
                eff_u, cmd_h, src_k = resolve_prom_identity(
                    node_id=nid,
                    kind=p_kind,
                    jobid=p_jobid,
                    uid_str=p_uid,
                    container_tok=p_ctok,
                    cleaner=cleaner,
                    uid_map=uid_map,
                    slurm_job_owners=slurm_job_owners,
                    allow_nss_lookup=allow_nss_lookup,
                )
                if not eff_u:
                    continue
                omap[eff_u] = omap.get(eff_u, 0.0) + p_mib
                prev_m = ometa.get(eff_u)
                if not prev_m or (p_jobid and not prev_m.get("jobId")):
                    ometa[eff_u] = {"source": src_k if src_k in ("slurm", "docker") else node_attr_src, "jobId": p_jobid}
                ua = user_ai.setdefault(eff_u, {"cards": set(), "vramMib": 0.0, "procs": 0, "topCmd": ""})
                ua["cards"].add(gidx)
                ua["vramMib"] += p_mib
                ua["procs"] += 1
                if not ua["topCmd"] and cmd_h:
                    ua["topCmd"] = cmd_h[:32]

            owner_details: List[Dict[str, Any]] = []
            is_res_svc_slot = False
            if slot_svc_entries:
                is_res_svc_slot = True
                seen_inst: Set[str] = set()
                for ctok_s, smeta in slot_svc_entries:
                    inst_key = ctok_s or str(smeta.get("engine") or "service")
                    if inst_key in seen_inst:
                        continue
                    seen_inst.add(inst_key)
                    slot_lbl = contract_v2.format_inference_slot_label(smeta, fallback_token=ctok_s)
                    od_svc: Dict[str, Any] = {
                        "userId": "service",
                        "displayName": slot_lbl,
                        "vramMib": vram_used_mib,
                        "source": "service",
                        "serviceName": slot_lbl,
                    }
                    if smeta.get("engine"):
                        od_svc["engine"] = smeta["engine"]
                    if smeta.get("model"):
                        od_svc["model"] = smeta["model"]
                    if ctok_s:
                        od_svc["instance"] = ctok_s
                    owner_details.append(od_svc)
                    node_svc_slot_bindings.append(
                        {
                            "instance": inst_key,
                            "gpuIndex": gidx,
                            "engine": smeta.get("engine") or (ctok_s if not smeta else ""),
                            "model": smeta.get("model") or "",
                            "port": smeta.get("port") or "",
                            "publicPort": smeta.get("public_port") or "",
                            "label": slot_lbl,
                        }
                    )
            elif omap:
                sorted_o = sorted(omap.items(), key=lambda kv: kv[1], reverse=True)
                for u, m in sorted_o:
                    norm_u = cleaner.normalize_username(u)
                    om = ometa.get(u) or {}
                    od_item: Dict[str, Any] = {
                        "userId": norm_u,
                        "displayName": cleaner.get_display_name(norm_u) or norm_u,
                        "vramMib": round(m, 1),
                        "source": str(om.get("source") or node_attr_src),
                    }
                    if om.get("jobId"):
                        od_item["jobId"] = str(om["jobId"])
                    owner_details.append(od_item)
                    if not cleaner.is_ignored(norm_u) and not cleaner.is_retired_excluded(norm_u):
                        per_gpu_owners_valid.setdefault(gidx, []).append(norm_u)
            elif is_inference_service and (active_procs > 0 or vram_used_mib >= 1024.0):
                is_res_svc_slot = True
                fb_ctok, fb_meta = node_active_svcs[0] if len(node_active_svcs) == 1 else ("", {})
                slot_lbl = contract_v2.format_inference_slot_label(fb_meta, fallback_token=fb_ctok)
                od_fb: Dict[str, Any] = {
                    "userId": "service",
                    "displayName": slot_lbl,
                    "vramMib": vram_used_mib,
                    "source": "service",
                    "serviceName": slot_lbl,
                }
                if fb_meta.get("engine"):
                    od_fb["engine"] = fb_meta["engine"]
                if fb_meta.get("model"):
                    od_fb["model"] = fb_meta["model"]
                if fb_ctok:
                    od_fb["instance"] = fb_ctok
                owner_details.append(od_fb)
                node_svc_slot_bindings.append(
                    {
                        "instance": fb_ctok or f"{nid}-svc",
                        "gpuIndex": gidx,
                        "engine": fb_meta.get("engine") or "",
                        "model": fb_meta.get("model") or "",
                        "port": fb_meta.get("port") or "",
                        "publicPort": fb_meta.get("public_port") or "",
                        "label": slot_lbl,
                    }
                )

            has_active_pid_owner = bool(owner_details) and (not is_res_svc_slot)
            slot_slurm_jobs = (node_slurm_gpu_slots.get(gidx) or []) if not is_inference_service else []
            is_slurm_slot = bool(slot_slurm_jobs) and (not is_res_svc_slot)
            if is_slurm_slot:
                if not owner_details:
                    for sj in slot_slurm_jobs:
                        norm_su = cleaner.normalize_username(sj.get("userId") or "")
                        if not norm_su or cleaner.is_ignored(norm_su) or norm_su in cleaner.shared_accounts:
                            continue
                        od_slurm: Dict[str, Any] = {
                            "userId": norm_su,
                            "displayName": cleaner.get_display_name(norm_su) or norm_su,
                            "vramMib": round(float(vram_used_mib), 1),
                            "source": "slurm",
                        }
                        if sj.get("jobId"):
                            od_slurm["jobId"] = str(sj["jobId"])
                        owner_details.append(od_slurm)
                        if not cleaner.is_retired_excluded(norm_su):
                            per_gpu_owners_valid.setdefault(gidx, []).append(norm_su)
                        ua = user_ai.setdefault(norm_su, {"cards": set(), "vramMib": 0.0, "procs": 0, "topCmd": ""})
                        ua["cards"].add(gidx)
                        if not ua["topCmd"] and sj.get("jobId"):
                            ua["topCmd"] = f"slurm:{sj['jobId']}"[:32]
                else:
                    sj_by_u = {
                        cleaner.normalize_username(sj.get("userId") or ""): sj.get("jobId")
                        for sj in slot_slurm_jobs
                        if sj.get("userId") and sj.get("jobId")
                    }
                    for od_existing in owner_details:
                        uid_ex = str(od_existing.get("userId") or "")
                        if not od_existing.get("jobId") and uid_ex in sj_by_u:
                            od_existing["jobId"] = str(sj_by_u[uid_ex])
                            od_existing["source"] = "slurm"

            st_prelim = contract_v2.classify_gpu_slot_state(
                node_ok=True,
                is_resident_service_slot=is_res_svc_slot,
                util_pct=util_pct,
                mem_used_mib=vram_used_mib,
                mem_total_mib=vram_tot_mib,
                util_10m_avg_pct=util_10m_pct if util_10m_pct is not None else util_pct,
                mem_used_10m_min_mib=vram_min10_mib,
                window_10m_ready=win10_ready,
                has_active_owner_pid=has_active_pid_owner,
                is_slurm_reserved_slot=is_slurm_slot,
            )
            if st_prelim in ("active", "hold", "reserved"):
                occupied_non_svc_count += 1

            gpu_obj: Dict[str, Any] = {
                "index": gidx,
                "name": model,
                "vendor": vendor,
                "state": st_prelim,
                "utilPct": util_pct,
                "utilPct10mAvg": util_10m_pct if util_10m_pct is not None else util_pct,
                "memUsedMib": vram_used_mib,
                "memTotalMib": vram_tot_mib,
                "vramUsedMib": vram_used_mib,
                "vramTotalMib": vram_tot_mib,
                "tempC": g_temp,
                "powerW": g_pwr,
                "powerLimitW": None,
                "activeProcs": active_procs,
                "ownerDetails": owner_details,
            }
            gpus.append(gpu_obj)

        extra_reserved = max(0, slurm_alloc_g_on_node - occupied_non_svc_count) if not is_inference_service else 0
        if extra_reserved > 0:
            for g in gpus:
                if g["state"] == "free" and g["index"] not in node_slurm_gpu_slots and extra_reserved > 0:
                    g["state"] = "reserved"
                    extra_reserved -= 1

        inference_runtime: Optional[Dict[str, Any]] = None
        if is_inference_service and node_svc_slot_bindings:
            service_summary = contract_v2.derive_node_inference_summary(node_svc_slot_bindings)
            inference_runtime = contract_v2.derive_live_api_summary(node_svc_slot_bindings)
            p_counts = vllm_probes_by_node.get(nid, [0, 0])
            inference_runtime["probesUp"] = p_counts[0]
            inference_runtime["probesTotal"] = p_counts[1]

        if temp_c is None and gpus:
            g_temps = [float(g["tempC"]) for g in gpus if isinstance(g.get("tempC"), (int, float))]
            if g_temps:
                temp_c = round(max(g_temps), 1)

        vol_high = any(v["usedPct"] >= 94.0 for v in local_volumes)
        gpu_hot = any(isinstance(g.get("tempC"), (int, float)) and float(g["tempC"]) >= 87.0 for g in gpus)
        is_degraded = root_used_pct >= 92.0 or mem_pct >= 95.0 or vol_high or gpu_hot

        idle_cards = sum(1 for g in gpus if g["state"] == "free")
        hold_cards = sum(1 for g in gpus if g["state"] == "hold")
        vram_used_sum = sum(float(g.get("vramUsedMib") or 0.0) for g in gpus)
        vram_tot_sum = sum(float(g.get("vramTotalMib") or 0.0) for g in gpus)
        util_sum = sum(float(g.get("utilPct") or 0.0) for g in gpus)

        gpu_hold_obs: Dict[Tuple[str, str], float] = {}
        gpu_obs_obs: Dict[Tuple[str, str], float] = {}
        if not is_inference_service:
            for g in gpus:
                valid_owners = per_gpu_owners_valid.get(g["index"], [])
                if not valid_owners:
                    continue
                gmodel = opl_cloud_cost.classify_gpu_model(g.get("name", ""), "", nid)
                share = 1.0 / float(len(valid_owners))
                if g["state"] == "hold":
                    for hu in valid_owners:
                        gpu_hold_obs[(hu, gmodel)] = gpu_hold_obs.get((hu, gmodel), 0.0) + share
                if g["state"] in ("active", "hold"):
                    for ou in valid_owners:
                        gpu_obs_obs[(ou, gmodel)] = gpu_obs_obs.get((ou, gmodel), 0.0) + share

        display_name = target.get("displayName") or nid
        role_label = target.get("roleLabel") or "科研计算节点"
        ip_addr = target["ip"]
        ssh_cmd_str = f"ssh {ip_addr}"

        if gpus:
            first_model = gpus[0]["name"]
            if is_inference_service:
                avg_util = util_sum / float(max(1, len(gpus)))
                svc_tail = (" · " + service_summary) if service_summary else ""
                summary = "%d× %s (公共推理常驻 · 平均算力 %.0f%% · 显存 %.0f/%.0fG)%s" % (
                    len(gpus),
                    first_model,
                    avg_util,
                    vram_used_sum / 1024.0,
                    vram_tot_sum / 1024.0,
                    svc_tail,
                )
            else:
                hold_note = (" · %d张占显存低算力" % hold_cards) if hold_cards > 0 else ""
                summary = "%d× %s (空闲 %d/%d%s · 显存 %.0f/%.0fG) · CPU %.0f%% · 内存 %.0f%%" % (
                    len(gpus),
                    first_model,
                    idle_cards,
                    len(gpus),
                    hold_note,
                    vram_used_sum / 1024.0,
                    vram_tot_sum / 1024.0,
                    cpu_pct,
                    mem_pct,
                )
        else:
            slurm_tail = ""
            if slurm_node_info:
                sparts = ",".join(slurm_node_info.get("partitions") or [])
                s_alloc = int(slurm_node_info.get("allocCores") or 0)
                s_tot = int(slurm_node_info.get("totalCores") or cores)
                slurm_tail = " · Slurm(%s %d/%d核已分配)" % (sparts or "managed", s_alloc, s_tot)
            elif is_slurm_managed:
                slurm_tail = " · Slurm 统一调度"
            free_cores = max(0, int(round(cores - (cores * cpu_pct / 100.0))))
            summary = "空闲 ~%d/%d 核 · 内存余 %.0f/%.0f GiB · 根盘 %.0f%%%s" % (
                free_cores,
                cores,
                mem_avail_mib / 1024.0,
                mem_total_mib / 1024.0,
                root_used_pct,
                slurm_tail,
            )

        node_metrics: Dict[str, str] = {
            "SSH 直连": ssh_cmd_str,
            "角色": role_label,
            "CPU 负载": "%.2f / %.2f / %.2f (%d 核)" % (loads[0], loads[1], loads[2], cores),
            "内存": "%.0f / %.0f GiB (%.1f%%)" % (mem_used_mib / 1024.0, mem_total_mib / 1024.0, mem_pct),
            "根分区": "%.1f%%" % root_used_pct,
        }
        if slurm_node_info:
            sparts = ", ".join(slurm_node_info.get("partitions") or []) or "cpu"
            node_metrics["Slurm 调度"] = "%s · 已分配 %d/%d 核 (%s)" % (
                sparts,
                int(slurm_node_info.get("allocCores") or 0),
                int(slurm_node_info.get("totalCores") or cores),
                slurm_node_info.get("state") or "idle",
            )
        elif is_slurm_managed:
            node_metrics["Slurm 调度"] = "已纳管 · 支持 sbatch / srun"
        if is_inference_service and service_summary:
            node_metrics["常驻服务"] = service_summary
        for g in gpus:
            prefix = "PPU" if g.get("vendor") == "ppu" else "GPU"
            owner_tag_key = "常驻" if is_inference_service else "占用"
            od_tokens = contract_v2.format_owner_details_tokens(g.get("ownerDetails") or [])
            owners_str = (" · %s: %s" % (owner_tag_key, ", ".join(od_tokens))) if od_tokens else ""
            node_metrics["%s #%d" % (prefix, g["index"])] = "%s · 算力 %s%% · 显存 %.1f/%.1fG%s" % (
                g["name"],
                int(g["utilPct"]) if isinstance(g.get("utilPct"), (int, float)) else 0,
                (g.get("vramUsedMib") or 0.0) / 1024.0,
                (g.get("vramTotalMib") or 0.0) / 1024.0,
                owners_str,
            )

        local_node = {
            "id": nid,
            "name": display_name,
            "category": "pve",
            "ip": ip_addr,
            "ok": True,
            "state": "degraded" if is_degraded else "operational",
            "summary": summary,
            "collectorHost": nid,
            "metrics": node_metrics,
        }

        mem_total_gib = round(mem_total_mib / 1024.0, 1)
        mem_used_gib = round(mem_used_mib / 1024.0, 1)
        hw_group = contract_v2.infer_hardware_group(target, len(gpus), mem_total_gib)
        pve_host: Dict[str, Any] = {
            "id": nid,
            "nodeId": nid,
            "hostName": nid,
            "displayName": display_name,
            "hardwareGroup": hw_group,
            "roleLabel": role_label,
            "nodeMode": effective_node_mode,
            "sshCommand": ssh_cmd_str,
            "ip": ip_addr,
            "collectorHost": nid,
            "isCollector": False,
            "ok": True,
            "state": "degraded" if is_degraded else "operational",
            "cpuCores": cores,
            "cpuCoresTotal": cores,
            "cpuUtilPct1m": cpu_pct,
            "cpuPct": cpu_pct,
            "load1": loads[0],
            "load5": loads[1],
            "load15": loads[2],
            "tempC": temp_c,
            "memoryUsedGib": mem_used_gib,
            "memoryTotalGib": mem_total_gib,
            "memoryPct": mem_pct,
            "memAvailMib": mem_avail_mib,
            "memTotalMib": mem_total_mib,
            "swapUsedGib": swap_used_gib,
            "swapTotalGib": swap_total_gib,
            "diskUsedPct": root_used_pct,
            "uptimeSec": uptime_sec,
            "gpus": gpus,
        }
        if is_inference_service and service_summary:
            pve_host["serviceSummary"] = service_summary
        if is_inference_service and inference_runtime:
            pve_host["inferenceRuntime"] = inference_runtime
        if local_volumes:
            pve_host["storageVolumes"] = local_volumes

        per_node_users: Dict[str, Dict[str, Any]] = {}
        for u in set(user_proc.keys()) | set(user_ai.keys()):
            p = user_proc.get(u, {})
            a = user_ai.get(u, {})
            per_node_users[u] = {
                "cpuPct": float(p.get("cpuPct", 0.0)),
                "rssKib": int(p.get("rssKib", 0)),
                "procCount": max(int(p.get("procCount", 0)), int(a.get("procs", 0))),
                "aiCards": len(a.get("cards", set())),
                "aiVramMib": float(a.get("vramMib", 0.0)),
                "topCommand": str(a.get("topCmd") or p.get("topCommand") or ""),
                "source": node_attr_src,
            }

        node_results.append(
            {
                "target": target,
                "ok": True,
                "parsed": {
                    "localNode": local_node,
                    "pveHost": pve_host,
                    "localVolumes": local_volumes,
                    "users": per_node_users,
                    "zfsUserStorage": [],
                    "discoveredMembers": set(per_node_users.keys()),
                    "gpuHoldObs": gpu_hold_obs,
                    "gpuObsObs": gpu_obs_obs,
                    "edgeNetHubActive": True,
                },
            }
        )

    edge_ok = up_map.get(EDGE_HOST, 1.0) >= 0.5
    attr_source = "cgroup_v2" if any_v2 else "prometheus"
    return node_results, edge_ok, attr_source
