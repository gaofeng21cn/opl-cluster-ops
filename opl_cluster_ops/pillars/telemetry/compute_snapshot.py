"""Compute Snapshot Contract v2 builder (`ADR-09` & `ADR-10`).

Enforces strict Slurm subset-partition core conservation (`isSubsetOf` deduplication),
`ownerDetails`-only accelerator attribution, and zero legacy v1 top-level keys.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence

from opl_cluster_ops.core.adapters import AcceleratorAdapter
from opl_cluster_ops.core.schema_validator import validate_json_schema


def _utc_iso(ts: Optional[str] = None) -> str:
    if ts:
        return ts
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_compute_snapshot_v2(
    cluster_cfg: Mapping[str, Any],
    *,
    nodes_inventory: Sequence[Mapping[str, Any]],
    partitions_inventory: Optional[Sequence[Mapping[str, Any]]] = None,
    storage_facts: Optional[Sequence[Mapping[str, Any]]] = None,
    collected_at: Optional[str] = None,
    collector_host: Optional[str] = None,
) -> Dict[str, Any]:
    now_iso = _utc_iso(collected_at)
    cp_hosts = cluster_cfg.get("controlPlane", {}).get("hosts") or ["ctrl-01"]
    dns_dom = cluster_cfg.get("domain", {}).get("internalDnsDomain", "cluster.example.test")
    eff_collector = collector_host or f"{cp_hosts[0]}.{dns_dom}"
    accel = AcceleratorAdapter(
        vendors=tuple(cluster_cfg.get("adapters", {}).get("accelerators") or ["nvidia"]),
        idle_util_floor_pct=5.0,
    )

    nodes_out: List[Dict[str, Any]] = []
    sched_nodes: Dict[str, Dict[str, Any]] = {}
    hw_buckets: Dict[str, Dict[str, Any]] = {}
    user_agg: Dict[str, Dict[str, Any]] = {}

    for raw_node in nodes_inventory:
        nid = str(raw_node["nodeId"])
        online = bool(raw_node.get("ok", True))
        cores = int(raw_node.get("cpuCores", 32))
        cpu_pct = float(raw_node.get("cpuUtilPct1m", 0.0))
        mem_used = float(raw_node.get("memoryUsedGib", 0.0))
        mem_tot = float(raw_node.get("memoryTotalGib", 128.0))
        mem_pct = round((mem_used / mem_tot * 100.0) if mem_tot > 0 else 0.0, 1)
        hw_id = str(raw_node.get("hardwareGroup", "hw-compute"))
        hw_label = str(raw_node.get("hardwareGroupLabel", hw_id))
        parts = [str(p) for p in (raw_node.get("partitions") or ["cpu"])]

        gpus_out: List[Dict[str, Any]] = []
        active_g = hold_g = service_g = reserved_g = offline_g = free_g = 0

        for idx, g in enumerate(raw_node.get("gpus") or ()):
            owners: List[Dict[str, Any]] = []
            for od in g.get("ownerDetails") or ():
                uid = str(od["userId"])
                disp = str(od.get("displayName", uid))
                vram = float(od.get("vramMib", 0.0))
                src = str(od.get("source", "cgroup_v2"))
                entry: Dict[str, Any] = {
                    "userId": uid,
                    "displayName": disp,
                    "vramMib": vram,
                    "source": src,
                }
                if od.get("jobId"):
                    entry["jobId"] = str(od["jobId"])
                if od.get("serviceName"):
                    entry["serviceName"] = str(od["serviceName"])
                owners.append(entry)

                # Aggregate user resources
                u_rec = user_agg.setdefault(
                    uid,
                    {
                        "userId": uid,
                        "userKey": uid,
                        "account": str(od.get("account", uid)),
                        "displayName": disp,
                        "cpuCoresUsed": 0.0,
                        "memUsedGib": 0.0,
                        "gpuCards": 0,
                        "gpuVramGib": 0.0,
                        "procCount": 0,
                        "activeHosts": [],
                        "hostUsage": {},
                    },
                )
                u_rec["gpuCards"] += 1
                u_rec["gpuVramGib"] = round(u_rec["gpuVramGib"] + vram / 1024.0, 2)
                u_rec["procCount"] += int(od.get("procCount", 1))
                if nid not in u_rec["activeHosts"]:
                    u_rec["activeHosts"].append(nid)
                hu = u_rec["hostUsage"].setdefault(
                    nid,
                    {
                        "cpuCores": float(od.get("cpuCores", 4.0)),
                        "memGib": float(od.get("memGib", 16.0)),
                        "gpuCards": 0,
                        "gpuVramMib": 0.0,
                        "procCount": 0,
                        "topCommand": str(od.get("topCommand", "python3")),
                        "source": src,
                    },
                )
                hu["gpuCards"] += 1
                hu["gpuVramMib"] = round(hu["gpuVramMib"] + vram, 1)
                hu["procCount"] += int(od.get("procCount", 1))

            util_val = float(g.get("utilPct", 0.0) or 0.0)
            mem_u_mib = float(g.get("memUsedMib", 0.0) or 0.0)
            mem_t_mib = float(g.get("memTotalMib", 81920.0) or 81920.0)
            slot_state = str(
                g.get("state")
                or accel.classify_slot_state(
                    online=online,
                    util_pct=util_val,
                    mem_used_mib=mem_u_mib,
                    owner_details=owners,
                    reserved=bool(g.get("reserved", False)),
                )
            )
            if slot_state == "active":
                active_g += 1
            elif slot_state == "hold":
                hold_g += 1
            elif slot_state == "service":
                service_g += 1
            elif slot_state == "reserved":
                reserved_g += 1
            elif slot_state == "offline":
                offline_g += 1
            else:
                free_g += 1

            gpus_out.append(
                {
                    "index": int(g.get("index", idx)),
                    "name": str(g.get("name", "GPU Accelerator")),
                    "state": slot_state,
                    "utilPct": util_val,
                    "memUsedMib": mem_u_mib,
                    "memTotalMib": mem_t_mib,
                    "ownerDetails": owners,
                }
            )

        alloc_cores = int(raw_node.get("allocCores", round(cores * cpu_pct / 100.0)))
        down_cores = 0 if online else cores
        idle_cores = max(0, cores - alloc_cores - down_cores)
        alloc_gpus = active_g + hold_g + service_g + reserved_g
        idle_gpus = free_g
        tot_gpus = len(gpus_out)
        run_jobs = int(raw_node.get("runningJobs", 1 if alloc_cores > 0 else 0))

        s_node = {
            "managed": bool(raw_node.get("schedulerManaged", True)),
            "state": "down" if not online else ("mix" if 0 < alloc_cores < cores else ("alloc" if alloc_cores >= cores else "idle")),
            "partitions": parts,
            "primaryPartition": parts[-1],
            "allocCores": alloc_cores,
            "idleCores": idle_cores,
            "downCores": down_cores,
            "totalCores": cores,
            "allocMemGib": mem_used,
            "totalMemGib": mem_tot,
            "allocGpus": alloc_gpus,
            "idleGpus": idle_gpus,
            "downGpus": offline_g,
            "totalGpus": tot_gpus,
            "runningJobs": run_jobs,
        }
        sched_nodes[nid] = s_node

        nodes_out.append(
            {
                "nodeId": nid,
                "hostName": str(raw_node.get("hostName", nid)),
                "displayName": str(raw_node.get("displayName", nid)),
                "hardwareGroup": hw_id,
                "roleLabel": str(raw_node.get("roleLabel", f"{cores}C/{int(mem_tot)}G")),
                "nodeMode": str(raw_node.get("nodeMode", "interactive")),
                "ip": str(raw_node.get("ip", "192.0.2.31")),
                "ok": online,
                "state": "operational" if online else "outage",
                "cpuUtilPct1m": cpu_pct,
                "cpuCores": cores,
                "memoryUsedGib": mem_used,
                "memoryTotalGib": mem_tot,
                "memoryPct": mem_pct,
                "scheduler": s_node,
                "gpus": gpus_out,
            }
        )

        hb = hw_buckets.setdefault(
            hw_id,
            {
                "id": hw_id,
                "label": hw_label,
                "kind": "accelerator" if tot_gpus > 0 else "cpu",
                "nodeIds": [],
                "totalNodes": 0,
                "onlineNodes": 0,
                "totalCores": 0,
                "usedCores": 0.0,
                "totalMemGib": 0.0,
                "usedMemGib": 0.0,
                "totalGpus": 0,
                "activeGpus": 0,
                "holdGpus": 0,
                "serviceGpus": 0,
                "reservedGpus": 0,
                "offlineGpus": 0,
                "freeGpus": 0,
                "idleGpus": 0,
            },
        )
        hb["nodeIds"].append(nid)
        hb["totalNodes"] += 1
        hb["onlineNodes"] += 1 if online else 0
        hb["totalCores"] += cores
        hb["usedCores"] = round(hb["usedCores"] + alloc_cores, 2)
        hb["totalMemGib"] = round(hb["totalMemGib"] + mem_tot, 2)
        hb["usedMemGib"] = round(hb["usedMemGib"] + mem_used, 2)
        hb["totalGpus"] += tot_gpus
        hb["activeGpus"] += active_g
        hb["holdGpus"] += hold_g
        hb["serviceGpus"] += service_g
        hb["reservedGpus"] += reserved_g
        hb["offlineGpus"] += offline_g
        hb["freeGpus"] += free_g
        hb["idleGpus"] += free_g

    for u_rec in user_agg.values():
        u_rec["cpuCoresUsed"] = round(sum(float(v["cpuCores"]) for v in u_rec["hostUsage"].values()), 2)
        u_rec["memUsedGib"] = round(sum(float(v["memGib"]) for v in u_rec["hostUsage"].values()), 2)

    # Partition conservation: physical node totals count each managed node at most once (isSubsetOf deduplication)
    part_defs = list(partitions_inventory or [])
    if not part_defs:
        by_part: Dict[str, List[str]] = {}
        for nid, sn in sched_nodes.items():
            for p in sn["partitions"]:
                by_part.setdefault(p, []).append(nid)
        for idx, (pid, nids) in enumerate(sorted(by_part.items())):
            part_defs.append({"id": pid, "label": f"{pid.upper()} Queue", "isDefault": idx == 0, "isSubsetOf": None, "nodeIds": nids})

    partitions_out: List[Dict[str, Any]] = []
    for pdef in part_defs:
        pid = str(pdef["id"])
        nids = [str(n) for n in (pdef.get("nodeIds") or []) if str(n) in sched_nodes]
        p_nodes = [sched_nodes[n] for n in nids]
        partitions_out.append(
            {
                "id": pid,
                "label": str(pdef.get("label", pid)),
                "isDefault": bool(pdef.get("isDefault", False)),
                "isSubsetOf": pdef.get("isSubsetOf"),
                "nodeIds": nids,
                "totalNodes": len(p_nodes),
                "onlineNodes": sum(1 for n in p_nodes if n["state"] != "down"),
                "allocCores": sum(int(n["allocCores"]) for n in p_nodes),
                "idleCores": sum(int(n["idleCores"]) for n in p_nodes),
                "downCores": sum(int(n["downCores"]) for n in p_nodes),
                "totalCores": sum(int(n["totalCores"]) for n in p_nodes),
                "allocGpus": sum(int(n["allocGpus"]) for n in p_nodes),
                "idleGpus": sum(int(n["idleGpus"]) for n in p_nodes),
                "downGpus": sum(int(n["downGpus"]) for n in p_nodes),
                "totalGpus": sum(int(n["totalGpus"]) for n in p_nodes),
                "runningJobs": sum(int(n["runningJobs"]) for n in p_nodes),
                "pendingJobs": int(pdef.get("pendingJobs", 0)),
            }
        )

    managed_nodes = [sn for sn in sched_nodes.values() if sn["managed"]]
    online_total = sum(1 for n in nodes_out if n["ok"])
    derived = "operational" if online_total == len(nodes_out) else ("degraded" if online_total > 0 else "outage")

    if storage_facts is not None:
        volumes_out = [dict(v) for v in storage_facts]
    else:
        volumes_out = []
        for pool_id, pinfo in (cluster_cfg.get("storagePools") or {}).items():
            volumes_out.append(
                {
                    "id": f"vol-{pool_id}",
                    "mount": str(pinfo.get("mount", f"/pool/{pool_id}")),
                    "shortTitle": str(pinfo.get("shortTitle", pool_id)),
                    "fullTitle": str(pinfo.get("fullTitle", pool_id)),
                    "capacityLabel": "100.0 TiB",
                    "healthTag": "",
                    "poolRole": str(pinfo.get("role", "warm_active")),
                    "readOnly": bool(pinfo.get("readOnly", False)),
                    "usedGib": 25600.0,
                    "totalGib": 102400.0,
                    "usedPct": 25.0,
                }
            )

    sched_kind = "slurm" if cluster_cfg.get("profile", "M") in {"M", "L"} or partitions_inventory else "none"
    snapshot: Dict[str, Any] = {
        "schemaVersion": 2,
        "collectedAt": now_iso,
        "collectorHost": eff_collector,
        "clusterName": str(cluster_cfg.get("brand", {}).get("orgName", "OPL Cluster")),
        "derivedState": derived,
        "domains": {
            "compute": {"status": "ok", "collectedAt": now_iso, "ageSec": 0, "staleAfterSec": 180, "error": ""},
            "scheduler": {"status": "ok", "collectedAt": now_iso, "ageSec": 0, "staleAfterSec": 180, "error": ""},
            "storage": {"status": "ok", "collectedAt": now_iso, "ageSec": 0, "staleAfterSec": 1200, "error": ""},
        },
        "scheduler": {
            "kind": sched_kind,
            "ok": derived != "outage",
            "state": derived,
            "summary": {
                "totalNodes": len(managed_nodes),
                "onlineNodes": sum(1 for n in managed_nodes if n["state"] != "down"),
                "allocCores": sum(int(n["allocCores"]) for n in managed_nodes),
                "idleCores": sum(int(n["idleCores"]) for n in managed_nodes),
                "downCores": sum(int(n["downCores"]) for n in managed_nodes),
                "totalCores": sum(int(n["totalCores"]) for n in managed_nodes),
                "runningJobs": sum(int(n["runningJobs"]) for n in managed_nodes),
                "pendingJobs": sum(int(p["pendingJobs"]) for p in partitions_out if not p.get("isSubsetOf")),
                "preemptibleJobs": 0,
                "userThrottledJobs": 0,
            },
            "partitions": partitions_out,
            "nodes": sched_nodes,
        },
        "hardwareGroups": list(hw_buckets.values()),
        "nodes": nodes_out,
        "storageVolumes": volumes_out,
        "userResources": sorted(user_agg.values(), key=lambda u: str(u["userId"])),
    }
    validate_json_schema(snapshot, schema_name="compute-snapshot.v2")
    return snapshot
