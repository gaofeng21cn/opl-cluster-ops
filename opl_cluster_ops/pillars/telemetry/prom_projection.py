"""Deterministic Prometheus textfile `.prom` projection from v2/v1 JSON contracts."""

from __future__ import annotations

from typing import Any, List, Mapping, Optional


def _esc_label(val: Any) -> str:
    return str(val).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prometheus_textfile(
    compute_snapshot: Mapping[str, Any],
    *,
    disk_fleet: Optional[Mapping[str, Any]] = None,
    optical_fleet: Optional[Mapping[str, Any]] = None,
    cluster_id: str = "example-hpc",
    metric_prefix: str = "opl",
) -> str:
    pfx = metric_prefix.strip("_")
    cid = _esc_label(cluster_id)
    lines: List[str] = [
        f"# HELP {pfx}_cluster_nodes_online Number of online compute nodes.",
        f"# TYPE {pfx}_cluster_nodes_online gauge",
    ]
    sched_sum = compute_snapshot.get("scheduler", {}).get("summary", {})
    lines.append(f'{pfx}_cluster_nodes_online{{cluster="{cid}"}} {int(sched_sum.get("onlineNodes", 0))}')
    lines.append(f'{pfx}_cluster_cores_alloc{{cluster="{cid}"}} {int(sched_sum.get("allocCores", 0))}')
    lines.append(f'{pfx}_cluster_cores_total{{cluster="{cid}"}} {int(sched_sum.get("totalCores", 0))}')

    lines.append(f"# HELP {pfx}_gpu_slot_util_pct Per-GPU utilization percentage.")
    lines.append(f"# TYPE {pfx}_gpu_slot_util_pct gauge")
    for node in compute_snapshot.get("nodes") or ():
        nid = _esc_label(node.get("nodeId", "unknown"))
        for g in node.get("gpus") or ():
            idx = int(g.get("index", 0))
            st = _esc_label(g.get("state", "free"))
            util = float(g.get("utilPct", 0.0) or 0.0)
            lines.append(f'{pfx}_gpu_slot_util_pct{{cluster="{cid}",node="{nid}",gpu="{idx}",state="{st}"}} {util:.2f}')

    lines.append(f"# HELP {pfx}_storage_volume_used_pct Storage volume used percentage.")
    lines.append(f"# TYPE {pfx}_storage_volume_used_pct gauge")
    for vol in compute_snapshot.get("storageVolumes") or ():
        vid = _esc_label(vol.get("id", "vol"))
        mnt = _esc_label(vol.get("mount", "/pool"))
        pct = float(vol.get("usedPct", 0.0))
        lines.append(f'{pfx}_storage_volume_used_pct{{cluster="{cid}",volume="{vid}",mount="{mnt}"}} {pct:.2f}')

    if disk_fleet:
        dsum = disk_fleet.get("summary", {})
        lines.append(f"# HELP {pfx}_disk_fleet_replace_now_count Drives requiring immediate replacement.")
        lines.append(f"# TYPE {pfx}_disk_fleet_replace_now_count gauge")
        lines.append(f'{pfx}_disk_fleet_replace_now_count{{cluster="{cid}"}} {int(dsum.get("replaceNowCount", 0))}')

    if optical_fleet:
        osum = optical_fleet.get("summary", {})
        lines.append(f"# HELP {pfx}_optical_fleet_action_now_count Optical links requiring immediate action.")
        lines.append(f"# TYPE {pfx}_optical_fleet_action_now_count gauge")
        lines.append(f'{pfx}_optical_fleet_action_now_count{{cluster="{cid}"}} {int(osum.get("actionNowCount", 0))}')

    return "\n".join(lines) + "\n"
