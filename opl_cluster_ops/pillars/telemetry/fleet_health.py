"""Physical Disk Fleet (`disk-fleet.v1`) & Optical Transceiver DOM (`optical-fleet.v1`) health builders."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence

from opl_cluster_ops.core.schema_validator import validate_json_schema

_DISK_VERDICT_RANK = {"healthy": 0, "watch": 1, "replace_preventive": 2, "replace_now": 3}
_OPTICAL_VERDICT_RANK = {"healthy": 0, "watch": 1, "clean_or_replace": 2, "action_now": 3}


def build_disk_fleet_v1(
    cluster_cfg: Mapping[str, Any],
    *,
    nodes_drives: Sequence[Mapping[str, Any]],
    collected_at: Optional[str] = None,
    collector_host: Optional[str] = None,
) -> Dict[str, Any]:
    now_iso = collected_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cp_hosts = cluster_cfg.get("controlPlane", {}).get("hosts") or ["ctrl-01"]
    dns_dom = cluster_cfg.get("domain", {}).get("internalDnsDomain", "cluster.example.test")
    eff_collector = collector_host or f"{cp_hosts[0]}.{dns_dom}"

    nodes_out: List[Dict[str, Any]] = []
    action_queue: List[Dict[str, Any]] = []
    by_media = {"hdd": 0, "ssd": 0, "nvme": 0}
    tot_drives = rep_now = rep_prev = watch = healthy = 0

    for n in nodes_drives:
        nid = str(n["id"])
        drives_out: List[Dict[str, Any]] = []
        n_rep_now = n_rep_prev = n_watch = n_healthy = 0
        worst = "healthy"
        for d in n.get("drives") or ():
            media = str(d.get("media", "NVMe"))
            media_key = media.lower()
            if media_key in by_media:
                by_media[media_key] += 1
            wear = int(d.get("wearPct", 0) or 0)
            media_errors = int(d.get("mediaErrors", 0) or 0)
            verdict = str(d.get("verdict") or ("replace_now" if media_errors > 0 else ("replace_preventive" if wear >= 85 else ("watch" if wear >= 70 else "healthy"))))
            if _DISK_VERDICT_RANK.get(verdict, 0) > _DISK_VERDICT_RANK.get(worst, 0):
                worst = verdict
            tot_drives += 1
            if verdict == "replace_now":
                rep_now += 1
                n_rep_now += 1
            elif verdict == "replace_preventive":
                rep_prev += 1
                n_rep_prev += 1
            elif verdict == "watch":
                watch += 1
                n_watch += 1
            else:
                healthy += 1
                n_healthy += 1

            drv_id = str(d.get("id", f"{nid}:{d.get('slot', 'slot0')}"))
            drv_obj = {
                "id": drv_id,
                "slot": str(d.get("slot", "Slot 0")),
                "media": media,
                "verdict": verdict,
                "verdictLabel": verdict.replace("_", " ").title(),
                "capacityBytes": int(d.get("capacityBytes", 1000000000000)),
                "tempC": int(d.get("tempC", 35)),
                "wearPct": wear,
            }
            drives_out.append(drv_obj)
            if verdict in {"replace_now", "replace_preventive"}:
                action_queue.append({"id": drv_id, "nodeId": nid, "slot": drv_obj["slot"], "verdict": verdict})

        nodes_out.append(
            {
                "id": nid,
                "rackId": str(n.get("rackId", "R1")),
                "uLabel": str(n.get("uLabel", "U01")),
                "scanOk": bool(n.get("scanOk", True)),
                "worstVerdict": worst,
                "counts": {
                    "total": len(drives_out),
                    "replaceNow": n_rep_now,
                    "replacePreventive": n_rep_prev,
                    "watch": n_watch,
                    "healthy": n_healthy,
                },
                "drives": drives_out,
            }
        )

    payload: Dict[str, Any] = {
        "schemaVersion": 1,
        "collectedAt": now_iso,
        "collectorHost": eff_collector,
        "cadence": {"interval": "weekly", "scheduleLabel": "Weekly Monday Patrol", "notifyMode": "on_action_or_delta"},
        "summary": {
            "nodesTotal": len(nodes_out),
            "nodesScanned": sum(1 for n in nodes_out if n["scanOk"]),
            "drivesTotal": tot_drives,
            "replaceNowCount": rep_now,
            "replacePreventiveCount": rep_prev,
            "watchCount": watch,
            "healthyCount": healthy,
            "unacknowledgedActionCount": len(action_queue),
            "deltaCount": len(action_queue),
            "byMedia": by_media,
        },
        "actionQueue": action_queue,
        "nodes": nodes_out,
    }
    validate_json_schema(payload, schema_name="disk-fleet.v1")
    return payload


def build_optical_fleet_v1(
    cluster_cfg: Mapping[str, Any],
    *,
    switches: Sequence[Mapping[str, Any]],
    links: Sequence[Mapping[str, Any]],
    generation_epoch: int = 1,
    collected_at: Optional[str] = None,
    collector_host: Optional[str] = None,
) -> Dict[str, Any]:
    now_iso = collected_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cp_hosts = cluster_cfg.get("controlPlane", {}).get("hosts") or ["ctrl-01"]
    dns_dom = cluster_cfg.get("domain", {}).get("internalDnsDomain", "cluster.example.test")
    eff_collector = collector_host or f"{cp_hosts[0]}.{dns_dom}"

    by_media = {"optical": 0, "aoc": 0, "dac": 0, "pending": 0}
    act_now = clean_rep = watch = healthy = aoc_exempt = 0
    action_queue: List[Dict[str, Any]] = []
    links_out: List[Dict[str, Any]] = []

    for lnk in links:
        mk = str(lnk.get("mediaKind", "OPTICAL")).upper()
        mk_low = mk.lower()
        if mk_low in by_media:
            by_media[mk_low] += 1
        rx_dbm = float(lnk.get("switchRxDbm", -1.5))
        is_aoc = mk == "AOC"
        if is_aoc:
            aoc_exempt += 1
        verdict = str(lnk.get("verdict") or ("action_now" if rx_dbm <= -12.0 else ("clean_or_replace" if rx_dbm <= -8.0 else ("watch" if rx_dbm <= -6.0 else "healthy"))))
        if verdict == "action_now":
            act_now += 1
        elif verdict == "clean_or_replace":
            clean_rep += 1
        elif verdict == "watch":
            watch += 1
        else:
            healthy += 1

        entry: Dict[str, Any] = {
            "id": str(lnk["id"]),
            "nodeId": str(lnk["nodeId"]),
            "nic": str(lnk["nic"]),
            "switchId": str(lnk["switchId"]),
            "switchPort": str(lnk["switchPort"]),
            "mediaKind": mk,
            "speedGbps": int(lnk.get("speedGbps", 25)),
            "hostRxDbm": float(lnk.get("hostRxDbm", rx_dbm)),
            "switchRxDbm": rx_dbm,
            "verdict": verdict,
            "verdictLabel": verdict.replace("_", " ").title(),
        }
        if is_aoc:
            entry["txExemption"] = "100G_AOC_NO_TX_MPD"
        links_out.append(entry)
        if verdict in {"action_now", "clean_or_replace"}:
            action_queue.append({"id": entry["id"], "verdict": verdict, "switchPort": entry["switchPort"]})

    switches_out: List[Dict[str, Any]] = []
    direct_cnt = mirror_cnt = 0
    for sw in switches:
        mode = str(sw.get("coverageMode", "direct"))
        if mode == "direct":
            direct_cnt += 1
        else:
            mirror_cnt += 1
        ports = [dict(p) for p in (sw.get("ports") or ())]
        worst = "healthy"
        for p in ports:
            pv = str(p.get("verdict", "healthy"))
            if _OPTICAL_VERDICT_RANK.get(pv, 0) > _OPTICAL_VERDICT_RANK.get(worst, 0):
                worst = pv
        switches_out.append(
            {
                "id": str(sw["id"]),
                "name": str(sw.get("name", sw["id"])),
                "rackId": str(sw.get("rackId", "R1")),
                "uLabel": str(sw.get("uLabel", "U42")),
                "coverageMode": mode,
                "scanOk": bool(sw.get("scanOk", True)),
                "worstVerdict": worst,
                "counts": sw.get("counts") or {
                    "total": len(ports),
                    "actionNow": 0,
                    "cleanOrReplace": 0,
                    "watch": 0,
                    "healthy": len(ports),
                    "spareModules": 0,
                },
                "ports": ports,
            }
        )

    payload: Dict[str, Any] = {
        "schemaVersion": 1,
        "generationEpoch": max(1, int(generation_epoch)),
        "collectedAt": now_iso,
        "collectorHost": eff_collector,
        "cadence": {"interval": "weekly", "scheduleLabel": "Weekly Monday DOM Patrol", "notifyMode": "on_action_or_delta"},
        "summary": {
            "switchesTotal": len(switches_out),
            "switchesDirectCount": direct_cnt,
            "switchesPeerMirrorCount": mirror_cnt,
            "linksTotal": len(links_out),
            "actionNowCount": act_now,
            "cleanOrReplaceCount": clean_rep,
            "watchCount": watch,
            "healthyCount": healthy,
            "aocExemptCount": aoc_exempt,
            "unacknowledgedActionCount": len(action_queue),
            "deltaCount": len(action_queue),
            "byMedia": by_media,
        },
        "actionQueue": action_queue,
        "switches": switches_out,
        "links": links_out,
    }
    validate_json_schema(payload, schema_name="optical-fleet.v1")
    return payload
