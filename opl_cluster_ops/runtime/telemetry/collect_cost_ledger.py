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
import sys
from typing import Any, Dict, List, Optional, Tuple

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
    out: Dict[str, Dict[str, Any]] = {}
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
        summary = _parse_boost_tres_summary(max_tres) or str(item.get("boost_qos") or item.get("qos") or "临时提权")
        gpu_grant_label = str(item.get("gpu_grant_label") or "").strip()
        if gpu_grant_label:
            summary = f"{summary}·{gpu_grant_label}"
        cand = {
            "qos": str(item.get("boost_qos") or item.get("qos") or ""),
            "summary": summary,
            "maxTres": max_tres,
            "gpuGrantMode": str(item.get("gpu_grant_mode") or "").strip(),
            "gpuGrantLabel": gpu_grant_label,
            "expiresAt": str(item.get("expires_at") or item.get("expiresAt") or ""),
            "reason": str(item.get("reason") or ""),
            "state": st,
        }
        prev = out.get(uname)
        if prev is None or (cand["expiresAt"] and cand["expiresAt"] > prev.get("expiresAt", "")):
            out[uname] = cand
    return out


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


def _derive_gpu_capability(groups: Sequence[str], boost_obj: Optional[Dict[str, Any]]) -> str:
    gset = {str(g).strip() for g in (groups or ()) if str(g).strip()}
    has_cuda = bool(gset & {"pool_ai_a100", "pool_ai_3090", "pool_ai_pro6000"})
    has_ppu = "pool_ai_ppu" in gset
    if has_cuda and has_ppu:
        base = "CUDA+PPU"
    elif has_cuda:
        base = "CUDA"
    elif has_ppu:
        base = "PPU"
    else:
        base = "仅CPU"
    b_lbl = str((boost_obj or {}).get("gpuGrantLabel") or "").strip()
    if b_lbl:
        if base == "仅CPU":
            return f"{b_lbl} (临时)"
        if b_lbl not in base:
            return f"{base}+{b_lbl} (临时)"
    return base


def _build_governance_obj(
    *,
    acct_meta: Dict[str, Any],
    budget_obj: Optional[Dict[str, Any]],
    boost_obj: Optional[Dict[str, Any]],
    now_utc: dt.datetime,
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

    return {
        "expiryMode": expiry_mode,
        "expiresAt": expires_at,
        "daysLeft": days_left,
        "expiryLabel": expiry_label,
        "gpuCapability": _derive_gpu_capability(acct_meta.get("groups") or (), boost_obj),
        "budgetMode": b_mode,
        "budgetLabel": budget_label,
        "budget": bud_out,
        "qosBoost": boost_obj,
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
            acct_meta=acct_meta_map.get(uname) or {},
            budget_obj=u_budget,
            boost_obj=boost_by_user.get(uname),
            now_utc=now_utc,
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
    assert bob_u["governance"]["gpuCapability"] == "CUDA", bob_u["governance"]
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
