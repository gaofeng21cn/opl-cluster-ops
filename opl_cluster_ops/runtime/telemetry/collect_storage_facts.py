#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Plane C (5-minute Slow Plane): Shared Storage & User Quota Facts Collector.

Decouples shared storage probes (Pool #1/#2, ZFS archive pools, RAID6 archive group,
and async <20TiB local user-storage cache) from the real-time compute-live hot path.
Never runs `du` on >=100 TiB storage pools.

Writes structured v2 storage facts atomically (`sibling .tmp` + `flush` + `fsync` + `os.replace`)
to `/var/cache/opl-cluster-storage-facts.json` (and optional `--lan-out`).
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import concurrent.futures
import datetime as dt
import importlib.util
import json
import os
import posixpath
import sys
from typing import Any, Dict, List

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import opl_compute_contract_v2 as contract_v2  # noqa: E402


REMOTE_COMPUTE_ZFS_USERSPACE_SH = r"""
export LC_ALL=C
echo "===SECTION:PASSWD==="
awk -F: '($3 >= 1000 && $3 < 65000) {print $1"|"$3"|"$6}' /etc/passwd 2>/dev/null
echo "===SECTION:ZFS==="
if command -v zfs >/dev/null 2>&1; then
  ZFS_ROWS=$(timeout 4 zfs list -Hp -o name,used,avail,mountpoint 2>/dev/null || true)
  if [ -n "$ZFS_ROWS" ]; then
    printf '%s\n' "$ZFS_ROWS"
    echo "===SECTION:ZFS_USERSPACE==="
    printf '%s\n' "$ZFS_ROWS" | while IFS=$'\t' read -r zds _zu _za zmp; do
      [ -n "$zds" ] || continue
      timeout 4 zfs userspace -Hpo name,used "$zds" 2>/dev/null | awk -F'\t' -v ds="$zds" -v mp="$zmp" 'NF>=2 && $2+0 >= 52428800 {print ds"|"mp"|"$1"|"$2}'
    done
  fi
fi
"""


def parse_compute_node_zfs_userspace(node_id: str, raw_out: str, cleaner: Any, known_members: Any, cmod: Any) -> List[Dict[str, Any]]:
    if not raw_out:
        return []
    sec = cmod.split_sections(raw_out)
    uid_to_user: Dict[str, str] = {}
    local_members = set(known_members)
    for ln in sec.get("PASSWD", "").splitlines():
        parts = ln.strip().split("|")
        if len(parts) >= 2 and parts[0]:
            norm_p = cleaner.normalize_username(parts[0].strip())
            uid_s = parts[1].strip()
            if uid_s.isdigit():
                uid_to_user[uid_s] = norm_p
            if norm_p and not cleaner.is_ignored(norm_p) and norm_p not in cleaner.shared_accounts:
                local_members.add(norm_p)
    zfs_us_text = sec.get("ZFS_USERSPACE", "").strip()
    items: List[Dict[str, Any]] = []
    if zfs_us_text:
        items = cmod.parse_zfs_userspace_lines(zfs_us_text, node_id, cleaner, uid_to_user=uid_to_user)
    else:
        for ln in sec.get("ZFS", "").splitlines():
            zparts = ln.strip().split("\t")
            if len(zparts) >= 4 and "/" in zparts[0] and zparts[1].isdigit():
                ds_name, used_b_s, _avail_b_s, zmp = zparts[:4]
                leaf = posixpath.basename(ds_name.strip())
                norm_zu = cleaner.normalize_username(leaf)
                if norm_zu in local_members and norm_zu not in cleaner.shared_accounts and not cleaner.is_ignored(norm_zu):
                    zgib = round(int(used_b_s) / (1024.0 ** 3), 2)
                    if zgib >= 0.05:
                        items.append(
                            {
                                "user": norm_zu,
                                "label": "%s:%s" % (node_id, zmp if zmp and zmp != "-" else ds_name),
                                "usedGib": zgib,
                                "sharedKey": "zfs:%s:%s" % (node_id, ds_name),
                            }
                        )
    out_tagged: List[Dict[str, Any]] = []
    for it in items:
        rec = dict(it)
        rec["nodeId"] = node_id
        rec["tier"] = "local"
        out_tagged.append(rec)
    return out_tagged


def _load_compute_module():
    target_path = os.path.join(SCRIPT_DIR, "collect_compute_status.py")
    spec = importlib.util.spec_from_file_location("collect_compute_status_mod", target_path)
    if spec is None or spec.loader is None:
        raise RuntimeError("Unable to load collect-compute-status.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def collect_storage_facts(cfg: Dict[str, Any], cleaner: Any, args: Any, cmod: Any) -> Dict[str, Any]:
    in_cluster_lan = cmod.detect_is_in_cluster_lan()
    use_direct_ip = bool(getattr(args, "direct_ip", False) or in_cluster_lan)
    ssh_timeout = int(getattr(args, "ssh_timeout", 15))
    identity_file = getattr(args, "identity_file", "") or ""

    known_members = (
        set(cleaner.aliases.keys())
        | set(cleaner.aliases.values())
        | set(cleaner.dormant_users)
        | set(getattr(cleaner, "user_tiers", {}).keys())
        | set(getattr(cleaner, 'user_display_names', {}).keys())
    )

    st_cfg = cfg.get("storageTargets") or {}
    warm_pool_specs = [
        (str(pk), pv)
        for pk, pv in st_cfg.items()
        if pk not in ("zfsPools", "dellArchiveGroup") and isinstance(pv, dict) and pv.get("mountRel")
    ]
    zfs_cfgs = st_cfg.get("zfsPools") or []
    dell_grp = st_cfg.get("dellArchiveGroup")
    dell_hosts = (dell_grp.get("hosts") or []) if isinstance(dell_grp, dict) else []
    dmp = posixpath.join(os.sep, ((dell_grp or {}).get("mountRel") or "data").lstrip("/"))

    def probe_dfs_raw(icfg):
        mp_p = posixpath.join(os.sep, icfg["mountRel"].lstrip("/"))
        icmd = cmod.build_ssh_cmd(icfg, use_direct_ip, identity_file=identity_file, connect_timeout=ssh_timeout)
        try:
            rc, out, _ = cmod.run_text_cmd(icmd, timeout=ssh_timeout + 8, stdin_text=(cmod.REMOTE_dfs_PROBE_SH_TMPL % mp_p))
            return out if rc == 0 else None
        except Exception:
            return None

    def probe_zfs_raw(zcfg_item):
        zcmd = cmod.build_ssh_cmd(zcfg_item, use_direct_ip, identity_file=identity_file, connect_timeout=ssh_timeout)
        try:
            rc, out, _ = cmod.run_text_cmd(zcmd, timeout=ssh_timeout + 6, stdin_text=cmod.REMOTE_ZFS_POOL_SH)
            return out if rc == 0 else None
        except Exception:
            return None

    def probe_dell_one(dh):
        dcmd = cmod.build_ssh_cmd(dh, use_direct_ip, identity_file=identity_file, connect_timeout=ssh_timeout)
        try:
            rc, out, _ = cmod.run_text_cmd(dcmd, timeout=ssh_timeout + 5, stdin_text=(cmod.REMOTE_SIMPLE_DF_SH_TMPL % dmp))
            if rc == 0:
                return cmod.parse_simple_df_volume(dh["id"], dmp, dh["id"], dh["id"], out)
        except Exception:
            pass
        return None

    compute_targets = [t for t in (cfg.get("computeTargets") or []) if t.get("enabled", True)]

    def probe_compute_zfs_one(ct):
        ccmd = cmod.build_ssh_cmd(ct, use_direct_ip, identity_file=identity_file, connect_timeout=min(ssh_timeout, 8))
        try:
            rc, out, _ = cmod.run_text_cmd(ccmd, timeout=ssh_timeout + 6, stdin_text=REMOTE_COMPUTE_ZFS_USERSPACE_SH)
            if rc == 0 and out:
                return parse_compute_node_zfs_userspace(ct["id"], out, cleaner, known_members, cmod)
        except Exception:
            pass
        return []

    total_tasks = len(warm_pool_specs) + len(zfs_cfgs) + len(dell_hosts) + len(compute_targets)
    max_pool = min(20, max(2, total_tasks))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_pool) as ex:
        fut_warm = [(pk, pspec, ex.submit(probe_dfs_raw, pspec)) for pk, pspec in warm_pool_specs]
        fut_zfs = [ex.submit(probe_zfs_raw, zc) for zc in zfs_cfgs]
        fut_dells = [ex.submit(probe_dell_one, dh) for dh in dell_hosts]
        fut_comp_zfs = [ex.submit(probe_compute_zfs_one, ct) for ct in compute_targets]

        raw_warm_outs = [(pk, pspec, f.result()) for pk, pspec, f in fut_warm]
        raw_zfs_outs = [f.result() for f in fut_zfs]
        dvols = [v for v in (f.result() for f in fut_dells) if v]
        comp_zfs_users = [item for f in fut_comp_zfs for item in (f.result() or [])]

    shared_volumes: List[Dict[str, Any]] = []
    warm_user_storage_by_pool: Dict[str, Dict[str, float]] = {pk: {} for pk, _ in warm_pool_specs}
    warm_user_quotas_by_pool: Dict[str, Dict[str, float]] = {pk: {} for pk, _ in warm_pool_specs}
    extra_user_storage: List[Dict[str, Any]] = []
    public_dfs_items: List[Dict[str, Any]] = []

    local_cache_path = getattr(args, "local_storage_cache", "") or cmod.DEFAULT_LOCAL_STORAGE_CACHE
    extra_user_storage.extend(cmod.load_local_storage_cache(local_cache_path))
    extra_user_storage.extend(comp_zfs_users)

    for pk, pspec, raw_w in raw_warm_outs:
        if raw_w:
            vol_w, uw_map, pub_w, qw_map = cmod.parse_dfs_output(
                pspec,
                raw_w,
                cleaner,
                vol_id=f"vol-shared-{pk}",
                default_mount=str(pspec.get("clientMount") or posixpath.join(os.sep, "pool", pk)),
                known_members=known_members,
            )
            if vol_w:
                shared_volumes.append(contract_v2.enrich_storage_volume_v2(vol_w))
            warm_user_storage_by_pool[pk].update(uw_map)
            warm_user_quotas_by_pool[pk].update(qw_map)
            public_dfs_items.extend(pub_w)

    for zcfg, zout in zip(zfs_cfgs, raw_zfs_outs):
        if zout:
            zvol, zusers = cmod.parse_zfs_pool_summary(zcfg, zout, cleaner=cleaner)
            if zvol:
                shared_volumes.append(contract_v2.enrich_storage_volume_v2(zvol))
            extra_user_storage.extend(zusers)

    if dell_grp and dell_hosts and dvols:
        dtot = round(sum(v["totalGib"] for v in dvols), 1)
        dused = round(sum(v["usedGib"] for v in dvols), 1)
        if dtot > 0:
            raw_dell = cmod.attach_pool_policy(
                {
                    "id": dell_grp.get("id") or "vol-shared-dell-arch",
                    "mount": str(dell_grp.get("clientMount") or dmp),
                    "label": "%s (%d/%d台在线)"
                    % (
                        dell_grp.get("label") or "RAID6 历史归档组 (6×230 TiB)",
                        len(dvols),
                        len(dell_hosts),
                    ),
                    "onlineNodes": len(dvols),
                    "totalNodes": len(dell_hosts),
                    "usedGib": dused,
                    "totalGib": dtot,
                    "usedPct": round((dused / dtot) * 100.0, 1),
                    "hostName": "共享存储池",
                    "sharedKey": dell_grp.get("sharedKey") or "nfs:dell-srv2u-arch",
                },
                dell_grp,
            )
            shared_volumes.append(contract_v2.enrich_storage_volume_v2(raw_dell))

    now_dt = dt.datetime.now(dt.timezone.utc)
    now_iso = now_dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    expected_shared = len(warm_pool_specs) + len(zfs_cfgs) + (1 if (dell_grp and dell_hosts) else 0)
    if len(shared_volumes) == 0 and expected_shared > 0:
        status = "unavailable"
    elif len(shared_volumes) < expected_shared:
        status = "degraded"
    else:
        status = "ok"

    out_facts: Dict[str, Any] = {
        "schemaVersion": 2,
        "collectedAt": now_iso,
        "status": status,
        "sharedVolumes": shared_volumes,
    }
    for pk, _ in warm_pool_specs:
        out_facts[f"{pk}UserStorage"] = warm_user_storage_by_pool.get(pk, {})
    for pk, _ in warm_pool_specs:
        out_facts[f"{pk}UserQuotas"] = warm_user_quotas_by_pool.get(pk, {})
    out_facts["extraUserStorage"] = extra_user_storage
    _pub_key = str(getattr(cmod, "_SP_PUBLIC_ITEMS_KEY", "publicIcfsItems") or "publicIcfsItems")
    out_facts[_pub_key] = public_dfs_items
    if _pub_key != "publicIcfsItems":
        out_facts["publicIcfsItems"] = public_dfs_items
    return out_facts


def run_self_test(cmod: Any) -> Dict[str, Any]:
    vol = contract_v2.enrich_storage_volume_v2(
        {
            "id": "vol-stor-zfs-01",
            "mount": "/pool/archive-z01",
            "label": "ZFS #1 冷归档区 (665 TiB) [dg6:DEGRADED]",
            "usedGib": 14000.0,
            "totalGib": 680960.0,
            "usedPct": 2.1,
            "poolRole": "cold_archive",
            "readOnly": True,
        }
    )
    assert vol["shortTitle"] == "ZFS 冷归档 #1", vol
    assert vol["healthTag"] == "dg6:DEGRADED", vol
    assert vol["capacityLabel"] == "665 TiB", vol
    mock_node_zfs = (
        "===SECTION:PASSWD===\nalice|2001|/home/member09\n"
        "===SECTION:ZFS===\ncache\t274877906944\t549755813888\t/cache\n"
        "===SECTION:ZFS_USERSPACE===\ncache|/cache|member09|274877906944\n"
    )
    cz = parse_compute_node_zfs_userspace("gpu-tier1-01", mock_node_zfs, cmod.AccountCleaner({}), set(), cmod)
    assert len(cz) == 1 and cz[0]["user"] == "member09" and cz[0]["nodeId"] == "gpu-tier1-01" and cz[0]["tier"] == "local", cz
    return {
        "schemaVersion": 2,
        "collectedAt": "2026-12-22T00:00:00Z",
        "status": "ok",
        "sharedVolumes": [vol],
        "pool1pUserStorage": {},
        "pool2pUserStorage": {},
        "pool1pUserQuotas": {},
        "pool2pUserQuotas": {},
        "extraUserStorage": [],
        "publicIcfsItems": [],
    }


def main() -> int:
    cmod = _load_compute_module()
    parser = argparse.ArgumentParser(description="5m Slow-Plane Storage & Quota Facts Collector")
    parser.add_argument("--config", default=cmod.DEFAULT_CONFIG_PATH)
    parser.add_argument("--accounts-config", default=cmod.DEFAULT_ACCOUNTS_PATH)
    parser.add_argument("--local-storage-cache", default=cmod.DEFAULT_LOCAL_STORAGE_CACHE)
    parser.add_argument("--direct-ip", action="store_true")
    parser.add_argument("--identity-file", default="")
    parser.add_argument("--ssh-timeout", type=int, default=15)
    parser.add_argument("--out", default="", help="Write atomic JSON output path (e.g. /var/cache/opl-cluster-storage-facts.json)")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        payload = run_self_test(cmod)
        sys.stderr.write("[collect-storage-facts] SELF-TEST PASSED.\n")
    else:
        cfg = contract_v2.load_inventory_config(args.config)
        user_tiers = {}
        if args.accounts_config and os.path.isfile(args.accounts_config):
            try:
                with open(args.accounts_config, "r", encoding="utf-8") as af:
                    for acc in json.load(af).get("accounts") or []:
                        u = str(acc.get("username") or "").strip()
                        t = str(acc.get("tier") or "").strip()
                        if u and t:
                            user_tiers[u] = t
            except Exception:
                pass
        cleaner = cmod.AccountCleaner(cfg, user_tiers=user_tiers)
        payload = collect_storage_facts(cfg, cleaner, args, cmod)

    rendered = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        cmod.atomic_write_text(args.out, rendered)
        cmod.maybe_sync_file_to_ha_peer(args.out)
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    sys.exit(main())
