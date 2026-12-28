#!/usr/bin/env python3
"""VIP-guarded Redfish BMC hardware & RAID hot-spare health exporter for ctrl-01/02.

Writes Prometheus textfile metrics only on the node currently holding Keepalived VIP
(192.0.2.86) without ever exposing BMC credentials outside ctrl-01/02.
When running on the standby node, removes any leftover local textfile metric so VIP
failovers never leave duplicate frozen Prometheus series on the former master.
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import base64
import concurrent.futures
import csv
import fcntl
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import opl_cluster_config  # noqa: E402

_CLUSTER_CFG = opl_cluster_config.load_cluster_config()
_CTRL_CFG = _CLUSTER_CFG.get("controlPlane") or {}
_TELEM_CFG = _CLUSTER_CFG.get("telemetry") or {}
_TELEM_PATHS = _TELEM_CFG.get("paths") or {}

VIP_ADDR = str(_CTRL_CFG.get("vip") or "").strip()
DEFAULT_LEDGER = str(
    opl_cluster_config.resolve_instance_path(
        _TELEM_PATHS.get("assetsLedgerCsv") or "inventory/assets-ledger.csv",
        _CLUSTER_CFG,
    )
)
DEFAULT_SECRETS_DIR = str(_CTRL_CFG.get("secretsDir") or "/srv/opl-cluster/secrets")
DEFAULT_OUT = "/var/lib/node_exporter/textfile_collector/opl_bmc.prom"
DEFAULT_LOCK = "/run/opl-bmc-redfish-metrics.lock"
BMC_VAULT_PREFIXES: Dict[str, str] = dict(_TELEM_CFG.get("bmcVaultPrefixes") or {})
OOB_SUBNET_PREFIX = str(_TELEM_CFG.get("oobSubnetPrefix") or "")
OOB_SWITCH_IP = str(_TELEM_CFG.get("oobSwitchIp") or "")

HEALTH_MAP = {
    "OK": 0,
    "WARNING": 1,
    "CRITICAL": 2,
}

RaidStats = Optional[Tuple[int, int, int]]
BmcProbeResult = Tuple[str, str, int, int, RaidStats]


def has_vip(vip: str = VIP_ADDR) -> bool:
    if not vip:
        return True
    try:
        p = subprocess.run(
            ["ip", "-4", "addr", "show"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=5,
        )
        return f" {vip}/" in p.stdout
    except Exception:
        return False


def cleanup_standby_prom(out_path: Path) -> bool:
    try:
        if out_path.exists():
            out_path.unlink()
            return True
    except OSError:
        pass
    return False


def load_env_file(path: Path) -> Dict[str, str]:
    vals: Dict[str, str] = {}
    if not path.is_file():
        return vals
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = raw.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k:
            vals[k] = v
    return vals


def build_credential_candidates(
    unified_name: str,
    unified_env: Dict[str, str],
    recovered_env: Dict[str, str],
) -> List[Tuple[str, str]]:
    cands: List[Tuple[str, str]] = []
    pref = BMC_VAULT_PREFIXES.get(unified_name)
    if pref:
        u = recovered_env.get(f"{pref}_BMC_USER")
        p = recovered_env.get(f"{pref}_BMC_PASS")
        if u and p:
            cands.append((u, p))

    u_pass = unified_env.get("UNIFIED_BMC_PASS")
    u_user = unified_env.get("UNIFIED_ADMIN_USER")
    if u_user and u_pass:
        cands.append((u_user, u_pass))
    if u_pass:
        _bmc_extra = tuple(str(x).strip() for x in ((_CLUSTER_CFG.get("telemetry") or {}).get("bmcFallbackUsers") or ()) if str(x).strip())
        for alt_user in ("root", "ADMIN", "admin", *_bmc_extra):
            if alt_user != u_user:
                cands.append((alt_user, u_pass))
    return cands


def parse_bmc_targets(
    ledger_path: Path,
    oob_prefix: str = OOB_SUBNET_PREFIX,
    oob_switch_ip: str = OOB_SWITCH_IP,
) -> List[Tuple[str, str]]:
    targets: List[Tuple[str, str]] = []
    with ledger_path.open("r", encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            uname = (row.get("UnifiedName") or "").strip()
            cat = (row.get("Category") or "").strip()
            oob_field = (row.get("OOB_208_IP") or "").strip()
            _bmc_ignore_pfx = tuple(str(x).strip() for x in ((_CLUSTER_CFG.get("telemetry") or {}).get("bmcIgnoredHostPrefixes") or ("sw-", "retired-", "ops-dfs_appliance")) if str(x).strip())
            if not uname or "交换机" in cat or "Switch" in cat or uname.startswith(_bmc_ignore_pfx):
                continue
            if not oob_field:
                continue
            first_token = oob_field.split()[0].strip(",")
            if (not oob_prefix or first_token.startswith(oob_prefix)) and (
                not oob_switch_ip or first_token != oob_switch_ip
            ):
                targets.append((uname, first_token))
    return targets


def worst_health(values: List[str]) -> int:
    worst = -1
    for v in values:
        code = HEALTH_MAP.get((v or "").strip().upper())
        if code is not None and code > worst:
            worst = code
    return worst


def select_dell_raid_controller_uris(storage_col_payload: Any) -> List[str]:
    """Selects Dell PERC RAID controller URIs (RAID.Integrated.*, RAID.Slot.*, RAID.SL.*, RAID.Mezzanine.*)
    from a Redfish /Storage collection payload, excluding AHCI / BOSS controllers."""
    if not isinstance(storage_col_payload, dict):
        return []
    uris: List[str] = []
    for member in storage_col_payload.get("Members", [])[:16]:
        if not isinstance(member, dict):
            continue
        uri = str(member.get("@odata.id") or "").strip().rstrip("/")
        if not uri or uri in uris:
            continue
        ctrl_id = uri.rsplit("/", 1)[-1]
        if ctrl_id.upper().startswith("RAID."):
            uris.append(uri)
    return uris


def merge_raid_stats(stats_list: List[RaidStats]) -> RaidStats:
    """Aggregates RaidStats across one or more PERC RAID controllers on the same host."""
    valid = [s for s in stats_list if s is not None]
    if not valid:
        return None
    return (
        sum(s[0] for s in valid),
        sum(s[1] for s in valid),
        sum(s[2] for s in valid),
    )


def parse_dell_raid_storage(storage_payload: Any) -> RaidStats:
    """Extracts (drives_present, hotspares_ready, predictive_fail_drives) from Redfish Storage JSON."""
    if not isinstance(storage_payload, dict):
        return None
    raw_drives = storage_payload.get("Drives")
    if not isinstance(raw_drives, list) or not raw_drives:
        return None
    # Verify expanded drive objects contain physical disk metadata rather than bare @odata.id stubs
    expanded = [d for d in raw_drives if isinstance(d, dict) and ("HotspareType" in d or "SerialNumber" in d or "Status" in d)]
    if not expanded:
        return None
    drives_present = len(expanded)
    hotspares_ready = 0
    pred_fail = 0
    for drv in expanded:
        hs_type = str(drv.get("HotspareType") or "None").strip()
        status_obj = drv.get("Status") or {}
        state = str(status_obj.get("State") or "").strip()
        health = str(status_obj.get("Health") or "").strip().upper()
        if hs_type in ("Global", "Dedicated") and health == "OK" and state in ("StandbySpare", "Enabled"):
            hotspares_ready += 1
        if drv.get("FailurePredicted") is True:
            pred_fail += 1
    return (drives_present, hotspares_ready, pred_fail)


def redfish_get(ip: str, path: str, auth_header: Optional[str], ctx: ssl.SSLContext, timeout: float = 5.0) -> Tuple[int, Optional[dict]]:
    url = f"https://{ip}{path}"
    req = urllib.request.Request(url, method="GET")
    req.add_header("Accept", "application/json")
    if auth_header:
        req.add_header("Authorization", auth_header)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw)
            except Exception:
                return resp.status, None
    except urllib.error.HTTPError as e:
        return e.code, None


def probe_one_bmc(
    uname: str,
    ip: str,
    creds: List[Tuple[str, str]],
) -> BmcProbeResult:
    """Returns (uname, ip, reachable(0/1), health(-1..2), raid_stats)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except Exception:
        pass

    reachable = 0
    try:
        st, _ = redfish_get(ip, "/", None, ctx, timeout=4.5)
        if st > 0:
            reachable = 1
    except Exception:
        try:
            st, _ = redfish_get(ip, "/redfish/v1", None, ctx, timeout=4.5)
            if st > 0:
                reachable = 1
        except Exception:
            return uname, ip, 0, -1, None

    try:
        st_rf, rf_root = redfish_get(ip, "/redfish/v1", None, ctx, timeout=4.5)
    except Exception:
        return uname, ip, reachable, -1, None
    if st_rf not in (200, 401, 403):
        return uname, ip, reachable, -1, None

    health_vals: List[str] = []
    working_auth: Optional[str] = None
    has_dell_embedded_sys = False
    auth_candidates: List[Optional[str]] = [None] if st_rf == 200 else []
    for u, p in creds:
        tok = base64.b64encode(f"{u}:{p}".encode("utf-8")).decode("ascii")
        auth_candidates.append(f"Basic {tok}")

    for auth in auth_candidates:
        try:
            for col_path in ("/redfish/v1/Systems", "/redfish/v1/Chassis"):
                st_col, col_data = redfish_get(ip, col_path, auth, ctx, timeout=5.0)
                if st_col != 200 or not isinstance(col_data, dict):
                    continue
                for member in col_data.get("Members", [])[:4]:
                    m_uri = member.get("@odata.id")
                    if not m_uri:
                        continue
                    if m_uri == "/redfish/v1/Systems/System.Embedded.1":
                        has_dell_embedded_sys = True
                    st_m, m_data = redfish_get(ip, m_uri, auth, ctx, timeout=5.0)
                    if st_m == 200 and isinstance(m_data, dict):
                        status_obj = m_data.get("Status") or {}
                        for field in ("HealthRollup", "Health"):
                            val = status_obj.get(field)
                            if isinstance(val, str):
                                health_vals.append(val)
            if health_vals:
                working_auth = auth
                break
        except Exception:
            continue

    if not health_vals and isinstance(rf_root, dict):
        return uname, ip, reachable, -1, None

    raid_stats: RaidStats = None
    if has_dell_embedded_sys:
        try:
            raid_uris: List[str] = []
            st_scol, scol_data = redfish_get(
                ip,
                "/redfish/v1/Systems/System.Embedded.1/Storage",
                working_auth,
                ctx,
                timeout=5.0,
            )
            if st_scol == 200 and isinstance(scol_data, dict):
                raid_uris = select_dell_raid_controller_uris(scol_data)
            if not raid_uris:
                raid_uris = ["/redfish/v1/Systems/System.Embedded.1/Storage/RAID.Integrated.1-1"]
            per_ctrl_stats: List[RaidStats] = []
            for r_uri in raid_uris[:4]:
                st_raid, raid_data = redfish_get(
                    ip,
                    f"{r_uri}?$expand=*($levels=1)",
                    working_auth,
                    ctx,
                    timeout=6.0,
                )
                if st_raid == 200 and isinstance(raid_data, dict):
                    per_ctrl_stats.append(parse_dell_raid_storage(raid_data))
            raid_stats = merge_raid_stats(per_ctrl_stats)
        except Exception:
            raid_stats = None

    return uname, ip, reachable, worst_health(health_vals), raid_stats


def format_metrics(results: List[BmcProbeResult]) -> str:
    now = int(time.time())
    lines = [
        "# HELP opl_bmc_reachable Whether OOB BMC HTTPS/Redfish endpoint responded (1=up, 0=down)",
        "# TYPE opl_bmc_reachable gauge",
        "# HELP opl_bmc_health_status Redfish BMC health (0=OK, 1=Warning, 2=Critical, -1=Unsupported/Unauth)",
        "# TYPE opl_bmc_health_status gauge",
        "# HELP opl_bmc_raid_drives_present Physical member drives detected on Dell PERC RAID Controllers via Redfish",
        "# TYPE opl_bmc_raid_drives_present gauge",
        "# HELP opl_bmc_raid_hotspares_ready Healthy Global/Dedicated hot-spare drives ready on Dell PERC RAID Controllers",
        "# TYPE opl_bmc_raid_hotspares_ready gauge",
        "# HELP opl_bmc_raid_predictive_fail_drives Drives reporting FailurePredicted=true on Dell PERC RAID Controllers",
        "# TYPE opl_bmc_raid_predictive_fail_drives gauge",
        "# HELP opl_bmc_collector_timestamp_seconds Unix timestamp when BMC Redfish metrics were collected",
        "# TYPE opl_bmc_collector_timestamp_seconds gauge",
    ]
    for uname, ip, reach, health, raid_stats in sorted(results, key=lambda x: x[0]):
        lines.append(f'opl_bmc_reachable{{node="{uname}",oob_ip="{ip}"}} {reach}')
        lines.append(f'opl_bmc_health_status{{node="{uname}",oob_ip="{ip}"}} {health}')
        if raid_stats is not None:
            drv_cnt, hs_cnt, pf_cnt = raid_stats
            lines.append(f'opl_bmc_raid_drives_present{{node="{uname}",oob_ip="{ip}"}} {drv_cnt}')
            lines.append(f'opl_bmc_raid_hotspares_ready{{node="{uname}",oob_ip="{ip}"}} {hs_cnt}')
            lines.append(f'opl_bmc_raid_predictive_fail_drives{{node="{uname}",oob_ip="{ip}"}} {pf_cnt}')
    lines.append(f"opl_bmc_collector_timestamp_seconds {now}")
    return "\n".join(lines) + "\n"


def atomic_write(out_path: Path, text: str) -> None:
    import tempfile

    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_str = tempfile.mkstemp(dir=str(out_path.parent), prefix=f".{out_path.name}.tmp.")
    tmp = Path(tmp_str)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, out_path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def acquire_nonblocking_lock(lock_path: Path) -> Optional[Any]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = lock_path.open("w")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fh
    except BlockingIOError:
        fh.close()
        return None


def run_self_test() -> int:
    import tempfile

    assert worst_health(["OK", "Warning", "OK"]) == 1
    assert worst_health(["OK", "Critical"]) == 2
    assert worst_health([]) == -1

    # Verify Dell RAID Redfish payload parsing (d03 24-drive + hotspare vs d06 23-drive zero-hotspare vs unexpanded stubs)
    d03_payload = {
        "Drives": [
            {"HotspareType": "Global", "FailurePredicted": False, "Status": {"State": "StandbySpare", "Health": "OK"}},
            *[{"HotspareType": "None", "FailurePredicted": False, "Status": {"State": "Enabled", "Health": "OK"}} for _ in range(23)],
        ]
    }
    d06_payload = {
        "Drives": [
            {"HotspareType": "None", "FailurePredicted": True, "Status": {"State": "Enabled", "Health": "OK"}},
            *[{"HotspareType": "None", "FailurePredicted": False, "Status": {"State": "Enabled", "Health": "OK"}} for _ in range(22)],
        ]
    }
    assert parse_dell_raid_storage(d03_payload) == (24, 1, 0)
    assert parse_dell_raid_storage(d06_payload) == (23, 0, 1)
    assert parse_dell_raid_storage({"Drives": [{"@odata.id": "/redfish/v1/Drives/0"}]}) is None
    assert parse_dell_raid_storage({}) is None

    # Verify dynamic RAID controller URI discovery (RAID.Integrated, RAID.Slot, RAID.SL) & AHCI/BOSS exclusion
    r740_storage_col = {
        "Members": [
            {"@odata.id": "/redfish/v1/Systems/System.Embedded.1/Storage/RAID.Slot.6-1"},
            {"@odata.id": "/redfish/v1/Systems/System.Embedded.1/Storage/AHCI.Embedded.2-1"},
            {"@odata.id": "/redfish/v1/Systems/System.Embedded.1/Storage/AHCI.Slot.5-1"},
            {"@odata.id": "/redfish/v1/Systems/System.Embedded.1/Storage/RAID.SL.8-1"},
        ]
    }
    assert select_dell_raid_controller_uris(r740_storage_col) == [
        "/redfish/v1/Systems/System.Embedded.1/Storage/RAID.Slot.6-1",
        "/redfish/v1/Systems/System.Embedded.1/Storage/RAID.SL.8-1",
    ]
    assert merge_raid_stats([(8, 0, 0), None, (2, 0, 1)]) == (10, 0, 1)
    assert merge_raid_stats([None]) is None

    with tempfile.TemporaryDirectory() as td:
        p = Path(td)
        ledger = p / "assets.csv"
        ledger.write_text(
            "AssetID,UnifiedName,Category,OOB_208_IP\n"
            "R14,stor-raid-03,单机归档存储,198.51.100.14\n"
            "R17,stor-raid-06,单机归档存储,198.51.100.17\n"
            "R34,sw-access-01,网络交换机,198.51.100.254\n"
            "U05,gpu-xpu-01,AI GPU计算,198.51.100.31 (+ext 198.51.100.32)\n",
            encoding="utf-8",
        )
        t = parse_bmc_targets(ledger)
        assert t == [
            ("stor-raid-03", "198.51.100.14"),
            ("stor-raid-06", "198.51.100.17"),
            ("gpu-xpu-01", "198.51.100.31"),
        ], t
        out = p / "opl_bmc.prom"
        txt = format_metrics(
            [
                ("stor-raid-03", "198.51.100.14", 1, 2, (24, 1, 0)),
                ("stor-raid-06", "198.51.100.17", 1, 0, (23, 0, 0)),
                ("gpu-xpu-01", "198.51.100.31", 1, 0, None),
            ]
        )
        atomic_write(out, txt)
        content = out.read_text(encoding="utf-8")
        assert 'opl_bmc_health_status{node="stor-raid-03",oob_ip="198.51.100.14"} 2' in content
        assert 'opl_bmc_raid_drives_present{node="stor-raid-03",oob_ip="198.51.100.14"} 24' in content
        assert 'opl_bmc_raid_hotspares_ready{node="stor-raid-03",oob_ip="198.51.100.14"} 1' in content
        assert 'opl_bmc_raid_drives_present{node="stor-raid-06",oob_ip="198.51.100.17"} 23' in content
        assert 'opl_bmc_raid_hotspares_ready{node="stor-raid-06",oob_ip="198.51.100.17"} 0' in content
        assert 'opl_bmc_raid_drives_present{node="gpu-xpu-01"' not in content

        # Adversarial regression (a): concurrent flock single-writer contention rejects overlapping probe
        lk_path = p / "bmc.lock"
        h1 = acquire_nonblocking_lock(lk_path)
        assert h1 is not None
        h2 = acquire_nonblocking_lock(lk_path)
        assert h2 is None, "Overlapping writer must be rejected while flock is held"
        h1.close()
        h3 = acquire_nonblocking_lock(lk_path)
        assert h3 is not None, "Lock must be re-acquirable after holder closes/crashes"
        h3.close()

        # Adversarial regression (b) & (c): leftover temp file + VIP failover standby cleanup idempotency
        leftover_tmp = out.with_name(f"{out.name}.tmp.99999")
        leftover_tmp.write_text("partial_crash_write", encoding="utf-8")
        assert out.read_text(encoding="utf-8") == content
        assert cleanup_standby_prom(out) is True
        assert not out.exists()
        assert cleanup_standby_prom(out) is False
    print("PASS opl-bmc-redfish-metrics self-test: CSV/RAID parser, flock contention, fsync atomic write, and standby cleanup verified.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--ledger", default=DEFAULT_LEDGER)
    parser.add_argument("--secrets-dir", default=DEFAULT_SECRETS_DIR)
    parser.add_argument("--out", default=DEFAULT_OUT)
    parser.add_argument("--lock-file", default=DEFAULT_LOCK)
    parser.add_argument("--vip", default=VIP_ADDR)
    parser.add_argument("--ignore-vip", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    out_path = Path(args.out)
    if not args.ignore_vip and not has_vip(args.vip):
        removed = cleanup_standby_prom(out_path)
        suffix = " (cleaned leftover standby prom)" if removed else ""
        print(f"[standby] VIP {args.vip} not held locally, skip BMC Redfish probe{suffix}.")
        return 0

    lock_fd = None
    try:
        lock_fd = acquire_nonblocking_lock(Path(args.lock_file))
        if lock_fd is None:
            print("[bmc] lock held by active probe run, skip overlapping execution.")
            return 0
    except OSError:
        lock_fd = None

    try:
        sdir = Path(args.secrets_dir)
        unified_env = load_env_file(sdir / "bmc-unified-vault.env")
        recovered_env = load_env_file(sdir / "bmc-recovered-20261212.env")
        targets = parse_bmc_targets(Path(args.ledger))

        results: List[BmcProbeResult] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            futs = [
                ex.submit(probe_one_bmc, uname, ip, build_credential_candidates(uname, unified_env, recovered_env))
                for uname, ip in targets
            ]
            for f in concurrent.futures.as_completed(futs):
                results.append(f.result())

        atomic_write(out_path, format_metrics(results))
        print(f"[active] Probed {len(results)} BMCs -> {args.out}")
        return 0
    finally:
        if lock_fd is not None:
            try:
                lock_fd.close()
            except Exception:
                pass


if __name__ == "__main__":
    sys.exit(main())
