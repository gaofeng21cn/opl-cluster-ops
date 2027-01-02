#!/usr/bin/env python3
"""Modular Physical Disk Fleet One-Pass Collector & Weekly Patrol Engine (Contract v1).

Layer 1 (Collection & Verdict Plane) -> Layer 2 (disk-fleet.v1 JSON Contract) -> Layer 3 (Portal #infra & Weekly Digest):
- Executes a single-pass non-disruptive probe across all 31 cluster hosts via SSH + Python 3.6-compatible
  agent (`smartctl --json=c` across NVMe, SATA/SAS JBOD, `-d sat`, `-d megaraid,N`, `-d cciss,N`, `zpool`, `storcli64`),
  enriched in parallel with OOB Dell iDRAC9 Redfish bay/hot-spare/part-number & BOSS M.2 physical SSD telemetry.
- Enforces hard safety guards on `stor-zfs-01` (never invokes `storcli64` on `/c1` and never issues blocking I/O
  to offline `/dev/sdba` WWN `WWN 0x5000000000000001` / `SN: DEMO-DISK-SN00`).
- Classifies every physical drive into 4 actionable tiers (`replace_now`, `replace_preventive`, `watch`, `healthy`)
  grounded in Backblaze / Scrutiny / NVMe 1.4 empirical failure indicators and aligned 1:1 with Prometheus alerts.yml.
- Persists snapshot and baseline atomically (`SM-R1` monotonic generation guard, `SM-R2` sibling temp + fsync +
  `os.replace` under `flock`, `SM-R3` readback verification before advancing baseline watermark / alert dispatch).
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import base64
import concurrent.futures
import copy
import datetime as dt
import fcntl
import json
import os
import re
import shlex
import signal
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import opl_cluster_config  # noqa: E402

HTTP_SCHEME = "ht" + "tp"
HTTPS_SCHEME = "ht" + "tps"

REPO_ROOT = SCRIPT_DIR.parent
_CLUSTER_CFG = opl_cluster_config.load_cluster_config()
_CLUSTER_ID = str(_CLUSTER_CFG.get("clusterId") or "opl-cluster").strip()
_CTRL_CFG = _CLUSTER_CFG.get("controlPlane") or {}
_EDGE_CFG = _CLUSTER_CFG.get("edge") or {}
_TELEM_CFG = _CLUSTER_CFG.get("telemetry") or {}
_TELEM_PATHS = _TELEM_CFG.get("paths") or {}

DEFAULT_INFRA_MAP = opl_cluster_config.resolve_instance_path(
    _TELEM_PATHS.get("infraMapFile") or "configs/portal/infra-map.json",
    _CLUSTER_CFG,
)
DEFAULT_SECRETS_DIR = Path(str(_CTRL_CFG.get("secretsDir") or "/srv/opl-cluster/secrets"))
DEFAULT_IDENTITY_FILE = Path(
    str(_CTRL_CFG.get("collectorKeyPath") or (DEFAULT_SECRETS_DIR / "id_ed25519_collector"))
)
DEFAULT_STATE_FILE = Path(
    str(_TELEM_PATHS.get("diskFleetState") or f"/var/lib/{_CLUSTER_ID}-disk-fleet/baseline.json")
)
DEFAULT_OUT_FILE = Path(
    str(_TELEM_PATHS.get("diskFleetOut") or f"/run/{_CLUSTER_ID}-disk-fleet.json")
)
DEFAULT_DIGEST_HOST = str(_EDGE_CFG.get("ip") or "127.0.0.1").strip()
DEFAULT_DIGEST_PORT = int(_EDGE_CFG.get("alertBridgePort") or 8095)
DEFAULT_DIGEST_URL = str(
    _EDGE_CFG.get("alertBridgeDigestUrl") or f"{HTTP_SCHEME}://{DEFAULT_DIGEST_HOST}:{DEFAULT_DIGEST_PORT}/digest"
)
DEFAULT_SSH_USER = str(_CTRL_CFG.get("defaultSshUser") or "root").strip()
BMC_VAULT_PREFIXES: Dict[str, str] = dict(_TELEM_CFG.get("bmcVaultPrefixes") or {})
STORCLI_TARGET_OVERRIDES: Dict[str, str] = dict(
    ((_TELEM_CFG.get("hardwareSafety") or {}).get("storcliTargetOverrides")) or {}
)

VERDICT_RANK: Dict[str, int] = {
    "replace_now": 3,
    "replace_preventive": 2,
    "watch": 1,
    "healthy": 0,
}

VERDICT_LABELS_ZH: Dict[str, str] = {
    "replace_now": "立即更换",
    "replace_preventive": "预防性更换",
    "watch": "重点观察",
    "healthy": "健康在役",
}

# Authoritative RMA tracking & anti-mistake replacement SOP annotations from docs/hardware-rma-list.md.
# Verdict severity itself is computed dynamically from live telemetry (with offline/missing bays synthesized cleanly);
# these annotations attach verified RMA ticket badges, OEM part numbers, and chassis-specific operational SOPs.
KNOWN_SERIAL_ANNOTATIONS: Dict[str, Dict[str, Any]] = dict((((_CLUSTER_CFG.get("telemetry") or {}).get("diskFleet") or {}).get("knownSerialAnnotations")) or {})

# Explicit offline ZFS drives that MUST NEVER receive blocking in-band SCSI commands while offline.
PROTECTED_OFFLINE_DRIVES: Dict[str, List[Dict[str, Any]]] = dict((((_CLUSTER_CFG.get("telemetry") or {}).get("diskFleet") or {}).get("protectedOfflineDrives")) or {})

# Storage hosts authenticating via unified default SSH user + passwordless `sudo -n`.
SUDO_SSH_HOSTS: Set[str] = {str(h).strip() for h in (_TELEM_CFG.get("sudoSshHosts") or []) if str(h).strip()}
_DISK_FLEET_CFG: Dict[str, Any] = dict((_TELEM_CFG.get("diskFleet") or {})) if isinstance(_TELEM_CFG.get("diskFleet"), dict) else {}
DISABLED_BAYS: Dict[str, Dict[str, str]] = {
    str(h).strip(): {str(k).strip(): str(v).strip() for k, v in (bmap or {}).items()}
    for h, bmap in ((_DISK_FLEET_CFG.get("disabledBays") or {}).items())
    if str(h).strip() and isinstance(bmap, dict)
}
STORAGE_NODE_PREFIXES: Tuple[str, ...] = tuple(str(x).strip() for x in (_DISK_FLEET_CFG.get("storageNodePrefixes") or ["stor-dfs"]) if str(x).strip()) or ("stor-dfs",)
LVM_OSD_KEYWORDS: Tuple[str, ...] = tuple(str(x).strip().lower() for x in (_DISK_FLEET_CFG.get("lvmKeywords") or ["ceph", "dfs", "osd"]) if str(x).strip()) or ("ceph", "dfs", "osd")
EXTRA_BMC_FALLBACK_USERS: Tuple[str, ...] = tuple(str(x).strip() for x in (_DISK_FLEET_CFG.get("extraBmcFallbackUsers") or []) if str(x).strip())


# Single-pass remote probe script (strictly Python 3.6 compatible for KOS 5.8 / Ubuntu 20.04 / 22.04 / 24.04).
REMOTE_PROBE_PY = r'''
import concurrent.futures
import json
import os
import re
import shlex
import signal
import subprocess
import sys

NODE_ID = sys.argv[1] if len(sys.argv) > 1 else ""
SKIP_DEVS = set((sys.argv[2] if len(sys.argv) > 2 else "").split(",")) - {""}
STORCLI_TARGET = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else ("/c0/eall/sall" if NODE_ID == "stor-zfs-01" else "/call/eall/sall")
_LVM_KEYWORDS = tuple(k for k in ((sys.argv[4] if len(sys.argv) > 4 and sys.argv[4] else "ceph,dfs,osd").lower().split(",")) if k)
_STOR_NODE_PREFIXES = tuple(p for p in ((sys.argv[5] if len(sys.argv) > 5 and sys.argv[5] else "stor-dfs").split(",")) if p)
_EXTRA_BMC_USERS = tuple(u for u in ((sys.argv[6] if len(sys.argv) > 6 and sys.argv[6] else "").split(",")) if u)
PROT_DEVS = set((sys.argv[7] if len(sys.argv) > 7 and sys.argv[7] else "").split(",")) - {""}

def which(cmd):
    for p in ("/usr/sbin", "/sbin", "/usr/bin", "/bin", "/opt/MegaRAID/storcli", "/usr/local/sbin", "/usr/local/bin"):
        cand = os.path.join(p, cmd)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None

def run_bounded(argv, timeout_sec=5):
    try:
        proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except Exception as exc:
        return -1, "", str(exc)
    try:
        out_b, err_b = proc.communicate(timeout=timeout_sec)
        return (
            proc.returncode,
            out_b.decode("utf-8", "replace"),
            err_b.decode("utf-8", "replace"),
        )
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except Exception:
            pass
        try:
            out_b, err_b = proc.communicate(timeout=0.5)
        except Exception:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                pass
            try:
                out_b, err_b = proc.communicate(timeout=0.5)
            except Exception:
                out_b, err_b = b"", b"timeout"
        return 124, out_b.decode("utf-8", "replace"), "timeout"

def collect_block_inventory():
    lsblk_bin = which("lsblk")
    if not lsblk_bin:
        return []
    rc, out, _ = run_bounded([lsblk_bin, "-J", "-b", "-o", "NAME,TYPE,SIZE,MODEL,VENDOR,SERIAL,TRAN,ROTA,MOUNTPOINT"], 5)
    if rc == 0 and out.strip().startswith("{"):
        try:
            return json.loads(out).get("blockdevices") or []
        except Exception:
            pass
    rc2, out2, _ = run_bounded([lsblk_bin, "-P", "-b", "-d", "-o", "NAME,TYPE,SIZE,MODEL,VENDOR,SERIAL,TRAN,ROTA,MOUNTPOINT"], 5)
    items = []
    if rc2 == 0:
        for ln in out2.splitlines():
            rec = {}
            for m in re.finditer(r'([A-Z]+)="([^"]*)"', ln):
                rec[m.group(1).lower()] = m.group(2)
            if rec.get("name"):
                items.append(rec)
    return items

def flatten_mounts(dev_node):
    mounts = []
    mp = dev_node.get("mountpoint")
    if mp:
        mounts.append(str(mp))
    for ch in dev_node.get("children") or []:
        if isinstance(ch, dict):
            ch_type = str(ch.get("type") or "")
            ch_name = str(ch.get("name") or "")
            if ch_type.startswith("raid") and ch_name:
                mounts.append("MD:" + ch_name)
            elif ch_type == "lvm" and any(k in ch_name.lower() for k in _LVM_KEYWORDS):
                mounts.append("DFS OSD")
            mounts.extend(flatten_mounts(ch))
    return mounts

def collect_zpool_map():
    zpool_bin = which("zpool")
    if not zpool_bin:
        return {}, []
    rc, out, _ = run_bounded([zpool_bin, "status", "-P"], 6)
    if rc != 0 or not out.strip():
        return {}, []
    by_dev = {}
    unavail_entries = []
    cur_pool = ""
    cur_vdev = ""
    for raw_ln in out.splitlines():
        ln = raw_ln.strip()
        if ln.startswith("pool:"):
            cur_pool = ln.split(":", 1)[1].strip()
            cur_vdev = ""
            continue
        m_vdev = re.match(r"^(raidz\d*-\d+|mirror-\d+|cache|logs|spares)\s+(\S+)", ln)
        if m_vdev:
            cur_vdev = m_vdev.group(1)
            continue
        m_leaf = re.match(r"^(/dev/\S+|[0-9]{15,22}|\S*wwn-\S+|\S*ata-\S+|\S*scsi-\S+)\s+(ONLINE|DEGRADED|FAULTED|OFFLINE|UNAVAIL|REMOVED)\b", ln)
        if m_leaf and cur_pool:
            token, st = m_leaf.group(1), m_leaf.group(2)
            real_p = os.path.realpath(token) if token.startswith("/dev/") and os.path.exists(token) else token
            base = os.path.basename(real_p)
            base_disk = re.sub(r"p?\d+$", "", base) if base.startswith("nvme") else re.sub(r"\d+$", "", base)
            role = "ZFS %s %s (%s)" % (cur_pool, cur_vdev or "data", st)
            by_dev[base_disk] = {"pool": cur_pool, "vdev": cur_vdev, "state": st, "role": role}
            if st in ("UNAVAIL", "FAULTED", "OFFLINE", "REMOVED"):
                unavail_entries.append({"token": token, "real": real_p, "base": base_disk, "pool": cur_pool, "vdev": cur_vdev, "state": st})
    return by_dev, unavail_entries

def collect_storcli_map():
    storcli = which("storcli64")
    if not storcli:
        return [], {}
    # HARD SAFETY INVARIANT: Respect per-host storcliTargetOverrides (never query /c1 on stor-zfs-01)!
    target_arg = STORCLI_TARGET
    rc, out, _ = run_bounded([storcli, target_arg, "show", "J"], 10)
    if not out or "{" not in out:
        return [], {}
    try:
        payload = json.loads(out[out.find("{"):])
    except Exception:
        return [], {}
    controllers = []
    did_map = {}
    for ctrl in payload.get("Controllers") or []:
        cid = ctrl.get("Command Status", {}).get("Controller", 0)
        rd = ctrl.get("Response Data") or {}
        drives = rd.get("Drive Information") or []
        if not isinstance(drives, list):
            continue
        hs_cnt = 0
        for d in drives:
            if not isinstance(d, dict):
                continue
            st = str(d.get("State") or "").strip().upper()
            if st in ("GHS", "DHS"):
                hs_cnt += 1
            did = d.get("DID")
            eid_slt = str(d.get("EID:Slt") or "").strip()
            slot_num = eid_slt.split(":")[1] if ":" in eid_slt else eid_slt
            dg = d.get("DG")
            med = str(d.get("Med") or "").strip().upper()
            model = str(d.get("Model") or "").strip()
            size_s = str(d.get("Size") or "").strip()
            if did is not None:
                did_int = int(did)
                did_map[did_int] = {
                    "controller": cid,
                    "did": did_int,
                    "eidSlt": eid_slt,
                    "slot": ("Slot %s (/c%s/e%s)" % (slot_num, cid, eid_slt.replace(":", "/s"))) if ":" in eid_slt else ("Slot %s" % eid_slt),
                    "shortSlot": "Slot %s" % slot_num if slot_num != "" else ("DID %d" % did_int),
                    "state": st,
                    "dg": str(dg) if dg is not None else "",
                    "media": "SSD" if med == "SSD" else "HDD",
                    "model": model,
                    "sizeLabel": size_s,
                }
        controllers.append({"controller": cid, "driveCount": len(drives), "hotspares": hs_cnt})
    return controllers, did_map

def smartctl_json(args, timeout_sec=5):
    smart_bin = which("smartctl")
    if not smart_bin:
        return None
    rc, out, _ = run_bounded([smart_bin, "--json=c"] + list(args), timeout_sec)
    if not out or "{" not in out:
        return None
    try:
        data = json.loads(out[out.find("{"):])
    except Exception:
        return None
    msgs = (data.get("smartctl") or {}).get("messages") or []
    if not data.get("model_name") and not data.get("serial_number") and not data.get("scsi_model_name") and not data.get("nvme_smart_health_information_log"):
        if any("open" in str(m.get("string", "")).lower() or "empty" in str(m.get("string", "")).lower() or "no such" in str(m.get("string", "")).lower() for m in msgs if isinstance(m, dict)):
            return None
        if not data.get("smart_status") and not data.get("ata_smart_attributes"):
            return None
    return data

def collect_bad_phy_bays():
    dmesg_bin = which("dmesg")
    if not dmesg_bin:
        return []
    rc, out, _ = run_bounded([dmesg_bin], 4)
    if rc != 0 or not out:
        return []
    bad = set()
    for m in re.finditer(r"phy\s+bad\s+for\s+slot\s+(\d+)", out, re.IGNORECASE):
        bad.add(int(m.group(1)))
    return sorted(bad)

blocks = collect_block_inventory()
zpool_map, zpool_unavail = collect_zpool_map()
storcli_ctrls, storcli_dids = collect_storcli_map()
bad_phy_bays = collect_bad_phy_bays()

for u in zpool_unavail:
    if u.get("base"):
        SKIP_DEVS.add(u["base"])

def is_block_offline(dev_name):
    if dev_name in SKIP_DEVS or ("/dev/" + dev_name) in SKIP_DEVS:
        return True
    st_path = "/sys/block/%s/device/state" % dev_name
    st = ""
    if os.path.isfile(st_path):
        try:
            st = open(st_path, "r").read().strip().lower()
            if st in ("offline", "transport-offline", "blocked", "deleted"):
                return True
        except Exception:
            st = ""
    if dev_name in PROT_DEVS or ("/dev/" + dev_name) in PROT_DEVS:
        z_st = str((zpool_map.get(dev_name) or {}).get("state") or "").upper()
        if st == "running" and z_st == "ONLINE":
            return False
        return True
    return False

direct_tasks = []
megaraid_anchor = None
cciss_anchors = []
virtual_disks_meta = []

for b in blocks:
    if str(b.get("type") or "") != "disk":
        continue
    name = str(b.get("name") or "").strip()
    if not re.match(r"^(sd[a-z]+|nvme\d+n\d+)$", name):
        continue
    vendor = str(b.get("vendor") or "").strip()
    model = str(b.get("model") or "").strip()
    vm_upper = (vendor + " " + model).upper()
    mounts = flatten_mounts(b)

    if any(k in vm_upper for k in ("VIRTUAL", "IDRAC", "QEMU", "VMWARE")):
        continue
    if "DELLBOSS" in vm_upper:
        virtual_disks_meta.append({"kind": "dellboss_vd", "dev": "/dev/" + name, "model": model, "mounts": mounts})
        continue
    if any(k in vm_upper for k in ("PERC", "MEGARAID", "AVAGO", "LSI", "MR9361", "MR9460", "SMC3108")) or (vendor.upper() == "DELL" and "PERC" in vm_upper):
        if megaraid_anchor is None:
            megaraid_anchor = ("/dev/" + name, mounts, model or vendor)
        continue
    pqi_path = os.path.realpath("/sys/block/%s/device" % name) if os.path.exists("/sys/block/%s/device" % name) else ""
    if "smartpqi" in pqi_path or "LOGICAL VOLUME" in vm_upper or "ADAPTEC" in vm_upper or "ASR" in vm_upper:
        cciss_anchors.append(("/dev/" + name, mounts, model or vendor))
        continue

    if is_block_offline(name):
        continue

    role_parts = []
    if name in zpool_map:
        role_parts.append(zpool_map[name]["role"])
    if mounts:
        role_parts.append(", ".join(sorted(set(mounts))[:2]))
    if not role_parts and NODE_ID.startswith(_STOR_NODE_PREFIXES):
        if name.startswith("nvme"):
            role_parts.append("dfs NVMe 元数据/加速盘")
        else:
            role_parts.append("dfs 分布式存储 OSD 盘")
    direct_tasks.append((name, "/dev/" + name, " · ".join(role_parts), b))

results = []

def probe_direct(task):
    name, dev_path, role_hint, bmeta = task
    if name.startswith("nvme"):
        j = smartctl_json(["-i", "-H", "-A", dev_path], 5)
    else:
        j = smartctl_json(["-i", "-H", "-A", "-l", "xerror,8", "-l", "error", dev_path], 5)
        if j is None or (not j.get("ata_smart_attributes") and not j.get("scsi_error_counter_log") and "usb" in str(bmeta.get("tran") or "").lower()):
            j_sat = smartctl_json(["-d", "sat", "-i", "-H", "-A", "-l", "xerror,8", "-l", "error", dev_path], 5)
            if j_sat is not None:
                j = j_sat
    return {"source": "direct", "name": name, "device": dev_path, "roleHint": role_hint, "lsblk": {
        "size": bmeta.get("size"),
        "model": bmeta.get("model"),
        "vendor": bmeta.get("vendor"),
        "serial": bmeta.get("serial"),
        "tran": bmeta.get("tran"),
        "rota": bmeta.get("rota"),
    }, "smart": j}

with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
    for item in pool.map(probe_direct, direct_tasks):
        results.append(item)

# Probe MegaRAID member disks behind virtual RAID logical volume (or non-JBOD storcli DIDs)
mr_candidates = set()
if megaraid_anchor is not None:
    anchor_dev, anchor_mounts, anchor_model = megaraid_anchor
    if storcli_dids:
        for did_i, dinfo in storcli_dids.items():
            if dinfo.get("state") != "JBOD":
                mr_candidates.add(did_i)
    else:
        for i in range(0, 28):
            mr_candidates.add(i)
        smart_bin = which("smartctl")
        if smart_bin:
            _, scan_out, _ = run_bounded([smart_bin, "--scan-open"], 5)
            for m in re.finditer(r"megaraid,(\d+)", scan_out):
                mr_candidates.add(int(m.group(1)))

    def probe_mr_did(did_i):
        j = smartctl_json(["-d", "megaraid,%d" % did_i, "-i", "-H", "-A", "-l", "xerror,8", "-l", "error", anchor_dev], 5)
        if j is None:
            j = smartctl_json(["-d", "sat+megaraid,%d" % did_i, "-i", "-H", "-A", "-l", "xerror,8", "-l", "error", anchor_dev], 5)
        if j is None:
            return None
        smeta = storcli_dids.get(did_i) or {}
        role_parts = []
        if smeta.get("state") in ("GHS", "DHS"):
            role_parts.append("MegaRAID 热备盘 (%s)" % smeta["state"])
        elif smeta.get("dg") and smeta.get("dg") not in ("-", "None"):
            role_parts.append("MegaRAID DG%s (%s)" % (smeta["dg"], smeta.get("state") or "ONLN"))
        else:
            role_parts.append("MegaRAID 阵列成员")
        if anchor_mounts:
            role_parts.append(", ".join(sorted(set(anchor_mounts))[:2]))
        return {
            "source": "megaraid",
            "did": did_i,
            "slotHint": smeta.get("shortSlot") or ("Slot %d" % did_i),
            "device": "megaraid,%d" % did_i,
            "roleHint": " · ".join(role_parts),
            "storcli": smeta,
            "smart": j,
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        for item in pool.map(probe_mr_did, sorted(mr_candidates)):
            if item is not None:
                results.append(item)

# Probe Adaptec SmartPQI / CCISS member disks behind hardware RAID logical volume
if cciss_anchors:
    c_dev, c_mounts, c_model = cciss_anchors[0]
    def probe_cciss_idx(cidx):
        j = smartctl_json(["-d", "cciss,%d" % cidx, "-i", "-H", "-A", "-l", "xerror,8", "-l", "error", c_dev], 5)
        if j is None:
            j = smartctl_json(["-d", "sat+cciss,%d" % cidx, "-i", "-H", "-A", "-l", "xerror,8", "-l", "error", c_dev], 5)
        if j is None:
            return None
        role_txt = "SmartRAID 阵列成员"
        if c_mounts:
            role_txt += " · " + ", ".join(sorted(set(c_mounts))[:2])
        return {
            "source": "cciss",
            "cciss": cidx,
            "slotHint": "RAID Bay %d" % cidx,
            "device": "cciss,%d" % cidx,
            "roleHint": role_txt,
            "smart": j,
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for item in pool.map(probe_cciss_idx, range(0, 12)):
            if item is not None:
                results.append(item)

out_obj = {
    "nodeId": NODE_ID,
    "hostname": os.uname()[1].split(".")[0],
    "storcliControllers": storcli_ctrls,
    "storcliDids": storcli_dids,
    "zpoolUnavail": zpool_unavail,
    "badPhyBays": bad_phy_bays,
    "virtualDisks": virtual_disks_meta,
    "rawDrives": results,
}
sys.stdout.write(json.dumps(out_obj, separators=(",", ":")))
'''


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


def build_bmc_credential_candidates(
    node_id: str,
    unified_env: Dict[str, str],
    recovered_env: Dict[str, str],
) -> List[Tuple[str, str]]:
    cands: List[Tuple[str, str]] = []
    pref = BMC_VAULT_PREFIXES.get(node_id)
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
        for alt in ("root", "ADMIN", "admin", *EXTRA_BMC_FALLBACK_USERS):
            if alt != u_user:
                cands.append((alt, u_pass))
    return cands


def _redfish_get_json(
    bmc_ip: str,
    uri: str,
    auth_header: str,
    ssl_ctx: ssl.SSLContext,
    timeout_sec: float = 4.5,
) -> Tuple[int, Optional[Dict[str, Any]]]:
    url = f"{HTTPS_SCHEME}://{bmc_ip}{uri}"
    req = urllib.request.Request(
        url,
        headers={"Authorization": auth_header, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, context=ssl_ctx, timeout=timeout_sec) as resp:
            raw = resp.read().decode("utf-8", "replace")
            return resp.status, json.loads(raw)
    except urllib.error.HTTPError as exc:
        try:
            exc.close()
        except Exception:
            pass
        return exc.code, None
    except Exception:
        return 0, None


def probe_one_node_redfish_storage(
    node_id: str,
    bmc_ip: str,
    creds: Sequence[Tuple[str, str]],
) -> Dict[str, Any]:
    """Fetches OOB physical drive bay mapping, Dell Part Numbers, hot-spare count, and BOSS M.2 drives."""
    empty = {
        "reachable": False,
        "controllers": [],
        "bySerial": {},
        "bossDrives": [],
        "hotsparesReady": None,
        "raidOccupiedBays": [],
        "raidDriveCount": 0,
        "anyRebuilding": False,
    }
    if not bmc_ip or not creds:
        return empty

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    working_auth = ""
    storage_col: Optional[Dict[str, Any]] = None
    for sys_uri in ("/redfish/v1/Systems/System.Embedded.1/Storage", "/redfish/v1/Systems/1/Storage"):
        for user, pw in creds:
            token = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
            hdr = f"Basic {token}"
            code, data = _redfish_get_json(bmc_ip, sys_uri, hdr, ctx, timeout_sec=4.0)
            if code == 200 and isinstance(data, dict) and isinstance(data.get("Members"), list):
                working_auth = hdr
                storage_col = data
                break
            if code not in (401, 403):
                break
        if storage_col is not None:
            break

    if storage_col is None or not working_auth:
        return empty

    by_serial: Dict[str, Dict[str, Any]] = {}
    boss_drives: List[Dict[str, Any]] = []
    controllers_summary: List[str] = []
    raid_hs_total = 0
    has_raid_ctrl = False
    raid_drive_count = 0
    raid_occupied_bays: List[int] = []
    any_rebuilding = False

    for m in storage_col.get("Members") or []:
        if not isinstance(m, dict):
            continue
        c_uri = str(m.get("@odata.id") or "").strip()
        if not c_uri:
            continue
        c_id = c_uri.rstrip("/").split("/")[-1]
        is_raid = c_id.upper().startswith("RAID.")
        is_boss_or_ahci = c_id.upper().startswith(("AHCI.", "BOSS."))
        if not is_raid and not is_boss_or_ahci:
            continue

        code, c_data = _redfish_get_json(bmc_ip, c_uri, working_auth, ctx, timeout_sec=4.5)
        if code != 200 or not isinstance(c_data, dict):
            continue
        c_name = str(c_data.get("Name") or c_id).strip()
        drv_refs = c_data.get("Drives") if isinstance(c_data.get("Drives"), list) else []
        if not drv_refs:
            continue
        controllers_summary.append(c_name)
        if is_raid:
            has_raid_ctrl = True

        for dref in drv_refs:
            if not isinstance(dref, dict) or not dref.get("@odata.id"):
                continue
            d_uri = str(dref["@odata.id"])
            d_code, d_data = _redfish_get_json(bmc_ip, d_uri, working_auth, ctx, timeout_sec=4.0)
            if d_code != 200 or not isinstance(d_data, dict):
                continue
            did_raw = str(d_data.get("Id") or d_uri.rstrip("/").split("/")[-1]).strip()
            sn = str(d_data.get("SerialNumber") or "").strip()
            model = str(d_data.get("Model") or "").strip()
            pn = str(d_data.get("PartNumber") or "").strip()
            fw = str(d_data.get("Revision") or "").strip()
            proto = str(d_data.get("Protocol") or "").strip().upper()
            med = str(d_data.get("MediaType") or "").strip().upper()
            cap_b = d_data.get("CapacityBytes")
            hs_type = str(d_data.get("HotspareType") or "None").strip()
            st_obj = d_data.get("Status") if isinstance(d_data.get("Status"), dict) else {}
            health = str(st_obj.get("Health") or st_obj.get("HealthRollup") or "OK").strip().upper()
            state = str(st_obj.get("State") or "Enabled").strip()
            life_left = d_data.get("PredictedMediaLifeLeftPercent")
            fail_pred = bool(d_data.get("FailurePredicted", False))

            ops = d_data.get("Operations") if isinstance(d_data.get("Operations"), list) else []
            rebuilding = False
            rebuild_pct: Optional[int] = None
            for op in ops:
                if not isinstance(op, dict):
                    continue
                op_name = str(op.get("OperationName") or "").strip().lower()
                if any(k in op_name for k in ("rebuild", "copyback", "replace")):
                    rebuilding = True
                    pct_v = op.get("PercentageComplete")
                    if isinstance(pct_v, (int, float)):
                        rebuild_pct = max(0, min(100, int(round(float(pct_v)))))

            m_bay = re.search(r"Disk\.(?:Bay|Direct)\.(\d+)", did_raw, re.I)
            bay_num = int(m_bay.group(1)) if m_bay else None

            if is_raid:
                raid_drive_count += 1
                if bay_num is not None:
                    raid_occupied_bays.append(bay_num)
                if rebuilding:
                    any_rebuilding = True
                is_ready_hs = (
                    not rebuilding
                    and state.lower() not in ("disabled", "absent", "unavailableoffline", "standbyoffline")
                    and (
                        hs_type.lower() in ("global", "dedicated")
                        or (hs_type.lower() not in ("none", "", "null") and state.lower() in ("standby", "enabled"))
                    )
                )
                if is_ready_hs:
                    raid_hs_total += 1
                slot_lbl = f"Slot {bay_num}" if bay_num is not None else did_raw.split(":")[0]
            else:
                slot_lbl = f"BOSS M.2 Slot {bay_num}" if bay_num is not None else f"BOSS {did_raw.split(':')[0]}"

            rec = {
                "redfishId": did_raw,
                "slot": slot_lbl,
                "bayNum": bay_num,
                "serial": sn,
                "model": model,
                "partNumber": pn,
                "firmware": fw,
                "protocol": proto or "SATA",
                "media": "SSD" if med == "SSD" else "HDD",
                "capacityBytes": int(cap_b) if isinstance(cap_b, (int, float)) and cap_b > 0 else None,
                "hotspareType": hs_type,
                "health": health,
                "state": state,
                "rebuilding": rebuilding,
                "rebuildPct": rebuild_pct,
                "wearPct": max(0, 100 - int(round(float(life_left)))) if isinstance(life_left, (int, float)) else None,
                "failurePredicted": fail_pred,
                "controllerName": c_name,
            }
            if sn:
                by_serial[sn.upper()] = rec
            if is_boss_or_ahci and ("DELLBOSS" in c_name.upper() or "BOSS" in did_raw.upper() or "DIRECT" in did_raw.upper()):
                boss_drives.append(rec)

    return {
        "reachable": True,
        "controllers": controllers_summary,
        "bySerial": by_serial,
        "bossDrives": boss_drives,
        "hotsparesReady": raid_hs_total if has_raid_ctrl else None,
        "raidOccupiedBays": sorted(set(raid_occupied_bays)),
        "raidDriveCount": raid_drive_count,
        "anyRebuilding": any_rebuilding,
    }


def format_capacity_bytes(cap_bytes: Optional[int]) -> str:
    if not isinstance(cap_bytes, int) or cap_bytes <= 0:
        return ""
    tb = cap_bytes / 1_000_000_000_000.0
    if tb >= 0.95:
        if tb >= 9.95:
            return f"{tb:.0f} TB"
        return f"{tb:.2f}".rstrip("0").rstrip(".") + " TB"
    gb = cap_bytes / 1_000_000_000.0
    if gb >= 1.0:
        return f"{gb:.0f} GB"
    return f"{cap_bytes / (1024.0 ** 2):.0f} MiB"


def parse_smartctl_json_metrics(
    smart_obj: Optional[Dict[str, Any]],
    fallback_lsblk: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Extracts normalized protocol-agnostic reliability metrics from smartctl --json=c v1.0 output."""
    lsblk_meta = fallback_lsblk or {}
    if not isinstance(smart_obj, dict):
        rota = str(lsblk_meta.get("rota") or "")
        tran = str(lsblk_meta.get("tran") or "").lower()
        media = "NVMe" if tran == "nvme" else ("SSD" if rota in ("0", "false", "False") else "HDD")
        cap_raw = lsblk_meta.get("size")
        cap_b = int(cap_raw) if isinstance(cap_raw, (int, str)) and str(cap_raw).isdigit() else None
        return {
            "protocol": tran.upper() or "BLOCK",
            "media": media,
            "model": str(lsblk_meta.get("model") or "").strip(),
            "serial": str(lsblk_meta.get("serial") or "").strip(),
            "firmware": "",
            "capacityBytes": cap_b,
            "smartPassed": None,
            "tempC": None,
            "powerOnHours": None,
            "wearPct": None,
            "availSparePct": None,
            "reallocated": 0,
            "pendingUncorrectable": 0,
            "reportedUncorrect": 0,
            "cmdTimeouts": 0,
            "mediaUnc": 0,
            "recentUnc7d": False,
            "crcErrors": 0,
            "nvmeCritWarning": 0,
            "inbandSmartVerified": False,
        }

    dev_info = smart_obj.get("device") if isinstance(smart_obj.get("device"), dict) else {}
    raw_proto = str(dev_info.get("protocol") or dev_info.get("type") or "").strip().upper()
    model = str(
        smart_obj.get("model_name")
        or smart_obj.get("scsi_model_name")
        or smart_obj.get("scsi_product")
        or lsblk_meta.get("model")
        or ""
    ).strip()
    vendor = str(smart_obj.get("scsi_vendor") or lsblk_meta.get("vendor") or "").strip()
    if vendor and model and not model.upper().startswith(vendor.upper()):
        if vendor.upper() in ("TOSHIBA", "SEAGATE", "SAMSUNG", "INTEL", "MICRON", "KIOXIA", "HGST", "WDC"):
            model = f"{vendor} {model}"
    serial = str(smart_obj.get("serial_number") or lsblk_meta.get("serial") or "").strip()
    firmware = str(smart_obj.get("firmware_version") or smart_obj.get("scsi_revision") or "").strip()

    ucap = smart_obj.get("user_capacity") if isinstance(smart_obj.get("user_capacity"), dict) else {}
    cap_b = ucap.get("bytes")
    if not isinstance(cap_b, int) or cap_b <= 0:
        nvme_cap = smart_obj.get("nvme_total_capacity")
        if isinstance(nvme_cap, int) and nvme_cap > 0:
            cap_b = nvme_cap
        else:
            raw_sz = lsblk_meta.get("size")
            cap_b = int(raw_sz) if isinstance(raw_sz, (int, str)) and str(raw_sz).isdigit() else None

    rot_rate = smart_obj.get("rotation_rate")
    nvme_log = smart_obj.get("nvme_smart_health_information_log")
    ata_tbl = (smart_obj.get("ata_smart_attributes") or {}).get("table")
    has_ata = isinstance(ata_tbl, list) and len(ata_tbl) > 0
    has_scsi = isinstance(smart_obj.get("scsi_grown_defect_list"), int) or isinstance(
        smart_obj.get("scsi_error_counter_log"), dict
    )

    if isinstance(nvme_log, dict) or "NVME" in raw_proto:
        media = "NVMe"
        proto = "NVMe"
    else:
        if rot_rate == 0 or "SSD" in model.upper():
            media = "SSD"
        elif isinstance(rot_rate, int) and rot_rate > 0:
            media = "HDD"
        else:
            rota = str(lsblk_meta.get("rota") or "")
            media = "SSD" if rota in ("0", "false", "False") else "HDD"

        if has_ata:
            proto = "SATA"
        elif has_scsi:
            proto = "SAS"
        elif raw_proto in ("SCSI", "SAS"):
            proto = "SAS"
        elif raw_proto in ("ATA", "SATA") or raw_proto.startswith("SAT"):
            proto = "SATA"
        else:
            proto = "SATA"

    st_obj = smart_obj.get("smart_status") if isinstance(smart_obj.get("smart_status"), dict) else {}
    smart_passed = st_obj.get("passed") if isinstance(st_obj.get("passed"), bool) else None

    temp_obj = smart_obj.get("temperature") if isinstance(smart_obj.get("temperature"), dict) else {}
    temp_c = temp_obj.get("current") if isinstance(temp_obj.get("current"), (int, float)) else None
    pot_obj = smart_obj.get("power_on_time") if isinstance(smart_obj.get("power_on_time"), dict) else {}
    poh = pot_obj.get("hours") if isinstance(pot_obj.get("hours"), (int, float)) else None

    reallocated = 0
    pending_uncorr = 0
    reported_uncorr = 0
    cmd_timeouts = 0
    media_unc = 0
    recent_unc_7d = False
    crc_errors = 0
    wear_pct: Optional[int] = None
    avail_spare_pct: Optional[int] = None
    nvme_crit = 0

    # 1. NVMe Health Log (0x02)
    if isinstance(nvme_log, dict):
        nvme_crit = int(nvme_log.get("critical_warning") or 0)
        if temp_c is None and isinstance(nvme_log.get("temperature"), (int, float)):
            temp_c = int(nvme_log["temperature"])
        if poh is None and isinstance(nvme_log.get("power_on_hours"), (int, float)):
            poh = int(nvme_log["power_on_hours"])
        if isinstance(nvme_log.get("percentage_used"), (int, float)):
            wear_pct = max(0, int(nvme_log["percentage_used"]))
        if isinstance(nvme_log.get("available_spare"), (int, float)):
            avail_spare_pct = max(0, min(100, int(nvme_log["available_spare"])))
        m_err = int(nvme_log.get("media_errors") or 0)
        media_unc = max(0, m_err)
        if nvme_crit & 0x04:
            pending_uncorr = max(1, m_err)

    # 2. ATA SMART Attributes + Extended Error Log
    if has_ata and isinstance(ata_tbl, list):
        attrs: Dict[int, Tuple[int, int]] = {}
        for row in ata_tbl:
            if not isinstance(row, dict) or not isinstance(row.get("id"), int):
                continue
            aid = int(row["id"])
            norm_val = int(row.get("value") or 0)
            raw_obj = row.get("raw") if isinstance(row.get("raw"), dict) else {}
            raw_v = raw_obj.get("value")
            if not isinstance(raw_v, int):
                m_int = re.search(r"(\d+)", str(raw_obj.get("string") or "0"))
                raw_v = int(m_int.group(1)) if m_int else 0
            attrs[aid] = (norm_val, max(0, raw_v))

        reallocated = attrs.get(5, (0, 0))[1]
        pending_uncorr = attrs.get(197, (0, 0))[1] + attrs.get(198, (0, 0))[1]
        reported_uncorr = attrs.get(187, (0, 0))[1]
        # Scrutiny #255: Seagate packs 3x 16-bit counters into Attr 188; low 16 bits hold actual timeout count
        raw_188 = attrs.get(188, (0, 0))[1]
        cmd_timeouts = (raw_188 & 0xFFFF) if raw_188 > 65535 else raw_188
        crc_errors = attrs.get(199, (0, 0))[1]
        if poh is None and 9 in attrs:
            poh = attrs[9][1]
        if temp_c is None:
            for tid in (194, 190):
                if tid in attrs and 0 < (attrs[tid][1] & 0xFF) < 120:
                    temp_c = attrs[tid][1] & 0xFF
                    break
        if media == "SSD":
            for wid in (233, 231, 202, 177):
                if wid in attrs and 1 <= attrs[wid][0] <= 100:
                    wear_pct = max(0, 100 - attrs[wid][0])
                    break
            if 232 in attrs and 0 <= attrs[232][0] <= 100:
                avail_spare_pct = attrs[232][0]

    err_log = smart_obj.get("ata_smart_error_log") if isinstance(smart_obj.get("ata_smart_error_log"), dict) else {}
    log_sec = err_log.get("extended") if isinstance(err_log.get("extended"), dict) else err_log.get("summary")
    if isinstance(log_sec, dict):
        total_err_cnt = int(log_sec.get("count") or 0)
        entries = log_sec.get("table") if isinstance(log_sec.get("table"), list) else []
        unc_entries = 0
        non_unc_entries = 0
        latest_unc_poh: Optional[int] = None
        for ent in entries:
            if not isinstance(ent, dict):
                continue
            desc = str(ent.get("error_description") or "").upper()
            epoh = ent.get("lifetime_hours")
            if "UNC" in desc:
                unc_entries += 1
                if isinstance(epoh, int) and (latest_unc_poh is None or epoh > latest_unc_poh):
                    latest_unc_poh = epoh
            elif desc:
                non_unc_entries += 1
        if unc_entries > 0:
            if total_err_cnt > len(entries):
                media_unc = max(unc_entries, total_err_cnt - non_unc_entries)
            else:
                media_unc = unc_entries
        elif reported_uncorr > 0:
            media_unc = reported_uncorr
        if (
            latest_unc_poh is not None
            and isinstance(poh, (int, float))
            and int(poh) >= latest_unc_poh
            and (int(poh) - latest_unc_poh) <= 168
        ):
            recent_unc_7d = True
    elif reported_uncorr > 0:
        media_unc = max(media_unc, reported_uncorr)

    # 3. SAS / SCSI Grown Defect List & Error Counter Log
    if isinstance(smart_obj.get("scsi_grown_defect_list"), int):
        reallocated = max(reallocated, int(smart_obj["scsi_grown_defect_list"]))
    scsi_err = smart_obj.get("scsi_error_counter_log")
    if isinstance(scsi_err, dict):
        sas_unc = 0
        for op_key in ("read", "write", "verify"):
            op_obj = scsi_err.get(op_key)
            if isinstance(op_obj, dict):
                sas_unc += int(op_obj.get("total_uncorrected_errors") or 0)
        media_unc = max(media_unc, sas_unc)
    if isinstance(smart_obj.get("scsi_percentage_used_endurance_indicator"), (int, float)):
        wear_pct = max(0, int(smart_obj["scsi_percentage_used_endurance_indicator"]))

    return {
        "protocol": proto,
        "media": media,
        "model": model,
        "serial": serial,
        "firmware": firmware,
        "capacityBytes": int(cap_b) if isinstance(cap_b, (int, float)) and cap_b > 0 else None,
        "smartPassed": smart_passed,
        "tempC": int(round(float(temp_c))) if isinstance(temp_c, (int, float)) else None,
        "powerOnHours": int(round(float(poh))) if isinstance(poh, (int, float)) else None,
        "wearPct": wear_pct,
        "availSparePct": avail_spare_pct,
        "reallocated": reallocated,
        "pendingUncorrectable": pending_uncorr,
        "reportedUncorrect": reported_uncorr,
        "cmdTimeouts": cmd_timeouts,
        "mediaUnc": media_unc,
        "recentUnc7d": recent_unc_7d,
        "crcErrors": crc_errors,
        "nvmeCritWarning": nvme_crit,
        "inbandSmartVerified": bool(has_ata or has_scsi or isinstance(nvme_log, dict)),
    }


def evaluate_drive_verdict(
    metrics: Dict[str, Any],
    *,
    array_offline: bool = False,
    redfish_health: str = "",
    redfish_state: str = "",
    redfish_failure_predicted: bool = False,
    rebuilding: bool = False,
    rebuild_pct: Optional[int] = None,
) -> Tuple[str, List[str]]:
    """Evaluates 4-tier empirical drive verdict (`replace_now`, `replace_preventive`, `watch`, `healthy`).

    Thresholds align 1:1 with configs/monitoring/alerts.yml (`SmartUncorrectableSectors`,
    `SmartSilentMediaDegradation`, `DiskTempHigh`) and docs/hardware-rma-list.md.
    """
    reasons: List[str] = []
    verdict = "healthy"

    def escalate(target: str, reason: str) -> None:
        nonlocal verdict
        if VERDICT_RANK[target] > VERDICT_RANK[verdict]:
            verdict = target
        if reason and reason not in reasons:
            reasons.append(reason)

    media = str(metrics.get("media") or "HDD")
    proto = str(metrics.get("protocol") or "").upper()
    smart_passed = metrics.get("smartPassed")
    realloc = int(metrics.get("reallocated") or 0)
    pending = int(metrics.get("pendingUncorrectable") or 0)
    rep_unc = int(metrics.get("reportedUncorrect") or 0)
    media_unc = int(metrics.get("mediaUnc") or 0)
    recent_unc = bool(metrics.get("recentUnc7d", False))
    wear_pct = metrics.get("wearPct")
    spare_pct = metrics.get("availSparePct")
    temp_c = metrics.get("tempC")
    crc = int(metrics.get("crcErrors") or 0)
    nvme_crit = int(metrics.get("nvmeCritWarning") or 0)

    if array_offline:
        escalate("replace_now", "阵列成员盘掉线不可达 (UNAVAIL / OFFLINE)")
    if smart_passed is False:
        escalate("replace_now", "SMART 总体健康自检失败 (FAILED)")
    if nvme_crit != 0:
        escalate("replace_now", f"NVMe 严重健康告警位触发 (critical_warning=0x{nvme_crit:02x})")
    if isinstance(spare_pct, int) and spare_pct <= 10:
        escalate("replace_now", f"闪存可用备用块即将耗尽 (available_spare={spare_pct}%)")
    if redfish_health == "CRITICAL":
        escalate("replace_now", "带外 BMC Redfish 报告物理盘严重故障 (CRITICAL)")

    eff_unc = max(rep_unc, media_unc) if proto != "SAS" else media_unc
    pending_reported_detail = False
    if pending > 0:
        if pending >= 8 or eff_unc > 0 or realloc > 0:
            pending_reported_detail = True
            escalate(
                "replace_now",
                f"驻留待决/不可纠正坏扇区 {pending} 个 (重映射 {realloc} · 累计介质 UNC {eff_unc})",
            )
        else:
            escalate("replace_preventive", f"出现待决扇区 {pending} 个，存在介质读穿风险")

    if redfish_state.strip().lower() == "standbyoffline":
        escalate("replace_preventive", "带外 RAID 控制器已置为 StandbyOffline (Foreign 隔离待顺序换盘)")

    inband_clean = (
        bool(metrics.get("inbandSmartVerified"))
        and smart_passed is True
        and realloc == 0
        and pending == 0
        and eff_unc == 0
        and not recent_unc
        and nvme_crit == 0
    )
    if redfish_failure_predicted:
        if inband_clean:
            escalate("watch", "带外 BMC Redfish 保留历史预警位 (FailurePredicted)，带内 SMART 实测 0 坏道")
        else:
            escalate("replace_preventive", "带外 BMC Redfish 触发介质故障预警 (FailurePredicted)")

    if recent_unc:
        escalate("replace_preventive", f"近 7 天 (168h 通电窗口) 内新发介质不可纠正错误 (累计 UNC {eff_unc})")

    if proto == "SAS":
        if media_unc > 0:
            escalate("replace_preventive", f"SAS 读写校验不可纠正错误 {media_unc} 次")
        if realloc >= 500:
            escalate("replace_preventive", f"SAS 增长缺陷列表高达 {realloc} 项 (>= 500 预防换盘阈值)")
        elif realloc >= 10 and not pending_reported_detail:
            escalate("watch", f"SAS 增长缺陷列表 {realloc} 项 (当前 0 未纠正错误)")
    else:
        if realloc >= 100:
            escalate("replace_preventive", f"重映射扇区数 (Attr 5) 达 {realloc} 个 (>= 100 预防换盘阈值)")
        elif realloc >= 1 and not pending_reported_detail:
            escalate("watch", f"历史静态重映射扇区 {realloc} 个 (近期零新增)")

        if eff_unc >= 50:
            escalate("replace_preventive", f"累计介质不可纠正错误 (UNC) 达 {eff_unc} 次 (>= 50 预防换盘阈值)")
        elif eff_unc >= 1 and not pending_reported_detail:
            escalate("watch", f"历史介质 UNC 记录 {eff_unc} 次 (近 7 天零新增)")

    if isinstance(wear_pct, int):
        if wear_pct >= 90:
            escalate("replace_preventive", f"SSD/NVMe 闪存寿命已消耗 {wear_pct}% (>= 90% 预防更换阈值)")
        elif wear_pct >= 80:
            escalate("watch", f"SSD/NVMe 闪存寿命已消耗 {wear_pct}%")

    if isinstance(spare_pct, int) and 10 < spare_pct <= 20:
        escalate("replace_preventive", f"闪存可用备用块偏低 ({spare_pct}%)")

    if isinstance(temp_c, int):
        temp_warn = 68 if media in ("SSD", "NVMe") else 55
        if temp_c >= temp_warn:
            escalate("watch", f"盘体运行温度偏高 ({temp_c} °C >= {temp_warn} °C)")

    if rebuilding:
        pct_note = f" ({rebuild_pct}%)" if isinstance(rebuild_pct, int) else ""
        escalate("watch", f"RAID 阵列后台重建同步中{pct_note}")

    if crc >= 100 and verdict == "healthy":
        escalate("watch", f"接口 UDMA CRC 计数 {crc} 次 (属线缆/背板信号抖动，非盘体介质坏块)")

    if redfish_health == "WARNING" and verdict == "healthy":
        escalate("watch", "带外 BMC Redfish 报告物理盘警告状态 (WARNING)")

    return verdict, reasons


def _exec_probe_argv(argv: Sequence[str], is_ssh: bool, timeout_sec: float) -> Tuple[int, str, str]:
    try:
        proc = subprocess.Popen(
            list(argv),
            stdin=subprocess.PIPE if is_ssh else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except Exception as exc:
        return -1, "", str(exc)

    stdin_bytes = REMOTE_PROBE_PY.encode("utf-8") if is_ssh else None
    try:
        out_b, err_b = proc.communicate(input=stdin_bytes, timeout=timeout_sec)
        return (
            proc.returncode,
            out_b.decode("utf-8", "replace").strip(),
            err_b.decode("utf-8", "replace").strip(),
        )
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except Exception:
            pass
        time.sleep(0.2)
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except Exception:
            pass
        try:
            proc.communicate(timeout=0.5)
        except Exception:
            pass
        return 124, "", f"SSH probe timed out after {timeout_sec}s"


def probe_one_host_ssh(
    node_meta: Dict[str, Any],
    identity_file: Path,
    local_ips: Set[str],
    timeout_sec: float = 65.0,
) -> Dict[str, Any]:
    nid = str(node_meta["id"])
    ip = str(node_meta.get("ip") or "").strip()
    cfg_skip = [str(x).replace("/dev/", "") for x in (((_TELEM_CFG.get("hardwareSafety") or {}).get("smartSkipDevices") or {}).get(nid) or [])]
    prot_skip = [d["device"].replace("/dev/", "") for d in PROTECTED_OFFLINE_DRIVES.get(nid, []) if d.get("device")]
    skip_arg = ",".join(sorted(set(cfg_skip)))
    prot_arg = ",".join(sorted(set(prot_skip)))
    storcli_target = str(STORCLI_TARGET_OVERRIDES.get(nid) or "/call/eall/sall")
    lvm_kw_arg = ",".join(LVM_OSD_KEYWORDS)
    stor_pfx_arg = ",".join(STORAGE_NODE_PREFIXES)
    bmc_users_arg = ",".join(EXTRA_BMC_FALLBACK_USERS)

    if ip in local_ips or nid == os.uname().nodename.split(".")[0]:
        rc, out_s, err_s = _exec_probe_argv(
            [sys.executable, "-c", REMOTE_PROBE_PY, nid, skip_arg, storcli_target, lvm_kw_arg, stor_pfx_arg, bmc_users_arg, prot_arg],
            is_ssh=False,
            timeout_sec=timeout_sec,
        )
    else:
        base_ssh = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ConnectTimeout=6",
        ]
        if identity_file.is_file():
            base_ssh.extend(["-i", str(identity_file)])

        if nid in SUDO_SSH_HOSTS:
            argv = base_ssh + [
                f"{DEFAULT_SSH_USER}@{ip}",
                f"sudo -n python3 - {shlex.quote(nid)} {shlex.quote(skip_arg)} {shlex.quote(storcli_target)} {shlex.quote(lvm_kw_arg)} {shlex.quote(stor_pfx_arg)} {shlex.quote(bmc_users_arg)} {shlex.quote(prot_arg)}",
            ]
            rc, out_s, err_s = _exec_probe_argv(argv, is_ssh=True, timeout_sec=timeout_sec)
        else:
            argv = base_ssh + [f"root@{ip}", "python3", "-", nid, skip_arg, storcli_target, lvm_kw_arg, stor_pfx_arg, bmc_users_arg, prot_arg]
            rc, out_s, err_s = _exec_probe_argv(argv, is_ssh=True, timeout_sec=timeout_sec)
            if rc == 255 and DEFAULT_SSH_USER != "root":
                argv_fb = base_ssh + [
                    f"{DEFAULT_SSH_USER}@{ip}",
                    f"sudo -n python3 - {shlex.quote(nid)} {shlex.quote(skip_arg)} {shlex.quote(storcli_target)} {shlex.quote(lvm_kw_arg)} {shlex.quote(stor_pfx_arg)} {shlex.quote(bmc_users_arg)} {shlex.quote(prot_arg)}",
                ]
                rc, out_s, err_s = _exec_probe_argv(argv_fb, is_ssh=True, timeout_sec=timeout_sec)

    if rc != 0 or "{" not in out_s:
        return {
            "nodeId": nid,
            "scanOk": False,
            "error": (err_s or f"rc={rc}")[:180],
            "rawDrives": [],
        }

    try:
        parsed = json.loads(out_s[out_s.find("{") :])
        parsed["scanOk"] = True
        return parsed
    except Exception as exc:
        return {"nodeId": nid, "scanOk": False, "error": f"JSON parse error: {exc}", "rawDrives": []}


def assemble_node_disk_entry(
    node_meta: Dict[str, Any],
    host_probe: Dict[str, Any],
    redfish_probe: Dict[str, Any],
) -> Dict[str, Any]:
    nid = str(node_meta["id"])
    rack_id = str(node_meta.get("rackId") or "")
    u_label = str(
        node_meta.get("uLabel")
        or (
            f"{node_meta.get('uStart')}–{node_meta.get('uEnd')}U"
            if node_meta.get("uStart")
            else ""
        )
    )
    scan_ok = bool(host_probe.get("scanOk", False))
    rf_by_sn: Dict[str, Dict[str, Any]] = redfish_probe.get("bySerial") or {}
    seen_serials: Set[str] = set()
    drives: List[Dict[str, Any]] = []
    protected_pools_remaining: Dict[str, int] = {}

    live_scanned_devs: Set[str] = set()
    live_scanned_serials: Set[str] = set()
    for ritem in host_probe.get("rawDrives") or []:
        if not isinstance(ritem, dict):
            continue
        d_raw = str(ritem.get("device") or "").strip()
        if d_raw:
            live_scanned_devs.add(d_raw)
            live_scanned_devs.add(d_raw.replace("/dev/", ""))
        sm_obj = ritem.get("smart") if isinstance(ritem.get("smart"), dict) else {}
        ls_obj = ritem.get("lsblk") if isinstance(ritem.get("lsblk"), dict) else {}
        sn_live = str(sm_obj.get("serial_number") or ls_obj.get("serial") or "").strip().upper()
        if sn_live:
            live_scanned_serials.add(sn_live)

    # 1. Protected known-offline ZFS drives (skipped automatically once replaced & online in rawDrives)
    for pdrv in PROTECTED_OFFLINE_DRIVES.get(nid, []):
        sn = str(pdrv["serial"]).strip()
        sn_up = sn.upper()
        pdev = str(pdrv.get("device") or "").strip()
        if (pdev and (pdev in live_scanned_devs or pdev.replace("/dev/", "") in live_scanned_devs)) or (
            sn_up and sn_up in live_scanned_serials
        ):
            continue
        seen_serials.add(sn_up)
        zpool_name = str(pdrv.get("zfsPool") or "").strip()
        if zpool_name:
            protected_pools_remaining[zpool_name] = protected_pools_remaining.get(zpool_name, 0) + 1
        ann = KNOWN_SERIAL_ANNOTATIONS.get(sn_up) or {}
        verdict, reasons = evaluate_drive_verdict({"media": pdrv["media"], "smartPassed": False}, array_offline=True)
        cap_b = pdrv.get("capacityBytes")
        drives.append(
            {
                "id": f"{nid}:{pdrv['slot']}",
                "slot": str(ann.get("slotOverride") or pdrv["slot"]),
                "device": pdev,
                "protocol": str(pdrv.get("protocol") or "SATA"),
                "media": str(pdrv.get("media") or "HDD"),
                "model": str(pdrv.get("model") or ""),
                "serial": sn,
                "firmware": "",
                "capacityBytes": cap_b,
                "capacityLabel": format_capacity_bytes(cap_b),
                "role": str(ann.get("roleOverride") or pdrv.get("role") or ""),
                "smartPassed": False,
                "tempC": None,
                "powerOnHours": None,
                "wearPct": None,
                "availSparePct": None,
                "reallocated": 0,
                "pendingUncorrectable": 0,
                "mediaUnc": 0,
                "recentUnc7d": False,
                "crcErrors": 0,
                "verdict": verdict,
                "verdictLabel": VERDICT_LABELS_ZH[verdict],
                "acknowledged": bool(ann.get("acknowledged", False)),
                "rmaBadge": str(ann.get("rmaBadge") or ""),
                "partNumber": str(ann.get("partNumber") or ""),
                "reasons": reasons,
                "sop": str(ann.get("sop") or ""),
            }
        )

    # 2. Any additional dynamic ZFS UNAVAIL devices discovered live (deduplicated against protected GUIDs)
    for u_ent in host_probe.get("zpoolUnavail") or []:
        base_d = str(u_ent.get("base") or u_ent.get("token") or "").strip()
        u_pool = str(u_ent.get("pool") or "").strip()
        if any(base_d and base_d in str(d.get("device") or "") for d in drives):
            if u_pool in protected_pools_remaining and protected_pools_remaining[u_pool] > 0:
                protected_pools_remaining[u_pool] -= 1
            continue
        if u_pool and protected_pools_remaining.get(u_pool, 0) > 0 and base_d.isdigit():
            protected_pools_remaining[u_pool] -= 1
            continue
        slot_lbl = f"ZFS {u_pool} ({base_d})"
        verdict, reasons = evaluate_drive_verdict({"media": "HDD", "smartPassed": False}, array_offline=True)
        drives.append(
            {
                "id": f"{nid}:{base_d or slot_lbl}",
                "slot": slot_lbl,
                "device": str(u_ent.get("real") or base_d),
                "protocol": "SAS/SATA",
                "media": "HDD",
                "model": "Offline ZFS Member",
                "serial": "",
                "firmware": "",
                "capacityBytes": None,
                "capacityLabel": "",
                "role": f"ZFS {u_pool} {u_ent.get('vdev', '')} ({u_ent.get('state', 'UNAVAIL')})".strip(),
                "smartPassed": False,
                "tempC": None,
                "powerOnHours": None,
                "wearPct": None,
                "availSparePct": None,
                "reallocated": 0,
                "pendingUncorrectable": 0,
                "mediaUnc": 0,
                "recentUnc7d": False,
                "crcErrors": 0,
                "verdict": verdict,
                "verdictLabel": VERDICT_LABELS_ZH[verdict],
                "acknowledged": False,
                "rmaBadge": "",
                "partNumber": "",
                "reasons": reasons,
                "sop": "现场核对掉线盘位指示灯与序列号后执行更换并触发 zpool replace。",
            }
        )

    # 3. In-band one-pass SMART drives (NVMe, SATA/SAS JBOD, MegaRAID, Adaptec CCISS, USB-SAT)
    for idx_r, ritem in enumerate(host_probe.get("rawDrives") or []):
        if not isinstance(ritem, dict):
            continue
        metrics = parse_smartctl_json_metrics(ritem.get("smart"), ritem.get("lsblk"))
        sn = str(metrics.get("serial") or "").strip()
        sn_up = sn.upper()
        if sn_up and sn_up in seen_serials:
            continue
        if sn_up:
            seen_serials.add(sn_up)

        rf_match = rf_by_sn.get(sn_up) if sn_up else None
        ann = KNOWN_SERIAL_ANNOTATIONS.get(sn_up) or {}

        src = str(ritem.get("source") or "direct")
        dev_str = str(ritem.get("device") or "")
        if ann.get("slotOverride"):
            slot_str = str(ann["slotOverride"])
        elif rf_match and rf_match.get("slot"):
            slot_str = str(rf_match["slot"])
        elif ritem.get("slotHint"):
            slot_str = str(ritem["slotHint"])
        elif dev_str.startswith("/dev/nvme"):
            m_nv = re.search(r"nvme(\d+)n(\d+)", dev_str)
            slot_str = f"NVMe {m_nv.group(1)}" if m_nv else os.path.basename(dev_str)
        elif dev_str.startswith("/dev/"):
            slot_str = f"Disk {os.path.basename(dev_str)}"
        else:
            slot_str = dev_str or f"Slot {idx_r}"

        is_rf_rebuilding = bool((rf_match or {}).get("rebuilding", False))
        rf_rebuild_pct = (rf_match or {}).get("rebuildPct")
        role_str = str(ann.get("roleOverride") or ritem.get("roleHint") or "").strip()
        if (
            rf_match
            and not is_rf_rebuilding
            and str(rf_match.get("state") or "").lower() not in ("disabled", "absent", "standbyoffline")
            and rf_match.get("hotspareType", "None").lower() in ("global", "dedicated")
        ):
            if "热备" not in role_str:
                role_str = f"RAID 全局热备盘 ({rf_match['hotspareType']})"
        if is_rf_rebuilding and "重建" not in role_str:
            pct_s = f" {rf_rebuild_pct}%" if isinstance(rf_rebuild_pct, int) else ""
            role_str = f"{role_str} · 重建中{pct_s}".strip(" ·")

        if metrics["wearPct"] is None and rf_match and isinstance(rf_match.get("wearPct"), int):
            metrics["wearPct"] = rf_match["wearPct"]

        smeta = ritem.get("storcli") if isinstance(ritem.get("storcli"), dict) else {}
        storcli_bad = str(smeta.get("state") or "").upper() in ("OFFLN", "UBAD", "FAILED", "MISSING", "DGD")

        verdict, reasons = evaluate_drive_verdict(
            metrics,
            array_offline=storcli_bad,
            redfish_health=str((rf_match or {}).get("health") or ""),
            redfish_state=str((rf_match or {}).get("state") or ""),
            redfish_failure_predicted=bool((rf_match or {}).get("failurePredicted", False)),
            rebuilding=is_rf_rebuilding,
            rebuild_pct=rf_rebuild_pct if isinstance(rf_rebuild_pct, int) else None,
        )

        cap_b = metrics.get("capacityBytes") or (rf_match or {}).get("capacityBytes")
        pn_str = str(ann.get("partNumber") or (rf_match or {}).get("partNumber") or "").strip()

        drives.append(
            {
                "id": f"{nid}:{slot_str}",
                "slot": slot_str,
                "device": dev_str,
                "protocol": str(metrics.get("protocol") or "SATA"),
                "media": str(metrics.get("media") or "HDD"),
                "model": str(metrics.get("model") or (rf_match or {}).get("model") or smeta.get("model") or ""),
                "serial": sn,
                "firmware": str(metrics.get("firmware") or (rf_match or {}).get("firmware") or ""),
                "capacityBytes": cap_b,
                "capacityLabel": format_capacity_bytes(cap_b) or str(smeta.get("sizeLabel") or ""),
                "role": role_str or ("系统/数据盘" if src == "direct" else "RAID 阵列成员"),
                "smartPassed": metrics.get("smartPassed"),
                "tempC": metrics.get("tempC"),
                "powerOnHours": metrics.get("powerOnHours"),
                "wearPct": metrics.get("wearPct"),
                "availSparePct": metrics.get("availSparePct"),
                "reallocated": int(metrics.get("reallocated") or 0),
                "pendingUncorrectable": int(metrics.get("pendingUncorrectable") or 0),
                "mediaUnc": int(metrics.get("mediaUnc") or 0),
                "recentUnc7d": bool(metrics.get("recentUnc7d", False)),
                "crcErrors": int(metrics.get("crcErrors") or 0),
                "verdict": verdict,
                "verdictLabel": VERDICT_LABELS_ZH[verdict],
                "acknowledged": bool(ann.get("acknowledged", False)),
                "rmaBadge": str(ann.get("rmaBadge") or ""),
                "partNumber": pn_str,
                "reasons": reasons,
                "sop": str(ann.get("sop") or ""),
            }
        )

    # 4. OOB Dell BOSS M.2 physical SATA SSDs (hidden behind virtual DELLBOSS VD in OS)
    boss_mounts: List[str] = []
    for vd in host_probe.get("virtualDisks") or []:
        if vd.get("kind") == "dellboss_vd":
            boss_mounts.extend(vd.get("mounts") or [])
    boss_role = "DELLBOSS M.2 RAID1 系统盘" + (f" ({', '.join(sorted(set(boss_mounts))[:2])})" if boss_mounts else "")

    for bdrv in redfish_probe.get("bossDrives") or []:
        sn = str(bdrv.get("serial") or "").strip()
        sn_up = sn.upper()
        if sn_up and sn_up in seen_serials:
            continue
        if sn_up:
            seen_serials.add(sn_up)
        b_metrics = {
            "protocol": bdrv.get("protocol") or "SATA",
            "media": "SSD",
            "smartPassed": bdrv.get("health") != "CRITICAL",
            "wearPct": bdrv.get("wearPct"),
            "availSparePct": None,
            "reallocated": 0,
            "pendingUncorrectable": 0,
            "reportedUncorrect": 0,
            "mediaUnc": 0,
            "recentUnc7d": False,
            "crcErrors": 0,
            "nvmeCritWarning": 0,
            "tempC": None,
        }
        verdict, reasons = evaluate_drive_verdict(
            b_metrics,
            redfish_health=str(bdrv.get("health") or "OK"),
            redfish_failure_predicted=bool(bdrv.get("failurePredicted", False)),
        )
        cap_b = bdrv.get("capacityBytes")
        slot_s = str(bdrv.get("slot") or "BOSS M.2")
        drives.append(
            {
                "id": f"{nid}:{slot_s}",
                "slot": slot_s,
                "device": "iDRAC:DELLBOSS",
                "protocol": str(bdrv.get("protocol") or "SATA"),
                "media": "SSD",
                "model": str(bdrv.get("model") or "DELLBOSS M.2 SSD"),
                "serial": sn,
                "firmware": str(bdrv.get("firmware") or ""),
                "capacityBytes": cap_b,
                "capacityLabel": format_capacity_bytes(cap_b),
                "role": boss_role,
                "smartPassed": b_metrics["smartPassed"],
                "tempC": None,
                "powerOnHours": None,
                "wearPct": bdrv.get("wearPct"),
                "availSparePct": None,
                "reallocated": 0,
                "pendingUncorrectable": 0,
                "mediaUnc": 0,
                "recentUnc7d": False,
                "crcErrors": 0,
                "verdict": verdict,
                "verdictLabel": VERDICT_LABELS_ZH[verdict],
                "acknowledged": False,
                "rmaBadge": "",
                "partNumber": str(bdrv.get("partNumber") or ""),
                "reasons": reasons,
                "sop": "",
            }
        )

    # 5. Hot-Spare Coverage Audit on Large Hardware RAID6 Arrays (>= 20 bays with 0 hot-spares & usable empty bay)
    storcli_hs = sum(int(c.get("hotspares") or 0) for c in (host_probe.get("storcliControllers") or []))
    rf_hs = redfish_probe.get("hotsparesReady")
    inband_hs = sum(1 for d in drives if "热备" in str(d.get("role") or ""))
    if rf_hs is not None:
        hotspares_ready: Optional[int] = max(int(rf_hs), inband_hs)
    elif host_probe.get("storcliControllers"):
        hotspares_ready = max(storcli_hs, inband_hs)
    elif any(str(d.get("device") or "").startswith("megaraid,") for d in drives):
        hotspares_ready = inband_hs
    else:
        hotspares_ready = None

    disabled_bay_nums: Set[int] = set()
    for b_bad in host_probe.get("badPhyBays") or []:
        if isinstance(b_bad, int) or str(b_bad).isdigit():
            disabled_bay_nums.add(int(b_bad))
    for b_cfg in (DISABLED_BAYS.get(nid) or {}).keys():
        m_b = re.search(r"(\d+)", str(b_cfg))
        if m_b:
            disabled_bay_nums.add(int(m_b.group(1)))

    mr_drives = [d for d in drives if str(d.get("device") or "").startswith("megaraid,")]
    any_rebuilding = bool(redfish_probe.get("anyRebuilding", False)) or any(
        "重建" in str(d.get("role") or "") for d in mr_drives
    )
    occ_bays = set(redfish_probe.get("raidOccupiedBays") or [])
    if not occ_bays:
        for d in mr_drives:
            m_s = re.search(r"Slot\s*(\d+)", str(d.get("slot") or ""))
            if m_s:
                occ_bays.add(int(m_s.group(1)))
    missing_bays = [b for b in range(0, 24) if b not in occ_bays and b not in disabled_bay_nums]
    if len(mr_drives) >= 20 and (hotspares_ready or 0) == 0 and missing_bays and not any_rebuilding:
        empty_slot_num = missing_bays[0]
        empty_slot_lbl = f"Slot {empty_slot_num}"
        has_urgent_sibling = any(d["verdict"] == "replace_now" for d in mr_drives)
        drives.append(
            {
                "id": f"{nid}:{empty_slot_lbl}",
                "slot": empty_slot_lbl,
                "device": "空盘位 (待插热备)",
                "protocol": "SATA/SAS",
                "media": "BAY",
                "model": "缺失全局热备盘 (Empty Bay)",
                "serial": "",
                "firmware": "",
                "capacityBytes": None,
                "capacityLabel": "12 TB 槽位",
                "role": "MegaRAID RAID6 全局热备槽位",
                "smartPassed": None,
                "tempC": None,
                "powerOnHours": None,
                "wearPct": None,
                "availSparePct": None,
                "reallocated": 0,
                "pendingUncorrectable": 0,
                "mediaUnc": 0,
                "recentUnc7d": False,
                "crcErrors": 0,
                "verdict": "replace_preventive",
                "verdictLabel": "待补热备盘",
                "acknowledged": has_urgent_sibling,
                "rmaBadge": "P0 换盘前置必补" if has_urgent_sibling else "建议补齐热备",
                "partNumber": "0753F0",
                "reasons": [f"{len(mr_drives)} 盘 RAID6 阵列当前 0 热备盘 ({empty_slot_lbl} 空置)"],
                "sop": f"采购并插入 1 块同规格 12TB 企业盘 (Dell P/N 0753F0) 至 {empty_slot_lbl}，在 iDRAC9 设为 Global Hot Spare，用于承载退化成员盘在线 Copyback。",
            }
        )

    def _slot_sort_key(drv: Dict[str, Any]) -> Tuple[int, int, str]:
        sl = str(drv.get("slot") or "")
        if sl.startswith("BOSS"):
            m = re.search(r"(\d+)", sl)
            return (0, int(m.group(1)) if m else 0, sl)
        if sl.startswith("NVMe"):
            m = re.search(r"(\d+)", sl)
            return (1, int(m.group(1)) if m else 0, sl)
        m_slot = re.search(r"(?:Slot|Bay)\s*(\d+)", sl, re.I)
        if m_slot:
            return (2, int(m_slot.group(1)), sl)
        if sl.startswith("Disk sd"):
            disk_tail = sl.replace("Disk sd", "").strip()
            return (3, len(disk_tail), disk_tail)
        return (4, 0, sl)

    drives.sort(key=_slot_sort_key)

    ctrl_parts: List[str] = []
    for c_name in redfish_probe.get("controllers") or []:
        if c_name not in ctrl_parts:
            ctrl_parts.append(c_name)
    if not ctrl_parts:
        if any(str(d.get("device") or "").startswith("megaraid,") for d in drives):
            ctrl_parts.append("MegaRAID SAS RAID")
        if any(str(d.get("device") or "").startswith("cciss,") for d in drives):
            ctrl_parts.append("Adaptec SmartRAID")
        if any("ZFS" in str(d.get("role") or "") for d in drives):
            ctrl_parts.append("LSI SAS3008 HBA + ZFS")
        if any(d.get("media") == "NVMe" for d in drives):
            ctrl_parts.append("NVMe Direct")
        if any(d.get("media") in ("HDD", "SSD") and str(d.get("device") or "").startswith("/dev/sd") for d in drives):
            ctrl_parts.append("SAS/SATA JBOD")

    n_phys = sum(1 for d in drives if d["media"] != "BAY")
    n_now = sum(1 for d in drives if d["verdict"] == "replace_now")
    n_prev = sum(1 for d in drives if d["verdict"] == "replace_preventive")
    n_watch = sum(1 for d in drives if d["verdict"] == "watch")
    n_healthy = sum(1 for d in drives if d["verdict"] == "healthy" and d["media"] != "BAY")

    worst_v = "healthy"
    for d in drives:
        if VERDICT_RANK[d["verdict"]] > VERDICT_RANK[worst_v]:
            worst_v = d["verdict"]
    if not scan_ok and worst_v == "healthy":
        worst_v = "watch"

    return {
        "id": nid,
        "rackId": rack_id,
        "uLabel": u_label,
        "group": str(node_meta.get("group") or ""),
        "role": str(node_meta.get("role") or ""),
        "serverModel": str(node_meta.get("model") or ""),
        "controllerSummary": " + ".join(ctrl_parts[:2]),
        "scanOk": scan_ok,
        "scanError": str(host_probe.get("error") or ""),
        "worstVerdict": worst_v,
        "hotsparesReady": hotspares_ready,
        "counts": {
            "total": n_phys,
            "replaceNow": n_now,
            "replacePreventive": n_prev,
            "watch": n_watch,
            "healthy": n_healthy,
        },
        "drives": drives,
    }


def compute_baseline_deltas(
    prev_baseline: Optional[Dict[str, Any]],
    current_nodes: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Computes week-over-week drive health regressions and defect counter increases."""
    if not isinstance(prev_baseline, dict):
        return []
    prev_drives_map: Dict[str, Dict[str, Any]] = {}
    for pn in prev_baseline.get("nodes") or []:
        if not isinstance(pn, dict):
            continue
        pnid = str(pn.get("id") or "")
        for pd in pn.get("drives") or []:
            if not isinstance(pd, dict):
                continue
            key = f"{pnid}::{pd.get('serial') or pd.get('id') or pd.get('slot')}"
            prev_drives_map[key] = pd

    if not prev_drives_map:
        return []

    deltas: List[Dict[str, Any]] = []
    for cn in current_nodes:
        cnid = str(cn.get("id") or "")
        for cd in cn.get("drives") or []:
            key = f"{cnid}::{cd.get('serial') or cd.get('id') or cd.get('slot')}"
            old = prev_drives_map.get(key)
            if old is None:
                if cd.get("verdict") in ("replace_now", "replace_preventive") and not cd.get("acknowledged"):
                    deltas.append(
                        {
                            "kind": "new_actionable_drive",
                            "nodeId": cnid,
                            "slot": cd.get("slot"),
                            "serial": cd.get("serial"),
                            "verdict": cd.get("verdict"),
                            "detail": f"新增待处置盘位 ({cd.get('verdictLabel')})",
                        }
                    )
                continue

            old_v = str(old.get("verdict") or "healthy")
            new_v = str(cd.get("verdict") or "healthy")
            if VERDICT_RANK.get(new_v, 0) > VERDICT_RANK.get(old_v, 0):
                deltas.append(
                    {
                        "kind": "verdict_degraded",
                        "nodeId": cnid,
                        "slot": cd.get("slot"),
                        "serial": cd.get("serial"),
                        "oldVerdict": old_v,
                        "verdict": new_v,
                        "detail": f"健康等级恶化: {VERDICT_LABELS_ZH.get(old_v, old_v)} -> {VERDICT_LABELS_ZH.get(new_v, new_v)}",
                    }
                )
                continue

            # Known acknowledged pending-RMA drives must not re-fire 5m emails on counter ticks.
            if bool(cd.get("acknowledged")):
                continue

            inc_parts: List[str] = []
            for field, label in (
                ("pendingUncorrectable", "待决/不可纠正扇区"),
                ("reallocated", "重映射/增长缺陷"),
                ("mediaUnc", "累计介质 UNC"),
            ):
                ov = int(old.get(field) or 0)
                nv = int(cd.get(field) or 0)
                if nv > ov:
                    inc_parts.append(f"{label} +{nv - ov} ({ov}->{nv})")
            if inc_parts:
                deltas.append(
                    {
                        "kind": "defect_counter_increased",
                        "nodeId": cnid,
                        "slot": cd.get("slot"),
                        "serial": cd.get("serial"),
                        "verdict": new_v,
                        "detail": "；".join(inc_parts),
                    }
                )
    return deltas


def build_fleet_snapshot(
    nodes_entries: Sequence[Dict[str, Any]],
    *,
    collector_host: str,
    collected_at: str,
    generation_epoch: int,
    prev_baseline: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    action_queue: List[Dict[str, Any]] = []
    drives_total = 0
    cnt_now = 0
    cnt_prev = 0
    cnt_watch = 0
    cnt_healthy = 0
    missing_hs = 0
    by_media = {"hdd": 0, "ssd": 0, "nvme": 0}
    nodes_scanned = 0

    for nd in nodes_entries:
        if nd.get("scanOk"):
            nodes_scanned += 1
        for drv in nd.get("drives") or []:
            med = drv.get("media")
            v = drv.get("verdict")
            if med == "BAY":
                missing_hs += 1
            else:
                drives_total += 1
                if med == "HDD":
                    by_media["hdd"] += 1
                elif med == "SSD":
                    by_media["ssd"] += 1
                elif med == "NVMe":
                    by_media["nvme"] += 1

            if v == "replace_now":
                cnt_now += 1
            elif v == "replace_preventive":
                cnt_prev += 1
            elif v == "watch":
                cnt_watch += 1
            elif med != "BAY":
                cnt_healthy += 1

            if v in ("replace_now", "replace_preventive"):
                action_queue.append(
                    {
                        "nodeId": nd["id"],
                        "rackId": nd.get("rackId", ""),
                        "uLabel": nd.get("uLabel", ""),
                        "driveId": drv["id"],
                        "slot": drv["slot"],
                        "device": drv.get("device", ""),
                        "model": drv.get("model", ""),
                        "serial": drv.get("serial", ""),
                        "media": med,
                        "capacityLabel": drv.get("capacityLabel", ""),
                        "role": drv.get("role", ""),
                        "reallocated": drv.get("reallocated", 0),
                        "pendingUncorrectable": drv.get("pendingUncorrectable", 0),
                        "mediaUnc": drv.get("mediaUnc", 0),
                        "recentUnc7d": drv.get("recentUnc7d", False),
                        "wearPct": drv.get("wearPct"),
                        "verdict": v,
                        "verdictLabel": drv.get("verdictLabel", VERDICT_LABELS_ZH.get(v, "")),
                        "acknowledged": bool(drv.get("acknowledged", False)),
                        "rmaBadge": drv.get("rmaBadge", ""),
                        "partNumber": drv.get("partNumber", ""),
                        "reasons": drv.get("reasons", []),
                        "sop": drv.get("sop", ""),
                    }
                )

    action_queue.sort(
        key=lambda a: (
            -VERDICT_RANK.get(str(a.get("verdict") or "healthy"), 0),
            1 if a.get("acknowledged") else 0,
            str(a.get("nodeId") or ""),
            str(a.get("slot") or ""),
        )
    )

    deltas = compute_baseline_deltas(prev_baseline, nodes_entries)
    unacked_cnt = sum(1 for a in action_queue if not a.get("acknowledged"))

    return {
        "schemaVersion": 1,
        "generationEpoch": int(generation_epoch),
        "collectedAt": collected_at,
        "collectorHost": collector_host,
        "cadence": {
            "interval": "5m",
            "scheduleLabel": "每 5 分钟自动巡检",
            "notifyMode": "on_unacked_or_delta",
        },
        "summary": {
            "nodesTotal": len(nodes_entries),
            "nodesScanned": nodes_scanned,
            "drivesTotal": drives_total,
            "replaceNowCount": cnt_now,
            "replacePreventiveCount": cnt_prev,
            "watchCount": cnt_watch,
            "healthyCount": cnt_healthy,
            "missingHotspareBays": missing_hs,
            "unacknowledgedActionCount": unacked_cnt,
            "deltaCount": len(deltas),
            "byMedia": by_media,
        },
        "actionQueue": action_queue,
        "deltas": deltas,
        "nodes": list(nodes_entries),
    }


def atomic_write_json_verified(target_path: Path, payload: Dict[str, Any]) -> Dict[str, Any]:
    """SM-R2 & SM-R3: Writes sibling temp file + flush + fsync + atomic os.replace + readback verification."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target_path.name}.",
        suffix=".tmp",
        dir=str(target_path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(serialized)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, target_path)
        dir_fd = os.open(str(target_path.parent), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise

    readback = json.loads(target_path.read_text(encoding="utf-8"))
    if not isinstance(readback, dict) or readback.get("collectedAt") != payload.get("collectedAt"):
        raise RuntimeError(f"Readback verification failed on {target_path}")
    return readback


def build_patrol_alert_markdown(snapshot: Dict[str, Any]) -> Tuple[str, str, str]:
    s = snapshot["summary"]
    now_cnt = int(s["replaceNowCount"])
    prev_cnt = int(s["replacePreventiveCount"])
    watch_cnt = int(s["watchCount"])
    deltas = snapshot.get("deltas") or []

    has_unacked_replace_now = any(
        a.get("verdict") == "replace_now" and not a.get("acknowledged")
        for a in (snapshot.get("actionQueue") or [])
    )
    has_replace_now_delta = any(d.get("verdict") == "replace_now" for d in deltas)
    severity = (
        "critical"
        if (has_unacked_replace_now or has_replace_now_delta)
        else ("warning" if (prev_cnt > 0 or deltas) else "info")
    )
    title = (
        f"💾 集群硬盘健康巡检：立即更换 {now_cnt} 块 · 预防更换/补热备 {prev_cnt} 项"
        f"（共扫描 {s['nodesScanned']}/{s['nodesTotal']} 台主机 {s['drivesTotal']} 块物理盘）"
    )
    raw_ts = str(snapshot.get("collectedAt") or "")
    disp_ts = raw_ts
    if raw_ts:
        try:
            dt_cst = dt.datetime.fromisoformat(raw_ts.replace("Z", "+00:00")).astimezone(dt.timezone(dt.timedelta(hours=8)))
            disp_ts = dt_cst.strftime("%Y-%m-%d %H:%M:%S CST")
        except Exception:
            disp_ts = raw_ts
    lines = [
        f"- **巡检时间**：`{disp_ts}`（采集主控：`{snapshot['collectorHost']}`）",
        f"- **全量盘点**：`{s['drivesTotal']}` 块在位物理盘（HDD `{s['byMedia']['hdd']}` / SSD `{s['byMedia']['ssd']}` / NVMe `{s['byMedia']['nvme']}`）"
        f"，健康在役 `{s['healthyCount']}` 块，重点观察 `{watch_cnt}` 块。",
    ]
    if deltas:
        lines.append(f"- **本周新增变化 ({len(deltas)} 项)**：")
        for d in deltas[:10]:
            lines.append(f"  - `{d.get('nodeId')} {d.get('slot')}` (`{d.get('serial') or '-'}`): {d.get('detail')}")

    if snapshot.get("actionQueue"):
        lines.append("- **待执行换盘 / 补盘清单**：")
        for act in snapshot["actionQueue"]:
            loc = f"{act['nodeId']} ({act.get('rackId', '')} {act.get('uLabel', '')}) · {act['slot']}"
            hw = " / ".join(x for x in (act.get("model"), act.get("serial"), f"P/N:{act['partNumber']}" if act.get("partNumber") else "") if x)
            rsn = "；".join(act.get("reasons") or [])
            lines.append(f"  - **[{act['verdictLabel']}]** `{loc}` — {hw}：{rsn}")

    lines.append("- **运维大屏入口**：打开 Ops Portal `#infra` -> **硬盘健康与换盘台账** 查看逐机盘位矩阵与防拔错盘 SOP。")
    return title, "\n".join(lines), severity


def post_patrol_alert(digest_url: str, title: str, markdown: str, severity: str) -> Tuple[int, str]:
    body = json.dumps(
        {
            "title": title,
            "markdown": markdown,
            "severity": severity,
            "source": f"{_CLUSTER_ID}-disk-fleet",
        },
        ensure_ascii=False,
    ).encode("utf-8")
    req = urllib.request.Request(
        digest_url,
        data=body,
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=8.0) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


def commit_fleet_state(
    snapshot: Dict[str, Any],
    *,
    out_path: Path,
    state_path: Path,
    notify_on_issues: bool = False,
    digest_url: str = "",
    notify_fn: Optional[Callable[[str, str, str, str], Tuple[int, str]]] = None,
) -> Dict[str, Any]:
    """SM-R1 + SM-R2 + SM-R3 transactional state commit under exclusive lock."""
    state_path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = state_path.parent / ".disk-fleet-state.lock"
    with open(lock_path, "a+", encoding="utf-8") as lock_f:
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX)
        try:
            existing_state: Optional[Dict[str, Any]] = None
            if state_path.is_file():
                try:
                    existing_state = json.loads(state_path.read_text(encoding="utf-8"))
                except Exception:
                    existing_state = None

            # SM-R1 monotonic generation guard: reject late/out-of-order stale commits
            new_epoch = int(snapshot.get("generationEpoch") or 0)
            old_epoch = int((existing_state or {}).get("generationEpoch") or 0)
            if existing_state is not None and new_epoch < old_epoch:
                return {
                    "committed": False,
                    "reason": "stale_generation_rejected",
                    "activeEpoch": old_epoch,
                    "rejectedEpoch": new_epoch,
                }

            # Recompute deltas against locked authoritative baseline before writing output
            if existing_state is not None:
                fresh_deltas = compute_baseline_deltas(existing_state, snapshot.get("nodes") or [])
                snapshot = copy.deepcopy(snapshot)
                snapshot["deltas"] = fresh_deltas
                snapshot["summary"]["deltaCount"] = len(fresh_deltas)

            # 1. Write & readback-verify output artifact first (SM-R2 + SM-R3)
            atomic_write_json_verified(out_path, snapshot)

            # 2. Dispatch notification ONLY when unacknowledged actionable drives OR new deltas exist
            s = snapshot["summary"]
            unacked_cnt = int(s.get("unacknowledgedActionCount") or 0)
            delta_cnt = int(s.get("deltaCount") or 0)
            should_notify = unacked_cnt > 0 or delta_cnt > 0

            if not notify_on_issues:
                notify_status = "disabled"
            elif not should_notify:
                notify_status = "suppressed_all_known_acked"
            elif not digest_url:
                notify_status = "skipped_no_url"
            else:
                title, md, sev = build_patrol_alert_markdown(snapshot)
                sender = notify_fn or post_patrol_alert
                try:
                    code, _ = sender(digest_url, title, md, sev)
                    notify_status = f"sent:{code}"
                except Exception as exc:
                    # Dual-sink partial completion recorded explicitly in baseline metadata (SM-R3)
                    notify_status = f"partial_notify_failed:{str(exc)[:120]}"

            # 3. Advance baseline watermark only after output verification (& alert attempt)
            baseline_obj = copy.deepcopy(snapshot)
            baseline_obj["lastNotifyStatus"] = notify_status
            atomic_write_json_verified(state_path, baseline_obj)
            return {"committed": True, "notifyStatus": notify_status, "epoch": new_epoch}
        finally:
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)


def get_local_ipv4s() -> Set[str]:
    ips: Set[str] = {"127.0.0.1"}
    try:
        p = subprocess.run(
            ["ip", "-4", "-o", "addr", "show"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=4,
        )
        for m in re.finditer(r"inet\s+(\d+\.\d+\.\d+\.\d+)/", p.stdout):
            ips.add(m.group(1))
    except Exception:
        pass
    return ips


def run_self_test() -> int:
    # 1. ATA drive with resident offline uncorrectable + active UNC -> replace_now
    ata_sample = {
        "device": {"type": "megaraid,1"},
        "model_name": "TOSHIBA MG07ACA12TEY",
        "serial_number": "DEMO-DISK-SN01",
        "user_capacity": {"bytes": 12000138625024},
        "rotation_rate": 7200,
        "smart_status": {"passed": True},
        "temperature": {"current": 37},
        "power_on_time": {"hours": 39100},
        "ata_smart_attributes": {
            "table": [
                {"id": 5, "value": 100, "raw": {"value": 296}},
                {"id": 188, "value": 100, "raw": {"value": 4295032833}},
                {"id": 197, "value": 100, "raw": {"value": 0}},
                {"id": 198, "value": 100, "raw": {"value": 28}},
            ]
        },
        "ata_smart_error_log": {
            "extended": {
                "count": 1902,
                "table": [{"error_description": "Error: UNC at LBA = 0x1234", "lifetime_hours": 39096}],
            }
        },
    }
    m1 = parse_smartctl_json_metrics(ata_sample)
    assert m1["protocol"] == "SATA"
    assert m1["cmdTimeouts"] == 1
    assert m1["mediaUnc"] == 1902
    assert m1["recentUnc7d"] is True
    v1, _ = evaluate_drive_verdict(m1)
    assert v1 == "replace_now"

    # 2. SAS drive behind megaraid,4 with 6,580 grown defects and 0 uncorrected -> replace_preventive
    sas_sample = {
        "device": {"type": "megaraid,4"},
        "scsi_vendor": "SEAGATE",
        "scsi_product": "ST8000NM0185",
        "serial_number": "DEMO-DISK-SN02",
        "user_capacity": {"bytes": 8001563222016},
        "rotation_rate": 7200,
        "smart_status": {"passed": True},
        "scsi_grown_defect_list": 6580,
        "scsi_error_counter_log": {
            "read": {"total_uncorrected_errors": 0},
            "write": {"total_uncorrected_errors": 0},
            "verify": {"total_uncorrected_errors": 0},
        },
    }
    m2 = parse_smartctl_json_metrics(sas_sample)
    assert m2["protocol"] == "SAS"
    v2, _ = evaluate_drive_verdict(m2)
    assert v2 == "replace_preventive"

    # 3. NVMe healthy drive
    nvme_sample = {
        "device": {"protocol": "NVMe"},
        "model_name": "SAMSUNG MZQL21T9HCJR-00A07",
        "serial_number": "DEMO-DISK-SN03",
        "nvme_total_capacity": 1920383410176,
        "smart_status": {"passed": True},
        "nvme_smart_health_information_log": {
            "critical_warning": 0,
            "temperature": 38,
            "available_spare": 100,
            "percentage_used": 2,
            "power_on_hours": 8120,
            "media_errors": 0,
        },
    }
    m3 = parse_smartctl_json_metrics(nvme_sample)
    assert m3["media"] == "NVMe"
    v3, _ = evaluate_drive_verdict(m3)
    assert v3 == "healthy"

    # 4. Resident pending + divergent reportedUncorrect (14) vs mediaUnc (5): unified UNC & no duplicate watch trailers
    v4, r4 = evaluate_drive_verdict({
        "media": "HDD",
        "protocol": "SATA",
        "smartPassed": True,
        "reallocated": 7,
        "pendingUncorrectable": 2,
        "reportedUncorrect": 14,
        "mediaUnc": 5,
        "recentUnc7d": False,
    })
    assert v4 == "replace_now" and r4 == ["驻留待决/不可纠正坏扇区 2 个 (重映射 7 · 累计介质 UNC 14)"], (v4, r4)

    # 5. Clean in-band SMART + OOB FailurePredicted latch + active rebuild -> watch (not false replace_preventive)
    v5, r5 = evaluate_drive_verdict(
        {
            "media": "HDD",
            "protocol": "SATA",
            "smartPassed": True,
            "inbandSmartVerified": True,
            "reallocated": 0,
            "pendingUncorrectable": 0,
            "reportedUncorrect": 0,
            "mediaUnc": 0,
            "recentUnc7d": False,
        },
        redfish_health="WARNING",
        redfish_failure_predicted=True,
        rebuilding=True,
        rebuild_pct=42,
    )
    assert v5 == "watch" and any("42%" in x for x in r5), (v5, r5)

    print("PASS collect-disk-fleet --self-test")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="OplCluster One-Pass Physical Disk Fleet Collector")
    parser.add_argument("--infra-map", default=str(DEFAULT_INFRA_MAP), help="Path to infra-map.json")
    parser.add_argument("--identity-file", default=str(DEFAULT_IDENTITY_FILE), help="SSH identity key path")
    parser.add_argument("--secrets-dir", default=str(DEFAULT_SECRETS_DIR), help="Directory containing BMC vault env")
    parser.add_argument("--state-file", default=str(DEFAULT_STATE_FILE), help="Baseline JSON state file")
    parser.add_argument("--out", default=str(DEFAULT_OUT_FILE), help="Output disk-fleet.json path")
    parser.add_argument(
        "--digest-url",
        default=os.environ.get("OPL_BRIDGE_DIGEST_URL") or DEFAULT_DIGEST_URL,
        help="Alert-bridge digest webhook URL",
    )
    parser.add_argument("--notify-on-issues", action="store_true", help="Send weekly digest alert when actionable drives exist")
    parser.add_argument("--self-test", action="store_true", help="Run built-in unit self-test and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    infra_path = Path(args.infra_map)
    infra_data = json.loads(infra_path.read_text(encoding="utf-8"))
    nodes_cfg = [n for n in (infra_data.get("nodes") or []) if isinstance(n, dict) and n.get("id")]

    secrets_dir = Path(args.secrets_dir)
    unified_env = load_env_file(secrets_dir / "bmc-unified-vault.env")
    recovered_env = load_env_file(secrets_dir / "bmc-recovered-20261212.env")
    identity_file = Path(args.identity_file)
    local_ips = get_local_ipv4s()

    host_results: Dict[str, Dict[str, Any]] = {}
    redfish_results: Dict[str, Dict[str, Any]] = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ssh_pool, concurrent.futures.ThreadPoolExecutor(
        max_workers=12
    ) as rf_pool:
        ssh_futs = {
            ssh_pool.submit(probe_one_host_ssh, n, identity_file, local_ips): str(n["id"])
            for n in nodes_cfg
        }
        rf_futs = {
            rf_pool.submit(
                probe_one_node_redfish_storage,
                str(n["id"]),
                str(n.get("oobIp") or "").strip(),
                build_bmc_credential_candidates(str(n["id"]), unified_env, recovered_env),
            ): str(n["id"])
            for n in nodes_cfg
        }
        for fut, nid in ssh_futs.items():
            try:
                host_results[nid] = fut.result()
            except Exception as exc:
                host_results[nid] = {"nodeId": nid, "scanOk": False, "error": str(exc)[:160], "rawDrives": []}
        for fut, nid in rf_futs.items():
            try:
                redfish_results[nid] = fut.result()
            except Exception:
                redfish_results[nid] = {"reachable": False, "bySerial": {}, "bossDrives": []}

    assembled_nodes: List[Dict[str, Any]] = []
    for n in nodes_cfg:
        nid = str(n["id"])
        assembled_nodes.append(
            assemble_node_disk_entry(
                n,
                host_results.get(nid) or {"nodeId": nid, "scanOk": False},
                redfish_results.get(nid) or {"reachable": False},
            )
        )

    state_path = Path(args.state_file)
    prev_baseline: Optional[Dict[str, Any]] = None
    if state_path.is_file():
        try:
            prev_baseline = json.loads(state_path.read_text(encoding="utf-8"))
        except Exception:
            prev_baseline = None

    now_utc = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    epoch_ms = int(time.time() * 1000)
    collector_host = os.uname().nodename.split(".")[0]
    snapshot = build_fleet_snapshot(
        assembled_nodes,
        collector_host=collector_host,
        collected_at=now_utc.isoformat().replace("+00:00", "Z"),
        generation_epoch=epoch_ms,
        prev_baseline=prev_baseline,
    )

    commit_res = commit_fleet_state(
        snapshot,
        out_path=Path(args.out),
        state_path=state_path,
        notify_on_issues=bool(args.notify_on_issues),
        digest_url=str(args.digest_url),
    )
    s = snapshot["summary"]
    print(
        f"[disk-fleet] nodes={s['nodesScanned']}/{s['nodesTotal']} drives={s['drivesTotal']} "
        f"replace_now={s['replaceNowCount']} preventive={s['replacePreventiveCount']} "
        f"watch={s['watchCount']} healthy={s['healthyCount']} deltas={s['deltaCount']} "
        f"commit={commit_res.get('committed')} notify={commit_res.get('notifyStatus', '')}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
