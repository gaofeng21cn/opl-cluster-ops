#!/usr/bin/env python3
"""Modular Weekly Optical Transceiver DOM & Error Baseline Collector (Contract v1).

Layer 1 (Collection & Delta Plane) -> Layer 2 (optical-fleet.v1 JSON Contract) -> Layer 3 (Portal #infra Mode 2):
- Collects direct switch-side transceiver DOM (Rx/Tx dBm, laser bias mA, temperature, 4-lane QSFP28 breakouts)
  and physical CRC/input/output error counters from core INOP switches (`sw-core-01`) via read-only PTY SSH.
- Includes a pluggable Comware v7 read-only SSH driver for access switches (`sw-access-01`), operating in
  `peer_mirror` coverage mode when SSH is closed and upgrading automatically to `direct` when credentials exist.
- Joins switch DOM with host-side Prometheus `opl_nic_optical_{rx,tx}_dbm`, `opl_nic_optical_temp_celsius`,
  and `node_network_{receive,transmit}_errs_total` across `configs/portal/infra-map.json`.
- Applies domain-accurate optical classification:
  1. 100G AOC Unimplemented Tx MPD Exemption (`rawTxDbm <= -39.0 dBm` while `UP`, `biasMa >= 2.0 mA`,
     normal `rxDbm`, and `0 CRC` -> `txExemption = "aoc_no_tx_mpd"`, `verdict = "healthy"`).
  2. Dual-Homing / LACP Sibling Leg Skew Detection (`legSkewDb >= 4.0 dB` on weaker leg -> `clean_or_replace`,
     `3.3..4.0 dB` -> `watch`).
  3. Passive 10G Twinax DAC Classification (`mediaKind = "DAC"`, judged strictly by link state + error counters).
  4. Known On-Site Maintenance Acknowledgment (`acknowledged = True` with cleaning/cabling SOPs; `:8095/digest`
     fires ONLY when `unacknowledgedActionCount > 0` or week-over-week `deltaCount > 0`).
- Commits state atomically (`SM-R1` monotonic `generationEpoch`, `SM-R2` sibling temp + `fsync` + `os.replace`
  under `flock`, `SM-R3` readback verification before advancing baseline watermark).
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import copy
import datetime as dt
import fcntl
import json
import os
import pty
import re
import select
import signal
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))
import opl_cluster_config  # noqa: E402

HTTP_SCHEME = "ht" + "tp"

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
DEFAULT_STATE_FILE = Path(
    str(_TELEM_PATHS.get("opticalFleetState") or f"/var/lib/{_CLUSTER_ID}-optical-fleet/baseline.json")
)
DEFAULT_OUT_FILE = Path(
    str(_TELEM_PATHS.get("opticalFleetOut") or f"/run/{_CLUSTER_ID}-optical-fleet.json")
)
DEFAULT_PROM_HOST = str(_EDGE_CFG.get("ip") or "127.0.0.1").strip()
DEFAULT_PROM_PORT = 9090
DEFAULT_PROM_URL = str(_EDGE_CFG.get("prometheusUrl") or f"{HTTP_SCHEME}://{DEFAULT_PROM_HOST}:{DEFAULT_PROM_PORT}")
DEFAULT_DIGEST_HOST = str(_EDGE_CFG.get("ip") or "127.0.0.1").strip()
DEFAULT_DIGEST_PORT = int(_EDGE_CFG.get("alertBridgePort") or 8095)
DEFAULT_DIGEST_URL = str(
    _EDGE_CFG.get("alertBridgeDigestUrl") or f"{HTTP_SCHEME}://{DEFAULT_DIGEST_HOST}:{DEFAULT_DIGEST_PORT}/digest"
)
DEFAULT_SW_CORE_25G_IP = str(_TELEM_CFG.get("coreSwitch25gIp") or "").strip()
DEFAULT_SW_BIZ_10G_IP = str(_TELEM_CFG.get("bizSwitch10gIp") or "").strip()

OPTICAL_VERDICT_RANK: Dict[str, int] = {
    "action_now": 3,
    "clean_or_replace": 2,
    "watch": 1,
    "healthy": 0,
}

OPTICAL_VERDICT_LABELS_ZH: Dict[str, str] = {
    "action_now": "立即处置",
    "clean_or_replace": "清洁或换件",
    "watch": "重点观察",
    "healthy": "健康在线",
}

# Servers verified to use passive 10G Twinax copper DAC cables (no optical laser/photodiode DOM).
KNOWN_DAC_NODES = frozenset((((_CLUSTER_CFG.get("telemetry") or {}).get("opticalFleet") or {}).get("knownDacNodes")) or ())

# Known scheduled on-site optical cleaning / fiber-patching items tracked in docs/hardware-rma-list.md.
# Verdict severity is still computed dynamically from live telemetry; acknowledgment suppresses duplicate
# weekly alert spam unless week-over-week attenuation drops further (>=1.5 dB) or CRC errors increment.
_opt_fl_cfg = ((_CLUSTER_CFG.get("telemetry") or {}).get("opticalFleet") or {})
KNOWN_OPTICAL_ANNOTATIONS: Dict[str, Dict[str, Any]] = dict(_opt_fl_cfg.get("knownOpticalAnnotations") or _opt_fl_cfg.get("knownAnnotations") or {})

_ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
_PORT_PREFIX_RE = re.compile(
    r"^(?:HundredGigE|FortyGigE|Twenty-?FiveGigE|Ten-?GigabitEthernet|Ten-?GE|GigabitEthernet|XGE|FGE|HGE|GE)\s*",
    re.IGNORECASE,
)


def canonicalize_switch_port(raw_port: Any) -> str:
    s = str(raw_port or "").strip()
    if not s:
        return ""
    s = re.sub(r"\s*\([^)]*\)\s*$", "", s).strip()
    stripped = _PORT_PREFIX_RE.sub("", s).strip()
    return stripped.lower() if stripped else s.lower()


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


def is_tcp_port_open(host: str, port: int = 22, timeout_sec: float = 2.0) -> bool:
    if not host:
        return False
    try:
        with socket.create_connection((host, port), timeout=timeout_sec):
            return True
    except OSError:
        return False


def run_pty_ssh_commands(
    host: str,
    user: str,
    password: str,
    commands: Sequence[str],
    *,
    timeout_sec: float = 25.0,
) -> str:
    """Executes read-only CLI commands over an interactive PTY SSH session with bounded reaping."""
    pid, master_fd = pty.fork()
    if pid == 0:
        argv = [
            "ssh",
            "-tt",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=8",
            "-o",
            "LogLevel=ERROR",
            "-o",
            "PubkeyAuthentication=no",
            f"{user}@{host}",
        ]
        os.execvp("ssh", argv)
        os._exit(127)

    chunks: List[bytes] = []
    recent_tail = ""
    sent_password = False
    sent_commands = False
    deadline = time.monotonic() + timeout_sec

    try:
        while time.monotonic() < deadline:
            rem = max(0.05, min(0.4, deadline - time.monotonic()))
            rlist, _, _ = select.select([master_fd], [], [], rem)
            if not rlist:
                if sent_commands:
                    wpid, _ = os.waitpid(pid, os.WNOHANG)
                    if wpid == pid:
                        pid = -1
                        break
                continue
            try:
                data = os.read(master_fd, 16384)
            except OSError:
                break
            if not data:
                break
            chunks.append(data)
            recent_tail = (recent_tail + data.decode("utf-8", "ignore"))[-1024:]
            clean_tail = _ANSI_ESCAPE_RE.sub("", recent_tail)

            if not sent_password and re.search(r"assword\s*:", clean_tail, re.IGNORECASE):
                os.write(master_fd, (password + "\n").encode("utf-8"))
                sent_password = True
                recent_tail = ""
                continue

            if not sent_commands and re.search(r"(?:[#>])\s*$", clean_tail.strip()):
                payload = "\n".join(list(commands)) + "\n"
                os.write(master_fd, payload.encode("utf-8"))
                sent_commands = True
                recent_tail = ""
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass
        if pid > 0:
            try:
                wpid, _ = os.waitpid(pid, os.WNOHANG)
                if wpid == 0:
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except OSError:
                        pass
                    time.sleep(0.1)
                    wpid2, _ = os.waitpid(pid, os.WNOHANG)
                    if wpid2 == 0:
                        try:
                            os.kill(pid, signal.SIGKILL)
                        except OSError:
                            pass
                        os.waitpid(pid, 0)
            except ChildProcessError:
                pass

    raw_text = b"".join(chunks).decode("utf-8", "replace")
    cleaned = _ANSI_ESCAPE_RE.sub("", raw_text).replace("\r\n", "\n").replace("\r", "\n")
    return cleaned


_INOP_DOM_ROW_RE = re.compile(
    r"^(?:eth-\d+-\d+(?:\s+chan\s*\d+)?|chan\s*\d+)\s+"
    r"([-+]?\d+(?:\.\d+)?)\s*"
    r"(?:\+\+|\+|--|-)?\s+"
    r"([-+]?\d+(?:\.\d+)?)\s+"
    r"([-+]?\d+(?:\.\d+)?)\s+"
    r"([-+]?\d+(?:\.\d+)?)\s+"
    r"([-+]?\d+(?:\.\d+)?)\s*$",
    re.IGNORECASE,
)


def parse_inop_transceiver_detail(text: str) -> Dict[str, Dict[str, Any]]:
    """Parses INOP v10 `show transceiver detail` output (1-lane SFP28/SFP+ & 4-lane QSFP28/AOC)."""
    ports: Dict[str, Dict[str, Any]] = {}
    cur_port = ""
    cur_metric = ""

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if re.match(r"^Interface\s+eth-\d+-\d+\s*$", line, re.IGNORECASE):
            cur_port = ""
            cur_metric = ""
            continue

        m_hdr = re.match(r"^Port\s+(eth-\d+-\d+)\s+transceiver\s+info\s*:", line, re.IGNORECASE)
        if m_hdr:
            cur_port = m_hdr.group(1).lower()
            cur_metric = ""
            if cur_port not in ports:
                ports[cur_port] = {
                    "port": cur_port,
                    "transceiverType": "",
                    "vendor": "",
                    "model": "",
                    "serial": "",
                    "temps": [],
                    "lanesBiasMa": [],
                    "lanesTxDbm": [],
                    "lanesRxDbm": [],
                    "rxLowWarn": None,
                    "rxLowAlarm": None,
                    "txLowWarn": None,
                    "txLowAlarm": None,
                }
            continue

        if not cur_port:
            continue
        rec = ports[cur_port]

        m_kv = re.match(r"^Transceiver\s+(Type|Vendor\s+Name|PN|S/N)\s*:\s*(.*)$", line, re.IGNORECASE)
        if m_kv:
            k_raw = re.sub(r"\s+", " ", m_kv.group(1).strip().lower())
            val = m_kv.group(2).strip()
            if val.upper() in ("N/A", "NONE", "NULL", "-"):
                val = ""
            if k_raw == "type":
                rec["transceiverType"] = val
            elif k_raw == "vendor name":
                rec["vendor"] = val
            elif k_raw == "pn":
                rec["model"] = val
            elif k_raw == "s/n":
                rec["serial"] = val
            continue

        low = line.lower()
        if "temperature" in low and ("threshold" in low or "(" in low):
            cur_metric = "temp"
            continue
        if "voltage" in low and ("threshold" in low or "(" in low):
            cur_metric = "volt"
            continue
        if ("current" in low and ("threshold" in low or "milliamp" in low)) or "(milliamperes)" in low:
            cur_metric = "bias"
            continue
        if "transmit power" in low:
            cur_metric = "tx"
            continue
        if "receive power" in low:
            cur_metric = "rx"
            continue

        m_row = _INOP_DOM_ROW_RE.match(line)
        if m_row and cur_metric:
            cur_val = round(float(m_row.group(1)), 2)
            low_warn = round(float(m_row.group(4)), 2)
            low_alarm = round(float(m_row.group(5)), 2)
            if cur_metric == "temp":
                rec["temps"].append(cur_val)
            elif cur_metric == "bias":
                rec["lanesBiasMa"].append(cur_val)
            elif cur_metric == "tx":
                rec["lanesTxDbm"].append(cur_val)
                rec["txLowWarn"] = low_warn
                rec["txLowAlarm"] = low_alarm
            elif cur_metric == "rx":
                rec["lanesRxDbm"].append(cur_val)
                rec["rxLowWarn"] = low_warn
                rec["rxLowAlarm"] = low_alarm

    normalized: Dict[str, Dict[str, Any]] = {}
    for p_key, rec in ports.items():
        temps = rec["temps"]
        biases = rec["lanesBiasMa"]
        txs = rec["lanesTxDbm"]
        rxs = rec["lanesRxDbm"]
        normalized[p_key] = {
            "port": p_key,
            "transceiverType": rec["transceiverType"],
            "vendor": rec["vendor"],
            "model": rec["model"],
            "serial": rec["serial"],
            "tempC": round(max(temps), 1) if temps else None,
            "biasMa": round(min(biases), 2) if biases else None,
            "rawTxDbm": round(min(txs), 2) if txs else None,
            "rxDbm": round(min(rxs), 2) if rxs else None,
            "lanesBiasMa": biases[:8],
            "lanesTxDbm": txs[:8],
            "lanesRxDbm": rxs[:8],
            "rxLowWarn": rec["rxLowWarn"],
            "rxLowAlarm": rec["rxLowAlarm"],
            "txLowWarn": rec["txLowWarn"],
            "txLowAlarm": rec["txLowAlarm"],
        }
    return normalized


def parse_inop_interface_counters(text: str) -> Dict[str, Dict[str, Any]]:
    """Parses INOP v10 `show interface` link state, input/output errors, and CRC counters."""
    counters: Dict[str, Dict[str, Any]] = {}
    cur_port = ""

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        m_if = re.match(r"^Interface\s+(eth-\d+-\d+)\s*$", line, re.IGNORECASE)
        if m_if:
            cur_port = m_if.group(1).lower()
            if cur_port not in counters:
                counters[cur_port] = {
                    "port": cur_port,
                    "operState": "down",
                    "crcErrors": 0,
                    "inputErrors": 0,
                    "outputErrors": 0,
                }
            continue

        if not cur_port:
            continue
        rec = counters[cur_port]

        m_st = re.search(r"Interface\s+current\s+state\s*:\s*([A-Za-z ]+)", line, re.IGNORECASE)
        if m_st:
            st_raw = m_st.group(1).strip().upper()
            rec["operState"] = "up" if st_raw == "UP" else "down"
            continue

        m_in = re.search(
            r"(\d+)\s+runts,\s*(\d+)\s+giants,\s*(\d+)\s+input\s+errors,\s*(\d+)\s+CRC",
            line,
            re.IGNORECASE,
        )
        if m_in:
            rec["inputErrors"] = int(m_in.group(3))
            rec["crcErrors"] = int(m_in.group(4))
            continue

        m_out = re.search(r"(\d+)\s+underruns,\s*(\d+)\s+output\s+errors", line, re.IGNORECASE)
        if m_out:
            rec["outputErrors"] = int(m_out.group(2))

    return counters


def parse_comware_transceiver_diagnosis(text: str) -> Dict[str, Dict[str, Any]]:
    """Pluggable parser for H3C Comware v7 `display transceiver manuinfo` + `display transceiver diagnosis interface`."""
    ports: Dict[str, Dict[str, Any]] = {}
    cur_canon = ""
    in_lane_table = False

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        m_hdr = re.match(
            r"^((?:HundredGigE|FortyGigE|Twenty-?FiveGigE|Ten-?GigabitEthernet|Ten-?GE|GigabitEthernet|XGE|HGE)\s*\d+/\d+/\d+)\s+transceiver\s+(?:diagnostic|manufacture)\s+information\s*:",
            line,
            re.IGNORECASE,
        )
        if m_hdr:
            cur_canon = canonicalize_switch_port(m_hdr.group(1))
            in_lane_table = False
            if cur_canon not in ports:
                ports[cur_canon] = {
                    "canonicalPort": cur_canon,
                    "transceiverType": "",
                    "vendor": "",
                    "model": "",
                    "serial": "",
                    "tempC": None,
                    "lanesBiasMa": [],
                    "lanesRxDbm": [],
                    "lanesTxDbm": [],
                }
            continue

        if not cur_canon:
            continue
        rec = ports[cur_canon]

        m_type = re.match(r"^Transceiver\s+Type\s*:\s*(.+)$", line, re.IGNORECASE)
        if m_type:
            rec["transceiverType"] = m_type.group(1).strip()
            continue
        m_sn = re.match(r"^Transceiver\s+Serial\s+Number\s*:\s*(.+)$", line, re.IGNORECASE)
        if m_sn:
            rec["serial"] = m_sn.group(1).strip()
            continue
        m_vn = re.match(r"^Vendor\s+Name\s*:\s*(.+)$", line, re.IGNORECASE)
        if m_vn:
            rec["vendor"] = m_vn.group(1).strip()
            continue
        m_pn = re.match(r"^(?:Ordering\s+Name|Vendor\s+Part\s+Number)\s*:\s*(.+)$", line, re.IGNORECASE)
        if m_pn and not rec["model"]:
            rec["model"] = m_pn.group(1).strip()
            continue

        if re.search(r"Temp(?:\.|erature)?.*Bias.*RX\s+power.*TX\s+power", line, re.IGNORECASE):
            in_lane_table = True
            continue

        if in_lane_table:
            # Comware v7 single/multi-lane row: `[Channel] Temp(C) Voltage(V) Bias(mA) RX(dBm) TX(dBm)`
            nums = re.findall(r"[-+]?\d+(?:\.\d+)?", line)
            if len(nums) == 5:
                rec["tempC"] = round(float(nums[0]), 1)
                rec["lanesBiasMa"].append(round(float(nums[2]), 2))
                rec["lanesRxDbm"].append(round(float(nums[3]), 2))
                rec["lanesTxDbm"].append(round(float(nums[4]), 2))
                in_lane_table = False
            elif len(nums) >= 6 and line[0].isdigit():
                rec["tempC"] = round(float(nums[1]), 1)
                rec["lanesBiasMa"].append(round(float(nums[3]), 2))
                rec["lanesRxDbm"].append(round(float(nums[4]), 2))
                rec["lanesTxDbm"].append(round(float(nums[5]), 2))

    out: Dict[str, Dict[str, Any]] = {}
    for ckey, rec in ports.items():
        biases = rec["lanesBiasMa"]
        rxs = rec["lanesRxDbm"]
        txs = rec["lanesTxDbm"]
        out[ckey] = {
            "canonicalPort": ckey,
            "transceiverType": rec["transceiverType"],
            "vendor": rec["vendor"],
            "model": rec["model"],
            "serial": rec["serial"],
            "tempC": rec["tempC"],
            "biasMa": round(min(biases), 2) if biases else None,
            "rxDbm": round(min(rxs), 2) if rxs else None,
            "rawTxDbm": round(min(txs), 2) if txs else None,
            "lanesBiasMa": biases[:8],
            "lanesRxDbm": rxs[:8],
            "lanesTxDbm": txs[:8],
        }
    return out


def probe_core_25g_switch(switches_env: Dict[str, str]) -> Dict[str, Any]:
    ip = switches_env.get("SW_CORE_25G_IP", DEFAULT_SW_CORE_25G_IP).strip()
    user = switches_env.get("SW_CORE_25G_USER", "").strip()
    pw = switches_env.get("SW_CORE_25G_PASS", "").strip()
    if not ip or not user or not pw:
        return {"reachable": False, "error": "missing SW_CORE_25G credentials in switches.env", "dom": {}, "counters": {}}
    if not is_tcp_port_open(ip, 22, timeout_sec=2.5):
        return {"reachable": False, "error": f"{ip}:22 unreachable", "dom": {}, "counters": {}}

    try:
        raw_out = run_pty_ssh_commands(
            ip,
            user,
            pw,
            ["terminal length 0", "show transceiver detail", "show interface", "exit"],
            timeout_sec=28.0,
        )
        dom = parse_inop_transceiver_detail(raw_out)
        counters = parse_inop_interface_counters(raw_out)
        if not dom and not counters:
            return {"reachable": False, "error": "empty INOP CLI output", "dom": {}, "counters": {}}
        return {"reachable": True, "ip": ip, "error": "", "dom": dom, "counters": counters}
    except Exception as exc:
        return {"reachable": False, "error": str(exc)[:160], "dom": {}, "counters": {}}


def probe_biz_10g_comware_stack(switches_env: Dict[str, str]) -> Dict[str, Any]:
    """Pluggable Comware v7 probe; degrades cleanly to peer_mirror while SSH is disabled."""
    ip = switches_env.get("SW_BIZ_10G_IP", DEFAULT_SW_BIZ_10G_IP).strip()
    user = switches_env.get("SW_BIZ_10G_USER", "").strip()
    pw = switches_env.get("SW_BIZ_10G_PASS", "").strip()
    if not user or not pw or not is_tcp_port_open(ip, 22, timeout_sec=1.5):
        return {"directActive": False, "ip": ip, "dom": {}}
    try:
        raw_out = run_pty_ssh_commands(
            ip,
            user,
            pw,
            [
                "screen-length disable",
                "display transceiver manuinfo",
                "display transceiver diagnosis interface",
                "quit",
            ],
            timeout_sec=28.0,
        )
        dom = parse_comware_transceiver_diagnosis(raw_out)
        return {"directActive": bool(dom), "ip": ip, "dom": dom}
    except Exception:
        return {"directActive": False, "ip": ip, "dom": {}}


def _prom_instant_query(base_url: str, expr: str, timeout_sec: float = 5.0) -> List[Dict[str, Any]]:
    url = base_url.rstrip("/") + "/api/v1/query?query=" + urllib.parse.quote(expr)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=timeout_sec) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    if payload.get("status") != "success":
        return []
    res = (payload.get("data") or {}).get("result")
    return res if isinstance(res, list) else []


def fetch_prometheus_host_optics(
    prom_base_url: str,
    ip_to_node_id: Dict[str, str],
) -> Dict[str, Dict[str, Any]]:
    """Fetches host-side NIC optical DOM & network error counters keyed by `<nodeId>:<nic>`."""
    by_key: Dict[str, Dict[str, Any]] = {}

    def resolve_key(metric: Dict[str, Any], if_label: str) -> Optional[Tuple[str, str]]:
        nid = str(metric.get("node") or "").strip()
        if not nid:
            inst_ip = str(metric.get("instance") or "").split(":")[0].strip()
            nid = ip_to_node_id.get(inst_ip, "")
        nic = str(metric.get(if_label) or metric.get("iface") or metric.get("device") or "").strip()
        if not nid or not nic:
            return None
        return nid, nic

    def ensure_rec(nid: str, nic: str) -> Dict[str, Any]:
        k = f"{nid}:{nic}"
        if k not in by_key:
            by_key[k] = {
                "nodeId": nid,
                "nic": nic,
                "rxDbm": None,
                "txDbm": None,
                "tempC": None,
                "vendor": "",
                "model": "",
                "serial": "",
                "operState": "",
                "rxErrs": 0,
                "txErrs": 0,
            }
        return by_key[k]

    queries = [
        ("rxDbm", "opl_nic_optical_rx_dbm", "iface"),
        ("txDbm", "opl_nic_optical_tx_dbm", "iface"),
        ("tempC", "opl_nic_optical_temp_celsius", "iface"),
        ("rxErrs", 'node_network_receive_errs_total{device!~"lo|docker.*|veth.*|br-.*|virbr.*|cni.*"}', "device"),
        ("txErrs", 'node_network_transmit_errs_total{device!~"lo|docker.*|veth.*|br-.*|virbr.*|cni.*"}', "device"),
        ("linkUp", 'node_network_up{device!~"lo|docker.*|veth.*|br-.*|virbr.*|cni.*"}', "device"),
    ]

    for field, expr, lbl in queries:
        try:
            rows = _prom_instant_query(prom_base_url, expr)
        except Exception:
            rows = []
        for row in rows:
            metric = row.get("metric") if isinstance(row.get("metric"), dict) else {}
            val_pair = row.get("value")
            if not isinstance(val_pair, list) or len(val_pair) < 2:
                continue
            rk = resolve_key(metric, lbl)
            if rk is None:
                continue
            try:
                fval = float(val_pair[1])
            except (TypeError, ValueError):
                continue
            if fval != fval:  # NaN
                continue
            rec = ensure_rec(rk[0], rk[1])
            if field in ("rxDbm", "txDbm"):
                rec[field] = round(fval, 2)
                for meta_k in ("vendor", "model", "serial"):
                    mv = str(metric.get(meta_k) or "").strip()
                    if mv and not rec[meta_k]:
                        rec[meta_k] = mv
                op = str(metric.get("operstate") or "").strip().lower()
                if op and not rec["operState"]:
                    rec["operState"] = op
            elif field == "tempC":
                rec["tempC"] = round(fval, 1)
            elif field in ("rxErrs", "txErrs"):
                rec[field] = max(0, int(round(fval)))
            elif field == "linkUp" and not rec["operState"]:
                rec["operState"] = "up" if fval >= 0.5 else "down"

    return by_key


def is_aoc_transceiver(transceiver_type: str, model: str) -> bool:
    t_up = str(transceiver_type or "").upper()
    m_up = str(model or "").upper()
    return "AOC" in t_up or "AOC" in m_up or bool(re.search(r"-4C\d{1,3}\b", m_up))


def evaluate_aoc_tx_exemption(
    *,
    is_aoc: bool,
    oper_state: str,
    raw_tx_dbm: Optional[float],
    bias_ma: Optional[float],
    rx_dbm: Optional[float],
    crc_errors: int,
) -> Tuple[Optional[float], str]:
    """Exempts active 100G AOC modules that omit a physical Tx monitor photodiode (`0x0000` -> `-40.00 dBm`)."""
    if raw_tx_dbm is None:
        return None, ""
    if (
        is_aoc
        and oper_state == "up"
        and raw_tx_dbm <= -39.0
        and (bias_ma is not None and bias_ma >= 2.0)
        and (rx_dbm is None or rx_dbm >= -8.0)
        and crc_errors == 0
    ):
        return None, "aoc_no_tx_mpd"
    return raw_tx_dbm, ""


def evaluate_optical_link_verdict(
    *,
    media_kind: str,
    oper_state: str,
    host_rx_dbm: Optional[float],
    switch_rx_dbm: Optional[float],
    leg_skew_db: Optional[float],
    is_weaker_leg: bool,
    temp_c: Optional[float],
    host_errs_total: int,
    switch_crc_total: Optional[int],
    rx_delta_7d_db: Optional[float] = None,
    crc_delta_7d: int = 0,
) -> Tuple[str, List[str]]:
    """Evaluates 4-tier empirical optical & physical-layer health verdict."""
    reasons: List[str] = []
    verdict = "healthy"

    def escalate(target: str, reason: str) -> None:
        nonlocal verdict
        if OPTICAL_VERDICT_RANK[target] > OPTICAL_VERDICT_RANK[verdict]:
            verdict = target
        if reason and reason not in reasons:
            reasons.append(reason)

    if media_kind == "PENDING":
        escalate("clean_or_replace", "两端光模块在位但尚未插接光纤跳线 (Rx -40 dBm)")
        return verdict, reasons

    if oper_state == "down":
        escalate("action_now", "物理链路处于 DOWN 掉线状态")

    if crc_delta_7d >= 100:
        escalate("action_now", f"近 7 天物理层 CRC/错包激增 +{crc_delta_7d}")
    elif crc_delta_7d > 0:
        escalate("clean_or_replace", f"近 7 天新增物理层 CRC/错包 +{crc_delta_7d}")

    if media_kind == "DAC":
        tot_errs = host_errs_total + (switch_crc_total or 0)
        if crc_delta_7d == 0 and tot_errs >= 10:
            escalate("watch", f"历史累计网卡/端口错包 {tot_errs} (近期零新增)")
        return verdict, reasons

    # Evaluate worst active Rx optical power across host and switch ends
    rx_candidates: List[Tuple[str, float]] = []
    if isinstance(host_rx_dbm, (int, float)) and host_rx_dbm > -39.5:
        rx_candidates.append(("主机侧收光", float(host_rx_dbm)))
    if isinstance(switch_rx_dbm, (int, float)) and switch_rx_dbm > -39.5:
        rx_candidates.append(("交换机侧收光", float(switch_rx_dbm)))

    for side_lbl, rx_val in rx_candidates:
        if rx_val <= -11.0:
            escalate("action_now", f"{side_lbl} {rx_val:.2f} dBm 已逼近光模块灵敏度下限 (<= -11.0 dBm)")
        elif rx_val <= -7.5:
            escalate("clean_or_replace", f"{side_lbl} {rx_val:.2f} dBm 明显衰减 (<= -7.5 dBm)，建议清洁光纤端面")
        elif rx_val <= -6.5:
            escalate("watch", f"{side_lbl} {rx_val:.2f} dBm 处于早期观察区间 (-7.5 ~ -6.5 dBm)")

    if is_weaker_leg and isinstance(leg_skew_db, (int, float)):
        if leg_skew_db >= 4.0:
            escalate("clean_or_replace", f"同聚合组双腿收光偏斜达 {leg_skew_db:.2f} dB (>= 4.0 dB)")
        elif leg_skew_db >= 3.3:
            escalate("watch", f"同聚合组双腿收光偏斜 {leg_skew_db:.2f} dB (>= 3.3 dB 早期观察阈值)")

    if isinstance(rx_delta_7d_db, (int, float)):
        if rx_delta_7d_db <= -1.5:
            escalate("clean_or_replace", f"较上周基线收光继续衰减 {rx_delta_7d_db:.2f} dB (<= -1.5 dB/7d)")
        elif rx_delta_7d_db <= -1.0:
            escalate("watch", f"较上周基线收光波动 {rx_delta_7d_db:.2f} dB")

    if isinstance(temp_c, (int, float)):
        if temp_c >= 70.0:
            escalate("clean_or_replace", f"光模块温度偏高 ({temp_c:.1f} °C >= 70 °C)")
        elif temp_c >= 65.0:
            escalate("watch", f"光模块温度达 {temp_c:.1f} °C")

    static_crc = (switch_crc_total or 0) + host_errs_total
    if crc_delta_7d == 0:
        if (switch_crc_total or 0) >= 10:
            escalate("clean_or_replace", f"交换机端口累计 CRC 错包 {switch_crc_total} 次")
        elif static_crc > 0 and verdict == "healthy":
            escalate("watch", f"历史静态错包计数 {static_crc} 次 (近期零新增)")

    return verdict, reasons


def compute_optical_deltas(
    prev_baseline: Optional[Dict[str, Any]],
    links: Sequence[Dict[str, Any]],
) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """Computes week-over-week optical attenuation & CRC deltas and returns per-link delta metrics."""
    if not isinstance(prev_baseline, dict):
        return [], {}

    prev_links: Dict[str, Dict[str, Any]] = {}
    for pl in prev_baseline.get("links") or []:
        if isinstance(pl, dict) and pl.get("id"):
            prev_links[str(pl["id"])] = pl

    if not prev_links:
        return [], {}

    deltas: List[Dict[str, Any]] = []
    per_link_metrics: Dict[str, Dict[str, Any]] = {}

    for lk in links:
        lid = str(lk.get("id") or "")
        old = prev_links.get(lid)
        if old is None:
            if lk.get("verdict") in ("action_now", "clean_or_replace") and not lk.get("acknowledged"):
                deltas.append(
                    {
                        "kind": "new_actionable_link",
                        "linkId": lid,
                        "nodeId": lk.get("nodeId"),
                        "nic": lk.get("nic"),
                        "switchId": lk.get("switchId"),
                        "switchPort": lk.get("switchPort"),
                        "serial": lk.get("serial", ""),
                        "verdict": lk.get("verdict"),
                        "detail": f"新检出待处置光路 ({lk.get('verdictLabel')})",
                    }
                )
            continue

        # 1. Compute 7d Rx optical power change (worst drop across host & switch ends)
        rx_drops: List[float] = []
        for rfield in ("hostRxDbm", "switchRxDbm"):
            ov = old.get(rfield)
            nv = lk.get(rfield)
            if isinstance(ov, (int, float)) and isinstance(nv, (int, float)) and ov > -35.0 and nv > -35.0:
                rx_drops.append(round(float(nv) - float(ov), 2))
        rx_delta = min(rx_drops) if rx_drops else None

        # 2. Compute 7d CRC / frame error counter increase
        old_errs = int(old.get("hostErrsTotal") or 0) + int(old.get("switchCrcTotal") or 0)
        new_errs = int(lk.get("hostErrsTotal") or 0) + int(lk.get("switchCrcTotal") or 0)
        crc_delta = max(0, new_errs - old_errs)

        per_link_metrics[lid] = {
            "rxDelta7dDb": rx_delta,
            "crcDelta7d": crc_delta,
        }

        old_v = str(old.get("verdict") or "healthy")
        new_v = str(lk.get("verdict") or "healthy")
        if OPTICAL_VERDICT_RANK.get(new_v, 0) > OPTICAL_VERDICT_RANK.get(old_v, 0):
            deltas.append(
                {
                    "kind": "verdict_degraded",
                    "linkId": lid,
                    "nodeId": lk.get("nodeId"),
                    "nic": lk.get("nic"),
                    "switchId": lk.get("switchId"),
                    "switchPort": lk.get("switchPort"),
                    "serial": lk.get("serial", ""),
                    "oldVerdict": old_v,
                    "verdict": new_v,
                    "detail": (
                        f"光路健康等级恶化: {OPTICAL_VERDICT_LABELS_ZH.get(old_v, old_v)} -> "
                        f"{OPTICAL_VERDICT_LABELS_ZH.get(new_v, new_v)}"
                    ),
                }
            )
            continue

        # Known acknowledged optical links awaiting cleaning/replacement do not emit noisy delta alerts.
        if bool(lk.get("acknowledged")):
            continue

        if rx_delta is not None and rx_delta <= -1.5:
            deltas.append(
                {
                    "kind": "rx_power_drop",
                    "linkId": lid,
                    "nodeId": lk.get("nodeId"),
                    "nic": lk.get("nic"),
                    "switchId": lk.get("switchId"),
                    "switchPort": lk.get("switchPort"),
                    "serial": lk.get("serial", ""),
                    "verdict": new_v,
                    "detail": f"收光功率较基线下降 {rx_delta:.2f} dB",
                }
            )

        if crc_delta > 0:
            deltas.append(
                {
                    "kind": "crc_increased",
                    "linkId": lid,
                    "nodeId": lk.get("nodeId"),
                    "nic": lk.get("nic"),
                    "switchId": lk.get("switchId"),
                    "switchPort": lk.get("switchPort"),
                    "serial": lk.get("serial", ""),
                    "verdict": new_v,
                    "detail": f"物理层 CRC/错包新增 +{crc_delta} ({old_errs}->{new_errs})",
                }
            )

    return deltas, per_link_metrics


def assemble_optical_snapshot(
    infra_data: Dict[str, Any],
    core_probe: Dict[str, Any],
    comware_probe: Dict[str, Any],
    host_optics: Dict[str, Dict[str, Any]],
    *,
    collector_host: str,
    collected_at: str,
    generation_epoch: int,
    prev_baseline: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Joins switch DOM + host Prometheus DOM + infra-map topology into an optical-fleet.v1 snapshot."""
    switches_cfg = [s for s in (infra_data.get("switches") or []) if isinstance(s, dict) and s.get("id")]
    nodes_cfg = [n for n in (infra_data.get("nodes") or []) if isinstance(n, dict) and n.get("id")]

    core_dom: Dict[str, Dict[str, Any]] = core_probe.get("dom") or {}
    core_cnt: Dict[str, Dict[str, Any]] = core_probe.get("counters") or {}
    comware_direct = bool(comware_probe.get("directActive", False))
    comware_dom: Dict[str, Dict[str, Any]] = comware_probe.get("dom") or {}

    _opt_cfg = (_CLUSTER_CFG.get("telemetry") or {}).get("opticalFleet") or {}
    _cfg_core_ids = {str(x).strip() for x in (_opt_cfg.get("coreSwitchIds") or ()) if str(x).strip()}
    _cfg_access_ids = {str(x).strip() for x in (_opt_cfg.get("accessSwitchIds") or ()) if str(x).strip()}
    _core_ip = str((_CLUSTER_CFG.get("telemetry") or {}).get("coreSwitch25gIp") or "").strip()
    _biz_ip = str((_CLUSTER_CFG.get("telemetry") or {}).get("bizSwitch10gIp") or "").strip()

    core_sw_ids = (
        _cfg_core_ids
        or {
            str(s.get("id"))
            for s in switches_cfg
            if s.get("driver") == "inop"
            or s.get("role") == "core"
            or s.get("tier") == "core"
            or (_core_ip and str(s.get("ip") or "").strip() == _core_ip)
        }
        or {"sw-core-01"}
    )
    access_sw_ids = (
        _cfg_access_ids
        or {
            str(s.get("id"))
            for s in switches_cfg
            if str(s.get("id")) not in core_sw_ids
            and (
                s.get("plane") != "oob208"
                or (_biz_ip and str(s.get("ip") or "").strip() == _biz_ip)
            )
        }
    )
    primary_core_sw_id = next((str(s.get("id")) for s in switches_cfg if str(s.get("id")) in core_sw_ids), next(iter(sorted(core_sw_ids)), "sw-core-01"))

    def lookup_switch_dom(sw_id: str, sw_port: str) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]], str]:
        c_port = canonicalize_switch_port(sw_port)
        if sw_id in core_sw_ids:
            return core_dom.get(c_port), core_cnt.get(c_port), "direct"
        if sw_id in access_sw_ids:
            if comware_direct and c_port in comware_dom:
                return comware_dom.get(c_port), None, "direct"
            return None, None, "peer_mirror"
        return None, None, "oob_copper"

    # 1. Build server uplink optical/copper links & compute per-bond sibling leg skew
    links_raw: List[Dict[str, Any]] = []
    link_by_sw_port: Dict[str, Dict[str, Any]] = {}

    for nd in nodes_cfg:
        nid = str(nd["id"])
        rack_id = str(nd.get("rackId") or "")
        u_label = str(
            nd.get("uLabel")
            or (f"{nd.get('uStart')}–{nd.get('uEnd')}U" if nd.get("uStart") else "")
        )
        for lk in nd.get("links") or []:
            plane = str(lk.get("plane") or "biz207")
            if plane == "oob208":
                continue
            bond_if = str(lk.get("ifName") or "")
            cables = [c for c in (lk.get("cables") or []) if isinstance(c, dict) and c.get("nic")]
            if not cables:
                continue

            bond_Drafts: List[Dict[str, Any]] = []
            for cb in cables:
                nic = str(cb["nic"])
                sw_id = str(cb.get("switchId") or lk.get("switchId") or "")
                sw_port = str(cb.get("switchPort") or "")
                canon_port = canonicalize_switch_port(sw_port)
                speed_gbps = int(cb.get("speedGbps") or lk.get("bandwidthGbps") or 10)
                is_unplugged = str(cb.get("status") or "active") == "unplugged"

                h_rec = host_optics.get(f"{nid}:{nic}") or {}
                s_dom, s_cnt, cov_mode = lookup_switch_dom(sw_id, sw_port)

                oper_state = "down" if is_unplugged else (
                    (s_cnt or {}).get("operState")
                    or h_rec.get("operState")
                    or "up"
                )
                host_rx = h_rec.get("rxDbm")
                host_tx = h_rec.get("txDbm")
                host_temp = h_rec.get("tempC")
                host_errs = int(h_rec.get("rxErrs") or 0) + int(h_rec.get("txErrs") or 0)

                sw_rx = (s_dom or {}).get("rxDbm")
                raw_sw_tx = (s_dom or {}).get("rawTxDbm")
                sw_temp = (s_dom or {}).get("tempC")
                sw_bias = (s_dom or {}).get("biasMa")
                sw_crc = (s_cnt or {}).get("crcErrors") if s_cnt is not None else None
                tx_type = str((s_dom or {}).get("transceiverType") or "")
                vendor = str(h_rec.get("vendor") or (s_dom or {}).get("vendor") or "")
                model = str(h_rec.get("model") or (s_dom or {}).get("model") or "")
                serial = str(h_rec.get("serial") or (s_dom or {}).get("serial") or "")

                aoc_flag = is_aoc_transceiver(tx_type, model)
                sw_tx, tx_exempt = evaluate_aoc_tx_exemption(
                    is_aoc=aoc_flag,
                    oper_state=oper_state,
                    raw_tx_dbm=raw_sw_tx,
                    bias_ma=sw_bias,
                    rx_dbm=sw_rx,
                    crc_errors=sw_crc or 0,
                )

                if is_unplugged:
                    media_kind = "PENDING"
                elif aoc_flag:
                    media_kind = "AOC"
                elif nid in KNOWN_DAC_NODES or (host_rx is None and sw_rx is None and oper_state == "up"):
                    media_kind = "DAC"
                else:
                    media_kind = "OPTICAL"

                bond_Drafts.append(
                    {
                        "id": f"{nid}:{nic}",
                        "kind": "server_uplink",
                        "nodeId": nid,
                        "rackId": rack_id,
                        "uLabel": u_label,
                        "bondIf": bond_if,
                        "plane": plane,
                        "nic": nic,
                        "switchId": sw_id,
                        "switchPort": sw_port,
                        "canonicalSwitchPort": canon_port,
                        "speedGbps": speed_gbps,
                        "operState": oper_state,
                        "mediaKind": media_kind,
                        "coverageMode": cov_mode,
                        "vendor": vendor,
                        "model": model,
                        "serial": serial,
                        "hostRxDbm": host_rx,
                        "hostTxDbm": host_tx,
                        "hostTempC": host_temp,
                        "switchRxDbm": sw_rx,
                        "switchTxDbm": sw_tx,
                        "switchTempC": sw_temp,
                        "switchBiasMa": sw_bias,
                        "txExemption": tx_exempt,
                        "hostErrsTotal": host_errs,
                        "switchCrcTotal": sw_crc,
                    }
                )

            # Sibling leg skew computation across active optical legs of the same bond
            host_leg_rxs = [
                float(d["hostRxDbm"])
                for d in bond_Drafts
                if d["mediaKind"] == "OPTICAL" and isinstance(d.get("hostRxDbm"), (int, float)) and d["hostRxDbm"] > -35.0
            ]
            sw_leg_rxs = [
                float(d["switchRxDbm"])
                for d in bond_Drafts
                if d["mediaKind"] == "OPTICAL" and isinstance(d.get("switchRxDbm"), (int, float)) and d["switchRxDbm"] > -35.0
            ]
            host_skew = round(max(host_leg_rxs) - min(host_leg_rxs), 2) if len(host_leg_rxs) >= 2 else None
            sw_skew = round(max(sw_leg_rxs) - min(sw_leg_rxs), 2) if len(sw_leg_rxs) >= 2 else None
            max_host_rx = max(host_leg_rxs) if host_leg_rxs else None
            max_sw_rx = max(sw_leg_rxs) if sw_leg_rxs else None

            for d in bond_Drafts:
                leg_skew: Optional[float] = None
                is_weaker = False
                if d["mediaKind"] == "OPTICAL":
                    skews: List[float] = []
                    if host_skew is not None and max_host_rx is not None and isinstance(d.get("hostRxDbm"), (int, float)):
                        skews.append(host_skew)
                        if float(d["hostRxDbm"]) < max_host_rx - 0.5:
                            is_weaker = True
                    if sw_skew is not None and max_sw_rx is not None and isinstance(d.get("switchRxDbm"), (int, float)):
                        skews.append(sw_skew)
                        if float(d["switchRxDbm"]) < max_sw_rx - 0.5:
                            is_weaker = True
                    if skews:
                        leg_skew = max(skews)
                d["legSkewDb"] = leg_skew
                d["_isWeakerLeg"] = is_weaker
                links_raw.append(d)
                if d["switchId"] and d["canonicalSwitchPort"]:
                    link_by_sw_port[f"{d['switchId']}:{d['canonicalSwitchPort']}"] = d

    # 2. Add inter-switch LACP AOC trunks & read-only upstream optical trunks on primary core switch
    core_sw_cfg = next((s for s in switches_cfg if str(s.get("id")) == primary_core_sw_id), None)
    if core_sw_cfg:
        for panel in core_sw_cfg.get("portPanels") or []:
            for p in panel.get("ports") or []:
                p_name = str(p.get("port") or "").strip()
                c_port = canonicalize_switch_port(p_name)
                if p.get("state") != "uplink" and p.get("plane") != "uplink":
                    continue
                s_dom = core_dom.get(c_port)
                s_cnt = core_cnt.get(c_port)
                if not s_dom and not s_cnt:
                    continue
                oper_st = (s_cnt or {}).get("operState") or "up"
                tx_type = str((s_dom or {}).get("transceiverType") or "")
                model = str((s_dom or {}).get("model") or "")
                aoc_flag = is_aoc_transceiver(tx_type, model)
                sw_rx = (s_dom or {}).get("rxDbm")
                raw_tx = (s_dom or {}).get("rawTxDbm")
                sw_bias = (s_dom or {}).get("biasMa")
                sw_crc = (s_cnt or {}).get("crcErrors") if s_cnt is not None else 0
                sw_tx, tx_exempt = evaluate_aoc_tx_exemption(
                    is_aoc=aoc_flag,
                    oper_state=oper_st,
                    raw_tx_dbm=raw_tx,
                    bias_ma=sw_bias,
                    rx_dbm=sw_rx,
                    crc_errors=sw_crc or 0,
                )

                peer_sw = str(p.get("peerId") or "")
                peer_port = (
                    "HundredGigE1/0/49"
                    if c_port == "eth-0-55"
                    else ("HundredGigE2/0/49" if c_port == "eth-0-56" else str(p.get("peerLabel") or "uplink"))
                )
                trunk_rec: Dict[str, Any] = {
                    "id": f"{primary_core_sw_id}:{c_port}",
                    "kind": "inter_switch" if peer_sw else "upstream_trunk",
                    "nodeId": primary_core_sw_id,
                    "rackId": str(core_sw_cfg.get("rackId") or "R-01"),
                    "uLabel": str(core_sw_cfg.get("uLabel") or "27U"),
                    "bondIf": str(p.get("agg") or "uplink"),
                    "plane": "uplink",
                    "nic": c_port,
                    "switchId": peer_sw or primary_core_sw_id,
                    "switchPort": peer_port if peer_sw else c_port,
                    "canonicalSwitchPort": canonicalize_switch_port(peer_port if peer_sw else c_port),
                    "speedGbps": int(p.get("speedGbps") or 10),
                    "operState": oper_st,
                    "mediaKind": "AOC" if aoc_flag else "OPTICAL",
                    "coverageMode": "direct",
                    "vendor": str((s_dom or {}).get("vendor") or ""),
                    "model": model,
                    "serial": str((s_dom or {}).get("serial") or ""),
                    "hostRxDbm": None,
                    "hostTxDbm": None,
                    "hostTempC": None,
                    "switchRxDbm": sw_rx,
                    "switchTxDbm": sw_tx,
                    "switchTempC": (s_dom or {}).get("tempC"),
                    "switchBiasMa": sw_bias,
                    "txExemption": tx_exempt,
                    "legSkewDb": None,
                    "_isWeakerLeg": False,
                    "hostErrsTotal": 0,
                    "switchCrcTotal": sw_crc,
                }
                links_raw.append(trunk_rec)
                link_by_sw_port[f"{primary_core_sw_id}:{c_port}"] = trunk_rec
                if peer_sw:
                    link_by_sw_port[f"{peer_sw}:{canonicalize_switch_port(peer_port)}"] = trunk_rec

    # 3. First-pass verdict + baseline delta enrichment
    _, pre_delta_metrics = compute_optical_deltas(prev_baseline, links_raw)

    links_out: List[Dict[str, Any]] = []
    action_queue: List[Dict[str, Any]] = []
    cnt_now = 0
    cnt_clean = 0
    cnt_watch = 0
    cnt_healthy = 0
    by_media = {"optical": 0, "aoc": 0, "dac": 0, "pending": 0}
    aoc_exempt_cnt = 0

    for d in links_raw:
        lid = str(d["id"])
        dm = pre_delta_metrics.get(lid) or {}
        rx_d7 = dm.get("rxDelta7dDb")
        crc_d7 = int(dm.get("crcDelta7d") or 0)

        eff_temp = d.get("hostTempC") if isinstance(d.get("hostTempC"), (int, float)) else d.get("switchTempC")
        verdict, reasons = evaluate_optical_link_verdict(
            media_kind=d["mediaKind"],
            oper_state=d["operState"],
            host_rx_dbm=d.get("hostRxDbm"),
            switch_rx_dbm=d.get("switchRxDbm"),
            leg_skew_db=d.get("legSkewDb"),
            is_weaker_leg=bool(d.get("_isWeakerLeg", False)),
            temp_c=eff_temp,
            host_errs_total=int(d.get("hostErrsTotal") or 0),
            switch_crc_total=d.get("switchCrcTotal"),
            rx_delta_7d_db=rx_d7,
            crc_delta_7d=crc_d7,
        )

        ann = KNOWN_OPTICAL_ANNOTATIONS.get(lid) or {}
        verdict_lbl = str(ann.get("verdictLabel") or OPTICAL_VERDICT_LABELS_ZH[verdict])
        acked = bool(ann.get("acknowledged", False))
        badge = str(ann.get("badge") or "")
        sop = str(ann.get("sop") or "")

        if d.get("txExemption"):
            aoc_exempt_cnt += 1

        mk = d["mediaKind"]
        if mk == "AOC":
            by_media["aoc"] += 1
        elif mk == "DAC":
            by_media["dac"] += 1
        elif mk == "PENDING":
            by_media["pending"] += 1
        else:
            by_media["optical"] += 1

        if verdict == "action_now":
            cnt_now += 1
        elif verdict == "clean_or_replace":
            cnt_clean += 1
        elif verdict == "watch":
            cnt_watch += 1
        else:
            cnt_healthy += 1

        d_clean = {k: v for k, v in d.items() if not k.startswith("_")}
        d_clean.update(
            {
                "rxDelta7dDb": rx_d7,
                "crcDelta7d": crc_d7,
                "verdict": verdict,
                "verdictLabel": verdict_lbl,
                "acknowledged": acked,
                "badge": badge,
                "reasons": reasons,
                "sop": sop,
            }
        )
        links_out.append(d_clean)
        if d_clean["switchId"] and d_clean["canonicalSwitchPort"]:
            link_by_sw_port[f"{d_clean['switchId']}:{d_clean['canonicalSwitchPort']}"] = d_clean
        if d_clean["nodeId"] in core_sw_ids:
            link_by_sw_port[f"{d_clean['nodeId']}:{d_clean['nic']}"] = d_clean

        if verdict in ("action_now", "clean_or_replace"):
            action_queue.append(
                {
                    "id": lid,
                    "nodeId": d_clean["nodeId"],
                    "rackId": d_clean["rackId"],
                    "uLabel": d_clean["uLabel"],
                    "bondIf": d_clean["bondIf"],
                    "nic": d_clean["nic"],
                    "switchId": d_clean["switchId"],
                    "switchPort": d_clean["switchPort"],
                    "mediaKind": mk,
                    "speedGbps": d_clean["speedGbps"],
                    "vendor": d_clean["vendor"],
                    "model": d_clean["model"],
                    "serial": d_clean["serial"],
                    "hostRxDbm": d_clean["hostRxDbm"],
                    "hostTxDbm": d_clean["hostTxDbm"],
                    "switchRxDbm": d_clean["switchRxDbm"],
                    "switchTxDbm": d_clean["switchTxDbm"],
                    "legSkewDb": d_clean["legSkewDb"],
                    "rxDelta7dDb": rx_d7,
                    "crcDelta7d": crc_d7,
                    "verdict": verdict,
                    "verdictLabel": verdict_lbl,
                    "acknowledged": acked,
                    "badge": badge,
                    "reasons": reasons,
                    "sop": sop,
                }
            )

    action_queue.sort(
        key=lambda a: (
            -OPTICAL_VERDICT_RANK.get(str(a.get("verdict") or "healthy"), 0),
            1 if a.get("acknowledged") else 0,
            str(a.get("nodeId") or ""),
            str(a.get("nic") or ""),
        )
    )

    deltas, _ = compute_optical_deltas(prev_baseline, links_out)

    # 4. Assemble per-switch faceplate DOM projections
    switches_out: List[Dict[str, Any]] = []
    switches_direct = 0
    switches_mirror = 0

    for sw in switches_cfg:
        sid = str(sw["id"])
        if sw.get("plane") == "oob208":
            continue

        if sid in core_sw_ids:
            cov_mode = "direct"
            scan_ok = bool(core_probe.get("reachable", False))
            scan_err = str(core_probe.get("error") or "")
            cov_lbl = "交换机 CLI 直采光模块 DOM + 对端主机网卡双源核准 (只读直采)"
            switches_direct += 1
        elif sid in access_sw_ids and comware_direct:
            cov_mode = "direct"
            scan_ok = True
            scan_err = ""
            cov_lbl = "H3C Comware v7 SSH 直采光模块 DOM + 对端主机网卡双源核准"
            switches_direct += 1
        else:
            cov_mode = "peer_mirror"
            scan_ok = True
            scan_err = ""
            cov_lbl = "对端双归属主机网卡 DOM + 核心交换机上联收光镜像核准"
            switches_mirror += 1

        ports_out: List[Dict[str, Any]] = []
        s_now = 0
        s_clean = 0
        s_watch = 0
        s_healthy = 0
        s_spare = 0
        worst_v = "healthy"

        for panel in sw.get("portPanels") or []:
            for p in panel.get("ports") or []:
                p_name = str(p.get("port") or "").strip()
                c_port = canonicalize_switch_port(p_name)
                p_state = str(p.get("state") or "active")
                joined_lk = link_by_sw_port.get(f"{sid}:{c_port}")

                if sid in core_sw_ids:
                    s_dom = core_dom.get(c_port)
                    s_cnt = core_cnt.get(c_port)
                elif comware_direct:
                    s_dom = comware_dom.get(c_port)
                    s_cnt = None
                else:
                    s_dom = None
                    s_cnt = None

                # Idle ports without transceivers or joined links are skipped to keep payload lean
                if p_state == "idle" and not s_dom and not joined_lk:
                    continue

                is_spare = bool(p_state == "idle" and s_dom is not None)
                oper_st = (
                    (s_cnt or {}).get("operState")
                    or (joined_lk or {}).get("operState")
                    or ("down" if p_state in ("idle", "pending") else "up")
                )

                tx_type = str((s_dom or {}).get("transceiverType") or "")
                vendor = str((s_dom or {}).get("vendor") or (joined_lk or {}).get("vendor") or "")
                model = str((s_dom or {}).get("model") or (joined_lk or {}).get("model") or "")
                serial = str((s_dom or {}).get("serial") or (joined_lk or {}).get("serial") or "")
                aoc_flag = is_aoc_transceiver(tx_type, model) or (joined_lk or {}).get("mediaKind") == "AOC"

                raw_tx = (s_dom or {}).get("rawTxDbm")
                sw_rx = (s_dom or {}).get("rxDbm")
                sw_bias = (s_dom or {}).get("biasMa")
                crc_val = (s_cnt or {}).get("crcErrors") if s_cnt is not None else None
                sw_tx, tx_exempt = evaluate_aoc_tx_exemption(
                    is_aoc=aoc_flag,
                    oper_state=oper_st,
                    raw_tx_dbm=raw_tx,
                    bias_ma=sw_bias,
                    rx_dbm=sw_rx,
                    crc_errors=crc_val or 0,
                )

                if joined_lk and joined_lk.get("nodeId") in core_sw_ids and sid not in core_sw_ids:
                    # Mirror AOC trunk Rx power onto peer switch uplink port
                    peer_rx = joined_lk.get("switchRxDbm")
                    peer_tx = joined_lk.get("switchTxDbm")
                    if not tx_exempt and joined_lk.get("txExemption"):
                        tx_exempt = str(joined_lk["txExemption"])
                else:
                    peer_rx = (joined_lk or {}).get("hostRxDbm")
                    peer_tx = (joined_lk or {}).get("hostTxDbm")

                if is_spare:
                    media_kind = "AOC" if aoc_flag else "OPTICAL"
                    verdict = "healthy"
                    verdict_lbl = "预插备件"
                    reasons: List[str] = ["交换面板预装空闲光模块备件 (未插跳线)"]
                    acked = False
                    badge = ""
                    sop = ""
                    s_spare += 1
                elif joined_lk is not None:
                    media_kind = str(joined_lk["mediaKind"])
                    verdict = str(joined_lk["verdict"])
                    verdict_lbl = str(joined_lk["verdictLabel"])
                    reasons = list(joined_lk.get("reasons") or [])
                    acked = bool(joined_lk.get("acknowledged", False))
                    badge = str(joined_lk.get("badge") or "")
                    sop = str(joined_lk.get("sop") or "")
                else:
                    media_kind = "AOC" if aoc_flag else "OPTICAL"
                    verdict, reasons = evaluate_optical_link_verdict(
                        media_kind=media_kind,
                        oper_state=oper_st,
                        host_rx_dbm=peer_rx,
                        switch_rx_dbm=sw_rx,
                        leg_skew_db=None,
                        is_weaker_leg=False,
                        temp_c=(s_dom or {}).get("tempC"),
                        host_errs_total=0,
                        switch_crc_total=crc_val,
                    )
                    verdict_lbl = OPTICAL_VERDICT_LABELS_ZH[verdict]
                    acked = False
                    badge = ""
                    sop = ""

                if not is_spare:
                    if OPTICAL_VERDICT_RANK[verdict] > OPTICAL_VERDICT_RANK[worst_v]:
                        worst_v = verdict
                    if verdict == "action_now":
                        s_now += 1
                    elif verdict == "clean_or_replace":
                        s_clean += 1
                    elif verdict == "watch":
                        s_watch += 1
                    else:
                        s_healthy += 1

                ports_out.append(
                    {
                        "id": f"{sid}:{p_name}",
                        "port": p_name,
                        "canonicalPort": c_port,
                        "agg": str(p.get("agg") or ""),
                        "plane": str(p.get("plane") or ""),
                        "operState": oper_st,
                        "isSpare": is_spare,
                        "mediaKind": media_kind,
                        "transceiverType": tx_type,
                        "vendor": vendor,
                        "model": model,
                        "serial": serial,
                        "speedGbps": int(p.get("speedGbps") or 0),
                        "peerId": str(p.get("peerId") or ""),
                        "peerLabel": str(p.get("peerLabel") or ""),
                        "peerIf": str(p.get("peerIf") or ""),
                        "rxDbm": sw_rx,
                        "txDbm": sw_tx,
                        "rawTxDbm": raw_tx,
                        "txExemption": tx_exempt,
                        "tempC": (s_dom or {}).get("tempC"),
                        "biasMa": sw_bias,
                        "lanesRxDbm": list((s_dom or {}).get("lanesRxDbm") or []),
                        "lanesBiasMa": list((s_dom or {}).get("lanesBiasMa") or []),
                        "peerRxDbm": peer_rx,
                        "peerTxDbm": peer_tx,
                        "legSkewDb": (joined_lk or {}).get("legSkewDb"),
                        "rxDelta7dDb": (joined_lk or {}).get("rxDelta7dDb"),
                        "crcErrors": crc_val,
                        "inputErrors": (s_cnt or {}).get("inputErrors") if s_cnt is not None else None,
                        "outputErrors": (s_cnt or {}).get("outputErrors") if s_cnt is not None else None,
                        "crcDelta7d": int((joined_lk or {}).get("crcDelta7d") or 0),
                        "verdict": verdict,
                        "verdictLabel": verdict_lbl,
                        "acknowledged": acked,
                        "badge": badge,
                        "reasons": reasons,
                        "sop": sop,
                    }
                )

        if not scan_ok and worst_v == "healthy":
            worst_v = "watch"

        switches_out.append(
            {
                "id": sid,
                "name": str(sw.get("name") or sid),
                "rackId": str(sw.get("rackId") or ""),
                "uLabel": str(sw.get("uLabel") or ""),
                "coverageMode": cov_mode,
                "coverageLabel": cov_lbl,
                "scanOk": scan_ok,
                "scanError": scan_err,
                "worstVerdict": worst_v,
                "counts": {
                    "total": s_now + s_clean + s_watch + s_healthy,
                    "actionNow": s_now,
                    "cleanOrReplace": s_clean,
                    "watch": s_watch,
                    "healthy": s_healthy,
                    "spareModules": s_spare,
                },
                "ports": ports_out,
            }
        )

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
            "switchesTotal": len(switches_out),
            "switchesDirectCount": switches_direct,
            "switchesPeerMirrorCount": switches_mirror,
            "linksTotal": len(links_out),
            "actionNowCount": cnt_now,
            "cleanOrReplaceCount": cnt_clean,
            "watchCount": cnt_watch,
            "healthyCount": cnt_healthy,
            "aocExemptCount": aoc_exempt_cnt,
            "unacknowledgedActionCount": unacked_cnt,
            "deltaCount": len(deltas),
            "byMedia": by_media,
        },
        "actionQueue": action_queue,
        "deltas": deltas,
        "switches": switches_out,
        "links": links_out,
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


def build_optical_alert_markdown(snapshot: Dict[str, Any]) -> Tuple[str, str, str]:
    s = snapshot["summary"]
    unacked_cnt = int(s.get("unacknowledgedActionCount") or 0)
    now_cnt = int(s.get("actionNowCount") or 0)
    clean_cnt = int(s.get("cleanOrReplaceCount") or 0)
    deltas = snapshot.get("deltas") or []

    has_unacked_urgent = any(
        a.get("verdict") == "action_now" and not a.get("acknowledged")
        for a in (snapshot.get("actionQueue") or [])
    )
    severity = "critical" if has_unacked_urgent else "warning"
    title = (
        f"🔦 集群光模块 DOM 与错包巡检：新待处置 {unacked_cnt} 项 · 新增劣化波动 {len(deltas)} 项"
        f"（共核准 {s['linksTotal']} 条高速链路）"
    )
    bm = s.get("byMedia") or {}
    lines = [
        f"- **巡检时间**：`{snapshot['collectedAt']}`（采集主控：`{snapshot['collectorHost']}`）",
        f"- **链路盘点**：共 `{s['linksTotal']}` 条高速链路（光纤 `{bm.get('optical', 0)}` / 100G AOC `{bm.get('aoc', 0)}` / 10G DAC `{bm.get('dac', 0)}` / 待补纤 `{bm.get('pending', 0)}`），"
        f"立即处置 `{now_cnt}` 项，清洁/补纤 `{clean_cnt}` 项，健康在线 `{s['healthyCount']}` 项。",
    ]
    if deltas:
        lines.append(f"- **本周新发衰减或错包变化 ({len(deltas)} 项)**：")
        for d in deltas[:10]:
            lines.append(
                f"  - `{d.get('nodeId')} {d.get('nic')}` ↔ `{d.get('switchId')} {d.get('switchPort')}`: {d.get('detail')}"
            )

    unacked_items = [a for a in (snapshot.get("actionQueue") or []) if not a.get("acknowledged")]
    if unacked_items:
        lines.append("- **未确认新待处置光路清单**：")
        for act in unacked_items:
            rsn = "；".join(act.get("reasons") or [])
            lines.append(
                f"  - **[{act.get('verdictLabel')}]** `{act['nodeId']} {act['nic']}` ↔ `{act.get('switchId')} {act.get('switchPort')}`：{rsn}"
            )

    lines.append("- **运维大屏入口**：打开 Ops Portal `#infra` -> **交换机接线与带宽拓扑** 查看前面板 dBm 读数与清洁 SOP。")
    return title, "\n".join(lines), severity


def post_patrol_alert(digest_url: str, title: str, markdown: str, severity: str) -> Tuple[int, str]:
    body = json.dumps(
        {
            "title": title,
            "markdown": markdown,
            "severity": severity,
            "source": f"{_CLUSTER_ID}-optical-fleet",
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


def commit_optical_state(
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
    lock_path = state_path.parent / ".optical-fleet-state.lock"
    with open(lock_path, "a+", encoding="utf-8") as lock_f:
        fcntl.flock(lock_f.fileno(), fcntl.LOCK_EX)
        try:
            existing_state: Optional[Dict[str, Any]] = None
            if state_path.is_file():
                try:
                    existing_state = json.loads(state_path.read_text(encoding="utf-8"))
                except Exception:
                    existing_state = None

            # SM-R1 monotonic generation guard: reject out-of-order stale commits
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
                snapshot = copy.deepcopy(snapshot)
                fresh_deltas, per_link = compute_optical_deltas(existing_state, snapshot.get("links") or [])
                for lk in snapshot.get("links") or []:
                    dm = per_link.get(str(lk.get("id") or ""))
                    if dm:
                        lk["rxDelta7dDb"] = dm["rxDelta7dDb"]
                        lk["crcDelta7d"] = dm["crcDelta7d"]
                snapshot["deltas"] = fresh_deltas
                snapshot["summary"]["deltaCount"] = len(fresh_deltas)

            # 1. Write & readback-verify output artifact first (SM-R2 + SM-R3)
            atomic_write_json_verified(out_path, snapshot)

            # 2. Alert suppression rule: fire ONLY when unacknowledged actions OR new deltas exist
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
                title, md, sev = build_optical_alert_markdown(snapshot)
                sender = notify_fn or post_patrol_alert
                try:
                    code, _ = sender(digest_url, title, md, sev)
                    notify_status = f"sent:{code}"
                except Exception as exc:
                    notify_status = f"partial_notify_failed:{str(exc)[:120]}"

            # 3. Advance baseline watermark only after output verification (& alert attempt)
            baseline_obj = copy.deepcopy(snapshot)
            baseline_obj["lastNotifyStatus"] = notify_status
            atomic_write_json_verified(state_path, baseline_obj)
            return {"committed": True, "notifyStatus": notify_status, "epoch": new_epoch}
        finally:
            fcntl.flock(lock_f.fileno(), fcntl.LOCK_UN)


def run_self_test() -> int:
    # 1. Verify INOP v10 4-lane 100G AOC parser + unimplemented Tx MPD (-40.00 dBm) exemption
    sample_inop_dom = """
Port eth-0-55 transceiver info:
  Transceiver Type        : 100G_AOC
  Transceiver Vendor Name : Hisense
  Transceiver PN          : DQF8503-4C10
  Transceiver S/N         : DEMO-OPT-SN01
  Temperature (Celsius)
  Port       Current     HighAlarm  HighWarn   LowWarn    LowAlarm
  eth-0-55   36.50       75.00      70.00      0.00       -5.00
  Current (milliamperes)
  chan 1     5.83        15.00      12.00      2.00       1.00
  chan 2     5.84        15.00      12.00      2.00       1.00
  chan 3     5.84        15.00      12.00      2.00       1.00
  chan 4     5.84        15.00      12.00      2.00       1.00
  Optical Transmit Power (dBm)
  chan 1     -40.00 --   4.50       2.40       -8.40      -12.40
  chan 2     -40.00 --   4.50       2.40       -8.40      -12.40
  chan 3     -40.00 --   4.50       2.40       -8.40      -12.40
  chan 4     -40.00 --   4.50       2.40       -8.40      -12.40
  Optical Receive Power (dBm)
  chan 1     -0.47       4.50       2.40       -10.30     -14.30
  chan 2     -0.12       4.50       2.40       -10.30     -14.30
  chan 3     0.05        4.50       2.40       -10.30     -14.30
  chan 4     0.09        4.50       2.40       -10.30     -14.30
"""
    sample_inop_if = """
Interface eth-0-55
  Interface current state: UP
  0 runts, 0 giants, 0 input errors, 0 CRC
  0 underruns, 0 output errors, 0 pause output
"""
    parsed_dom = parse_inop_transceiver_detail(sample_inop_dom)
    parsed_if = parse_inop_interface_counters(sample_inop_if)
    p55 = parsed_dom["eth-0-55"]
    assert p55["vendor"] == "Hisense" and p55["serial"] == "DEMO-OPT-SN01"
    assert p55["rxDbm"] == -0.47 and p55["rawTxDbm"] == -40.0 and p55["biasMa"] == 5.83
    assert parsed_if["eth-0-55"]["operState"] == "up" and parsed_if["eth-0-55"]["crcErrors"] == 0

    eff_tx, exempt = evaluate_aoc_tx_exemption(
        is_aoc=is_aoc_transceiver(p55["transceiverType"], p55["model"]),
        oper_state="up",
        raw_tx_dbm=p55["rawTxDbm"],
        bias_ma=p55["biasMa"],
        rx_dbm=p55["rxDbm"],
        crc_errors=0,
    )
    assert eff_tx is None and exempt == "aoc_no_tx_mpd"

    # 2. Verify canonical port normalization across H3C Comware & infra-map formats
    assert canonicalize_switch_port("Ten-GE 2/0/18") == "2/0/18"
    assert canonicalize_switch_port("HundredGigE1/0/49") == "1/0/49"
    assert canonicalize_switch_port("eth-0-36") == "eth-0-36"

    # 3. Verify sibling leg skew & Rx power verdict tiers
    v_a100, _ = evaluate_optical_link_verdict(
        media_kind="OPTICAL",
        oper_state="up",
        host_rx_dbm=-11.09,
        switch_rx_dbm=None,
        leg_skew_db=8.79,
        is_weaker_leg=True,
        temp_c=41.0,
        host_errs_total=0,
        switch_crc_total=None,
    )
    assert v_a100 == "action_now"

    v_dac, _ = evaluate_optical_link_verdict(
        media_kind="DAC",
        oper_state="up",
        host_rx_dbm=None,
        switch_rx_dbm=None,
        leg_skew_db=None,
        is_weaker_leg=False,
        temp_c=None,
        host_errs_total=0,
        switch_crc_total=None,
    )
    assert v_dac == "healthy"

    print("PASS collect-optical-fleet --self-test")
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="OplCluster Weekly Optical Transceiver DOM & Error Baseline Collector")
    parser.add_argument("--infra-map", default=str(DEFAULT_INFRA_MAP), help="Path to infra-map.json")
    parser.add_argument("--secrets-dir", default=str(DEFAULT_SECRETS_DIR), help="Directory containing switches.env")
    parser.add_argument(
        "--prom-url",
        default=os.environ.get("OPL_PROM_URL") or DEFAULT_PROM_URL,
        help="Prometheus base URL",
    )
    parser.add_argument("--state-file", default=str(DEFAULT_STATE_FILE), help="Baseline JSON state file")
    parser.add_argument("--out", default=str(DEFAULT_OUT_FILE), help="Output optical-fleet.json path")
    parser.add_argument(
        "--digest-url",
        default=os.environ.get("OPL_BRIDGE_DIGEST_URL") or DEFAULT_DIGEST_URL,
        help="Alert-bridge digest webhook URL",
    )
    parser.add_argument(
        "--notify-on-issues",
        action="store_true",
        help="Send digest alert ONLY when unacknowledged actions or week-over-week deltas exist",
    )
    parser.add_argument("--self-test", action="store_true", help="Run built-in unit self-test and exit")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test()

    infra_path = Path(args.infra_map)
    infra_data = json.loads(infra_path.read_text(encoding="utf-8"))
    ip_to_node_id = {
        str(n.get("ip") or "").strip(): str(n["id"])
        for n in (infra_data.get("nodes") or [])
        if isinstance(n, dict) and n.get("id") and n.get("ip")
    }

    secrets_dir = Path(args.secrets_dir)
    switches_env = load_env_file(secrets_dir / "switches.env")

    core_probe = probe_core_25g_switch(switches_env)
    comware_probe = probe_biz_10g_comware_stack(switches_env)
    host_optics = fetch_prometheus_host_optics(str(args.prom_url), ip_to_node_id)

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

    snapshot = assemble_optical_snapshot(
        infra_data,
        core_probe,
        comware_probe,
        host_optics,
        collector_host=collector_host,
        collected_at=now_utc.isoformat().replace("+00:00", "Z"),
        generation_epoch=epoch_ms,
        prev_baseline=prev_baseline,
    )

    commit_res = commit_optical_state(
        snapshot,
        out_path=Path(args.out),
        state_path=state_path,
        notify_on_issues=bool(args.notify_on_issues),
        digest_url=str(args.digest_url),
    )
    s = snapshot["summary"]
    print(
        f"[optical-fleet] switches_direct={s['switchesDirectCount']} peer_mirror={s['switchesPeerMirrorCount']} "
        f"links={s['linksTotal']} action_now={s['actionNowCount']} clean={s['cleanOrReplaceCount']} "
        f"watch={s['watchCount']} healthy={s['healthyCount']} aoc_exempt={s['aocExemptCount']} "
        f"unacked={s['unacknowledgedActionCount']} deltas={s['deltaCount']} "
        f"commit={commit_res.get('committed')} notify={commit_res.get('notifyStatus', '')}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
