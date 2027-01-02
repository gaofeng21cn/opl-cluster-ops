#!/usr/bin/env python3
"""edge-01 轻量版 Arbiter2 登录节点自动执法守护进程。

部署路径：edge-01:/usr/local/sbin/opl-edge-login-guard（由 opl-edge-login-guard.timer 每 60s 触发）。
设计边界：
  1. 豁免 uid < 2000 及管理员账号（从 member-directory.json 动态读取 role/tier=="admin"，兜底 {2002, 2010}）。
  2. 仅统计 user-<uid>.slice/memory.stat 的 `anon` 匿名内存（完全排除 SFTP/rsync 的 `file` 页缓存）。
  3. 严格保护 systemd --user、OOD PUN 祖先进程树、sshd/sftp/rsync/scp/tmux/screen/vscode-server 等白名单进程。
  4. 三段式状态机（normal <-> throttled）：
     - 连续违规 >= 180s（累计 CPU >= 15min 或单计算树 RSS >= 6GiB 或 slice anon >= 6GiB 伴随非白名单大进程，
       或容器计算运行 >= 180s 且 CPU>=120s/RSS>=1GiB）：动态降频 CPUQuota=100% + 邮件告警（24h 冷却）。
     - 降频后持续违规 >= 600s，或快轨熔断（memory.pressure full avg60 >= 50 且 anon >= 4GiB 且有违规进程连续 >= 180s）：
       精准终止违规计算进程树（SIGTERM -> 5s -> SIGKILL）并邮件通知（抄送 PI，内置 30m 防轰炸）。
     - 连续 1800s 合规后自动恢复 CPUQuota=600%。
  5. 原子写入 Prometheus textfile（/var/lib/node_exporter/textfile_collector/opl_edge_login_guard.prom）。
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import dataclasses
import fcntl
import json
import os
import pwd
import re
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
for _cand_dir in (str(SCRIPT_DIR), "/srv/opl-cluster/scripts"):
    if _cand_dir not in sys.path and os.path.isdir(_cand_dir):
        sys.path.insert(0, _cand_dir)
try:
    import opl_cluster_config as _cfg_bus
except Exception:  # pragma: no cover
    _cfg_bus = None

_CLUSTER_CFG = _cfg_bus.load_cluster_config() if _cfg_bus else {}
_GOV_POL = (_cfg_bus.load_policy("governance", _CLUSTER_CFG) if _cfg_bus else {}).get("edgeLoginGuard") or {}
_BRAND_CFG = _CLUSTER_CFG.get("brand") or {}
_EDGE_CFG = _CLUSTER_CFG.get("edge") or {}
_CTRL_CFG = _CLUSTER_CFG.get("controlPlane") or {}

GIB = 1024 * 1024 * 1024
MIB = 1024 * 1024

BRAND_SHORT = str(_BRAND_CFG.get("shortName") or "OplCluster").strip()
PORTAL_BASE_URL = str(_BRAND_CFG.get("portalBaseUrl") or "https://hpc.example.test").strip()
EDGE_HOST = str(_EDGE_CFG.get("host") or "edge-01").strip()
_CTRL_HOSTS = [str(h).strip() for h in (_CTRL_CFG.get("hosts") or []) if str(h).strip()]
CONTROL_PLANE_HOSTS_LABEL = "/".join(_CTRL_HOSTS) if _CTRL_HOSTS else "control-plane"
SSSD_NOTIFY_USER = str(
    _GOV_POL.get("sssdNotifyUser") or _CTRL_CFG.get("defaultSshUser") or "admin"
).strip()
_BRIDGE_PORT = int(_EDGE_CFG.get("alertBridgePort") or 8095)

DEFAULT_STATE_DIR = str(_GOV_POL.get("stateDir") or "/var/lib/opl-cluster-edge-login-guard")
DEFAULT_LOCK_FILE = str(_GOV_POL.get("lockFile") or "/run/opl-edge-login-guard.lock")
DEFAULT_PROM_OUT = str(
    _GOV_POL.get("promTextfileOut") or "/var/lib/node_exporter/textfile_collector/opl_edge_login_guard.prom"
)
DEFAULT_CGROUP_USER_DIR = "/sys/fs/cgroup/user.slice"
DEFAULT_MEMBER_DIR = str(
    _EDGE_CFG.get("alertBridgeMemberDirPath") or "/srv/monitoring/alert-bridge/member-directory.json"
)
DEFAULT_PRIMARY_POOLS_MAP = str(_GOV_POL.get("primaryPoolsMapPath") or "/etc/opl-primary-pools.map")
DEFAULT_LOCAL_PASSWD_PATH = "/etc/passwd"
DEFAULT_NOTIFY_URL = os.environ.get("OPL_EDGE_GUARD_NOTIFY_URL") or urllib.parse.urlunsplit(
    ("http", f"127.0.0.1:{_BRIDGE_PORT}", "/notify-user", "", "")
)

DEFAULT_ADMIN_UIDS: Set[int] = set(
    int(u)
    for u in (
        _GOV_POL.get("adminUids") or _GOV_POL.get("fallbackAdminUids") or []
    )
)

# 阈值（与用户确认口径一致，支持 governance-policy.json 覆盖）
CPU_TIME_THRESHOLD_SEC = int(_GOV_POL.get("cpuTimeThresholdSec") or 900)
ACTIVE_PCPU_THRESHOLD = 5.0
ACTIVE_RSS_BYTES = 512 * MIB
PROC_TREE_RSS_THRESHOLD_BYTES = int(_GOV_POL.get("procTreeRssThresholdGib") or 6) * GIB
SLICE_ANON_THRESHOLD_BYTES = int(_GOV_POL.get("sliceAnonThresholdGib") or 6) * GIB
CONTAINER_MIN_ELAPSED_SEC = 180
CONTAINER_CPU_THRESHOLD_SEC = 120
CONTAINER_RSS_THRESHOLD_BYTES = 1 * GIB

THROTTLE_DEBOUNCE_SEC = int(_GOV_POL.get("throttleDebounceSec") or 180)
THROTTLE_TO_KILL_SEC = int(_GOV_POL.get("throttleToKillSec") or 600)
PSI_FAST_THRESHOLD = 50.0
PSI_FAST_ANON_BYTES = 4 * GIB
PSI_FAST_DEBOUNCE_SEC = 180
RECOVER_CLEAN_SEC = int(_GOV_POL.get("recoverCleanSec") or 1800)
KILL_NOTIFY_COOLDOWN_SEC = 1800
STUCK_SSHD_MIN_SEC = 45
HISTORY_LIMIT = 200

THROTTLE_CPU_QUOTA = str(_GOV_POL.get("throttleCpuQuota") or "100%")
NORMAL_CPU_QUOTA = str(_GOV_POL.get("normalCpuQuota") or "600%")

# Orphan / shared-storage-pool recursive scan governance thresholds
ORPHAN_SCAN_KILL_SEC = int(_GOV_POL.get("orphanScanKillSec") or 180)
ACTIVE_POOL_SCAN_KILL_SEC = int(_GOV_POL.get("activePoolScanKillSec") or 600)
SCAN_NOTIFY_COOLDOWN_SEC = 1800
SCAN_FD_READ_LIMIT = 64

# FreeIPA SSSD/NSS health probe & auto-restart cooldown thresholds
SSSD_RECOVER_COOLDOWN_SEC = int(_GOV_POL.get("sssdRecoverCooldownSec") or 300)
SSSD_NOTIFY_COOLDOWN_SEC = int(_GOV_POL.get("sssdNotifyCooldownSec") or 1800)

SCAN_COMMS: Set[str] = {"find", "du", "tree", "fd", "fdfind", "rg", "ag", "locate", "updatedb"}
SESSION_HOST_COMMS: Set[str] = {"sshd", "tmux", "tmux: server", "screen", "mosh-server", "code-server"}
SAFE_FIND_MAXDEPTH = {1, 2, 3}
ROOT_SCAN_XDEV_FLAGS: Set[str] = {"-xdev", "-mount", "--one-file-system", "-x"}
PROTECTED_STORAGE_PREFIXES: Tuple[str, ...] = tuple(
    str(p)
    for p in (_GOV_POL.get("protectedStoragePrefixes") or ["/pool", "/mnt", "/mnt/usb"])
)
PROTECTED_FD_PREFIXES: Tuple[str, ...] = tuple(
    str(p)
    for p in (_GOV_POL.get("protectedFdPrefixes") or ["/pool/archive-", "/pool/", "/mnt/"])
)

PROTECTED_COMMS: Set[str] = {
    "systemd",
    "(sd-pam)",
    "sd-pam",
    "dbus-daemon",
    "pipewire",
    "pulseaudio",
    "sshd",
    "sftp-server",
    "rsync",
    "scp",
    "rclone",
    "nc",
    "ncat",
    "socat",
    "bash",
    "zsh",
    "sh",
    "fish",
    "dash",
    "tmux",
    "tmux: server",
    "tmux: client",
    "screen",
    "mosh-server",
    "vim",
    "nvim",
    "nano",
    "less",
    "more",
    "git",
    "ssh",
    "squeue",
    "sacct",
    "sinfo",
    "scontrol",
    "sbatch",
    "salloc",
    "srun",
    "opl-dev",
    "opl-jobs",
    "opl-files",
    "opl-pack",
    "opl-sqsh",
    "opl-shell",
    "opl-attach",
    "tar",
    "pigz",
    "gzip",
    "zstd",
    "xz",
    "mksquashfs",
    "code-server",
    "gpg-agent",
    "ssh-agent",
    "sleep",
    "cat",
    "head",
    "tail",
    "wc",
    "ls",
    "stat",
    "readlink",
    "ps",
    "top",
    "htop",
    "free",
    "df",
    "uptime",
}

IDE_SERVER_MARKERS: Tuple[str, ...] = (
    ".vscode-server",
    ".cursor-server",
    ".antigravity-server",
    ".windsurf-server",
)

OOD_MARKERS: Tuple[str, ...] = (
    "/opt/ood/",
    "nginx_stage",
    "ondemand",
    "Passenger",
)

ALLOWED_APPTAINER_SUBCMDS: Set[str] = {
    "pull",
    "inspect",
    "verify",
    "cache",
    "version",
    "help",
    "sif",
    "overlay",
    "remote",
    "registry",
    "search",
    "key",
    "sign",
    "oci",
}

CONTAINER_COMMS: Set[str] = {"apptainer", "singularity", "starter", "starter-suid"}
USER_SLICE_RE = re.compile(r"^user-(\d+)\.slice$")
CPUTIME_RE = re.compile(r"^(?:(\d+)-)?(\d+):(\d+):(\d+)$")
PSI_AVG60_RE = re.compile(r"\bavg60=([0-9]+(?:\.[0-9]+)?)")
STUCK_PRIV_RE = re.compile(r"^sshd:\s+([a-zA-Z0-9_.-]+)\s+\[priv\]")


@dataclasses.dataclass
class CmdResult:
    returncode: int
    stdout: str
    stderr: str


RunnerFn = Callable[[List[str], int], CmdResult]
NotifyFn = Callable[[Dict[str, Any]], bool]


def default_runner(cmd: List[str], timeout: int = 10) -> CmdResult:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return CmdResult(proc.returncode, proc.stdout or "", proc.stderr or "")
    except subprocess.TimeoutExpired:
        return CmdResult(124, "", f"timeout after {timeout}s")
    except OSError as exc:
        return CmdResult(127, "", str(exc))


def default_notify(payload: Dict[str, Any], notify_url: str = DEFAULT_NOTIFY_URL) -> bool:
    try:
        req = urllib.request.Request(
            notify_url,
            data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        print(f"[WARN] notify-user failed (fail-open): {exc}", file=sys.stderr)
        return False


def parse_cputime_sec(raw: str) -> int:
    text = (raw or "").strip()
    m = CPUTIME_RE.match(text)
    if not m:
        return 0
    days = int(m.group(1) or 0)
    hours = int(m.group(2))
    minutes = int(m.group(3))
    seconds = int(m.group(4))
    return days * 86400 + hours * 3600 + minutes * 60 + seconds


def parse_memory_stat_anon(text: str) -> int:
    for line in (text or "").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "anon":
            try:
                return int(parts[1])
            except ValueError:
                return 0
    return 0


def parse_psi_full_avg60(text: str) -> float:
    for line in (text or "").splitlines():
        if line.startswith("full "):
            m = PSI_AVG60_RE.search(line)
            if m:
                try:
                    return float(m.group(1))
                except ValueError:
                    return 0.0
    return 0.0


def load_admin_uids(
    member_dir_path: Path = Path(DEFAULT_MEMBER_DIR),
    uid_lookup: Optional[Callable[[str], Optional[int]]] = None,
) -> Set[int]:
    admins: Set[int] = set(DEFAULT_ADMIN_UIDS)
    if uid_lookup is None:
        def uid_lookup(name: str) -> Optional[int]:
            try:
                return pwd.getpwnam(name).pw_uid
            except KeyError:
                return None
    try:
        if member_dir_path.is_file():
            raw = json.loads(member_dir_path.read_text(encoding="utf-8"))
            members = raw.get("members") if isinstance(raw, dict) and isinstance(raw.get("members"), dict) else raw
            if isinstance(members, dict):
                for uname, meta in members.items():
                    if not isinstance(meta, dict):
                        continue
                    role = str(meta.get("role") or "").strip().lower()
                    tier = str(meta.get("tier") or "").strip().lower()
                    if role == "admin" or tier == "admin":
                        u = uid_lookup(str(uname).strip())
                        if u is not None and u >= 2000:
                            admins.add(int(u))
    except (OSError, ValueError, TypeError) as exc:
        print(f"[WARN] failed to load admin list from {member_dir_path}: {exc}", file=sys.stderr)
    return admins


def resolve_username(uid: int, pwuid_fn: Callable[[int], Any] = pwd.getpwuid) -> str:
    try:
        return pwuid_fn(uid).pw_name
    except KeyError:
        return f"uid-{uid}"


def load_local_passwd_users(passwd_path: Path = Path(DEFAULT_LOCAL_PASSWD_PATH)) -> Tuple[Set[str], Set[int]]:
    names: Set[str] = set()
    uids: Set[int] = set()
    try:
        if passwd_path.is_file():
            for raw in passwd_path.read_text(encoding="utf-8", errors="replace").splitlines():
                parts = raw.split(":")
                if len(parts) >= 3 and parts[0].strip():
                    names.add(parts[0].strip())
                    try:
                        uids.add(int(parts[2]))
                    except ValueError:
                        pass
    except OSError:
        pass
    return names, uids


def load_expected_ipa_users(
    pools_map_path: Path = Path(DEFAULT_PRIMARY_POOLS_MAP),
    member_dir_path: Path = Path(DEFAULT_MEMBER_DIR),
    local_users: Optional[Set[str]] = None,
) -> List[str]:
    loc = local_users or set()
    found: List[str] = []
    seen: Set[str] = set()
    try:
        if pools_map_path.is_file():
            for raw in pools_map_path.read_text(encoding="utf-8", errors="replace").splitlines():
                s = raw.strip()
                if not s or s.startswith("#"):
                    continue
                uname = s.split()[0].strip()
                if uname and uname not in loc and uname not in seen:
                    seen.add(uname)
                    found.append(uname)
    except OSError:
        pass
    if not found:
        try:
            if member_dir_path.is_file():
                raw_obj = json.loads(member_dir_path.read_text(encoding="utf-8"))
                members = raw_obj.get("members") if isinstance(raw_obj, dict) and isinstance(raw_obj.get("members"), dict) else raw_obj
                if isinstance(members, dict):
                    for uname in sorted(members.keys()):
                        u = str(uname).strip()
                        if u and u not in loc and u not in seen:
                            seen.add(u)
                            found.append(u)
        except (OSError, ValueError, TypeError):
            pass
    return found


def probe_nss_sssd_health(
    expected_ipa_users: Sequence[str],
    active_slice_uids: Sequence[int] = (),
    local_uids: Optional[Set[int]] = None,
    pwnam_fn: Callable[[str], Any] = pwd.getpwnam,
    pwuid_fn: Callable[[int], Any] = pwd.getpwuid,
    runner: Optional[RunnerFn] = None,
    check_unit: bool = True,
) -> Tuple[int, str]:
    """Check FreeIPA SSSD/NSS resolution health on the edge login node.

    Returns (1, 'ok'|'skip_no_ipa_inventory') when healthy, or (0, reason) when broken.
    Fail-Open when no directory user inventory is present (e.g. standalone/CI test environments).
    """
    loc_uids = local_uids or set()
    non_local_slices = [int(u) for u in active_slice_uids if int(u) >= 2000 and int(u) not in loc_uids]
    if not expected_ipa_users and len(non_local_slices) < 2:
        return 1, "skip_no_ipa_inventory"

    if check_unit and runner is not None:
        res_unit = runner(["systemctl", "is-active", "--quiet", "sssd.service"], 5)
        if res_unit.returncode != 0:
            return 0, f"sssd_unit_inactive(rc={res_unit.returncode})"

    if expected_ipa_users:
        probes = list(
            dict.fromkeys(
                [
                    expected_ipa_users[0],
                    expected_ipa_users[len(expected_ipa_users) // 2],
                    expected_ipa_users[-1],
                ]
            )
        )
        for uname in probes:
            try:
                pwnam_fn(uname)
                return 1, "ok"
            except KeyError:
                continue
            except Exception:
                continue
        return 0, f"ipa_users_unresolvable({','.join(probes)})"

    unmapped = []
    for uid in non_local_slices:
        try:
            pwuid_fn(uid)
        except KeyError:
            unmapped.append(uid)
    if len(unmapped) >= 2:
        return 0, f"unmapped_active_slices({','.join(str(x) for x in unmapped[:5])})"
    return 1, "ok"


def read_user_slices(cgroup_user_dir: Path = Path(DEFAULT_CGROUP_USER_DIR)) -> Dict[int, Dict[str, Any]]:
    slices: Dict[int, Dict[str, Any]] = {}
    if not cgroup_user_dir.is_dir():
        return slices
    for entry in sorted(cgroup_user_dir.iterdir()):
        m = USER_SLICE_RE.match(entry.name)
        if not m or not entry.is_dir():
            continue
        uid = int(m.group(1))
        if uid < 2000:
            continue
        anon_bytes = 0
        psi_full_avg60 = 0.0
        mem_stat = entry / "memory.stat"
        mem_psi = entry / "memory.pressure"
        try:
            if mem_stat.is_file():
                anon_bytes = parse_memory_stat_anon(mem_stat.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            pass
        try:
            if mem_psi.is_file():
                psi_full_avg60 = parse_psi_full_avg60(mem_psi.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            pass
        slices[uid] = {"anon_bytes": anon_bytes, "psi_full_avg60": psi_full_avg60}
    return slices


def collect_procs() -> List[Dict[str, Any]]:
    my_pid = os.getpid()
    proc = subprocess.run(
        ["ps", "-eo", "pid=,ppid=,uid=,etimes=,cputime=,pcpu=,rss=,stat=,tty=,comm=,args="],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    rows: List[Dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        parts = line.strip().split(None, 10)
        if len(parts) < 11:
            continue
        try:
            pid = int(parts[0])
            if pid == my_pid:
                continue
            rows.append({
                "pid": pid,
                "ppid": int(parts[1]),
                "uid": int(parts[2]),
                "etimes": int(parts[3]),
                "cputime_sec": parse_cputime_sec(parts[4]),
                "pcpu": float(parts[5]),
                "rss_bytes": int(parts[6]) * 1024,
                "stat": parts[7],
                "tty": parts[8],
                "comm": parts[9],
                "args": parts[10],
            })
        except ValueError:
            continue
    return rows


def _build_index(procs: Sequence[Dict[str, Any]]) -> Tuple[Dict[int, Dict[str, Any]], Dict[int, List[int]]]:
    by_pid: Dict[int, Dict[str, Any]] = {}
    children: Dict[int, List[int]] = {}
    for rec in procs:
        pid = int(rec["pid"])
        ppid = int(rec["ppid"])
        by_pid[pid] = rec
        children.setdefault(ppid, []).append(pid)
    return by_pid, children


def _descendants(root_pid: int, children: Dict[int, List[int]]) -> List[int]:
    vis: List[int] = []
    stack = list(children.get(root_pid, []))
    seen: Set[int] = set()
    while stack:
        cid = stack.pop()
        if cid in seen:
            continue
        seen.add(cid)
        vis.append(cid)
        stack.extend(children.get(cid, []))
    return vis


def _has_ood_ancestor(pid: int, by_pid: Dict[int, Dict[str, Any]]) -> bool:
    cur = pid
    hop = 0
    while cur in by_pid and hop < 32:
        hop += 1
        rec = by_pid[cur]
        comm = str(rec.get("comm") or "")
        args = str(rec.get("args") or "")
        if comm in {"nginx", "passenger"} or any(m in args for m in OOD_MARKERS):
            return True
        nxt = int(rec.get("ppid") or 0)
        if nxt <= 1 or nxt == cur:
            break
        cur = nxt
    return False


def _is_protected_proc(rec: Dict[str, Any], by_pid: Dict[int, Dict[str, Any]]) -> bool:
    pid = int(rec["pid"])
    comm = str(rec.get("comm") or "")
    args = str(rec.get("args") or "")
    if comm in PROTECTED_COMMS:
        return True
    if any(m in args for m in IDE_SERVER_MARKERS):
        return True
    if _has_ood_ancestor(pid, by_pid):
        return True
    return False


def _is_detached_orphan(pid: int, by_pid: Dict[int, Dict[str, Any]]) -> bool:
    rec = by_pid.get(pid)
    if not rec:
        return False
    tty = str(rec.get("tty") or "?")
    if tty and tty != "?":
        return False
    cur = int(rec.get("ppid") or 0)
    hop = 0
    while cur in by_pid and hop < 32:
        hop += 1
        anc = by_pid[cur]
        acom = str(anc.get("comm") or "")
        aargs = str(anc.get("args") or "")
        if acom in SESSION_HOST_COMMS or any(m in aargs for m in IDE_SERVER_MARKERS):
            return False
        if acom in {"nginx", "passenger"} or any(m in aargs for m in OOD_MARKERS):
            return False
        nxt = int(anc.get("ppid") or 0)
        if nxt <= 1 or nxt == cur:
            break
        cur = nxt
    return True


def _read_proc_fd_targets(pid: int, limit: int = SCAN_FD_READ_LIMIT) -> List[str]:
    targets: List[str] = []
    cwd_path = Path(f"/proc/{pid}/cwd")
    try:
        targets.append(os.readlink(cwd_path))
    except OSError:
        pass
    fd_dir = Path(f"/proc/{pid}/fd")
    try:
        for idx, entry in enumerate(fd_dir.iterdir()):
            if idx >= limit:
                break
            try:
                targets.append(os.readlink(entry))
            except OSError:
                continue
    except OSError:
        pass
    return targets


def _split_args_safe(args: str) -> List[str]:
    try:
        return shlex.split(args)
    except ValueError:
        return args.split()


def _path_hits_storage_prefix(raw_path: str, prefixes: Sequence[str]) -> bool:
    p = (raw_path or "").strip()
    if not p.startswith("/"):
        return False
    if p == "/mnt":
        return True
    for pref in prefixes:
        if p == pref or p.startswith(pref if pref.endswith("-") else (pref.rstrip("/") + "/")):
            return True
    return False


def _scan_target_risk(
    rec: Dict[str, Any],
    fd_targets: Sequence[str],
    by_pid: Dict[int, Dict[str, Any]],
) -> Optional[str]:
    comm = str(rec.get("comm") or "")
    if comm not in SCAN_COMMS:
        return None
    pid = int(rec["pid"])
    args = str(rec.get("args") or "")
    if any(m in args for m in IDE_SERVER_MARKERS) or _has_ood_ancestor(pid, by_pid):
        return None

    tokens = _split_args_safe(args)
    tok_set = set(tokens[1:])
    has_xdev = bool(tok_set & ROOT_SCAN_XDEV_FLAGS)
    small_maxdepth = False
    for idx, tok in enumerate(tokens[1:], start=1):
        if tok == "-maxdepth" and idx + 1 < len(tokens):
            try:
                if int(tokens[idx + 1]) in SAFE_FIND_MAXDEPTH:
                    small_maxdepth = True
            except ValueError:
                pass
        elif tok.startswith("-maxdepth="):
            try:
                if int(tok.split("=", 1)[1]) in SAFE_FIND_MAXDEPTH:
                    small_maxdepth = True
            except ValueError:
                pass

    if not has_xdev and not (comm == "find" and small_maxdepth):
        for tok in tokens[1:]:
            if tok in {"/", "/*"}:
                return "root_scan_no_xdev"

    for tok in tokens[1:]:
        if tok.startswith("-"):
            continue
        if _path_hits_storage_prefix(tok, PROTECTED_STORAGE_PREFIXES):
            return "shared_pool_scan"

    for target in fd_targets:
        if _path_hits_storage_prefix(target, PROTECTED_FD_PREFIXES):
            return "shared_pool_scan"
    return None


def find_runaway_storage_scans(
    procs: Sequence[Dict[str, Any]],
    admin_uids: Set[int],
    fd_reader: Callable[[int], List[str]] = _read_proc_fd_targets,
    pwuid_fn: Callable[[int], Any] = pwd.getpwuid,
) -> Tuple[List[Dict[str, Any]], int]:
    """Return (actionable_hits, observed_risk_scan_count)."""
    by_pid, children = _build_index(procs)
    hits: List[Dict[str, Any]] = []
    observed = 0
    for rec in procs:
        uid = int(rec.get("uid") or 0)
        if uid < 2000 or uid in admin_uids:
            continue
        comm = str(rec.get("comm") or "")
        if comm not in SCAN_COMMS:
            continue
        pid = int(rec["pid"])
        fd_targets = fd_reader(pid)
        risk = _scan_target_risk(rec, fd_targets, by_pid)
        if not risk:
            continue
        observed += 1
        etimes = int(rec.get("etimes") or 0)
        is_orphan = _is_detached_orphan(pid, by_pid)
        kind: Optional[str] = None
        if is_orphan and etimes >= ORPHAN_SCAN_KILL_SEC:
            kind = "orphan_scan"
        elif etimes >= ACTIVE_POOL_SCAN_KILL_SEC:
            kind = "active_pool_scan"
        if not kind:
            continue

        kill_pids: Set[int] = {pid}
        for d in _descendants(pid, children):
            drec = by_pid.get(d)
            if drec and int(drec.get("uid") or 0) == uid and not _is_protected_proc(drec, by_pid):
                kill_pids.add(d)
        hits.append({
            "pid": pid,
            "uid": uid,
            "username": resolve_username(uid, pwuid_fn=pwuid_fn),
            "comm": comm,
            "args": str(rec.get("args") or ""),
            "etimes": etimes,
            "kind": kind,
            "risk": risk,
            "kill_pids": sorted(kill_pids),
        })
    return hits, observed


def _is_container_compute_proc(rec: Dict[str, Any]) -> bool:
    comm = str(rec.get("comm") or "")
    args = str(rec.get("args") or "")
    if "Apptainer runtime parent" in args:
        return True
    if comm not in CONTAINER_COMMS:
        return False
    tokens = args.split()
    for tok in tokens[1:]:
        if tok.startswith("-"):
            continue
        if tok in ALLOWED_APPTAINER_SUBCMDS:
            return False
        break
    return True


def count_stuck_sshd_priv(procs: Sequence[Dict[str, Any]], min_sec: int = STUCK_SSHD_MIN_SEC) -> int:
    by_pid, children = _build_index(procs)
    stuck = 0
    for pid, rec in by_pid.items():
        if rec.get("uid") is None or int(rec["uid"]) != 0:
            continue
        if str(rec.get("comm") or "") != "sshd":
            continue
        args = str(rec.get("args") or "")
        if "[priv]" not in args or not STUCK_PRIV_RE.match(args):
            continue
        if int(rec.get("etimes") or 0) < min_sec:
            continue
        desc = _descendants(pid, children)
        has_worker = any(
            d in by_pid and int(by_pid[d].get("uid") or 0) != 0 and str(by_pid[d].get("comm") or "") == "sshd"
            for d in desc
        )
        if not has_worker:
            stuck += 1
    return stuck


def find_violating_compute_pids(
    uid: int,
    procs: Sequence[Dict[str, Any]],
    anon_bytes: int,
) -> Tuple[List[Dict[str, Any]], List[int], List[str]]:
    """返回 (root_violators, kill_pids_sorted, reasons)。"""
    by_pid, children = _build_index(procs)
    user_procs = [p for p in procs if p.get("uid") is not None and int(p["uid"]) == uid]
    unprotected_by_pid: Dict[int, Dict[str, Any]] = {}
    for rec in user_procs:
        if not _is_protected_proc(rec, by_pid):
            unprotected_by_pid[int(rec["pid"])] = rec

    matched_roots: Set[int] = set()
    reasons: List[str] = []

    def subtree_stats(rpid: int) -> Tuple[int, int]:
        total_rss = int(unprotected_by_pid[rpid].get("rss_bytes") or 0)
        max_cpu = int(unprotected_by_pid[rpid].get("cputime_sec") or 0)
        for d in _descendants(rpid, children):
            drec = unprotected_by_pid.get(d)
            if not drec:
                continue
            total_rss += int(drec.get("rss_bytes") or 0)
            max_cpu = max(max_cpu, int(drec.get("cputime_sec") or 0))
        return total_rss, max_cpu

    for pid, rec in unprotected_by_pid.items():
        etimes = int(rec.get("etimes") or 0)
        pcpu = float(rec.get("pcpu") or 0.0)
        cputime = int(rec.get("cputime_sec") or 0)
        tree_rss, _ = subtree_stats(pid)

        hit = False
        if cputime >= CPU_TIME_THRESHOLD_SEC and (pcpu >= ACTIVE_PCPU_THRESHOLD or tree_rss >= ACTIVE_RSS_BYTES):
            hit = True
            reasons.append(f"cpu>={CPU_TIME_THRESHOLD_SEC}s(pid={pid})")
        elif tree_rss >= PROC_TREE_RSS_THRESHOLD_BYTES:
            hit = True
            reasons.append(f"rss>={PROC_TREE_RSS_THRESHOLD_BYTES // GIB}GiB(pid={pid})")
        elif _is_container_compute_proc(rec) and etimes >= CONTAINER_MIN_ELAPSED_SEC and (
            cputime >= CONTAINER_CPU_THRESHOLD_SEC or tree_rss >= CONTAINER_RSS_THRESHOLD_BYTES
        ):
            hit = True
            reasons.append(f"container_compute(pid={pid})")

        if hit:
            matched_roots.add(pid)

    # 若匿名内存 >= 6GiB，补纳入 >= 512MiB 的非白名单大进程，避免分散多进程绕过单树阈值
    if anon_bytes >= SLICE_ANON_THRESHOLD_BYTES:
        large_unprot = [
            pid for pid, rec in unprotected_by_pid.items()
            if int(rec.get("rss_bytes") or 0) >= ACTIVE_RSS_BYTES
        ]
        if large_unprot:
            reasons.append(f"slice_anon={anon_bytes // MIB}MiB")
            matched_roots.update(large_unprot)

    if not matched_roots:
        return [], [], []

    # 去重为最顶层命中根进程
    top_roots: Set[int] = set()
    for pid in matched_roots:
        cur = int(by_pid[pid].get("ppid") or 0)
        has_matched_anc = False
        hop = 0
        while cur in by_pid and hop < 32:
            hop += 1
            if cur in matched_roots:
                has_matched_anc = True
                break
            nxt = int(by_pid[cur].get("ppid") or 0)
            if nxt <= 1 or nxt == cur:
                break
            cur = nxt
        if not has_matched_anc:
            top_roots.add(pid)

    kill_pids: Set[int] = set()
    for rpid in top_roots:
        kill_pids.add(rpid)
        for d in _descendants(rpid, children):
            if d in unprotected_by_pid:
                kill_pids.add(d)

    root_recs = [unprotected_by_pid[p] for p in sorted(top_roots)]
    return root_recs, sorted(kill_pids), sorted(set(reasons))


def evaluate_user_transition(
    now_ts: int,
    uid: int,
    username: str,
    prev: Dict[str, Any],
    anon_bytes: int,
    psi_full_avg60: float,
    root_violators: Sequence[Dict[str, Any]],
    kill_pids: Sequence[int],
    reasons: Sequence[str],
) -> Tuple[Dict[str, Any], str]:
    """纯状态转移函数。返回 (next_user_state, action)，action in {'none','throttle','kill','restore'}."""
    st: Dict[str, Any] = {
        "username": username,
        "state": str(prev.get("state") or "normal"),
        "breach_since_ts": prev.get("breach_since_ts"),
        "throttled_since_ts": prev.get("throttled_since_ts"),
        "psi_breach_since_ts": prev.get("psi_breach_since_ts"),
        "clean_since_ts": prev.get("clean_since_ts"),
        "last_kill_ts": prev.get("last_kill_ts"),
        "last_kill_notify_ts": prev.get("last_kill_notify_ts"),
        "kill_count": int(prev.get("kill_count") or 0),
        "last_reasons": list(reasons[:6]),
        "anon_bytes": int(anon_bytes),
        "psi_full_avg60": round(float(psi_full_avg60), 2),
    }

    has_violation = bool(kill_pids)
    psi_fast = has_violation and psi_full_avg60 >= PSI_FAST_THRESHOLD and anon_bytes >= PSI_FAST_ANON_BYTES

    if not has_violation:
        st["breach_since_ts"] = None
        st["psi_breach_since_ts"] = None
        if st["state"] == "throttled":
            if st["clean_since_ts"] is None:
                st["clean_since_ts"] = now_ts
            if (now_ts - int(st["clean_since_ts"])) >= RECOVER_CLEAN_SEC:
                st["state"] = "normal"
                st["throttled_since_ts"] = None
                st["clean_since_ts"] = None
                return st, "restore"
        else:
            st["clean_since_ts"] = None
        return st, "none"

    # 当前存在违规
    st["clean_since_ts"] = None
    if st["breach_since_ts"] is None:
        st["breach_since_ts"] = now_ts
    if psi_fast:
        if st["psi_breach_since_ts"] is None:
            st["psi_breach_since_ts"] = now_ts
    else:
        st["psi_breach_since_ts"] = None

    # 快轨熔断：PSI full avg60 >= 50% 且 anon >= 4GiB 且违规持续 >= 3 min
    if psi_fast and (now_ts - int(st["psi_breach_since_ts"])) >= PSI_FAST_DEBOUNCE_SEC:
        if st["last_kill_ts"] is None or (now_ts - int(st["last_kill_ts"])) >= PSI_FAST_DEBOUNCE_SEC:
            st["state"] = "throttled"
            st["throttled_since_ts"] = st["throttled_since_ts"] or now_ts
            st["breach_since_ts"] = None
            st["psi_breach_since_ts"] = None
            st["last_kill_ts"] = now_ts
            st["kill_count"] += 1
            return st, "kill"

    if st["state"] == "normal":
        if (now_ts - int(st["breach_since_ts"])) >= THROTTLE_DEBOUNCE_SEC:
            st["state"] = "throttled"
            st["throttled_since_ts"] = now_ts
            return st, "throttle"
        return st, "none"

    # state == "throttled": 降频后需连续违规 >= 10 min（且距上次降频/kill >= 10 min）才强杀
    ref_ts = int(st["breach_since_ts"])
    if st["throttled_since_ts"] is not None:
        ref_ts = max(ref_ts, int(st["throttled_since_ts"]))
    if st["last_kill_ts"] is not None:
        ref_ts = max(ref_ts, int(st["last_kill_ts"]))
    if (now_ts - ref_ts) >= THROTTLE_TO_KILL_SEC:
        st["breach_since_ts"] = None
        st["psi_breach_since_ts"] = None
        st["last_kill_ts"] = now_ts
        st["kill_count"] += 1
        return st, "kill"
    return st, "none"


def terminate_pids(pids: Sequence[int], grace_sec: float = 5.0) -> int:
    alive: List[int] = []
    for pid in pids:
        try:
            os.kill(int(pid), signal.SIGTERM)
            alive.append(int(pid))
        except (ProcessLookupError, PermissionError, OSError):
            pass
    if not alive:
        return 0
    deadline = time.monotonic() + grace_sec
    while time.monotonic() < deadline:
        rem = [p for p in alive if Path(f"/proc/{p}").exists()]
        if not rem:
            return len(alive)
        time.sleep(0.2)
    for pid in alive:
        if Path(f"/proc/{pid}").exists():
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
    return len(alive)


def atomic_write_text(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def load_state(state_path: Path) -> Dict[str, Any]:
    if not state_path.is_file():
        return {
            "schema_version": 1,
            "kills_total": 0,
            "orphan_scan_kills_total": 0,
            "sssd_recoveries_total": 0,
            "users": {},
            "history": [],
        }
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("state not dict")
        data.setdefault("schema_version", 1)
        data.setdefault("kills_total", 0)
        data.setdefault("orphan_scan_kills_total", 0)
        data.setdefault("sssd_recoveries_total", 0)
        data.setdefault("users", {})
        data.setdefault("history", [])
        return data
    except (OSError, ValueError):
        return {
            "schema_version": 1,
            "kills_total": 0,
            "orphan_scan_kills_total": 0,
            "sssd_recoveries_total": 0,
            "users": {},
            "history": [],
        }


def save_state(state_path: Path, state: Dict[str, Any]) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(state_path.parent, 0o700)
    if len(state.get("history") or []) > HISTORY_LIMIT:
        state["history"] = state["history"][-HISTORY_LIMIT:]
    atomic_write_text(state_path, json.dumps(state, ensure_ascii=False, indent=2) + "\n", mode=0o600)


def _prom_escape(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "")


def measure_rootfs_unlinked_open_bytes(
    root_path: str = "/",
    proc_root: Path = Path("/proc"),
    max_fds_per_proc: int = 2048,
    pids_override: Optional[Sequence[int]] = None,
    stat_fn: Callable[[Any], os.stat_result] = os.stat,
    readlink_fn: Callable[[Any], str] = os.readlink,
) -> Tuple[int, int]:
    """Count deduplicated bytes and files of deleted-but-open regular files on rootfs (dcache-prefiltered)."""
    if not proc_root.is_dir():
        return 0, 0
    try:
        root_dev = stat_fn(root_path).st_dev
    except OSError:
        return 0, 0

    if pids_override is not None:
        pid_dirs = [proc_root / str(int(p)) for p in pids_override]
    else:
        try:
            pid_dirs = [e for e in proc_root.iterdir() if e.name.isdigit()]
        except OSError:
            return 0, 0

    seen: Dict[Tuple[int, int], int] = {}
    for pdir in pid_dirs:
        fd_dir = pdir / "fd"
        try:
            entries = os.scandir(fd_dir)
        except OSError:
            continue
        with entries:
            for idx, entry in enumerate(entries):
                if idx >= max_fds_per_proc:
                    break
                try:
                    target = readlink_fn(entry.path)
                except OSError:
                    continue
                if not target.endswith(" (deleted)"):
                    continue
                try:
                    st = stat_fn(entry.path)
                except OSError:
                    continue
                if st.st_dev == root_dev and st.st_nlink == 0 and stat.S_ISREG(st.st_mode) and st.st_size > 0:
                    seen[(int(st.st_dev), int(st.st_ino))] = int(st.st_size)
    return sum(seen.values()), len(seen)


def render_prom_metrics(
    now_ts: int,
    throttled_users: int,
    stuck_sshd_priv: int,
    kills_total: int,
    user_metrics: Sequence[Dict[str, Any]],
    orphan_scan_kills_total: int = 0,
    active_pool_scans: int = 0,
    nss_sssd_up: int = 1,
    sssd_recoveries_total: int = 0,
    rootfs_unlinked_open_bytes: int = 0,
    rootfs_unlinked_open_files: int = 0,
) -> str:
    lines = [
        "# HELP opl_edge_login_guard_timestamp_seconds Unix timestamp of last opl-edge-login-guard run.",
        "# TYPE opl_edge_login_guard_timestamp_seconds gauge",
        f"opl_edge_login_guard_timestamp_seconds {now_ts}",
        "# HELP opl_edge_login_guard_throttled_users Number of non-admin user slices currently throttled.",
        "# TYPE opl_edge_login_guard_throttled_users gauge",
        f"opl_edge_login_guard_throttled_users {throttled_users}",
        "# HELP opl_edge_login_guard_stuck_sshd_priv_total Workerless sshd [priv] processes stuck >=45s.",
        "# TYPE opl_edge_login_guard_stuck_sshd_priv_total gauge",
        f"opl_edge_login_guard_stuck_sshd_priv_total {stuck_sshd_priv}",
        "# HELP opl_edge_login_guard_kills_total Cumulative runaway edge compute process terminations.",
        "# TYPE opl_edge_login_guard_kills_total counter",
        f"opl_edge_login_guard_kills_total {kills_total}",
        "# HELP opl_edge_login_guard_orphan_scan_kills_total Cumulative runaway orphan/storage-pool scan process terminations.",
        "# TYPE opl_edge_login_guard_orphan_scan_kills_total counter",
        f"opl_edge_login_guard_orphan_scan_kills_total {orphan_scan_kills_total}",
        "# HELP opl_edge_login_guard_active_pool_scans Current risky root/shared-pool scan processes observed.",
        "# TYPE opl_edge_login_guard_active_pool_scans gauge",
        f"opl_edge_login_guard_active_pool_scans {active_pool_scans}",
        "# HELP opl_edge_login_guard_nss_sssd_up Whether edge FreeIPA SSSD/NSS resolution is healthy (1=up, 0=down).",
        "# TYPE opl_edge_login_guard_nss_sssd_up gauge",
        f"opl_edge_login_guard_nss_sssd_up {int(bool(nss_sssd_up))}",
        "# HELP opl_edge_login_guard_sssd_recoveries_total Cumulative automatic sssd.service restarts that restored NSS resolution.",
        "# TYPE opl_edge_login_guard_sssd_recoveries_total counter",
        f"opl_edge_login_guard_sssd_recoveries_total {int(sssd_recoveries_total)}",
        "# HELP opl_edge_rootfs_unlinked_open_bytes Deduplicated bytes of deleted-but-open regular files on root filesystem.",
        "# TYPE opl_edge_rootfs_unlinked_open_bytes gauge",
        f"opl_edge_rootfs_unlinked_open_bytes {int(rootfs_unlinked_open_bytes)}",
        "# HELP opl_edge_rootfs_unlinked_open_files Deduplicated count of deleted-but-open regular files on root filesystem.",
        "# TYPE opl_edge_rootfs_unlinked_open_files gauge",
        f"opl_edge_rootfs_unlinked_open_files {int(rootfs_unlinked_open_files)}",
        "# HELP opl_edge_user_slice_anon_bytes Anonymous memory bytes (excludes SFTP file cache) in user-<uid>.slice.",
        "# TYPE opl_edge_user_slice_anon_bytes gauge",
        "# HELP opl_edge_user_slice_memory_psi_full_avg60 Memory PSI full avg60 percent in user-<uid>.slice.",
        "# TYPE opl_edge_user_slice_memory_psi_full_avg60 gauge",
        "# HELP opl_edge_user_slice_throttled Whether user-<uid>.slice is currently throttled (1=yes, 0=no).",
        "# TYPE opl_edge_user_slice_throttled gauge",
    ]
    for item in sorted(user_metrics, key=lambda x: x["username"]):
        u = _prom_escape(item["username"])
        lines.append(f'opl_edge_user_slice_anon_bytes{{user="{u}"}} {int(item["anon_bytes"])}')
        lines.append(f'opl_edge_user_slice_memory_psi_full_avg60{{user="{u}"}} {float(item["psi_full_avg60"]):.2f}')
        lines.append(f'opl_edge_user_slice_throttled{{user="{u}"}} {1 if item["throttled"] else 0}')
    return "\n".join(lines) + "\n"


def _format_cmd_summary(recs: Sequence[Dict[str, Any]]) -> str:
    parts = []
    for r in recs[:5]:
        parts.append(f"PID {r['pid']} ({r['comm']}, {r['rss_bytes'] // MIB} MiB, CPU {r['cputime_sec'] // 60}m)")
    return "；".join(parts) or "未知进程"


def _safe_pwnam_uid(name: str, pwnam_fn: Callable[[str], Any]) -> Optional[int]:
    try:
        return int(pwnam_fn(name).pw_uid)
    except (KeyError, AttributeError, ValueError, TypeError):
        return None


def run_once(
    dry_run: bool = False,
    state_dir: Path = Path(DEFAULT_STATE_DIR),
    prom_out: Path = Path(DEFAULT_PROM_OUT),
    cgroup_user_dir: Path = Path(DEFAULT_CGROUP_USER_DIR),
    member_dir_path: Path = Path(DEFAULT_MEMBER_DIR),
    pools_map_path: Path = Path(DEFAULT_PRIMARY_POOLS_MAP),
    passwd_path: Path = Path(DEFAULT_LOCAL_PASSWD_PATH),
    runner: RunnerFn = default_runner,
    notify_fn: NotifyFn = default_notify,
    now_ts: Optional[int] = None,
    pwnam_fn: Callable[[str], Any] = pwd.getpwnam,
    pwuid_fn: Callable[[int], Any] = pwd.getpwuid,
    check_sssd_unit: bool = True,
    procs_override: Optional[Sequence[Dict[str, Any]]] = None,
    sssd_reprobe_delay_sec: float = 1.0,
    rootfs_unlinked_probe: Optional[Callable[[], Tuple[int, int]]] = None,
) -> Dict[str, Any]:
    ts = int(time.time()) if now_ts is None else int(now_ts)
    state_path = state_dir / "state.json"
    state = load_state(state_path)
    slices = read_user_slices(cgroup_user_dir)
    procs = list(procs_override) if procs_override is not None else collect_procs()
    stuck_sshd = count_stuck_sshd_priv(procs)

    users_state: Dict[str, Any] = state.setdefault("users", {})
    history: List[Dict[str, Any]] = state.setdefault("history", [])
    kills_total = int(state.get("kills_total") or 0)
    orphan_scan_kills_total = int(state.get("orphan_scan_kills_total") or 0)
    sssd_recoveries_total = int(state.get("sssd_recoveries_total") or 0)
    actions_taken: List[Dict[str, Any]] = []

    # Probe FreeIPA SSSD/NSS health first; restart sssd with cooldown to prevent OOD HTTP 404 & SSH lockout
    local_users, local_uids = load_local_passwd_users(passwd_path)
    expected_ipa_users = load_expected_ipa_users(pools_map_path, member_dir_path, local_users=local_users)
    nss_up, nss_reason = probe_nss_sssd_health(
        expected_ipa_users,
        active_slice_uids=list(slices.keys()),
        local_uids=local_uids,
        pwnam_fn=pwnam_fn,
        pwuid_fn=pwuid_fn,
        runner=runner,
        check_unit=check_sssd_unit,
    )
    if nss_up == 0:
        last_rec_ts = state.get("last_sssd_recover_ts")
        if last_rec_ts is None or (ts - int(last_rec_ts)) >= SSSD_RECOVER_COOLDOWN_SEC:
            sssd_act: Dict[str, Any] = {
                "ts": ts,
                "uid": 0,
                "username": "system",
                "action": "sssd_restart",
                "reasons": [nss_reason],
                "dry_run": dry_run,
            }
            actions_taken.append(sssd_act)
            if not dry_run:
                rst_res = runner(["systemctl", "restart", "sssd.service"], 15)
                state["last_sssd_recover_ts"] = ts
                if sssd_reprobe_delay_sec > 0:
                    time.sleep(sssd_reprobe_delay_sec)
                post_up, post_reason = probe_nss_sssd_health(
                    expected_ipa_users,
                    active_slice_uids=list(slices.keys()),
                    local_uids=local_uids,
                    pwnam_fn=pwnam_fn,
                    pwuid_fn=pwuid_fn,
                    runner=runner,
                    check_unit=check_sssd_unit,
                )
                nss_up = post_up
                sssd_act["restart_rc"] = rst_res.returncode
                sssd_act["recovered"] = (post_up == 1)
                if post_up == 1:
                    sssd_recoveries_total += 1
                else:
                    sssd_act["post_reason"] = post_reason
                history.append(sssd_act)
                last_sn_ts = state.get("last_sssd_notify_ts")
                if post_up == 0 or last_sn_ts is None or (ts - int(last_sn_ts)) >= SSSD_NOTIFY_COOLDOWN_SEC:
                    if post_up == 1:
                        notify_fn({
                            "username": SSSD_NOTIFY_USER,
                            "alertname": "EdgeSssdAutoRecovered",
                            "severity": "warning",
                            "bypass_cooldown": False,
                            "subject": f"[{BRAND_SHORT} 登录节点护栏] SSSD/NSS 域账号解析异常已自动重启恢复",
                            "body_text": (
                                f"登录节点 {EDGE_HOST} 检测到 FreeIPA SSSD/NSS 域账号解析异常（原因：{nss_reason}），"
                                "已自动执行 `systemctl restart sssd.service` 并确认 NSS 账号解析恢复正常（OOD /pun/sys/dashboard 与成员 SSH 登录已解除阻断）。\n\n"
                                "建议稍后查看 `journalctl -u sssd -n 100` 复核本次 SSSD 失活或离线原因。"
                            ),
                        })
                    else:
                        notify_fn({
                            "username": SSSD_NOTIFY_USER,
                            "alertname": "EdgeSssdRecoveryFailed",
                            "severity": "critical",
                            "bypass_cooldown": True,
                            "subject": f"[{BRAND_SHORT} 登录节点护栏] SSSD/NSS 域账号解析失效且自动重启未恢复",
                            "body_text": (
                                f"登录节点 {EDGE_HOST} 检测到 FreeIPA SSSD/NSS 域账号解析失败（触发原因：{nss_reason}；重启后状态：{post_reason}，rc={rst_res.returncode}）。\n"
                                f"当前 OOD `/pun/sys/dashboard`（`ood-user-map.py`）将返回 HTTP 404 且普通成员 SSH 登录受阻，请立即检查 `{EDGE_HOST}` `sssd.service` 与 `{CONTROL_PLANE_HOSTS_LABEL}` FreeIPA 服务状态。"
                            ),
                        })
                    state["last_sssd_notify_ts"] = ts

    admin_uids = load_admin_uids(member_dir_path, uid_lookup=lambda u: _safe_pwnam_uid(u, pwnam_fn))

    # Check orphan / runaway shared-pool recursive scans independently of cgroup slice list
    scan_hits, active_pool_scans = find_runaway_storage_scans(procs, admin_uids, pwuid_fn=pwuid_fn)
    for hit in scan_hits:
        rec_info = {
            "ts": ts,
            "uid": hit["uid"],
            "username": hit["username"],
            "action": hit["kind"],
            "reasons": [hit["risk"], f"etimes={hit['etimes']}s", f"pid={hit['pid']}"],
            "kill_pids": hit["kill_pids"],
            "cmd": hit["args"][:240],
            "dry_run": dry_run,
        }
        actions_taken.append(rec_info)
        if not dry_run:
            killed = terminate_pids(hit["kill_pids"], grace_sec=3.0)
            orphan_scan_kills_total += max(killed, 0)
            ust = users_state.setdefault(str(hit["uid"]), {"username": hit["username"], "state": "normal"})
            last_sn = ust.get("last_scan_notify_ts")
            if last_sn is None or (ts - int(last_sn)) >= SCAN_NOTIFY_COOLDOWN_SEC:
                notify_fn({
                    "username": hit["username"],
                    "alertname": "EdgeLoginOrphanScanTerminated",
                    "severity": "warning",
                    "bypass_cooldown": False,
                    "subject": f"[{BRAND_SHORT} 登录节点护栏] 已自动终止全盘/共享存储池递归扫描进程",
                    "body_text": (
                        f"登录节点 {EDGE_HOST} 检测到你的账号（{hit['username']}）运行了高风险的"
                        f"{'断线孤儿' if hit['kind'] == 'orphan_scan' else '长耗时'}扫描进程"
                        f"（PID {hit['pid']}，已运行 {hit['etimes'] // 60} 分钟，规则 {hit['risk']}）：\n"
                        f"  {hit['args'][:240]}\n\n"
                        "此类未限制挂载边界的 `find /` 或 `du` 会跨入百 TB 级 NFS 归档池，严重拖垮磁盘阵列重建与全组读写。\n"
                        "系统已自动终止该扫描进程（不影响你的 SSH/tmux 会话、SFTP 传输、Slurm 作业及数据）。\n\n"
                        "推荐替代方式：\n"
                        "1. 查容量水位：df -h（分布式文件系统目录字节数请查询其配额/元数据属性）\n"
                        "2. 查冷归档：使用归档检索工具或限定具体子目录并加 -maxdepth 2\n"
                        "3. 全盘找本地文件：务必加 -xdev（如 find / -xdev -maxdepth 4 ...）"
                    ),
                })
                ust["last_scan_notify_ts"] = ts
            rec_info["killed"] = killed
            history.append(rec_info)

    # 汇总活跃 slice 与历史仍处于 throttled 的用户
    candidate_uids: Set[int] = set(slices.keys())
    for k, udata in users_state.items():
        if k.isdigit() and str(udata.get("state") or "") == "throttled":
            candidate_uids.add(int(k))

    user_metrics: List[Dict[str, Any]] = []
    throttled_count = 0

    for uid in sorted(candidate_uids):
        username = resolve_username(uid, pwuid_fn=pwuid_fn)
        sinfo = slices.get(uid, {"anon_bytes": 0, "psi_full_avg60": 0.0})
        anon_bytes = int(sinfo["anon_bytes"])
        psi_avg60 = float(sinfo["psi_full_avg60"])

        if uid in admin_uids:
            if uid in slices:
                user_metrics.append({
                    "username": username,
                    "anon_bytes": anon_bytes,
                    "psi_full_avg60": psi_avg60,
                    "throttled": False,
                })
            continue

        root_violators, kill_pids, reasons = find_violating_compute_pids(uid, procs, anon_bytes)
        prev = users_state.get(str(uid)) or {}
        next_st, action = evaluate_user_transition(
            now_ts=ts,
            uid=uid,
            username=username,
            prev=prev,
            anon_bytes=anon_bytes,
            psi_full_avg60=psi_avg60,
            root_violators=root_violators,
            kill_pids=kill_pids,
            reasons=reasons,
        )

        if action != "none":
            rec_info = {
                "ts": ts,
                "uid": uid,
                "username": username,
                "action": action,
                "reasons": reasons,
                "kill_pids": kill_pids,
                "anon_mib": anon_bytes // MIB,
                "psi_full_avg60": round(psi_avg60, 2),
                "dry_run": dry_run,
            }
            actions_taken.append(rec_info)

            if not dry_run:
                if action == "throttle":
                    runner(["systemctl", "set-property", "--runtime", f"user-{uid}.slice", f"CPUQuota={THROTTLE_CPU_QUOTA}"], 10)
                    notify_fn({
                        "username": username,
                        "alertname": "EdgeLoginComputeThrottle",
                        "severity": "warning",
                        "bypass_cooldown": False,
                        "subject": f"[{BRAND_SHORT} 登录节点护栏] 检测到重计算，已临时降频至 1 核",
                        "body_text": (
                            f"登录节点 {EDGE_HOST} 检测到你的账号（{username}）存在超出登录节点规范的计算负载"
                            f"（匿名内存 {anon_bytes // MIB} MiB，内存 PSI {psi_avg60:.1f}%）：{_format_cmd_summary(root_violators)}。\n\n"
                            f"系统已自动将你在登录节点的 CPU 配额临时降频至 {THROTTLE_CPU_QUOTA}（1 核）。"
                            "若持续超过 10 分钟或触发高内存压力（PSI>=50% 且匿名内存>=4 GiB），系统将自动终止该违规计算进程树（不会影响你的 SFTP/rsync 文件传输、Slurm 计算节点作业与共享数据）。\n\n"
                            "请立即改用计算节点执行：\n"
                            "1. 持久调试终端：opl-dev up && opl-dev ssh\n"
                            "2. 交互/批处理：srun / sbatch\n"
                            f"3. 图形化 RStudio/Jupyter：{PORTAL_BASE_URL}"
                        ),
                    })
                    history.append(rec_info)
                elif action == "kill":
                    killed = terminate_pids(kill_pids, grace_sec=5.0)
                    runner(["systemctl", "set-property", "--runtime", f"user-{uid}.slice", f"CPUQuota={THROTTLE_CPU_QUOTA}"], 10)
                    kills_total += killed
                    last_kn = next_st.get("last_kill_notify_ts")
                    if last_kn is None or (ts - int(last_kn)) >= KILL_NOTIFY_COOLDOWN_SEC:
                        notify_fn({
                            "username": username,
                            "alertname": "EdgeLoginComputeTerminated",
                            "severity": "critical",
                            "bypass_cooldown": True,
                            "subject": f"[{BRAND_SHORT} 登录节点护栏] 已自动终止违规重计算进程",
                            "body_text": (
                                f"登录节点 {EDGE_HOST} 检测到你的账号（{username}）持续运行重计算或引发高内存窒息"
                                f"（匿名内存 {anon_bytes // MIB} MiB，内存 PSI {psi_avg60:.1f}%），"
                                f"已自动终止 {killed} 个违规计算进程：{_format_cmd_summary(root_violators)}。\n\n"
                                "你的共享存储数据、SFTP 传输及 Slurm 计算节点作业均不受影响。合规 30 分钟后配额将自动恢复。\n\n"
                                "请改用计算节点：\n"
                                "1. 持久调试：opl-dev up && opl-dev ssh\n"
                                "2. 作业提交：srun / sbatch\n"
                                f"3. 图形工作台：{PORTAL_BASE_URL}"
                            ),
                        })
                        next_st["last_kill_notify_ts"] = ts
                    rec_info["killed"] = killed
                    history.append(rec_info)
                elif action == "restore":
                    runner(["systemctl", "set-property", "--runtime", f"user-{uid}.slice", f"CPUQuota={NORMAL_CPU_QUOTA}"], 10)
                    history.append(rec_info)

        if not dry_run:
            users_state[str(uid)] = next_st
        is_throttled = (next_st["state"] == "throttled")
        if is_throttled:
            throttled_count += 1
        if uid in slices or is_throttled:
            user_metrics.append({
                "username": username,
                "anon_bytes": anon_bytes,
                "psi_full_avg60": psi_avg60,
                "throttled": is_throttled,
            })

    # 清理不再存在且已恢复正常的旧状态项
    if not dry_run:
        for k in list(users_state.keys()):
            if k.isdigit() and int(k) not in slices and str(users_state[k].get("state") or "") == "normal":
                if users_state[k].get("breach_since_ts") is None and users_state[k].get("last_kill_ts") is None:
                    users_state.pop(k, None)
        state["kills_total"] = kills_total
        state["orphan_scan_kills_total"] = orphan_scan_kills_total
        state["sssd_recoveries_total"] = sssd_recoveries_total
        save_state(state_path, state)
        if rootfs_unlinked_probe is not None:
            unlinked_bytes, unlinked_files = rootfs_unlinked_probe()
        else:
            unlinked_bytes, unlinked_files = measure_rootfs_unlinked_open_bytes()
        prom_text = render_prom_metrics(
            ts,
            throttled_count,
            stuck_sshd,
            kills_total,
            user_metrics,
            orphan_scan_kills_total=orphan_scan_kills_total,
            active_pool_scans=active_pool_scans,
            nss_sssd_up=nss_up,
            sssd_recoveries_total=sssd_recoveries_total,
            rootfs_unlinked_open_bytes=unlinked_bytes,
            rootfs_unlinked_open_files=unlinked_files,
        )
        atomic_write_text(prom_out, prom_text, mode=0o644)
    else:
        unlinked_bytes, unlinked_files = (
            rootfs_unlinked_probe() if rootfs_unlinked_probe is not None else (0, 0)
        )

    return {
        "timestamp": ts,
        "dry_run": dry_run,
        "nss_sssd_up": nss_up,
        "sssd_recoveries_total": sssd_recoveries_total,
        "rootfs_unlinked_open_bytes": unlinked_bytes,
        "rootfs_unlinked_open_files": unlinked_files,
        "stuck_sshd_priv_total": stuck_sshd,
        "throttled_users": throttled_count,
        "kills_total": kills_total,
        "orphan_scan_kills_total": orphan_scan_kills_total,
        "active_pool_scans": active_pool_scans,
        "active_slices": len(slices),
        "actions": actions_taken,
        "users": user_metrics,
    }


def run_self_test() -> int:
    assert parse_cputime_sec("00:15:00") == 900
    assert parse_cputime_sec("2-01:02:03") == 2 * 86400 + 3723
    assert parse_memory_stat_anon("anon 43139072\nfile 3984678912\n") == 43139072
    assert parse_psi_full_avg60("some avg10=80.0 avg60=70.5 avg300=60.0\nfull avg10=55.0 avg60=52.34 avg300=40.0\n") == 52.34

    with tempfile.TemporaryDirectory(prefix="opl_edge_guard_test_") as td:
        tdir = Path(td)
        # 1) 管理员动态识别
        mdir = tdir / "member-directory.json"
        mdir.write_text(json.dumps({
            "members": {
                "opsadmin": {"role": "admin"},
                "customadmin": {"role": "admin"},
                "member15": {"role": "collab_trusted"},
            }
        }), encoding="utf-8")
        admins = load_admin_uids(mdir, uid_lookup=lambda u: {"opsadmin": 2002, "customadmin": 2099, "member15": 2016}.get(u))
        assert {2002, 2099}.issubset(admins) and 2016 not in admins

        # 2) SFTP 大文件 file cache (3.7GiB) + anon (41MiB) 零误触发
        sftp_procs = [
            {"pid": 100, "ppid": 1, "uid": 2016, "etimes": 36000, "cputime_sec": 1200, "pcpu": 20.0, "rss_bytes": 15 * MIB, "comm": "sshd", "args": "sshd: member15@notty"},
            {"pid": 101, "ppid": 100, "uid": 2016, "etimes": 36000, "cputime_sec": 1500, "pcpu": 30.0, "rss_bytes": 10 * MIB, "comm": "sftp-server", "args": "/usr/lib/openssh/sftp-server"},
            {"pid": 102, "ppid": 1, "uid": 2016, "etimes": 36000, "cputime_sec": 1800, "pcpu": 10.0, "rss_bytes": 1200 * MIB, "comm": "node", "args": "/home/member15/.vscode-server/cli/servers/node server.js"},
            # OOD PUN 保护
            {"pid": 200, "ppid": 1, "uid": 2016, "etimes": 9000, "cputime_sec": 1000, "pcpu": 15.0, "rss_bytes": 200 * MIB, "comm": "nginx", "args": "nginx: master /var/lib/ondemand-nginx/puns/member15.conf"},
            {"pid": 201, "ppid": 200, "uid": 2016, "etimes": 9000, "cputime_sec": 1200, "pcpu": 15.0, "rss_bytes": 7 * GIB, "comm": "python3", "args": "python3 /opt/ood/ondemand/helper.py"},
        ]
        rv, kp, rs = find_violating_compute_pids(2016, sftp_procs, anon_bytes=41 * MIB)
        assert not rv and not kp and not rs, (rv, kp, rs)

        # 3) 违规 R 计算 + Apptainer 识别
        bad_procs = sftp_procs + [
            {"pid": 300, "ppid": 1, "uid": 2016, "etimes": 1200, "cputime_sec": 20, "pcpu": 0.1, "rss_bytes": 15 * MIB, "comm": "starter", "args": "Apptainer runtime parent: jupyter.sif"},
            {"pid": 301, "ppid": 300, "uid": 2016, "etimes": 1200, "cputime_sec": 1100, "pcpu": 95.0, "rss_bytes": 6500 * MIB, "comm": "R", "args": "/data/home/member15/R --no-echo"},
            # 僵滞 sshd [priv] 计数 + 正常 sshd
            {"pid": 10, "ppid": 1, "uid": 0, "etimes": 9000, "cputime_sec": 10, "pcpu": 0.0, "rss_bytes": 9 * MIB, "comm": "sshd", "args": "sshd: /usr/sbin/sshd -D"},
            {"pid": 11, "ppid": 10, "uid": 0, "etimes": 120, "cputime_sec": 0, "pcpu": 0.0, "rss_bytes": 9 * MIB, "comm": "sshd", "args": "sshd: member15 [priv]"},
            {"pid": 12, "ppid": 10, "uid": 0, "etimes": 120, "cputime_sec": 0, "pcpu": 0.0, "rss_bytes": 9 * MIB, "comm": "sshd", "args": "sshd: member16 [priv]"},
            {"pid": 13, "ppid": 12, "uid": 2017, "etimes": 120, "cputime_sec": 0, "pcpu": 0.0, "rss_bytes": 7 * MIB, "comm": "sshd", "args": "sshd: member16@pts/0"},
        ]
        rv, kp, rs = find_violating_compute_pids(2016, bad_procs, anon_bytes=6 * GIB)
        assert [x["pid"] for x in rv] == [300] and kp == [300, 301], (rv, kp, rs)
        assert count_stuck_sshd_priv(bad_procs) == 1

        # 4) 常规状态机：3m 降频 -> 10m 强杀 -> 30m 恢复
        st, act = evaluate_user_transition(1000, 2016, "member15", {}, 6 * GIB, 10.0, rv, kp, rs)
        assert act == "none" and st["state"] == "normal"
        st, act = evaluate_user_transition(1180, 2016, "member15", st, 6 * GIB, 10.0, rv, kp, rs)
        assert act == "throttle" and st["state"] == "throttled"
        st, act = evaluate_user_transition(1779, 2016, "member15", st, 6 * GIB, 10.0, rv, kp, rs)
        assert act == "none" and st["state"] == "throttled"
        st, act = evaluate_user_transition(1780, 2016, "member15", st, 6 * GIB, 10.0, rv, kp, rs)
        assert act == "kill" and st["kill_count"] == 1
        # INV-S04-01: 降频态短暂合规（< 1800s）后再违规，必须重新满足 600s 连续违规缓冲
        st_brief = evaluate_user_transition(1000, 2016, "member15", {}, 6 * GIB, 10.0, rv, kp, rs)[0]
        st_brief, act_b = evaluate_user_transition(1180, 2016, "member15", st_brief, 6 * GIB, 10.0, rv, kp, rs)
        assert act_b == "throttle" and st_brief["state"] == "throttled"
        st_brief, act_b = evaluate_user_transition(1300, 2016, "member15", st_brief, 50 * MIB, 0.0, [], [], [])
        assert act_b == "none" and st_brief["state"] == "throttled" and st_brief["breach_since_ts"] is None
        st_brief, act_b = evaluate_user_transition(2000, 2016, "member15", st_brief, 6 * GIB, 10.0, rv, kp, rs)
        assert act_b == "none" and st_brief["breach_since_ts"] == 2000
        st_brief, act_b = evaluate_user_transition(2599, 2016, "member15", st_brief, 6 * GIB, 10.0, rv, kp, rs)
        assert act_b == "none"
        st_brief, act_b = evaluate_user_transition(2600, 2016, "member15", st_brief, 6 * GIB, 10.0, rv, kp, rs)
        assert act_b == "kill" and st_brief["kill_count"] == 1
        st, act = evaluate_user_transition(1840, 2016, "member15", st, 50 * MIB, 0.0, [], [], [])
        assert act == "none" and st["clean_since_ts"] == 1840
        st, act = evaluate_user_transition(3640, 2016, "member15", st, 50 * MIB, 0.0, [], [], [])
        assert act == "restore" and st["state"] == "normal"

        # 5) 快轨熔断：PSI>=50 且 anon>=4GiB 连续 3m 直接强杀
        st2, act2 = evaluate_user_transition(2000, 2016, "member15", {}, 4 * GIB, 55.0, rv, kp, rs)
        assert act2 == "none"
        st2, act2 = evaluate_user_transition(2180, 2016, "member15", st2, 4 * GIB, 55.0, rv, kp, rs)
        assert act2 == "kill" and st2["state"] == "throttled"

        # 6) 原子写 state + .prom 格式校验
        st_path = tdir / "state" / "state.json"
        save_state(st_path, {"schema_version": 1, "kills_total": 2, "users": {"2016": st2}, "history": []})
        assert (st_path.stat().st_mode & 0o777) == 0o600
        assert (st_path.parent.stat().st_mode & 0o777) == 0o700
        prom_txt = render_prom_metrics(
            2180, 1, 1, 2,
            [{"username": "member15", "anon_bytes": 4 * GIB, "psi_full_avg60": 55.0, "throttled": True}],
            orphan_scan_kills_total=3,
            active_pool_scans=1,
        )
        assert 'opl_edge_user_slice_anon_bytes{user="member15"} 4294967296' in prom_txt
        assert "opl_edge_login_guard_stuck_sshd_priv_total 1" in prom_txt
        assert "opl_edge_login_guard_orphan_scan_kills_total 3" in prom_txt
        assert "opl_edge_login_guard_active_pool_scans 1" in prom_txt

        # 7) Orphan / shared-pool recursive scan governance adversarial tests
        scan_procs = [
            {"pid": 500, "ppid": 1, "uid": 2009, "etimes": 26000, "cputime_sec": 740, "pcpu": 2.0, "rss_bytes": 10 * MIB, "stat": "Ss", "tty": "?", "comm": "bash", "args": 'bash -c find / -name "app.sif" -o -name "*.sif" 2>/dev/null | head -20'},
            {"pid": 501, "ppid": 500, "uid": 2009, "etimes": 26000, "cputime_sec": 740, "pcpu": 2.0, "rss_bytes": 10 * MIB, "stat": "D", "tty": "?", "comm": "find", "args": "find / -name app.sif -o -name *.sif"},
            {"pid": 502, "ppid": 1, "uid": 2016, "etimes": 200, "cputime_sec": 5, "pcpu": 0.5, "rss_bytes": 4 * MIB, "stat": "D", "tty": "?", "comm": "find", "args": "find . -name '*.bam'"},
            {"pid": 503, "ppid": 1, "uid": 2016, "etimes": 900, "cputime_sec": 20, "pcpu": 1.0, "rss_bytes": 4 * MIB, "stat": "S", "tty": "?", "comm": "find", "args": "find / -xdev -name '*.sif'"},
            {"pid": 504, "ppid": 1, "uid": 2016, "etimes": 900, "cputime_sec": 20, "pcpu": 1.0, "rss_bytes": 4 * MIB, "stat": "S", "tty": "?", "comm": "du", "args": "du -sh /home/member15/proj"},
            {"pid": 505, "ppid": 1, "uid": 2016, "etimes": 9000, "cputime_sec": 1, "pcpu": 0.0, "rss_bytes": 5 * MIB, "stat": "Ss", "tty": "?", "comm": "tmux: server", "args": "tmux: server"},
            {"pid": 506, "ppid": 505, "uid": 2016, "etimes": 300, "cputime_sec": 5, "pcpu": 0.5, "rss_bytes": 5 * MIB, "stat": "D", "tty": "?", "comm": "find", "args": "find /pool/archive-01 -name '*.fastq.gz'"},
            {"pid": 507, "ppid": 505, "uid": 2016, "etimes": 700, "cputime_sec": 10, "pcpu": 0.5, "rss_bytes": 5 * MIB, "stat": "D", "tty": "?", "comm": "du", "args": "du -sh /pool/archive-02"},
            {"pid": 508, "ppid": 1, "uid": 2016, "etimes": 9000, "cputime_sec": 500, "pcpu": 10.0, "rss_bytes": 30 * MIB, "stat": "S", "tty": "?", "comm": "rsync", "args": "rsync -a /pool/archive-01/a /tmp/b"},
            {"pid": 509, "ppid": 1, "uid": 2002, "etimes": 9000, "cputime_sec": 50, "pcpu": 1.0, "rss_bytes": 10 * MIB, "stat": "D", "tty": "?", "comm": "find", "args": "find /pool/archive-01 -maxdepth 2"},
        ]
        fd_map = {502: ["/pool/archive-01/data"]}
        hits, obs = find_runaway_storage_scans(scan_procs, {2002, 2010}, fd_reader=lambda p: fd_map.get(p, []))
        assert obs == 4, (obs, hits)
        hit_pids = {h["pid"]: (h["kind"], h["risk"], h["kill_pids"]) for h in hits}
        assert hit_pids == {
            501: ("orphan_scan", "root_scan_no_xdev", [501]),
            502: ("orphan_scan", "shared_pool_scan", [502]),
            507: ("active_pool_scan", "shared_pool_scan", [507]),
        }, hit_pids

        # 8) FreeIPA SSSD/NSS outage auto-recovery + 300s anti-flap cooldown test
        pmap = tdir / "opl-primary-pools.map"
        ppwd = tdir / "passwd"
        cg_dir = tdir / "cgroup_user"
        prom_f = tdir / "opl_edge_login_guard.prom"
        st_dir = tdir / "sssd_state"
        ppwd.write_text("root:x:0:0::/root:/bin/bash\nopsadmin:x:2002:2002::/home/opsadmin:/bin/bash\n", encoding="utf-8")
        pmap.write_text("# managed\nopsadmin pool1\nmember10 pool2\nmember13 pool1\nmember17 pool1\n", encoding="utf-8")
        for suid, sanon in ((2010, 20 * MIB), (2013, 512 * MIB)):
            sdir = cg_dir / f"user-{suid}.slice"
            sdir.mkdir(parents=True)
            (sdir / "memory.stat").write_text(f"anon {sanon}\nfile 1024\n", encoding="utf-8")
            (sdir / "memory.pressure").write_text("full avg10=0.0 avg60=0.0 avg300=0.0\n", encoding="utf-8")

        FakePw = dataclasses.make_dataclass("FakePw", [("pw_name", str), ("pw_uid", int)])
        ipa_db = {"opsadmin": (2002, True), "member10": (2010, False), "member13": (2013, False), "member17": (2017, False)}
        sssd_sim = {"up": False, "restarts": 0}
        notified_events: List[str] = []

        def fake_pwnam(name: str) -> Any:
            if name == "opsadmin":
                return FakePw("opsadmin", 2002)
            if sssd_sim["up"] and name in ipa_db:
                return FakePw(name, ipa_db[name][0])
            raise KeyError(name)

        def fake_pwuid(uid: int) -> Any:
            if uid == 2002:
                return FakePw("opsadmin", 2002)
            if sssd_sim["up"]:
                for un, (uu, _) in ipa_db.items():
                    if uu == uid:
                        return FakePw(un, uu)
            raise KeyError(uid)

        def fake_runner(cmd: List[str], timeout: int) -> CmdResult:
            if cmd[:3] == ["systemctl", "is-active", "--quiet"]:
                return CmdResult(0 if sssd_sim["up"] else 3, "", "")
            if cmd[:3] == ["systemctl", "restart", "sssd.service"]:
                sssd_sim["restarts"] += 1
                if sssd_sim["restarts"] != 2:
                    sssd_sim["up"] = True
                return CmdResult(0, "", "")
            return CmdResult(0, "", "")

        sum1 = run_once(
            dry_run=False,
            state_dir=st_dir,
            prom_out=prom_f,
            cgroup_user_dir=cg_dir,
            member_dir_path=mdir,
            pools_map_path=pmap,
            passwd_path=ppwd,
            runner=fake_runner,
            notify_fn=lambda p: (notified_events.append(str(p.get("alertname"))), True)[1],
            now_ts=5000,
            pwnam_fn=fake_pwnam,
            pwuid_fn=fake_pwuid,
            check_sssd_unit=True,
            procs_override=[],
            sssd_reprobe_delay_sec=0.0,
        )
        assert sum1["nss_sssd_up"] == 1 and sum1["sssd_recoveries_total"] == 1 and sssd_sim["restarts"] == 1, sum1
        p1_txt = prom_f.read_text(encoding="utf-8")
        assert 'opl_edge_user_slice_anon_bytes{user="member10"}' in p1_txt and "uid-2010" not in p1_txt, p1_txt
        assert "opl_edge_login_guard_nss_sssd_up 1" in p1_txt and "opl_edge_login_guard_sssd_recoveries_total 1" in p1_txt
        assert notified_events == ["EdgeSssdAutoRecovered"], notified_events

        sssd_sim["up"] = False
        sum2 = run_once(
            dry_run=False,
            state_dir=st_dir,
            prom_out=prom_f,
            cgroup_user_dir=cg_dir,
            member_dir_path=mdir,
            pools_map_path=pmap,
            passwd_path=ppwd,
            runner=fake_runner,
            notify_fn=lambda p: (notified_events.append(str(p.get("alertname"))), True)[1],
            now_ts=5060,
            pwnam_fn=fake_pwnam,
            pwuid_fn=fake_pwuid,
            check_sssd_unit=True,
            procs_override=[],
            sssd_reprobe_delay_sec=0.0,
        )
        assert sum2["nss_sssd_up"] == 0 and sssd_sim["restarts"] == 1, sum2
        p2_txt = prom_f.read_text(encoding="utf-8")
        assert "opl_edge_login_guard_nss_sssd_up 0" in p2_txt and 'user="uid-2010"' in p2_txt

        sum3 = run_once(
            dry_run=False,
            state_dir=st_dir,
            prom_out=prom_f,
            cgroup_user_dir=cg_dir,
            member_dir_path=mdir,
            pools_map_path=pmap,
            passwd_path=ppwd,
            runner=fake_runner,
            notify_fn=lambda p: (notified_events.append(str(p.get("alertname"))), True)[1],
            now_ts=5305,
            pwnam_fn=fake_pwnam,
            pwuid_fn=fake_pwuid,
            check_sssd_unit=True,
            procs_override=[],
            sssd_reprobe_delay_sec=0.0,
        )
        assert sum3["nss_sssd_up"] == 0 and sssd_sim["restarts"] == 2 and sum3["sssd_recoveries_total"] == 1, sum3
        assert notified_events[-1] == "EdgeSssdRecoveryFailed", notified_events

        # 9) Rootfs deleted-but-open FD probe (dcache prefilter, inode dedup, cross-device exclusion & prom output)
        fake_proc = tdir / "fake_proc"
        (fake_proc / "100" / "fd").mkdir(parents=True)
        for fname in ("3", "4", "5", "6"):
            (fake_proc / "100" / "fd" / fname).write_text("", encoding="utf-8")
        FakeStat = dataclasses.make_dataclass("FakeStat", [("st_dev", int), ("st_ino", int), ("st_nlink", int), ("st_mode", int), ("st_size", int)])
        stat_calls: List[str] = []
        rl_map = {
            str(fake_proc / "100" / "fd" / "3"): "/pool/archive-01/sample.bin",
            str(fake_proc / "100" / "fd" / "4"): "/data/index.db (deleted)",
            str(fake_proc / "100" / "fd" / "5"): "/data/index.db (deleted)",
            str(fake_proc / "100" / "fd" / "6"): "/mnt/ssd/other.db (deleted)",
        }
        st_map = {
            "/": FakeStat(10, 1, 1, stat.S_IFDIR | 0o755, 4096),
            str(fake_proc / "100" / "fd" / "4"): FakeStat(10, 999, 0, stat.S_IFREG | 0o444, 123456),
            str(fake_proc / "100" / "fd" / "5"): FakeStat(10, 999, 0, stat.S_IFREG | 0o444, 123456),
            str(fake_proc / "100" / "fd" / "6"): FakeStat(20, 888, 0, stat.S_IFREG | 0o444, 999999),
        }

        def _fake_readlink(p: Any) -> str:
            return rl_map[str(p)]

        def _fake_stat(p: Any) -> Any:
            ps = str(p)
            stat_calls.append(ps)
            return st_map[ps]

        ub, uc = measure_rootfs_unlinked_open_bytes(
            root_path="/",
            proc_root=fake_proc,
            pids_override=[100],
            stat_fn=_fake_stat,
            readlink_fn=_fake_readlink,
        )
        assert (ub, uc) == (123456, 1), (ub, uc)
        assert str(fake_proc / "100" / "fd" / "3") not in stat_calls, stat_calls
        pm_txt = render_prom_metrics(1, 0, 0, 0, [], rootfs_unlinked_open_bytes=ub, rootfs_unlinked_open_files=uc)
        assert "opl_edge_rootfs_unlinked_open_bytes 123456" in pm_txt
        assert "opl_edge_rootfs_unlinked_open_files 1" in pm_txt

        if Path("/proc/self/fd").is_dir():
            lf = tdir / "unlinked_probe.bin"
            lf.write_bytes(b"x" * 65536)
            fh1 = open(lf, "rb")
            fh2 = open(lf, "rb")
            try:
                os.unlink(lf)
                rb, rc = measure_rootfs_unlinked_open_bytes(root_path=str(tdir), pids_override=[os.getpid()])
                assert rb == 65536 and rc == 1, (rb, rc)
            finally:
                fh1.close()
                fh2.close()
            rb0, rc0 = measure_rootfs_unlinked_open_bytes(root_path=str(tdir), pids_override=[os.getpid()])
            assert rb0 == 0 and rc0 == 0, (rb0, rc0)

    print("PASS opl-edge-login-guard self-test: SFTP cache/IDE/OOD protection, admin exemption, 3m throttle / 10m kill / PSI fast-kill / 30m restore, orphan/pool scan guard, SSSD/NSS auto-recovery, unlinked-open-file probe & prom format verified.")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="edge-01 lightweight Arbiter2 login-node compute guard")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--state-dir", default=DEFAULT_STATE_DIR)
    ap.add_argument("--lock-file", default=DEFAULT_LOCK_FILE)
    ap.add_argument("--prom-out", default=DEFAULT_PROM_OUT)
    args = ap.parse_args()

    if args.self_test:
        return run_self_test()

    lock_path = Path(args.lock_file)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "w", encoding="utf-8") as lfh:
        try:
            fcntl.flock(lfh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("[INFO] another opl-edge-login-guard instance is running; skipping.", file=sys.stderr)
            return 0
        summary = run_once(
            dry_run=args.dry_run,
            state_dir=Path(args.state_dir),
            prom_out=Path(args.prom_out),
        )
    print(json.dumps(summary, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
