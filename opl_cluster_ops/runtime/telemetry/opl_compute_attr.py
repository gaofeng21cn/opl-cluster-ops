#!/usr/bin/env python3
"""Read-only per-node cgroup v2/v1 & GPU/PPU PID attribution Prometheus textfile collector.

Deployed to /usr/local/sbin/opl-compute-attr.py on all 14 compute/AI nodes and triggered every 30s
by opl-compute-attr.timer.

Key invariants (docs/compute-observability-decoupling-ssot.md Phase 2 & ADR-09):
  1. Zero Disruption: Strictly read-only inspection of /sys/fs/cgroup, /proc, docker inspect (cached),
     and nvidia-smi / ppu-smi. Never mutates cgroups, jobs, or running containers.
  2. Dual Hierarchy Compatibility: Supports unified cgroup v2 (cpu.stat / memory.current) AND explicit
     cgroup v1 controllers (cpu,cpuacct / memory / freezer / cpuset + monotonic /proc fallback for
     Slurm freezer-only jobs and bare-metal sessions on gpu-xpu-01 / gpu-ws-01).
  3. Strict Low-Cardinality TSDB Redline: NEVER emits usernames, command lines, or file paths in
     Prometheus labels. Labels are restricted to {kind, jobid, uid, container} and {gpu, vendor, model},
     where uid is strictly numeric (canonicalized to FreeIPA numeric UID via cached SSSD lookup when
     available) and container is either empty, a 12-hex container ID, or a fixed service token.
  4. SM-R1/SM-R2/SE-R1/SE-R5 Guardrails: Non-blocking flock single-flight, monotonic counter state in
     /run/opl-compute-attr-state.json, bounded caches, explicit subprocess deadlines, and sibling
     temp file + flush + fsync + atomic os.replace into node_exporter textfile_collector.
"""

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import fcntl
import json
import os
import posixpath
import re
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

DEFAULT_TEXTFILE_DIR = "/var/lib/node_exporter/textfile_collector"
DEFAULT_PROM_NAME = "opl_compute_attr.prom"
DEFAULT_LOCK_PATH = "/run/opl-compute-attr.lock"
DEFAULT_STATE_PATH = "/run/opl-compute-attr-state.json"
DEFAULT_CGROUP_ROOT = "/sys/fs/cgroup"
DEFAULT_PROC_ROOT = "/proc"
DEFAULT_PASSWD_PATH = "/etc/passwd"

STATE_CACHE_TTL_SEC = 600
MAX_CACHED_CONTAINERS = 256
MAX_CACHED_UIDS = 512

SHARED_ACCOUNTS = frozenset({"root", "gpu_shared", "install", "test"})
IGNORED_SYSTEM_USERS = frozenset(
    {
        "nobody",
        "nfsnobody",
        "daemon",
        "bin",
        "sys",
        "sync",
        "ubuntu",
        "sysadmin",
        "slurm",
        "munge",
        "node_exporter",
        "prometheus",
        "zabbix",
        "sshd",
        "chrony",
        "dbus",
        "polkitd",
        "systemd-network",
        "systemd-resolve",
        "systemd-timesync",
        "messagebus",
        "syslog",
        "docker",
        "containerd",
        "dfs",
        "dfsadmin",
    }
)

SYSTEM_DAEMON_COMMS = frozenset(
    {
        "systemd",
        "systemd-journald",
        "systemd-udevd",
        "systemd-logind",
        "sshd",
        "dockerd",
        "docker-proxy",
        "containerd",
        "containerd-shim",
        "containerd-shim-runc-v1",
        "containerd-shim-runc-v2",
        "runc",
        "slurmd",
        "slurmstepd",
        "munged",
        "sssd",
        "sssd_be",
        "sssd_nss",
        "sssd_pam",
        "node_exporter",
        "irqbalance",
        "chronyd",
        "rsyslogd",
        "multipathd",
        "zfs",
        "zpool",
        "dfs",
        "dfs-fuse",
        "ceph-fuse",
        "rpcbind",
        "gssproxy",
        "crond",
        "cron",
        "dbus-daemon",
        "polkitd",
    }
)

INFRA_CONTAINER_PAT = re.compile(
    r"(?:^|[-_.])(cadvisor|exporter|prometheus|grafana|alertmanager|zabbix|portainer|watchtower|"
    r"harbor|kubernetes-server|kube-apiserver|etcd|flannel|calico|coredns|pause|dfs_appliance|"
    r"netfleet|loki|promtail|fluentd|fluent-bit|vector)(?:$|[-_.0-9])",
    re.IGNORECASE,
)

def _build_member_path_patterns() -> Tuple["re.Pattern[str]", ...]:
    pool_names: List[str] = []
    env_pools = os.environ.get("OPL_MEMBER_POOL_NAMES", "").strip()
    if env_pools:
        pool_names = [x.strip() for x in env_pools.split(",") if x.strip()]
    else:
        try:
            script_dir = str(Path(__file__).resolve().parent)
            if script_dir not in sys.path:
                sys.path.insert(0, script_dir)
            import opl_cluster_config as _occ  # type: ignore

            _cfg = _occ.load_cluster_config()
            pool_names = [
                str(pid).strip()
                for pid, spec in ((_cfg.get("storagePools") or {}).items())
                if str(pid).strip() and not (isinstance(spec, dict) and spec.get("readOnly"))
            ]
        except Exception:
            pool_names = ["pool2p", "pool1p"]

    pats: List["re.Pattern[str]"] = [
        re.compile(r"/bmcp_lvm_fs/(?:data/)?(?:home|users?)/([a-zA-Z0-9_.-]+)(?:/([a-zA-Z0-9_.-]+))?"),
        re.compile(r"/(?:home|data|data2|scratch|scratch-bulk|cache|gpu_shared)/(?:jobs/)?([a-zA-Z0-9_.-]+)(?:/([a-zA-Z0-9_.-]+))?"),
    ]
    if pool_names:
        joined = "|".join(re.escape(p) for p in pool_names)
        pats.append(re.compile(rf"/pool/(?:{joined})/([a-zA-Z0-9_.-]+)(?:/([a-zA-Z0-9_.-]+))?"))
    pats.append(re.compile(r"/mnt/(?:dfs_pool2|dfs_pool1|dfs/dfs_pool2_share)/([a-zA-Z0-9_.-]+)(?:/([a-zA-Z0-9_.-]+))?"))
    try:
        import opl_cluster_config as _occ  # type: ignore

        _cfg2 = _occ.load_cluster_config()
        _extra_mr = (((_cfg2.get("telemetry") or {}).get("storageProbe") or {}).get("extraMountRegexes") or [])
        for _rx in _extra_mr:
            if isinstance(_rx, str) and _rx.strip():
                pats.append(re.compile(_rx.strip()))
    except Exception:
        pass
    return tuple(pats)


MEMBER_PATH_PATTERNS = _build_member_path_patterns()

SKIP_PATH_SEGMENTS = frozenset(
    {
        "lost+found",
        "docker",
        "models",
        "model",
        "models-cache",
        "cache",
        "oci-cache",
        "projects",
        "ext_projects",
        "shared",
        "rawdata",
        "to-archive",
        "legacy_import",
        "legacy_archive",
        "legacy_import",
        "home",
        "users",
        "user",
        "jobs",
        "work",
        "tmp",
        "argo",
        "root",
        "gpu_shared",
        "install",
        "test",
        "retired29",
    }
)


def atomic_write_file(target_path: Path, content: str, mode: int = 0o644) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_str = tempfile.mkstemp(dir=str(target_path.parent), prefix=f".{target_path.name}.tmp.")
    try:
        try:
            os.write(fd, content.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp_str, mode)
        os.replace(tmp_str, str(target_path))
    except BaseException:
        try:
            os.unlink(tmp_str)
        except OSError:
            pass
        raise


def run_bounded_cmd(args: List[str], timeout_sec: float = 4.5) -> Tuple[int, str]:
    try:
        proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            start_new_session=True,
        )
    except OSError:
        return 127, ""
    try:
        out, _ = proc.communicate(timeout=timeout_sec)
        return proc.returncode, out or ""
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            out, _ = proc.communicate(timeout=1.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            proc.communicate()
            out = ""
        return 124, out or ""


def which_bin(name: str) -> Optional[str]:
    search_dirs = os.environ.get(
        "PATH",
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/opt/alibaba/ppu/bin:/usr/local/ppu/bin",
    ).split(os.pathsep)
    for extra in ("/opt/alibaba/ppu/bin", "/usr/local/ppu/bin"):
        if extra not in search_dirs:
            search_dirs.append(extra)
    for d in search_dirs:
        cand = os.path.join(d, name)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def load_state(state_path: Path) -> Dict[str, Any]:
    if not state_path.is_file():
        return {"containers": {}, "sssUids": {}, "monoCpu": {}}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("containers", {})
            data.setdefault("sssUids", {})
            data.setdefault("monoCpu", {})
            return data
    except Exception:
        pass
    return {"containers": {}, "sssUids": {}, "monoCpu": {}}


def save_state(state_path: Path, state: Dict[str, Any]) -> None:
    try:
        atomic_write_file(state_path, json.dumps(state, separators=(",", ":")) + "\n", mode=0o600)
    except OSError:
        pass


def load_passwd_maps(passwd_path: Path) -> Tuple[Dict[int, str], Dict[str, int]]:
    uid_to_name: Dict[int, str] = {}
    name_to_uid: Dict[str, int] = {}
    if not passwd_path.is_file():
        return uid_to_name, name_to_uid
    try:
        for raw in passwd_path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = raw.split(":")
            if len(parts) < 3 or not parts[2].isdigit():
                continue
            uname = parts[0].strip()
            uid = int(parts[2])
            if uname:
                uid_to_name[uid] = uname
                name_to_uid[uname] = uid
    except OSError:
        pass
    return uid_to_name, name_to_uid


class UidCanonicalizer:
    """Maps local usernames or legacy local UIDs to canonical FreeIPA numeric UIDs."""

    def __init__(
        self,
        uid_to_name: Dict[int, str],
        name_to_uid: Dict[str, int],
        state: Dict[str, Any],
        now_epoch: float,
        allow_live_getent: bool = True,
    ) -> None:
        self.uid_to_name = uid_to_name
        self.name_to_uid = name_to_uid
        self.cache: Dict[str, Dict[str, Any]] = state.setdefault("sssUids", {})
        self.now_epoch = now_epoch
        self.allow_live_getent = allow_live_getent

    def resolve_username_to_uid(self, uname: str) -> Optional[int]:
        u = (uname or "").strip()
        if not u or u in SHARED_ACCOUNTS or u in IGNORED_SYSTEM_USERS or u.isdigit():
            return None
        cached = self.cache.get(u)
        if isinstance(cached, dict) and (self.now_epoch - float(cached.get("ts", 0))) < STATE_CACHE_TTL_SEC:
            val = cached.get("uid")
            if isinstance(val, int) and val >= 1000:
                return val
            if val is None and u in self.name_to_uid:
                return self.name_to_uid[u]
        if self.allow_live_getent:
            for cmd in (["getent", "-s", "sss", "passwd", u], ["getent", "passwd", u]):
                rc, out = run_bounded_cmd(cmd, timeout_sec=1.5)
                if rc == 0 and out.strip():
                    parts = out.strip().splitlines()[0].split(":")
                    if len(parts) >= 3 and parts[2].isdigit():
                        uid_val = int(parts[2])
                        if 1000 <= uid_val < 65000:
                            if len(self.cache) >= MAX_CACHED_UIDS:
                                self.cache.clear()
                            self.cache[u] = {"uid": uid_val, "ts": round(self.now_epoch, 1)}
                            return uid_val
            if len(self.cache) < MAX_CACHED_UIDS:
                self.cache[u] = {"uid": self.name_to_uid.get(u), "ts": round(self.now_epoch, 1)}
        loc = self.name_to_uid.get(u)
        return loc if (loc is not None and 1000 <= loc < 65000) else None

    def canonicalize_uid(self, raw_uid: int) -> int:
        if raw_uid < 1000 or raw_uid >= 65000:
            return raw_uid if raw_uid >= 0 else 0
        uname = self.uid_to_name.get(raw_uid)
        if not uname:
            return raw_uid
        if uname in IGNORED_SYSTEM_USERS or uname in SHARED_ACCOUNTS:
            return 0
        resolved = self.resolve_username_to_uid(uname)
        return resolved if resolved is not None else raw_uid

    def extract_uid_from_path(self, text: str) -> Optional[int]:
        if not text:
            return None
        for pat in MEMBER_PATH_PATTERNS:
            for m in pat.finditer(text):
                seg1 = m.group(1) or ""
                seg2 = (m.group(2) or "") if m.lastindex and m.lastindex >= 2 else ""
                for cand in (seg2, seg1):
                    c = cand.strip()
                    if not c or c.startswith((".", "slurm-")) or c in SKIP_PATH_SEGMENTS or c in IGNORED_SYSTEM_USERS:
                        continue
                    uid = self.resolve_username_to_uid(c)
                    if uid is not None:
                        return uid
        return None


def is_cgroup_v2(cg_root: Path) -> bool:
    return (cg_root / "cgroup.controllers").is_file()


def _read_first_int(path: Path) -> Optional[int]:
    try:
        txt = path.read_text(encoding="utf-8", errors="replace").strip()
        if txt.isdigit():
            return int(txt)
    except OSError:
        pass
    return None


def read_cgroup_v2_cpu_usec(cg_dir: Path) -> Optional[int]:
    try:
        for ln in (cg_dir / "cpu.stat").read_text(encoding="utf-8", errors="replace").splitlines():
            if ln.startswith("usage_usec "):
                val_s = ln.split()[1]
                if val_s.isdigit():
                    return int(val_s)
    except OSError:
        pass
    return None


def collect_cgroup_pids(cg_dir: Path, max_depth: int = 5) -> List[int]:
    pids: Set[int] = set()
    root_depth = len(cg_dir.parts)
    for dirpath, dirnames, filenames in os.walk(str(cg_dir)):
        cur_depth = len(Path(dirpath).parts) - root_depth
        if cur_depth >= max_depth:
            dirnames[:] = []
        if "cgroup.procs" in filenames:
            try:
                with open(os.path.join(dirpath, "cgroup.procs"), "r", encoding="utf-8", errors="replace") as fh:
                    for ln in fh:
                        s = ln.strip()
                        if s.isdigit():
                            pids.add(int(s))
            except OSError:
                pass
    return sorted(pids)


def read_pid_stat(proc_root: Path, pid: int, clk_tck: int, page_size: int) -> Optional[Tuple[int, int, int, str]]:
    """Returns (starttime_ticks, cpu_usec, rss_bytes, comm) for a live PID."""
    stat_p = proc_root / str(pid) / "stat"
    try:
        raw = stat_p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    rparen = raw.rfind(")")
    lparen = raw.find("(")
    if lparen < 0 or rparen <= lparen:
        return None
    comm = raw[lparen + 1 : rparen].strip()
    after = raw[rparen + 2 :].split()
    # In /proc/<pid>/stat after '(comm) ': index 11=utime, 12=stime, 19=starttime, 21=rss(pages)
    if len(after) < 22:
        return None
    try:
        utime = int(after[11])
        stime = int(after[12])
        starttime = int(after[19])
        rss_pages = max(0, int(after[21]))
    except ValueError:
        return None
    cpu_usec = int(((utime + stime) * 1_000_000) // max(1, clk_tck))
    rss_bytes = rss_pages * page_size
    return starttime, cpu_usec, rss_bytes, comm


def update_monotonic_pid_cpu(
    mono_store: Dict[str, Any],
    series_key: str,
    pid_samples: List[Tuple[int, int, int]],
    now_epoch: float,
) -> int:
    """Maintains a strictly monotonic cumulative CPU usage_usec counter from per-PID /proc stat samples.

    pid_samples: list of (pid, starttime_ticks, current_cpu_usec) for live PIDs in the group.
    When a child PID exits between polls, its last observed CPU usec is folded into `exitedUsec`.
    """
    rec = mono_store.get(series_key)
    if not isinstance(rec, dict):
        rec = {"exitedUsec": 0, "lastTotalUsec": 0, "pids": {}, "ts": now_epoch}
    prev_pids: Dict[str, int] = dict(rec.get("pids") or {})
    exited_usec = int(rec.get("exitedUsec") or 0)
    last_total = int(rec.get("lastTotalUsec") or 0)

    cur_pids: Dict[str, int] = {}
    live_sum = 0
    for pid, start_ticks, cpu_usec in pid_samples:
        pkey = f"{pid}:{start_ticks}"
        prev_val = int(prev_pids.pop(pkey, 0))
        eff_val = max(prev_val, cpu_usec)
        cur_pids[pkey] = eff_val
        live_sum += eff_val

    for _exited_pkey, last_pid_usec in prev_pids.items():
        exited_usec += max(0, int(last_pid_usec))

    total_usec = max(last_total, exited_usec + live_sum)
    mono_store[series_key] = {
        "exitedUsec": exited_usec,
        "lastTotalUsec": total_usec,
        "pids": cur_pids,
        "ts": round(now_epoch, 1),
    }
    return total_usec


def read_pid_uid(proc_root: Path, pid: int) -> int:
    p_dir = proc_root / str(pid)
    try:
        luid_txt = (p_dir / "loginuid").read_text(encoding="utf-8", errors="replace").strip()
        if luid_txt.isdigit():
            luid = int(luid_txt)
            if 1000 <= luid < 65000:
                return luid
    except OSError:
        pass
    try:
        st_uid = os.stat(str(p_dir)).st_uid
        if st_uid >= 0:
            return int(st_uid)
    except OSError:
        pass
    return 0


SERVICE_CACHE_VERSION = 4
NON_SERVING_ENGINES = frozenset({"hyperflare", "build"})
DEFAULT_ROUTER_ENV_PATH = "/etc/llmv1/router.env"
IGNORED_SERVICE_PORTS = frozenset({"6006", "8888", "22", "9100"})
SAFE_INSTANCE_RE = re.compile(r"[^A-Za-z0-9_.-]+")


def _clean_docker_field(val: Any) -> str:
    s = str(val or "").strip()
    if s.lower() in ("<no value>", "<nil>", "nil", "null", "none"):
        return ""
    return s


def sanitize_instance_token(name: str, fallback: str = "") -> str:
    cleaned = SAFE_INSTANCE_RE.sub("-", str(name or "").strip().lstrip("/")).strip("-._")
    if not cleaned:
        cleaned = SAFE_INSTANCE_RE.sub("-", str(fallback or "").strip()).strip("-._")
    return cleaned[:40]


def _load_router_worker_public_ports(router_env_path: str = DEFAULT_ROUTER_ENV_PATH) -> Dict[str, str]:
    """Reads optional local router.env to map internal worker ports (e.g. '8101') to public port (e.g. '8001')."""
    out: Dict[str, str] = {}
    if not router_env_path or not os.path.isfile(router_env_path):
        return out
    try:
        kv: Dict[str, str] = {}
        with open(router_env_path, "r", encoding="utf-8", errors="replace") as fh:
            for raw_ln in fh:
                ln = raw_ln.strip()
                if not ln or ln.startswith("#") or "=" not in ln:
                    continue
                k, v = ln.split("=", 1)
                kv[k.strip()] = v.strip().strip('"').strip("'")
        workers = kv.get("ROUTER_WORKERS", "")
        pub_port = kv.get("ROUTER_PUBLIC_PORT", "").strip()
        if not pub_port and "/llmv1/" in router_env_path:
            pub_port = "8001"
        if pub_port and pub_port.isdigit():
            for m_p in re.finditer(r":(\d{2,5})\b", workers):
                out[m_p.group(1)] = pub_port
    except OSError:
        pass
    return out


def _extract_cli_flag_value(cmd_text: str, flags: Tuple[str, ...]) -> str:
    for fl in flags:
        if fl == "-m":
            m = re.search(r"(?:^|\s)-m(?:=|\s+)([^\s\"']+)", cmd_text)
            if m:
                prefix = cmd_text[: m.start()].rstrip().lower()
                if prefix.endswith("python") or re.search(r"python\d*(?:\.\d+)*$", prefix):
                    continue
                val = m.group(1).strip()
                if val and not val.startswith("-"):
                    return val
            continue
        m = re.search(rf"(?:^|\s){re.escape(fl)}(?:=|\s+)([^\s\"']+)", cmd_text)
        if m:
            val = m.group(1).strip()
            if val and not val.startswith("-"):
                return val
    return ""


def _parse_docker_ports(ports_spec: str) -> Tuple[str, str]:
    """Returns (internal_port, public_non_loopback_host_port)."""
    internal = ""
    public = ""
    for item in str(ports_spec or "").split(";"):
        s = item.strip()
        if "->" not in s:
            continue
        left, right = s.split("->", 1)
        cport = right.split("/", 1)[0].strip()
        if not cport.isdigit() or cport in IGNORED_SERVICE_PORTS:
            continue
        if not internal:
            internal = cport
        host_ip = ""
        host_port = ""
        if ":" in left:
            host_ip, host_port = left.rsplit(":", 1)
            host_ip = host_ip.strip().strip("[]")
        else:
            host_port = left.strip()
        if host_port.isdigit() and host_ip not in ("127.0.0.1", "::1", "localhost") and not public:
            public = host_port
    return internal, public


def _normalize_model_candidate(raw_val: str) -> str:
    s = str(raw_val or "").strip().strip("/")
    if not s:
        return ""
    if "/" in s:
        s = s.rsplit("/", 1)[-1].strip()
    low = s.lower()
    # Skip internal compiled core bundle directories or python module names
    if re.match(r"^(?:gb\d+|sm\d+|hopper|blackwell|ampere|model|models|weights|checkpoint)-", low) or low in ("model", "models"):
        return ""
    if any(tok in low for tok in ("entrypoints", "api_server", "launch_server")):
        return ""
    if re.match(r"^[a-z0-9]+-tp\d+-\d{8,}$", low):
        return ""
    return s[:64]


def detect_inference_service(
    cname: str,
    image: str,
    entrypoint: str,
    cmd_text: str,
    labels: Optional[Dict[str, str]] = None,
    ports_spec: str = "",
    router_ports: Optional[Dict[str, str]] = None,
) -> Optional[Dict[str, str]]:
    """Auto-discovers public inference engine, model, internal port, and public port.

    Returns dict `{engine, model, port, public_port}` if inference workload is detected, else None.
    """
    lbl = labels or {}
    low_name = str(cname or "").lower().lstrip("/")
    low_img = str(image or "").lower()
    low_cmd = f"{entrypoint or ''} {cmd_text or ''}".strip()
    low_cmd_l = low_cmd.lower()
    explicit_role = _clean_docker_field(lbl.get("opl.service.role")).lower()
    explicit_eng = _clean_docker_field(lbl.get("opl.service.engine")).lower()
    explicit_mod = _clean_docker_field(lbl.get("opl.service.model"))
    explicit_pub = _clean_docker_field(lbl.get("opl.service.public_port"))

    engine = explicit_eng
    if not engine:
        has_serving_cmd = any(
            tok in low_cmd_l
            for tok in (
                "flare run",
                "/pilot/bin/flare",
                "vllm",
                "sglang",
                "llama-server",
                "ollama",
                "tritonserver",
                "text-generation-launcher",
            )
        )
        if (
            "ignition export" in low_cmd_l
            or "ignition " in low_cmd_l
            or (("hyperflare" in low_name or "hyperflare" in low_img) and "flare run" not in low_cmd_l and "/pilot/bin/flare" not in low_cmd_l)
        ):
            engine = "hyperflare"
        elif re.search(r"(?:^|[-_.])(export|compile|build|prep|bench|quant)(?:$|[-_.])", low_name) and not has_serving_cmd:
            engine = "build"
        elif (
            "/pilot/bin/flare" in low_cmd_l
            or "flare run" in low_cmd_l
            or "helios" in low_name
            or "helios" in low_img
        ):
            engine = "helios"
        elif "vllm" in low_cmd_l or "vllm" in low_img or "vllm" in low_name:
            engine = "vllm"
        elif "sglang" in low_cmd_l or "sglang" in low_img or "sglang" in low_name:
            engine = "sglang"
        elif "llama-server" in low_cmd_l or "llama_cpp" in low_cmd_l or "llama.cpp" in low_img:
            engine = "llama.cpp"
        elif "ollama" in low_cmd_l or "ollama" in low_img or "ollama" in low_name:
            engine = "ollama"
        elif "tritonserver" in low_cmd_l or "tritonserver" in low_img:
            engine = "triton"
        elif "text-generation-launcher" in low_cmd_l or "text-generation-inference" in low_img:
            engine = "tgi"
        elif any(t in low_name for t in ("llmv1", "deepseek", "llmv2")):
            # Only match legacy minimal mock fixtures lacking cmd/image; never falsely guess "vllm" on multi-line/non-serving jobs
            engine = "vllm" if ("prod" in low_name and not low_cmd_l and not low_img) else "inference"
        elif explicit_role in ("inference", "service"):
            engine = "inference"

    if not engine:
        return None

    model = _normalize_model_candidate(explicit_mod)
    if not model:
        model = _normalize_model_candidate(_extract_cli_flag_value(low_cmd, ("--served-model-name",)))
    if not model:
        model = _normalize_model_candidate(_extract_cli_flag_value(low_cmd, ("--model", "-m")))
    if not model:
        if "llmv1" in low_name or "deepseek-v4.1" in low_name:
            model = "deepseek-v4.1-flash"
        elif "deepseek" in low_name:
            model = "deepseek"
        elif "llmv2" in low_name or "glm-5.3" in low_name:
            model = "glm-5.3-flash"

    cli_port = _extract_cli_flag_value(low_cmd, ("--port", "-p"))
    if not cli_port.isdigit() or cli_port in IGNORED_SERVICE_PORTS:
        cli_port = ""
    docker_int_port, docker_pub_port = _parse_docker_ports(ports_spec)
    port = cli_port or docker_int_port

    rmap = router_ports if router_ports is not None else {}
    public_port = explicit_pub if explicit_pub.isdigit() else ""
    if not public_port and port and port in rmap:
        public_port = rmap[port]
    if not public_port and docker_pub_port:
        public_port = docker_pub_port

    return {
        "engine": engine,
        "model": model,
        "port": port,
        "public_port": public_port,
    }


def classify_service_container(cname: str, cmd_or_mounts: str = "") -> Optional[str]:
    info = detect_inference_service(cname, "", "", cmd_or_mounts, None, "", {})
    return info["engine"] if info else None


def _resolve_user_owner_from_container(
    cname: str,
    owner_lbl: str,
    maint_lbl: str,
    workdir: str,
    mounts: str,
    uid_canon: UidCanonicalizer,
) -> Optional[int]:
    for raw_lbl in (owner_lbl, maint_lbl):
        s_lbl = str(raw_lbl or "").strip()
        if s_lbl and s_lbl.lower() not in ("<no value>", "none", "null") and not any(c in s_lbl for c in " @<>"):
            resolved = uid_canon.resolve_username_to_uid(s_lbl)
            if resolved is not None:
                return resolved
    resolved = uid_canon.extract_uid_from_path(f"{workdir} {mounts}")
    if resolved is not None:
        return resolved
    low_cname = cname.lower()
    for cand_u in sorted(uid_canon.name_to_uid.keys(), key=len, reverse=True):
        if len(cand_u) >= 3 and cand_u not in SHARED_ACCOUNTS and cand_u not in IGNORED_SYSTEM_USERS:
            if low_cname.startswith(cand_u.lower()):
                resolved = uid_canon.resolve_username_to_uid(cand_u)
                if resolved is not None:
                    return resolved
    return None


def inspect_docker_container(
    cid64: str,
    state: Dict[str, Any],
    uid_canon: UidCanonicalizer,
    now_epoch: float,
    mock_docker_map: Optional[Dict[str, Dict[str, Any]]] = None,
    router_ports: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Resolves a 64-hex container ID to {kind: infra|service|docker, uid: int, token: str, serviceMeta?: dict}."""
    cache = state.setdefault("containers", {})
    cached = cache.get(cid64)
    if (
        isinstance(cached, dict)
        and cached.get("v") == SERVICE_CACHE_VERSION
        and (now_epoch - float(cached.get("ts", 0))) < STATE_CACHE_TTL_SEC
    ):
        return cached

    info: Optional[Dict[str, Any]] = None
    if mock_docker_map is not None:
        info = mock_docker_map.get(cid64) or mock_docker_map.get(cid64[:12])
    elif which_bin("docker"):
        rc, out = run_bounded_cmd(["docker", "inspect", cid64], timeout_sec=3.5)
        if rc == 0 and out.strip():
            try:
                parsed_list = json.loads(out)
                obj = parsed_list[0] if isinstance(parsed_list, list) and parsed_list else {}
            except (ValueError, TypeError):
                obj = {}
            if isinstance(obj, dict) and obj:
                cfg_obj = obj.get("Config") or {}
                labels_obj = cfg_obj.get("Labels") or {}
                net_ports = (obj.get("NetworkSettings") or {}).get("Ports") or {}
                port_items: List[str] = []
                if isinstance(net_ports, dict):
                    for cport, bindings in net_ports.items():
                        if isinstance(bindings, list):
                            for b in bindings:
                                if isinstance(b, dict):
                                    hip = str(b.get("HostIp") or "")
                                    hport = str(b.get("HostPort") or "")
                                    port_items.append(f"{hip}:{hport}->{cport}")
                entry_raw = cfg_obj.get("Entrypoint")
                cmd_raw = cfg_obj.get("Cmd")
                entry_s = " ".join(str(x) for x in entry_raw) if isinstance(entry_raw, list) else str(entry_raw or "")
                cmd_s = " ".join(str(x) for x in cmd_raw) if isinstance(cmd_raw, list) else str(cmd_raw or "")
                mounts_s = ";".join(
                    str(m.get("Source") or "") for m in (obj.get("Mounts") or []) if isinstance(m, dict)
                )
                info = {
                    "name": _clean_docker_field(obj.get("Name")).lstrip("/"),
                    "owner": _clean_docker_field(labels_obj.get("owner")),
                    "maintainer": _clean_docker_field(labels_obj.get("maintainer")),
                    "workdir": _clean_docker_field(cfg_obj.get("WorkingDir")),
                    "mounts": _clean_docker_field(mounts_s),
                    "image": _clean_docker_field(cfg_obj.get("Image")),
                    "entrypoint": _clean_docker_field(entry_s),
                    "cmd": _clean_docker_field(cmd_s),
                    "svc_role": _clean_docker_field(labels_obj.get("opl.service.role")),
                    "svc_engine": _clean_docker_field(labels_obj.get("opl.service.engine")),
                    "svc_model": _clean_docker_field(labels_obj.get("opl.service.model")),
                    "svc_public_port": _clean_docker_field(labels_obj.get("opl.service.public_port")),
                    "ports": _clean_docker_field(";".join(port_items)),
                }

    cid12 = cid64[:12]
    if not info:
        res: Dict[str, Any] = {
            "v": SERVICE_CACHE_VERSION,
            "kind": "docker",
            "uid": 0,
            "token": cid12,
            "ts": round(now_epoch, 1),
        }
        cache[cid64] = res
        return res

    cname = str(info.get("name") or "").strip().lstrip("/")
    if INFRA_CONTAINER_PAT.search(cname):
        res = {"v": SERVICE_CACHE_VERSION, "kind": "infra", "uid": 0, "token": "", "ts": round(now_epoch, 1)}
    else:
        labels_map = {
            "opl.service.role": str(info.get("svc_role") or (info.get("labels") or {}).get("opl.service.role") or ""),
            "opl.service.engine": str(info.get("svc_engine") or (info.get("labels") or {}).get("opl.service.engine") or ""),
            "opl.service.model": str(info.get("svc_model") or (info.get("labels") or {}).get("opl.service.model") or ""),
            "opl.service.public_port": str(
                info.get("svc_public_port") or (info.get("labels") or {}).get("opl.service.public_port") or ""
            ),
        }
        explicit_svc = labels_map["opl.service.role"].strip().lower() in ("inference", "service")
        resolved_uid = None if explicit_svc else _resolve_user_owner_from_container(
            cname,
            str(info.get("owner") or ""),
            str(info.get("maintainer") or ""),
            str(info.get("workdir") or ""),
            str(info.get("mounts") or ""),
            uid_canon,
        )
        # User-first safety boundary: personal research containers MUST stay kind="docker"
        if resolved_uid is not None and not explicit_svc:
            res = {
                "v": SERVICE_CACHE_VERSION,
                "kind": "docker",
                "uid": int(resolved_uid),
                "token": cid12,
                "ts": round(now_epoch, 1),
            }
        else:
            svc_meta = detect_inference_service(
                cname,
                str(info.get("image") or ""),
                str(info.get("entrypoint") or ""),
                str(info.get("cmd") or info.get("mounts") or ""),
                labels_map,
                str(info.get("ports") or ""),
                router_ports=router_ports,
            )
            if svc_meta:
                inst_tok = sanitize_instance_token(cname, fallback=f"{svc_meta['engine']}-{cid12[:8]}")
                res = {
                    "v": SERVICE_CACHE_VERSION,
                    "kind": "service",
                    "uid": 0,
                    "token": inst_tok,
                    "serviceMeta": svc_meta,
                    "ts": round(now_epoch, 1),
                }
            else:
                res = {
                    "v": SERVICE_CACHE_VERSION,
                    "kind": "docker",
                    "uid": 0,
                    "token": cid12,
                    "ts": round(now_epoch, 1),
                }

    if len(cache) >= MAX_CACHED_CONTAINERS:
        cache.clear()
    cache[cid64] = res
    return res


def sanitize_prom_label(val: str) -> str:
    return str(val or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ").strip()


def collect_metrics_snapshot(
    *,
    cg_root: Path = Path(DEFAULT_CGROUP_ROOT),
    proc_root: Path = Path(DEFAULT_PROC_ROOT),
    passwd_path: Path = Path(DEFAULT_PASSWD_PATH),
    state: Dict[str, Any],
    now_epoch: Optional[float] = None,
    allow_live_getent: bool = True,
    mock_docker_map: Optional[Dict[str, Dict[str, Any]]] = None,
    mock_nvidia_gpus: Optional[str] = None,
    mock_nvidia_procs: Optional[str] = None,
    mock_ppu_out: Optional[str] = None,
    mock_router_ports: Optional[Dict[str, str]] = None,
) -> str:
    now = float(now_epoch if now_epoch is not None else time.time())
    clk_tck = int(os.sysconf("SC_CLK_TCK")) if hasattr(os, "sysconf") else 100
    page_size = int(os.sysconf("SC_PAGE_SIZE")) if hasattr(os, "sysconf") else 4096
    router_ports = mock_router_ports if mock_router_ports is not None else _load_router_worker_public_ports()

    uid_to_name, name_to_uid = load_passwd_maps(passwd_path)
    uid_canon = UidCanonicalizer(
        uid_to_name,
        name_to_uid,
        state,
        now,
        allow_live_getent=allow_live_getent,
    )
    mono_store: Dict[str, Any] = state.setdefault("monoCpu", {})

    v2 = is_cgroup_v2(cg_root)
    # Key: (kind, jobid, uid_str, container_token) -> {"cpu": usec, "mem": bytes, "procs": count}
    cgroup_series: Dict[Tuple[str, str, str, str], Dict[str, int]] = {}
    pid_to_series: Dict[int, Tuple[str, str, str, str]] = {}
    service_info_map: Dict[str, Dict[str, str]] = {}
    inference_active = 0

    def upsert_series(key: Tuple[str, str, str, str], cpu_usec: int, mem_bytes: int, proc_count: int) -> None:
        cur = cgroup_series.setdefault(key, {"cpu": 0, "mem": 0, "procs": 0})
        cur["cpu"] += max(0, int(cpu_usec))
        cur["mem"] += max(0, int(mem_bytes))
        cur["procs"] += max(0, int(proc_count))

    if v2:
        # 1. Slurm job_<id> directories under unified cgroup v2
        seen_job_dirs: Set[str] = set()
        for dirpath, dirnames, _ in os.walk(str(cg_root)):
            rel_depth = len(Path(dirpath).parts) - len(cg_root.parts)
            if rel_depth > 4:
                dirnames[:] = []
                continue
            base = os.path.basename(dirpath)
            m_job = re.match(r"^job_(\d+)$", base)
            if not m_job:
                continue
            dirnames[:] = []  # Do not descend into nested step_* for top-level job accounting
            if dirpath in seen_job_dirs:
                continue
            seen_job_dirs.add(dirpath)
            jobid = m_job.group(1)
            jpath = Path(dirpath)
            pids = collect_cgroup_pids(jpath, max_depth=5)
            if not pids:
                continue
            cpu_u = read_cgroup_v2_cpu_usec(jpath) or 0
            mem_b = _read_first_int(jpath / "memory.current") or 0

            uid_val = 0
            m_uid_path = re.search(r"(?:^|/)uid_(\d+)(?:/|$)", dirpath)
            if m_uid_path:
                uid_val = uid_canon.canonicalize_uid(int(m_uid_path.group(1)))
            user_proc_cnt = 0
            for pid in pids:
                pstat = read_pid_stat(proc_root, pid, clk_tck, page_size)
                comm = pstat[3] if pstat else ""
                if comm not in SYSTEM_DAEMON_COMMS:
                    user_proc_cnt += 1
                if uid_val == 0 and comm != "slurmstepd":
                    cand_uid = uid_canon.canonicalize_uid(read_pid_uid(proc_root, pid))
                    if cand_uid >= 1000:
                        uid_val = cand_uid

            skey = ("slurm", jobid, str(uid_val), "")
            upsert_series(skey, cpu_u, mem_b, max(1, user_proc_cnt))
            for pid in pids:
                pid_to_series[pid] = skey

        # 2. Docker containers under cgroup v2 (system.slice/docker-<cid64>.scope or docker/<cid64>)
        docker_dirs: List[Tuple[str, Path]] = []
        sys_slice = cg_root / "system.slice"
        if sys_slice.is_dir():
            try:
                for entry in os.listdir(str(sys_slice)):
                    m_dc = re.match(r"^docker-([0-9a-f]{64})\.scope$", entry)
                    if m_dc:
                        docker_dirs.append((m_dc.group(1), sys_slice / entry))
            except OSError:
                pass
        raw_docker = cg_root / "docker"
        if raw_docker.is_dir():
            try:
                for entry in os.listdir(str(raw_docker)):
                    if re.match(r"^[0-9a-f]{64}$", entry):
                        docker_dirs.append((entry, raw_docker / entry))
            except OSError:
                pass

        for cid64, dpath in docker_dirs:
            pids = collect_cgroup_pids(dpath, max_depth=3)
            if not pids:
                continue
            cmeta = inspect_docker_container(
                cid64,
                state,
                uid_canon,
                now,
                mock_docker_map=mock_docker_map,
                router_ports=router_ports,
            )
            ckind = cmeta["kind"]
            if ckind == "infra":
                for pid in pids:
                    pid_to_series[pid] = ("infra", "", "0", "")
                continue
            if ckind == "service":
                stok = str(cmeta.get("token") or "")
                smeta = cmeta.get("serviceMeta")
                if stok and isinstance(smeta, dict):
                    service_info_map[stok] = smeta
                if not isinstance(smeta, dict) or str(smeta.get("engine") or "").lower() not in NON_SERVING_ENGINES:
                    inference_active = 1
            uid_val = int(cmeta.get("uid") or 0)
            if uid_val == 0 and ckind == "docker":
                for pid in pids:
                    cand_uid = uid_canon.canonicalize_uid(read_pid_uid(proc_root, pid))
                    if cand_uid >= 1000:
                        uid_val = cand_uid
                        break
            cpu_u = read_cgroup_v2_cpu_usec(dpath) or 0
            mem_b = _read_first_int(dpath / "memory.current") or 0
            skey = (ckind, "", str(uid_val), str(cmeta.get("token") or ""))
            upsert_series(skey, cpu_u, mem_b, len(pids))
            for pid in pids:
                pid_to_series[pid] = skey

        # 3. Interactive user-<uid>.slice under cgroup v2
        user_slice = cg_root / "user.slice"
        if user_slice.is_dir():
            try:
                for entry in os.listdir(str(user_slice)):
                    m_us = re.match(r"^user-(\d+)\.slice$", entry)
                    if not m_us:
                        continue
                    raw_uid = int(m_us.group(1))
                    if raw_uid < 1000 or raw_uid >= 65000:
                        continue
                    uname = uid_to_name.get(raw_uid, "")
                    if uname in IGNORED_SYSTEM_USERS or uname in SHARED_ACCOUNTS:
                        continue
                    upath = user_slice / entry
                    pids = [p for p in collect_cgroup_pids(upath, max_depth=4) if p not in pid_to_series]
                    if not pids:
                        continue
                    active_user_procs = 0
                    for pid in pids:
                        pstat = read_pid_stat(proc_root, pid, clk_tck, page_size)
                        if pstat and pstat[3] not in SYSTEM_DAEMON_COMMS and pstat[3] not in ("(sd-pam)", "systemd"):
                            active_user_procs += 1
                    if active_user_procs == 0:
                        continue
                    norm_uid = uid_canon.canonicalize_uid(raw_uid)
                    if norm_uid < 1000:
                        continue
                    cpu_u = read_cgroup_v2_cpu_usec(upath) or 0
                    mem_b = _read_first_int(upath / "memory.current") or 0
                    skey = ("user", "", str(norm_uid), "")
                    upsert_series(skey, cpu_u, mem_b, active_user_procs)
                    for pid in pids:
                        pid_to_series[pid] = skey
            except OSError:
                pass
    else:
        # Explicit cgroup v1 branch (gpu-xpu-01 / gpu-ws-01)
        cpu_ctrl = cg_root / "cpu,cpuacct"
        if not cpu_ctrl.is_dir():
            cpu_ctrl = cg_root / "cpuacct"
        mem_ctrl = cg_root / "memory"

        # 1. Docker containers on cgroup v1
        v1_docker_cids: Dict[str, Tuple[Optional[Path], Optional[Path]]] = {}
        for dbase_cpu, dbase_mem in (
            (cpu_ctrl / "docker", mem_ctrl / "docker"),
            (cpu_ctrl / "system.slice", mem_ctrl / "system.slice"),
        ):
            if dbase_cpu.is_dir():
                try:
                    for entry in os.listdir(str(dbase_cpu)):
                        m1 = re.match(r"^([0-9a-f]{64})$", entry)
                        m2 = re.match(r"^docker-([0-9a-f]{64})\.scope$", entry)
                        cid64 = m1.group(1) if m1 else (m2.group(1) if m2 else "")
                        if cid64:
                            mpath = (dbase_mem / entry) if (dbase_mem / entry).is_dir() else None
                            v1_docker_cids[cid64] = (dbase_cpu / entry, mpath)
                except OSError:
                    pass

        for cid64, (cpath, mpath) in v1_docker_cids.items():
            pids = collect_cgroup_pids(cpath, max_depth=3) if cpath else []
            if not pids and mpath:
                pids = collect_cgroup_pids(mpath, max_depth=3)
            if not pids:
                continue
            cmeta = inspect_docker_container(
                cid64,
                state,
                uid_canon,
                now,
                mock_docker_map=mock_docker_map,
                router_ports=router_ports,
            )
            ckind = cmeta["kind"]
            if ckind == "infra":
                for pid in pids:
                    pid_to_series[pid] = ("infra", "", "0", "")
                continue
            if ckind == "service":
                stok = str(cmeta.get("token") or "")
                smeta = cmeta.get("serviceMeta")
                if stok and isinstance(smeta, dict):
                    service_info_map[stok] = smeta
                if not isinstance(smeta, dict) or str(smeta.get("engine") or "").lower() not in NON_SERVING_ENGINES:
                    inference_active = 1
            uid_val = int(cmeta.get("uid") or 0)
            if uid_val == 0 and ckind == "docker":
                for pid in pids:
                    cand_uid = uid_canon.canonicalize_uid(read_pid_uid(proc_root, pid))
                    if cand_uid >= 1000:
                        uid_val = cand_uid
                        break
            cpu_ns = _read_first_int(cpath / "cpuacct.usage") if cpath else None
            cpu_u = (cpu_ns // 1000) if cpu_ns is not None else 0
            mem_b = (_read_first_int(mpath / "memory.usage_in_bytes") if mpath else None) or 0
            skey = (ckind, "", str(uid_val), str(cmeta.get("token") or ""))
            upsert_series(skey, cpu_u, mem_b, len(pids))
            for pid in pids:
                pid_to_series[pid] = skey

        # 2. Slurm job_<id> across freezer / cpuset / memory / cpu,cpuacct on cgroup v1
        v1_jobs: Dict[str, Dict[str, Any]] = {}
        for sub_name in ("cpu,cpuacct", "cpuacct", "memory", "freezer", "cpuset"):
            sub_root = cg_root / sub_name
            if not sub_root.is_dir():
                continue
            for dirpath, dirnames, _ in os.walk(str(sub_root)):
                rel_depth = len(Path(dirpath).parts) - len(sub_root.parts)
                if rel_depth > 5:
                    dirnames[:] = []
                    continue
                base = os.path.basename(dirpath)
                m_job = re.match(r"^job_(\d+)$", base)
                if not m_job:
                    continue
                dirnames[:] = []
                jobid = m_job.group(1)
                jrec = v1_jobs.setdefault(jobid, {"uid": 0, "pids": set(), "cpu_usec": None, "mem_bytes": None})
                m_uid = re.search(r"(?:^|/)uid_(\d+)(?:/|$)", dirpath)
                if m_uid and jrec["uid"] == 0:
                    jrec["uid"] = uid_canon.canonicalize_uid(int(m_uid.group(1)))
                dpath = Path(dirpath)
                jrec["pids"].update(collect_cgroup_pids(dpath, max_depth=4))
                if sub_name in ("cpu,cpuacct", "cpuacct") and jrec["cpu_usec"] is None:
                    ns_val = _read_first_int(dpath / "cpuacct.usage")
                    if ns_val is not None:
                        jrec["cpu_usec"] = ns_val // 1000
                elif sub_name == "memory" and jrec["mem_bytes"] is None:
                    mb_val = _read_first_int(dpath / "memory.usage_in_bytes")
                    if mb_val is not None:
                        jrec["mem_bytes"] = mb_val

        for jobid, jrec in v1_jobs.items():
            pids = sorted(jrec["pids"])
            if not pids:
                continue
            pid_samples: List[Tuple[int, int, int]] = []
            rss_sum = 0
            user_proc_cnt = 0
            uid_val = int(jrec["uid"] or 0)
            for pid in pids:
                pstat = read_pid_stat(proc_root, pid, clk_tck, page_size)
                if pstat:
                    st_ticks, p_cpu_u, p_rss, comm = pstat
                    pid_samples.append((pid, st_ticks, p_cpu_u))
                    rss_sum += p_rss
                    if comm not in SYSTEM_DAEMON_COMMS:
                        user_proc_cnt += 1
                    if uid_val == 0 and comm != "slurmstepd":
                        cand_uid = uid_canon.canonicalize_uid(read_pid_uid(proc_root, pid))
                        if cand_uid >= 1000:
                            uid_val = cand_uid
            cpu_u = (
                int(jrec["cpu_usec"])
                if jrec["cpu_usec"] is not None
                else update_monotonic_pid_cpu(mono_store, f"slurm:{jobid}:{uid_val}", pid_samples, now)
            )
            mem_b = int(jrec["mem_bytes"]) if jrec["mem_bytes"] is not None else rss_sum
            skey = ("slurm", jobid, str(uid_val), "")
            upsert_series(skey, cpu_u, mem_b, max(1, user_proc_cnt))
            for pid in pids:
                pid_to_series[pid] = skey

        # 3. Bare-metal interactive user processes on cgroup v1 (outside Slurm & Docker)
        v1_user_pids: Dict[int, List[Tuple[int, int, int]]] = {}
        v1_user_rss: Dict[int, int] = {}
        if proc_root.is_dir():
            try:
                proc_entries = [int(d) for d in os.listdir(str(proc_root)) if d.isdigit()]
            except OSError:
                proc_entries = []
            for pid in proc_entries:
                if pid in pid_to_series:
                    continue
                pstat = read_pid_stat(proc_root, pid, clk_tck, page_size)
                if not pstat:
                    continue
                st_ticks, p_cpu_u, p_rss, comm = pstat
                if p_rss <= 0 or not comm or comm.startswith("[") or comm in SYSTEM_DAEMON_COMMS:
                    continue
                raw_uid = read_pid_uid(proc_root, pid)
                norm_uid = uid_canon.canonicalize_uid(raw_uid)
                if norm_uid < 1000:
                    # Shared account fallback via cwd/cmdline path if belonging to a lab member
                    uname = uid_to_name.get(raw_uid, "root")
                    if uname in SHARED_ACCOUNTS and not inference_active:
                        cwd_s = ""
                        cmd_s = ""
                        try:
                            cwd_s = os.readlink(str(proc_root / str(pid) / "cwd"))
                        except OSError:
                            pass
                        try:
                            cmd_s = (proc_root / str(pid) / "cmdline").read_text(encoding="utf-8", errors="replace").replace("\x00", " ")
                        except OSError:
                            pass
                        inferred_uid = uid_canon.extract_uid_from_path(f"{cwd_s} {cmd_s}")
                        if inferred_uid is not None:
                            norm_uid = inferred_uid
                if norm_uid < 1000:
                    continue
                v1_user_pids.setdefault(norm_uid, []).append((pid, st_ticks, p_cpu_u))
                v1_user_rss[norm_uid] = v1_user_rss.get(norm_uid, 0) + p_rss
                pid_to_series[pid] = ("user", "", str(norm_uid), "")

        for norm_uid, p_samples in v1_user_pids.items():
            cpu_u = update_monotonic_pid_cpu(mono_store, f"user:{norm_uid}", p_samples, now)
            upsert_series(("user", "", str(norm_uid), ""), cpu_u, v1_user_rss.get(norm_uid, 0), len(p_samples))

    # Prune stale monotonic entries older than 30 minutes
    stale_mono = [k for k, v in mono_store.items() if not isinstance(v, dict) or (now - float(v.get("ts", 0))) > 1800]
    for k in stale_mono:
        mono_store.pop(k, None)

    # 4. GPU / PPU model metadata & active PID -> cgroup attribution
    gpu_info_rows: List[Tuple[str, str, str]] = []  # (gpu_idx, vendor, clean_model)
    gpu_proc_mem: Dict[Tuple[str, str, str, str, str], int] = {}
    gpu_proc_cnt: Dict[str, int] = {}

    def resolve_gpu_pid_series(pid: int, hint_cmd: str = "") -> Tuple[str, str, str, str]:
        if pid in pid_to_series:
            s = pid_to_series[pid]
            if s[0] != "infra":
                return s
        # Inspect /proc/<pid>/cgroup directly if PID spawned after cgroup walk
        cg_txt = ""
        try:
            cg_txt = (proc_root / str(pid) / "cgroup").read_text(encoding="utf-8", errors="replace")
        except OSError:
            pass
        m_cid = re.search(r"([0-9a-f]{64})", cg_txt)
        if m_cid:
            cmeta = inspect_docker_container(
                m_cid.group(1),
                state,
                uid_canon,
                now,
                mock_docker_map=mock_docker_map,
                router_ports=router_ports,
            )
            if cmeta["kind"] == "service":
                stok = str(cmeta.get("token") or "vllm")
                smeta = cmeta.get("serviceMeta")
                if stok and isinstance(smeta, dict):
                    service_info_map[stok] = smeta
                return ("service", "", "0", stok)
            if cmeta["kind"] == "docker":
                uid_v = int(cmeta.get("uid") or 0) or uid_canon.canonicalize_uid(read_pid_uid(proc_root, pid))
                return ("docker", "", str(uid_v), str(cmeta.get("token") or m_cid.group(1)[:12]))
        m_job = re.search(r"(?:^|/)job_(\d+)(?:/|$)", cg_txt)
        if m_job:
            m_uid = re.search(r"(?:^|/)uid_(\d+)(?:/|$)", cg_txt)
            uid_v = uid_canon.canonicalize_uid(int(m_uid.group(1))) if m_uid else uid_canon.canonicalize_uid(read_pid_uid(proc_root, pid))
            return ("slurm", m_job.group(1), str(uid_v if uid_v >= 1000 else 0), "")
        raw_uid = read_pid_uid(proc_root, pid)
        norm_uid = uid_canon.canonicalize_uid(raw_uid)
        if norm_uid < 1000:
            cwd_s = ""
            cmd_s = hint_cmd
            try:
                cwd_s = os.readlink(str(proc_root / str(pid) / "cwd"))
            except OSError:
                pass
            try:
                cmd_s = cmd_s + " " + (proc_root / str(pid) / "cmdline").read_text(encoding="utf-8", errors="replace").replace("\x00", " ")
            except OSError:
                pass
            svc_meta = detect_inference_service("", "", "", cmd_s, None, "", router_ports=router_ports)
            if svc_meta:
                p_tok = sanitize_instance_token(
                    f"proc-{svc_meta['engine']}-{svc_meta['port']}" if svc_meta.get("port") else f"proc-{svc_meta['engine']}"
                )
                service_info_map[p_tok] = svc_meta
                return ("service", "", "0", p_tok)
            inf_u = uid_canon.extract_uid_from_path(f"{cwd_s} {cmd_s}")
            if inf_u is not None:
                norm_uid = inf_u
        return ("user", "", str(norm_uid if norm_uid >= 1000 else 0), "")

    nv_gpus_txt = mock_nvidia_gpus
    nv_procs_txt = mock_nvidia_procs
    ppu_txt = mock_ppu_out

    if nv_gpus_txt is None and ppu_txt is None:
        if which_bin("nvidia-smi"):
            rc1, out1 = run_bounded_cmd(
                ["nvidia-smi", "--query-gpu=index,uuid,name", "--format=csv,noheader,nounits"],
                timeout_sec=4.5,
            )
            rc2, out2 = run_bounded_cmd(
                ["nvidia-smi", "--query-compute-apps=gpu_uuid,pid,used_gpu_memory", "--format=csv,noheader,nounits"],
                timeout_sec=4.5,
            )
            if rc1 == 0 and out1.strip():
                nv_gpus_txt = out1
                nv_procs_txt = out2 if rc2 == 0 else ""
        elif which_bin("ppu-smi"):
            rc_p, out_p = run_bounded_cmd(["ppu-smi"], timeout_sec=5.0)
            if rc_p == 0 and out_p.strip():
                ppu_txt = out_p

    if nv_gpus_txt:
        uuid_to_idx: Dict[str, str] = {}
        for idx_fb, ln in enumerate(nv_gpus_txt.splitlines()):
            parts = [x.strip() for x in ln.split(",")]
            if len(parts) < 3:
                continue
            g_idx = parts[0] if parts[0].isdigit() else str(idx_fb)
            uuid_to_idx[parts[1]] = g_idx
            model = re.sub(r"^NVIDIA\s+GeForce\s+", "", parts[2]).strip() or parts[2]
            model = re.sub(r"^NVIDIA\s+", "", model).strip() or model
            gpu_info_rows.append((g_idx, "nvidia", model[:48]))
            gpu_proc_cnt.setdefault(g_idx, 0)

        for ln in (nv_procs_txt or "").splitlines():
            parts = [x.strip() for x in ln.split(",")]
            if len(parts) < 2 or not parts[1].isdigit():
                continue
            g_idx = uuid_to_idx.get(parts[0], "0")
            pid = int(parts[1])
            try:
                mem_mib = float(parts[2]) if len(parts) > 2 else 0.0
            except ValueError:
                mem_mib = 0.0
            mem_bytes = max(0, int(round(mem_mib * 1024.0 * 1024.0)))
            gpu_proc_cnt[g_idx] = gpu_proc_cnt.get(g_idx, 0) + 1
            kind, jobid, uid_s, ctok = resolve_gpu_pid_series(pid)
            if kind == "service":
                smeta_gpu = service_info_map.get(ctok)
                if not isinstance(smeta_gpu, dict) or str(smeta_gpu.get("engine") or "").lower() not in NON_SERVING_ENGINES:
                    inference_active = 1
            gkey = (g_idx, kind, jobid, uid_s, ctok)
            gpu_proc_mem[gkey] = gpu_proc_mem.get(gkey, 0) + mem_bytes
    elif ppu_txt:
        in_procs = False
        for ln in ppu_txt.splitlines():
            st = ln.strip()
            if not st:
                continue
            if "Processes:" in st:
                in_procs = True
                continue
            if not in_procs:
                m_hdr = re.match(r"^\|\s*(\d+)\s+(PPU-[A-Za-z0-9_.-]+)\s+", st)
                if m_hdr:
                    g_idx = m_hdr.group(1)
                    gpu_info_rows.append((g_idx, "ppu", m_hdr.group(2)[:48]))
                    gpu_proc_cnt.setdefault(g_idx, 0)
            else:
                m_pr = re.match(r"^\|\s*(\d+)\s+\S+\s+\S+\s+(\d+)\s+\S+\s+(.+?)\s+(\d+)\s*MiB\s*\|$", st)
                if m_pr:
                    g_idx = m_pr.group(1)
                    pid = int(m_pr.group(2))
                    cmd_hint = m_pr.group(3).strip()
                    mem_bytes = int(m_pr.group(4)) * 1024 * 1024
                    gpu_proc_cnt[g_idx] = gpu_proc_cnt.get(g_idx, 0) + 1
                    kind, jobid, uid_s, ctok = resolve_gpu_pid_series(pid, hint_cmd=cmd_hint)
                    gkey = (g_idx, kind, jobid, uid_s, ctok)
                    gpu_proc_mem[gkey] = gpu_proc_mem.get(gkey, 0) + mem_bytes

    lines: List[str] = [
        "# HELP opl_compute_attr_cgroup_version Detected Linux cgroup hierarchy version on node (2 or 1)",
        "# TYPE opl_compute_attr_cgroup_version gauge",
        f"opl_compute_attr_cgroup_version {2 if v2 else 1}",
        "# HELP opl_compute_attr_inference_active Whether public LLM inference service container is active on node (1/0)",
        "# TYPE opl_compute_attr_inference_active gauge",
        f"opl_compute_attr_inference_active {inference_active}",
        "# HELP opl_cgroup_cpu_usage_usec_total Monotonic cumulative CPU usage in microseconds by low-cardinality cgroup owner key",
        "# TYPE opl_cgroup_cpu_usage_usec_total counter",
    ]
    for (kind, jobid, uid_s, ctok), vals in sorted(cgroup_series.items()):
        lbl = (
            f'kind="{sanitize_prom_label(kind)}",'
            f'jobid="{sanitize_prom_label(jobid)}",'
            f'uid="{sanitize_prom_label(uid_s)}",'
            f'container="{sanitize_prom_label(ctok)}"'
        )
        lines.append(f"opl_cgroup_cpu_usage_usec_total{{{lbl}}} {vals['cpu']}")

    lines.extend(
        [
            "# HELP opl_cgroup_memory_current_bytes Current resident/cgroup memory usage in bytes by low-cardinality cgroup owner key",
            "# TYPE opl_cgroup_memory_current_bytes gauge",
        ]
    )
    for (kind, jobid, uid_s, ctok), vals in sorted(cgroup_series.items()):
        lbl = (
            f'kind="{sanitize_prom_label(kind)}",'
            f'jobid="{sanitize_prom_label(jobid)}",'
            f'uid="{sanitize_prom_label(uid_s)}",'
            f'container="{sanitize_prom_label(ctok)}"'
        )
        lines.append(f"opl_cgroup_memory_current_bytes{{{lbl}}} {vals['mem']}")

    lines.extend(
        [
            "# HELP opl_cgroup_processes Active user process count inside cgroup owner key",
            "# TYPE opl_cgroup_processes gauge",
        ]
    )
    for (kind, jobid, uid_s, ctok), vals in sorted(cgroup_series.items()):
        lbl = (
            f'kind="{sanitize_prom_label(kind)}",'
            f'jobid="{sanitize_prom_label(jobid)}",'
            f'uid="{sanitize_prom_label(uid_s)}",'
            f'container="{sanitize_prom_label(ctok)}"'
        )
        lines.append(f"opl_cgroup_processes{{{lbl}}} {vals['procs']}")

    if gpu_info_rows:
        lines.extend(
            [
                "# HELP opl_gpu_info Static hardware GPU/PPU device model info",
                "# TYPE opl_gpu_info gauge",
            ]
        )
        for g_idx, vendor, model in sorted(gpu_info_rows, key=lambda x: int(x[0]) if x[0].isdigit() else 0):
            lines.append(
                f'opl_gpu_info{{gpu="{sanitize_prom_label(g_idx)}",vendor="{sanitize_prom_label(vendor)}",model="{sanitize_prom_label(model)}"}} 1'
            )
        lines.extend(
            [
                "# HELP opl_gpu_active_procs Active compute process count per GPU/PPU device",
                "# TYPE opl_gpu_active_procs gauge",
            ]
        )
        for g_idx in sorted(gpu_proc_cnt.keys(), key=lambda x: int(x) if x.isdigit() else 0):
            lines.append(f'opl_gpu_active_procs{{gpu="{sanitize_prom_label(g_idx)}"}} {gpu_proc_cnt[g_idx]}')

    lines.extend(
        [
            "# HELP opl_gpu_process_mem_bytes GPU/PPU VRAM bytes attributed to low-cardinality cgroup owner key",
            "# TYPE opl_gpu_process_mem_bytes gauge",
        ]
    )
    for (g_idx, kind, jobid, uid_s, ctok), mem_b in sorted(gpu_proc_mem.items()):
        lbl = (
            f'gpu="{sanitize_prom_label(g_idx)}",'
            f'kind="{sanitize_prom_label(kind)}",'
            f'jobid="{sanitize_prom_label(jobid)}",'
            f'uid="{sanitize_prom_label(uid_s)}",'
            f'container="{sanitize_prom_label(ctok)}"'
        )
        lines.append(f"opl_gpu_process_mem_bytes{{{lbl}}} {mem_b}")

    if service_info_map:
        lines.extend(
            [
                "# HELP opl_inference_service_info Auto-discovered active public inference service metadata",
                "# TYPE opl_inference_service_info gauge",
            ]
        )
        for inst_tok, smeta in sorted(service_info_map.items()):
            slbl = (
                f'container="{sanitize_prom_label(inst_tok)}",'
                f'engine="{sanitize_prom_label(smeta.get("engine", ""))}",'
                f'model="{sanitize_prom_label(smeta.get("model", ""))}",'
                f'port="{sanitize_prom_label(smeta.get("port", ""))}",'
                f'public_port="{sanitize_prom_label(smeta.get("public_port", ""))}"'
            )
            lines.append(f"opl_inference_service_info{{{slbl}}} 1")

    lines.extend(
        [
            "# HELP opl_compute_attr_timestamp_seconds Unix timestamp when cgroup/GPU attribution metrics were collected",
            "# TYPE opl_compute_attr_timestamp_seconds gauge",
            f"opl_compute_attr_timestamp_seconds {int(now)}",
        ]
    )
    return "\n".join(lines) + "\n"


def run_self_test() -> int:
    with tempfile.TemporaryDirectory(prefix="opl_compute_attr_test_") as td:
        root = Path(td)
        passwd = root / "passwd"
        passwd.write_text(
            "root:x:0:0:root:/root:/bin/bash\n"
            "opsadmin:x:2002:2002:PI:/home/opsadmin:/bin/bash\n"
            "member09:x:2013:2013:Lin:/home/member09:/bin/bash\n"
            "member01:x:2003:2003:Cai:/home/member01:/bin/bash\n",
            encoding="utf-8",
        )

        # --- Test 1: Unified cgroup v2 + Slurm sudo root child + user Docker + NVIDIA GPU PID ---
        cg2 = root / "cg2"
        proc2 = root / "proc2"
        (cg2 / "cgroup.controllers").parent.mkdir(parents=True, exist_ok=True)
        (cg2 / "cgroup.controllers").write_text("cpu memory pids\n", encoding="utf-8")

        job_dir = cg2 / "system.slice" / "cpu-bigmem-02_slurmstepd.scope" / "job_6431"
        task_dir = job_dir / "step_batch" / "user" / "task_0"
        task_dir.mkdir(parents=True)
        (job_dir / "cpu.stat").write_text("usage_usec 485000000\nuser_usec 450000000\nsystem_usec 35000000\n", encoding="utf-8")
        (job_dir / "memory.current").write_text("8589934592\n", encoding="utf-8")
        # PID 30100 is a sudo root samtools process with loginuid=2002 (opsadmin)
        (task_dir / "cgroup.procs").write_text("30100\n", encoding="utf-8")
        p30100 = proc2 / "30100"
        p30100.mkdir(parents=True)
        (p30100 / "loginuid").write_text("2002\n", encoding="utf-8")
        (p30100 / "stat").write_text("30100 (samtools) R 1 30100 30100 0 -1 4194304 100 0 0 0 4000 500 0 0 20 0 16 0 1000 10000000 2048 18446744073709551615 0\n", encoding="utf-8")
        (p30100 / "cgroup").write_text("0::/system.slice/cpu-bigmem-02_slurmstepd.scope/job_6431/step_batch/user/task_0\n", encoding="utf-8")

        cid_user = "c3d4e5f600000000000000000000000000000000000000000000000000000002"
        doc_dir = cg2 / "system.slice" / f"docker-{cid_user}.scope"
        doc_dir.mkdir(parents=True)
        (doc_dir / "cpu.stat").write_text("usage_usec 120000000\n", encoding="utf-8")
        (doc_dir / "memory.current").write_text("21474836480\n", encoding="utf-8")
        (doc_dir / "cgroup.procs").write_text("40200\n", encoding="utf-8")
        p40200 = proc2 / "40200"
        p40200.mkdir(parents=True)
        (p40200 / "stat").write_text("40200 (python3) S 1 40200 40200 0 -1 4194304 100 0 0 0 1200 100 0 0 20 0 8 0 2000 20000000 4096 18446744073709551615 0\n", encoding="utf-8")
        (p40200 / "cgroup").write_text(f"0::/system.slice/docker-{cid_user}.scope\n", encoding="utf-8")

        state2: Dict[str, Any] = {}
        prom2 = collect_metrics_snapshot(
            cg_root=cg2,
            proc_root=proc2,
            passwd_path=passwd,
            state=state2,
            now_epoch=1797920000.0,
            allow_live_getent=False,
            mock_docker_map={
                cid_user: {
                    "name": "train-member09",
                    "owner": "",
                    "maintainer": "",
                    "workdir": "/workspace",
                    "mounts": "/home/member09/exp;",
                }
            },
            mock_nvidia_gpus="0, GPU-a100-0, NVIDIA A100-SXM4-40GB\n",
            mock_nvidia_procs="GPU-a100-0, 40200, 22528\n",
        )
        assert "opl_compute_attr_cgroup_version 2" in prom2, prom2
        assert 'opl_cgroup_cpu_usage_usec_total{kind="slurm",jobid="6431",uid="2002",container=""} 485000000' in prom2, prom2
        assert f'opl_cgroup_cpu_usage_usec_total{{kind="docker",jobid="",uid="2013",container="{cid_user[:12]}"}} 120000000' in prom2, prom2
        assert f'opl_gpu_process_mem_bytes{{gpu="0",kind="docker",jobid="",uid="2013",container="{cid_user[:12]}"}} {22528 * 1024 * 1024}' in prom2, prom2
        # Strict redline check: ZERO usernames in Prometheus output!
        for forbidden_uname in ("opsadmin", "member09", "member01", "samtools", "train-member09"):
            assert forbidden_uname not in prom2, f"Leaked username/cmdline '{forbidden_uname}' into Prometheus textfile!"

        # --- Test 2: Explicit cgroup v1 (gpu-xpu-01 / gpu-ws-01) + monotonic child-exit preservation ---
        cg1 = root / "cg1"
        proc1 = root / "proc1"
        cid_svc = "a1b2c3d4e5f60000000000000000000000000000000000000000000000000000"
        (cg1 / "cpu,cpuacct" / "docker" / cid_svc).mkdir(parents=True)
        (cg1 / "memory" / "docker" / cid_svc).mkdir(parents=True)
        (cg1 / "cpu,cpuacct" / "docker" / cid_svc / "cpuacct.usage").write_text("95000000000\n", encoding="utf-8")
        (cg1 / "memory" / "docker" / cid_svc / "memory.usage_in_bytes").write_text("68719476736\n", encoding="utf-8")
        (cg1 / "cpu,cpuacct" / "docker" / cid_svc / "cgroup.procs").write_text("5100\n", encoding="utf-8")
        p5100 = proc1 / "5100"
        p5100.mkdir(parents=True)
        (p5100 / "stat").write_text("5100 (python3) S 1 5100 5100 0 -1 4194304 100 0 0 0 9000 500 0 0 20 0 8 0 500 20000000 8192 18446744073709551615 0\n", encoding="utf-8")
        (p5100 / "cgroup").write_text(f"4:cpu,cpuacct:/docker/{cid_svc}\n", encoding="utf-8")

        # Freezer-only Slurm job on cgroup v1 with child PID exiting between T0 and T1
        frz_job = cg1 / "freezer" / "slurm" / "uid_2003" / "job_991"
        frz_job.mkdir(parents=True)
        (frz_job / "cgroup.procs").write_text("6101\n6102\n", encoding="utf-8")
        for pid_n, ut_ticks in ((6101, 500), (6102, 300)):
            pd = proc1 / str(pid_n)
            pd.mkdir(parents=True)
            (pd / "stat").write_text(f"{pid_n} (python3) R 1 {pid_n} {pid_n} 0 -1 4194304 10 0 0 0 {ut_ticks} 0 0 0 20 0 4 0 {pid_n} 20000000 1024 18446744073709551615 0\n", encoding="utf-8")

        state1: Dict[str, Any] = {}
        prom1_t0 = collect_metrics_snapshot(
            cg_root=cg1,
            proc_root=proc1,
            passwd_path=passwd,
            state=state1,
            now_epoch=1797920100.0,
            allow_live_getent=False,
            mock_docker_map={cid_svc: {"name": "llmv1-prod-n0", "owner": "", "maintainer": "", "workdir": "/", "mounts": ""}},
            mock_ppu_out=(
                "| 0  PPU-ZW810E        N/A        | 00000001:C9:00.0     |                    0 |\n"
                "| N/A  47C   N/A      286W / 400W | 72444MiB / 98304MiB  |   100%      Default  |\n"
                "| Processes:                                                                    |\n"
                "|  0     N/A  N/A  6101     C     /home/member01/train_ppu                 32768MiB |\n"
            ),
        )
        assert "opl_compute_attr_cgroup_version 1" in prom1_t0
        assert "opl_compute_attr_inference_active 1" in prom1_t0
        assert 'opl_cgroup_cpu_usage_usec_total{kind="service",jobid="",uid="0",container="llmv1-prod-n0"} 95000000' in prom1_t0, prom1_t0
        assert 'opl_inference_service_info{container="llmv1-prod-n0",engine="vllm",model="deepseek-v4.1-flash",port="",public_port=""} 1' in prom1_t0, prom1_t0
        m_t0 = re.search(r'opl_cgroup_cpu_usage_usec_total\{kind="slurm",jobid="991",uid="2003",container=""\} (\d+)', prom1_t0)
        assert m_t0, prom1_t0
        val_t0 = int(m_t0.group(1))

        # Now PID 6101 exits, and PID 6102 advances from 300 -> 450 ticks: counter MUST increase monotonically!
        (frz_job / "cgroup.procs").write_text("6102\n", encoding="utf-8")
        (proc1 / "6102" / "stat").write_text("6102 (python3) R 1 6102 6102 0 -1 4194304 10 0 0 0 450 0 0 0 20 0 4 0 6102 20000000 1024 18446744073709551615 0\n", encoding="utf-8")
        prom1_t1 = collect_metrics_snapshot(
            cg_root=cg1,
            proc_root=proc1,
            passwd_path=passwd,
            state=state1,
            now_epoch=1797920130.0,
            allow_live_getent=False,
            mock_docker_map={cid_svc: {"name": "llmv1-prod-n0", "owner": "", "maintainer": "", "workdir": "/", "mounts": ""}},
        )
        m_t1 = re.search(r'opl_cgroup_cpu_usage_usec_total\{kind="slurm",jobid="991",uid="2003",container=""\} (\d+)', prom1_t1)
        assert m_t1 and int(m_t1.group(1)) > val_t0, (val_t0, prom1_t1)
        for forbidden_uname in ("opsadmin", "member09", "member01", "train_ppu"):
            assert forbidden_uname not in prom1_t0 and forbidden_uname not in prom1_t1

        # --- Test 3: Auto-discovery of 2xTP4 Helios, hybrid vLLM+Helios, novel SGLang model, and user-owned vLLM safety boundary ---
        cg3 = root / "cg3"
        proc3 = root / "proc3"
        cid_h0 = "1111111100000000000000000000000000000000000000000000000000000000"
        cid_h1 = "2222222200000000000000000000000000000000000000000000000000000000"
        cid_sg = "3333333300000000000000000000000000000000000000000000000000000000"
        cid_uv = "4444444400000000000000000000000000000000000000000000000000000000"
        (cg3 / "cgroup.controllers").parent.mkdir(parents=True, exist_ok=True)
        (cg3 / "cgroup.controllers").write_text("cpu memory pids\n", encoding="utf-8")
        for idx_p, cid_x in enumerate((cid_h0, cid_h1, cid_sg, cid_uv)):
            dd = cg3 / "system.slice" / f"docker-{cid_x}.scope"
            dd.mkdir(parents=True)
            (dd / "cpu.stat").write_text("usage_usec 1000000\n", encoding="utf-8")
            (dd / "memory.current").write_text("4294967296\n", encoding="utf-8")
            pid_x = 7000 + idx_p
            (dd / "cgroup.procs").write_text(f"{pid_x}\n", encoding="utf-8")
            px = proc3 / str(pid_x)
            px.mkdir(parents=True)
            (px / "stat").write_text(f"{pid_x} (python3) S 1 {pid_x} {pid_x} 0 -1 4194304 10 0 0 0 100 0 0 0 20 0 1 0 100 1000 100 18446744073709551615 0\n", encoding="utf-8")
            (px / "cgroup").write_text(f"0::/system.slice/docker-{cid_x}.scope\n", encoding="utf-8")
        # Seed stale v1 cache entry for cid_h0; v2 logic MUST invalidate and re-inspect it
        state3: Dict[str, Any] = {
            "containers": {cid_h0: {"kind": "service", "uid": 0, "token": "helios", "ts": 1797920200.0}}
        }
        prom3 = collect_metrics_snapshot(
            cg_root=cg3,
            proc_root=proc3,
            passwd_path=passwd,
            state=state3,
            now_epoch=1797920205.0,
            allow_live_getent=False,
            mock_router_ports={"8101": "8001", "8102": "8001"},
            mock_docker_map={
                cid_h0: {
                    "name": "llmv1-helios-n0",
                    "image": "hyperflare-prep:20261220",
                    "entrypoint": "/pilot/bin/flare",
                    "cmd": "run /pilot/cores/models/model/gb202-tp4-202612211245 --port 8101 --served-model-name deepseek-v4.1-flash",
                    "svc_role": "<no value>",
                    "svc_engine": "<no value>",
                    "svc_model": "<no value>",
                    "svc_public_port": "<no value>",
                    "ports": "127.0.0.1:8101->8101/tcp;",
                },
                cid_h1: {
                    "name": "llmv1-helios-n1",
                    "image": "hyperflare-prep:20261220",
                    "entrypoint": "/pilot/bin/flare",
                    "cmd": "run /pilot/cores/models/model/gb202-tp4-202612211245 --port 8102 --served-model-name deepseek-v4.1-flash",
                    "ports": "127.0.0.1:8102->8102/tcp;",
                },
                cid_sg: {
                    "name": "lab-qwen-serving",
                    "image": "lmsysorg/sglang:latest",
                    "cmd": "python3 -m sglang.launch_server --model /models/qwen3-235b-a22b --port 30000",
                    "ports": "0.0.0.0:30000->30000/tcp;",
                },
                cid_uv: {
                    "name": "member09-exp-vllm",
                    "image": "vllm/vllm-openai:latest",
                    "cmd": "vllm serve /home/member09/my-ckpt --port 9000",
                    "mounts": "/home/member09/exp;",
                },
            },
            mock_nvidia_gpus="0, GPU-h0, NVIDIA RTX PRO 6000 Blackwell\n1, GPU-h1, NVIDIA RTX PRO 6000 Blackwell\n2, GPU-sg, NVIDIA RTX PRO 6000 Blackwell\n3, GPU-uv, NVIDIA RTX PRO 6000 Blackwell\n",
            mock_nvidia_procs="GPU-h0, 7000, 95000\nGPU-h1, 7001, 95000\nGPU-sg, 7002, 80000\nGPU-uv, 7003, 40000\n",
        )
        assert 'container="llmv1-helios-n0",engine="helios",model="deepseek-v4.1-flash",port="8101",public_port="8001"} 1' in prom3, prom3
        assert 'container="llmv1-helios-n1",engine="helios",model="deepseek-v4.1-flash",port="8102",public_port="8001"} 1' in prom3, prom3
        assert 'container="lab-qwen-serving",engine="sglang",model="qwen3-235b-a22b",port="30000",public_port="30000"} 1' in prom3, prom3
        assert f'gpu="3",kind="docker",jobid="",uid="2013",container="{cid_uv[:12]}"' in prom3, prom3
        assert "member09" not in prom3, prom3

        # Multi-line ignition export job MUST resolve to engine="hyperflare" (never "vllm") and keep serving ports empty
        exp_meta = detect_inference_service(
            "llmv1-export-v6",
            "hyperflare-prep:20261220",
            "",
            "bash -lc '\n  set -o pipefail\n  /pilot/src/hyperflare-recipes/.venv/bin/ignition export /model --gpus 0-3\n'",
            {},
            "6006/tcp, 8888/tcp",
            router_ports={"8101": "8001"},
        )
        assert exp_meta and exp_meta["engine"] == "hyperflare" and exp_meta["port"] == "" and exp_meta["public_port"] == "", exp_meta
        hel_meta = detect_inference_service(
            "llmv1-helios-n0",
            "hyperflare-prep:20261220",
            "/pilot/bin/flare",
            "run /pilot/cores/models/model/gb202-tp4-202612211245 --port 8101 --served-model-name deepseek-v4.1-flash",
            {},
            "127.0.0.1:8101->8101/tcp;",
            router_ports={"8101": "8001"},
        )
        assert hel_meta == {"engine": "helios", "model": "deepseek-v4.1-flash", "port": "8101", "public_port": "8001"}, hel_meta

    print("PASS opl-compute-attr self-test: cgroup v2/v1, GPU/PPU PID binding, auto-discovery, counter monotonicity & zero-username labels verified.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="OPL per-node cgroup v2/v1 & GPU PID attribution textfile collector")
    parser.add_argument("--textfile-dir", default=DEFAULT_TEXTFILE_DIR)
    parser.add_argument("--out-name", default=DEFAULT_PROM_NAME)
    parser.add_argument("--lock-file", default=DEFAULT_LOCK_PATH)
    parser.add_argument("--state-file", default=DEFAULT_STATE_PATH)
    parser.add_argument("--cgroup-root", default=DEFAULT_CGROUP_ROOT)
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--stdout", action="store_true", help="Print metrics to stdout instead of writing textfile")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    lock_fd = None
    try:
        lp = Path(args.lock_file)
        lp.parent.mkdir(parents=True, exist_ok=True)
        lock_fd = lp.open("w")
        fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return 0
    except OSError:
        lock_fd = None

    try:
        state_path = Path(args.state_file)
        state = load_state(state_path)
        prom_body = collect_metrics_snapshot(
            cg_root=Path(args.cgroup_root),
            state=state,
        )
        save_state(state_path, state)
        if args.stdout:
            sys.stdout.write(prom_body)
        else:
            out_path = Path(args.textfile_dir) / args.out_name
            atomic_write_file(out_path, prom_body, mode=0o644)
        return 0
    finally:
        if lock_fd is not None:
            try:
                lock_fd.close()
            except OSError:
                pass


if __name__ == "__main__":
    sys.exit(main())
