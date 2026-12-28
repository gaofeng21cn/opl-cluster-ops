#!/usr/bin/env python3
"""VIP-guarded gentle interactive GPU idle patrol for OplCluster Slurm cluster.

Deployed to /usr/local/sbin/opl-gpu-idle-patrol on ctrl-01/02 and triggered every 5 minutes
by opl-gpu-idle-patrol.timer.

Design & Safety Invariants (SM-R1..SM-R4, SE-R1..SE-R5):
  1. Strict Interactive Scope (Zero Batch Interference):
     Touches ONLY RUNNING interactive GPU leases on gpu* partitions:
       - `opl-dev` persistent sessions (`job_name` matching `^dev-[A-Za-z0-9_-]{1,24}$` or base comment `opl-dev`)
       - Open OnDemand workbenches (`job_name` matching `^ood-(jupyter|vscode|rstudio)$`)
     NEVER modifies or cancels standard `sbatch` batch training, evaluation, or array jobs.
  2. Exact Physical GPU Attribution + 30-Minute Continuous <5% Proof:
     Extracts exact allocated GPU indices (`GRES=gpu:...(IDX:0,2-3)`) from `scontrol show job -d <JobId>`
     (failing safe if ambiguous on a shared node) and verifies against Prometheus (`192.0.2.29:9090`)
     that EVERY allocated GPU has >=20 samples over 30m, `avg_over_time(...[30m]) < 0.05`, and
     `max_over_time(...[30m]) < 0.05` (exempting nodes with active public LLM inference).
  3. Gentle Notice + Reversible TimeLimit Convergence (Never Force-Kills):
     - Tags Slurm job Comment (`<base>|opl_idle:<idle_m>m_cap:<grace_m>m`) so `opl-dev ls`, `opl-dev ssh`,
       and `opl-jobs` immediately display a friendly reminder to both humans and AI agents.
     - Gently converges oversized remaining `TimeLimit` to `elapsed + 60m` (preserving `orig_time_limit_min`
       in HA-synced `/var/lib/opl-cluster-gpu-idle-patrol/state.json`), unlocking Slurm backfill and ensuring
       forgotten overnight sessions release cleanly after the 60m grace buffer.
     - Automatic Self-Restoration: If GPU compute activity resumes (`max_over_time(...[5m]) >= 0.05` or
       instant `opl_gpu_util_ratio >= 0.05`) before expiry, automatically restores the original `TimeLimit`
       and original `Comment`.
  4. Zero-PII Prometheus Observability:
     Writes low-cardinality aggregate counters/gauges to
     `/var/lib/node_exporter/textfile_collector/opl_gpu_idle_patrol.prom` (cleaning up on standby VIP peer).
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import dataclasses
import datetime as dt
import fcntl
import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.parse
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
_GOV_POL = (_cfg_bus.load_policy("governance", _CLUSTER_CFG) if _cfg_bus else {}).get("gpuIdlePatrol") or {}
_CTRL_CFG = _CLUSTER_CFG.get("controlPlane") or {}
_EDGE_CFG = _CLUSTER_CFG.get("edge") or {}

VIP_DEFAULT = "" if ("vip" in _CTRL_CFG and _CTRL_CFG.get("vip") is None) else str(_CTRL_CFG.get("vip") or "192.0.2.86").strip()
CTRL_NODE_IPS = tuple(str(ip).strip() for ip in ((_CTRL_CFG.get("hostIps") or {}).values()) if str(ip).strip()) or (
    "192.0.2.82",
    "192.0.2.83",
)
CTRL_NIC = str(_CTRL_CFG.get("nic") or "bond0").strip()
HA_KEY_PATH = str(_CTRL_CFG.get("haSyncKeyPath") or "/srv/opl-cluster/secrets/id_ed25519_ha_sync").strip()

_PROM_PARSED = urllib.parse.urlsplit(str(_EDGE_CFG.get("prometheusUrl") or "http://192.0.2.29:9090"))
DEFAULT_PROM_HOST = os.environ.get("OPL_PROM_HOST") or (_PROM_PARSED.hostname or "192.0.2.29")
DEFAULT_PROM_PORT = int(os.environ.get("OPL_PROM_PORT") or (_PROM_PARSED.port or 9090))
DEFAULT_STATE_DIR = str(_GOV_POL.get("stateDir") or "/var/lib/opl-cluster-gpu-idle-patrol")
DEFAULT_LOCK_FILE = str(_GOV_POL.get("lockFile") or "/run/opl-gpu-idle-patrol.lock")
DEFAULT_PROM_OUT = str(
    _GOV_POL.get("promTextfileOut") or "/var/lib/node_exporter/textfile_collector/opl_gpu_idle_patrol.prom"
)

_GPU_PARTS = [str(p).strip() for p in (_GOV_POL.get("gpuPartitions") or []) if str(p).strip()]
GPU_PARTITIONS_CSV = ",".join(_GPU_PARTS) if _GPU_PARTS else "gpu,gpu-3090,gpu-a100,gpu-ppu,gpu-pro6000"
DEFAULT_IDLE_MINUTES = int(_GOV_POL.get("idleMinutes") or 30)
DEFAULT_GRACE_MINUTES = int(_GOV_POL.get("graceMinutes") or 60)
DEFAULT_UTIL_THRESHOLD = float(_GOV_POL.get("utilThresholdRatio") or 0.05)
MIN_30M_SAMPLES = int(_GOV_POL.get("min30mSamples") or 20)
CONVERGE_HYSTERESIS_MIN = int(_GOV_POL.get("convergeHysteresisMinutes") or 5)
HISTORY_LIMIT = int(_GOV_POL.get("historyLimit") or 200)
EXEMPT_INFERENCE_METRICS = tuple(
    str(m).strip()
    for m in (
        _GOV_POL.get("exemptInferenceMetrics")
        or [
            'opl_compute_attr_inference_active{job="cluster_nodes",role="gpu"}',
            'opl_vllm_engine_up{job="cluster_nodes",role="gpu"}',
        ]
    )
    if str(m).strip()
)

DEV_JOB_NAME_RE = re.compile(str(_GOV_POL.get("interactiveDevJobRegex") or r"^dev-[A-Za-z0-9_-]{1,24}$"))
OOD_JOB_NAME_RE = re.compile(str(_GOV_POL.get("interactiveOodJobRegex") or r"^ood-(?:jupyter|vscode|rstudio)$"))
IDLE_MARKER_RE = re.compile(r"(?:^|\|)opl_idle:[A-Za-z0-9_+.:-]+")
GRES_IDX_RE = re.compile(r"\bGRES=gpu:[^\s(]*\(IDX:([0-9,\-]+)\)")
NODES_LINE_RE = re.compile(r"^\s*Nodes=([A-Za-z0-9_.\-\[\],]+)\s+.*?\bGRES=([^\s]+)")


@dataclasses.dataclass
class CmdResult:
    returncode: int
    stdout: str
    stderr: str


RunnerFn = Callable[[List[str], int], CmdResult]
PromQueryFn = Callable[[str], List[Dict[str, Any]]]


def default_runner(cmd: List[str], timeout: int = 10) -> CmdResult:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return CmdResult(proc.returncode, proc.stdout or "", proc.stderr or "")
    except subprocess.TimeoutExpired:
        return CmdResult(124, "", f"timeout after {timeout}s")
    except OSError as exc:
        return CmdResult(127, "", str(exc))


def now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def format_ts(ts: dt.datetime) -> str:
    return ts.astimezone(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def atomic_write_text(target_path: Path, content: str, mode: int = 0o644) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target_path.name}.tmp.", dir=str(target_path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, target_path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def cleanup_standby_prom(prom_path: Path) -> bool:
    try:
        if prom_path.exists():
            prom_path.unlink()
            return True
    except OSError:
        pass
    return False


def has_vip(vip: str, runner: RunnerFn) -> bool:
    if not vip:
        return True
    res = runner(["ip", "-4", "addr", "show"], 5)
    return res.returncode == 0 and f" {vip}/" in res.stdout


def detect_peer_ip(runner: RunnerFn) -> Optional[str]:
    if len(CTRL_NODE_IPS) < 2:
        return None
    res = runner(["ip", "-4", "-o", "addr", "show", "dev", CTRL_NIC], 5)
    if res.returncode != 0:
        return None
    if f" {CTRL_NODE_IPS[0]}/" in res.stdout:
        return CTRL_NODE_IPS[1]
    if f" {CTRL_NODE_IPS[1]}/" in res.stdout:
        return CTRL_NODE_IPS[0]
    return None


def sync_state_to_peer(state_dir: Path, runner: RunnerFn) -> None:
    if not Path(HA_KEY_PATH).is_file():
        return
    peer = detect_peer_ip(runner)
    if not peer:
        return
    ssh_cmd = f"ssh -i {HA_KEY_PATH} -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8"
    src = f"{str(state_dir).rstrip('/')}/"
    dst = f"root@{peer}:{str(state_dir).rstrip('/')}/"
    runner(["rsync", "-aH", "--delete", "-e", ssh_cmd, src, dst], 12)


def parse_slurm_duration_seconds(raw: str) -> Optional[int]:
    """Parses Slurm duration (`MM:SS`, `HH:MM:SS`, `D-HH:MM:SS`, `UNLIMITED`) into seconds."""
    s = (raw or "").strip()
    if not s or s.upper() in ("UNLIMITED", "INFINITE", "N/A", "INVALID"):
        return None
    days = 0
    if "-" in s:
        d_part, s = s.split("-", 1)
        if not d_part.isdigit():
            return None
        days = int(d_part)
    parts = s.split(":")
    if not all(p.isdigit() for p in parts):
        return None
    if len(parts) == 3:
        hh, mm, ss = (int(x) for x in parts)
    elif len(parts) == 2:
        hh = 0
        mm, ss = (int(x) for x in parts)
    elif len(parts) == 1:
        hh = 0
        mm = int(parts[0])
        ss = 0
    else:
        return None
    return days * 86400 + hh * 3600 + mm * 60 + ss


def format_slurm_minutes(total_minutes: int) -> str:
    mins = max(1, int(total_minutes))
    days, rem = divmod(mins, 1440)
    hh, mm = divmod(rem, 60)
    if days > 0:
        return f"{days}-{hh:02d}:{mm:02d}:00"
    return f"{hh:02d}:{mm:02d}:00"


def parse_gres_gpu_count(gres_raw: str) -> int:
    if not gres_raw or gres_raw in ("(null)", "N/A", "n/a"):
        return 0
    total = 0
    for token in str(gres_raw).split(","):
        t = token.strip()
        if t.lower().startswith(("gres/", "gres:")):
            t = t[5:]
        if not t.lower().startswith("gpu"):
            continue
        base = t.split("(", 1)[0].replace("=", ":")
        segs = [s.strip() for s in base.split(":") if s.strip()]
        for cand in reversed(segs[1:]):
            if cand.isdigit():
                total += int(cand)
                break
    return total


def expand_gpu_idx_spec(spec: str) -> List[int]:
    """Expands Slurm IDX expression like '0', '0,2-3', '0-7' into sorted integer indices."""
    s = (spec or "").strip()
    if not s or s.upper() in ("N/A", "NONE", "(NULL)"):
        return []
    indices: Set[int] = set()
    for part in s.split(","):
        p = part.strip()
        if not p:
            continue
        if "-" in p:
            lo_s, hi_s = p.split("-", 1)
            if lo_s.isdigit() and hi_s.isdigit():
                lo, hi = int(lo_s), int(hi_s)
                if 0 <= lo <= hi <= 64:
                    indices.update(range(lo, hi + 1))
                else:
                    return []
            else:
                return []
        elif p.isdigit():
            val = int(p)
            if 0 <= val <= 64:
                indices.add(val)
        else:
            return []
    return sorted(indices)


def strip_idle_comment(raw_comment: str) -> str:
    s = (raw_comment or "").strip()
    if s in ("(null)", "N/A"):
        s = ""
    cleaned = IDLE_MARKER_RE.sub("", s).strip("|").strip()
    return cleaned


def build_idle_comment(base_comment: str, idle_min: int, util_pct: float, rem_min: int, converged: bool) -> str:
    base = strip_idle_comment(base_comment)
    mode_tok = f"cap{rem_min}m" if converged else f"left{rem_min}m"
    marker = f"opl_idle:{idle_min}m_{util_pct:.1f}pct_{mode_tok}"
    return f"{base}|{marker}" if base else marker


def classify_interactive_kind(job_name: str, raw_comment: str) -> Optional[str]:
    base_c = strip_idle_comment(raw_comment)
    jname = (job_name or "").strip()
    if base_c == "opl-dev" or DEV_JOB_NAME_RE.fullmatch(jname):
        return "opl-dev"
    if OOD_JOB_NAME_RE.fullmatch(jname):
        return "ood"
    return None


def parse_scontrol_job_gpu_indices(scontrol_text: str) -> Tuple[str, List[int], int]:
    """Parses `scontrol show job -d` output and returns (single_node_id, gpu_indices, alloc_gpus)."""
    node_id = ""
    indices: List[int] = []
    alloc_gpus = 0

    m_alloc = re.search(r"\bAllocTRES=([^\s]+)", scontrol_text or "")
    if m_alloc:
        for item in m_alloc.group(1).split(","):
            if item.startswith("gres/gpu="):
                val_s = item.split("=", 1)[1].strip()
                if val_s.isdigit():
                    alloc_gpus = int(val_s)

    for line in (scontrol_text or "").splitlines():
        m_n = NODES_LINE_RE.match(line)
        if m_n:
            n_expr = m_n.group(1).strip()
            if "[" not in n_expr and "," not in n_expr:
                node_id = n_expr
            m_idx = GRES_IDX_RE.search(line)
            if m_idx:
                indices = expand_gpu_idx_spec(m_idx.group(1))
    if not node_id:
        m_bh = re.search(r"\bBatchHost=([A-Za-z0-9_.-]+)", scontrol_text or "")
        if m_bh:
            node_id = m_bh.group(1).strip()
    return node_id, indices, alloc_gpus


def query_prometheus_http(
    expr: str,
    host: str = DEFAULT_PROM_HOST,
    port: int = DEFAULT_PROM_PORT,
    timeout: float = 5.0,
) -> List[Dict[str, Any]]:
    path = "/api/v1/query?query=" + urllib.parse.quote(expr)
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        if resp.status != 200:
            raise RuntimeError(f"Prometheus HTTP {resp.status} for {expr}")
        body = json.loads(raw)
        if body.get("status") != "success":
            raise RuntimeError(f"Prometheus status={body.get('status')} for {expr}")
        return list((body.get("data") or {}).get("result") or [])
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _vec_by_node_gpu(rows: Sequence[Dict[str, Any]]) -> Dict[Tuple[str, int], float]:
    out: Dict[Tuple[str, int], float] = {}
    for row in rows or []:
        m = row.get("metric") or {}
        node = str(m.get("node") or "").strip()
        gs = str(m.get("gpu") or "").strip()
        val = row.get("value")
        if node and gs.isdigit() and isinstance(val, (list, tuple)) and len(val) >= 2:
            try:
                fval = float(val[1])
                if fval == fval:
                    out[(node, int(gs))] = fval
            except (ValueError, TypeError):
                pass
    return out


def _active_nodes_from_vec(rows: Sequence[Dict[str, Any]]) -> Set[str]:
    out: Set[str] = set()
    for row in rows or []:
        m = row.get("metric") or {}
        node = str(m.get("node") or "").strip()
        val = row.get("value")
        if node and isinstance(val, (list, tuple)) and len(val) >= 2:
            try:
                if float(val[1]) >= 0.5:
                    out.add(node)
            except (ValueError, TypeError):
                pass
    return out


def load_state(state_dir: Path) -> Dict[str, Any]:
    p = state_dir / "state.json"
    if not p.is_file():
        return {"schema": 1, "jobs": {}, "counters": {"converged_total": 0, "restored_total": 0}, "history": []}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            data.setdefault("schema", 1)
            data.setdefault("jobs", {})
            data.setdefault("counters", {"converged_total": 0, "restored_total": 0})
            data["counters"].setdefault("converged_total", 0)
            data["counters"].setdefault("restored_total", 0)
            data.setdefault("history", [])
            return data
    except Exception:
        pass
    return {"schema": 1, "jobs": {}, "counters": {"converged_total": 0, "restored_total": 0}, "history": []}


def save_state(state_dir: Path, state: Dict[str, Any]) -> None:
    hist = state.get("history") or []
    if len(hist) > HISTORY_LIMIT:
        state["history"] = hist[-HISTORY_LIMIT:]
    atomic_write_text(
        state_dir / "state.json",
        json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        mode=0o644,
    )


def append_audit(state_dir: Path, event: Dict[str, Any]) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    p = state_dir / "audit.jsonl"
    line = json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n"
    with p.open("a", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())
    try:
        os.chmod(p, 0o644)
    except OSError:
        pass


def format_patrol_prom(
    *,
    interactive_gpu_jobs: int,
    idle_warned_jobs: int,
    converged_active_jobs: int,
    converged_total: int,
    restored_total: int,
    now_epoch: int,
) -> str:
    lines = [
        "# HELP opl_gpu_idle_patrol_interactive_gpu_jobs Active RUNNING interactive GPU sessions (opl-dev / OOD)",
        "# TYPE opl_gpu_idle_patrol_interactive_gpu_jobs gauge",
        f"opl_gpu_idle_patrol_interactive_gpu_jobs {interactive_gpu_jobs}",
        "# HELP opl_gpu_idle_patrol_idle_warned_jobs Interactive GPU sessions currently flagged idle (>=30m <5% util)",
        "# TYPE opl_gpu_idle_patrol_idle_warned_jobs gauge",
        f"opl_gpu_idle_patrol_idle_warned_jobs {idle_warned_jobs}",
        "# HELP opl_gpu_idle_patrol_timelimit_converged_jobs Interactive GPU sessions currently holding a converged TimeLimit",
        "# TYPE opl_gpu_idle_patrol_timelimit_converged_jobs gauge",
        f"opl_gpu_idle_patrol_timelimit_converged_jobs {converged_active_jobs}",
        "# HELP opl_gpu_idle_patrol_converged_total Cumulative count of gentle interactive TimeLimit convergences",
        "# TYPE opl_gpu_idle_patrol_converged_total counter",
        f"opl_gpu_idle_patrol_converged_total {converged_total}",
        "# HELP opl_gpu_idle_patrol_restored_total Cumulative count of interactive TimeLimits auto-restored on resumed GPU activity",
        "# TYPE opl_gpu_idle_patrol_restored_total counter",
        f"opl_gpu_idle_patrol_restored_total {restored_total}",
        "# HELP opl_gpu_idle_patrol_timestamp_seconds Unix timestamp when interactive GPU idle patrol last completed",
        "# TYPE opl_gpu_idle_patrol_timestamp_seconds gauge",
        f"opl_gpu_idle_patrol_timestamp_seconds {now_epoch}",
    ]
    return "\n".join(lines) + "\n"


def reconcile_once(
    *,
    runner: RunnerFn,
    prom_query_fn: PromQueryFn,
    state_dir: Path,
    prom_out_path: Optional[Path],
    idle_minutes: int = DEFAULT_IDLE_MINUTES,
    grace_minutes: int = DEFAULT_GRACE_MINUTES,
    util_threshold: float = DEFAULT_UTIL_THRESHOLD,
    dry_run: bool = False,
    now_dt: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    ts_now = now_dt or now_utc()
    now_str = format_ts(ts_now)
    now_ep = int(ts_now.timestamp())

    sq = runner(
        [
            "squeue",
            "-h",
            "-t",
            "RUNNING",
            "-p",
            GPU_PARTITIONS_CSV,
            "-o",
            "%i|%u|%j|%P|%q|%M|%l|%L|%N|%b|%k",
        ],
        8,
    )
    if sq.returncode != 0:
        raise RuntimeError(f"squeue failed (rc={sq.returncode}): {sq.stderr.strip()}")

    # Count total running GPU jobs per node so single-job fallback is strictly unambiguous
    node_running_gpu_jobs: Dict[str, int] = {}
    candidates: List[Dict[str, Any]] = []
    for raw_ln in sq.stdout.splitlines():
        s = raw_ln.strip()
        if not s or "|" not in s:
            continue
        cols = s.split("|", 10)
        if len(cols) < 11:
            cols.extend([""] * (11 - len(cols)))
        jid, user, jname, part, qos, runtime_s, tl_s, tleft_s, nodelist, tres_b, comment = (c.strip() for c in cols)
        if not jid or "_" in jid:
            # Never touch job arrays
            continue
        sc_res = runner(["scontrol", "show", "job", "-d", jid], 6)
        sc_node, gpu_indices, sc_gpus = (
            parse_scontrol_job_gpu_indices(sc_res.stdout) if sc_res.returncode == 0 else ("", [], 0)
        )
        gpu_cnt = max(parse_gres_gpu_count(tres_b), sc_gpus, len(gpu_indices))
        eff_node = sc_node or (nodelist if ("[" not in nodelist and "," not in nodelist) else "")
        if gpu_cnt > 0 and eff_node:
            node_running_gpu_jobs[eff_node] = node_running_gpu_jobs.get(eff_node, 0) + 1

        ikind = classify_interactive_kind(jname, comment)
        if ikind is None or gpu_cnt <= 0:
            continue
        rt_sec = parse_slurm_duration_seconds(runtime_s)
        tl_sec = parse_slurm_duration_seconds(tl_s)
        tleft_sec = parse_slurm_duration_seconds(tleft_s)
        if rt_sec is None or tl_sec is None or tleft_sec is None or not eff_node:
            continue
        candidates.append(
            {
                "job_id": jid,
                "user": user,
                "job_name": jname,
                "kind": ikind,
                "partition": part.rstrip("*"),
                "qos": qos,
                "node": eff_node,
                "gpu_count": gpu_cnt,
                "gpu_indices": gpu_indices,
                "runtime_sec": rt_sec,
                "time_limit_sec": tl_sec,
                "time_left_sec": tleft_sec,
                "comment": comment,
            }
        )

    state = load_state(state_dir)
    tracked_jobs: Dict[str, Dict[str, Any]] = state["jobs"]
    counters: Dict[str, int] = state["counters"]
    state_changed = False
    actions: List[str] = []

    # Prune completed/cancelled jobs from tracked_jobs into bounded history
    live_interactive_ids = {c["job_id"] for c in candidates}
    for old_jid in sorted(list(tracked_jobs.keys())):
        if old_jid not in live_interactive_ids:
            rec_done = tracked_jobs.pop(old_jid)
            rec_done["closed_at"] = now_str
            state["history"].append(rec_done)
            state_changed = True

    if candidates:
        win_m = max(10, int(idle_minutes))
        infer_nodes: Set[str] = set()
        for metric_expr in EXEMPT_INFERENCE_METRICS:
            infer_nodes |= _active_nodes_from_vec(prom_query_fn(metric_expr))
        util_now = _vec_by_node_gpu(prom_query_fn('opl_gpu_util_ratio{job="cluster_nodes",role="gpu"}'))
        util_avg = _vec_by_node_gpu(
            prom_query_fn(f'avg_over_time(opl_gpu_util_ratio{{job="cluster_nodes",role="gpu"}}[{win_m}m])')
        )
        util_max = _vec_by_node_gpu(
            prom_query_fn(f'max_over_time(opl_gpu_util_ratio{{job="cluster_nodes",role="gpu"}}[{win_m}m])')
        )
        util_cnt = _vec_by_node_gpu(
            prom_query_fn(f'count_over_time(opl_gpu_util_ratio{{job="cluster_nodes",role="gpu"}}[{win_m}m])')
        )
        util_max_5m = _vec_by_node_gpu(
            prom_query_fn('max_over_time(opl_gpu_util_ratio{job="cluster_nodes",role="gpu"}[5m])')
        )
        proc_job_gpus: Dict[str, Set[int]] = {}
        for row in prom_query_fn('opl_gpu_process_mem_bytes{job="cluster_nodes",role="gpu",kind="slurm"}') or []:
            m = row.get("metric") or {}
            p_jid = str(m.get("jobid") or "").strip()
            p_gs = str(m.get("gpu") or "").strip()
            val = row.get("value")
            if p_jid and p_gs.isdigit() and isinstance(val, (list, tuple)) and len(val) >= 2:
                try:
                    if float(val[1]) > 0:
                        proc_job_gpus.setdefault(p_jid, set()).add(int(p_gs))
                except (ValueError, TypeError):
                    pass
    else:
        infer_nodes = set()
        util_now = {}
        util_avg = {}
        util_max = {}
        util_cnt = {}
        util_max_5m = {}
        proc_job_gpus = {}

    min_samples = max(6, (int(idle_minutes) * 2) // 3)  # e.g. 20 samples for 30m

    for cand in candidates:
        jid = cand["job_id"]
        node = cand["node"]
        if node in infer_nodes:
            continue

        g_indices = list(cand["gpu_indices"])
        if not g_indices and jid in proc_job_gpus and len(proc_job_gpus[jid]) == cand["gpu_count"]:
            g_indices = sorted(proc_job_gpus[jid])
        if not g_indices and node_running_gpu_jobs.get(node, 0) == 1:
            node_all = sorted(g for (n, g) in util_now.keys() if n == node)
            if len(node_all) == cand["gpu_count"]:
                g_indices = node_all
        if not g_indices:
            # Ambiguous GPU index on shared node -> fail-safe skip
            continue

        # Check recent 5m / instant activity first for auto-restoration of previously converged jobs
        recent_peak = max(
            [
                max(util_now.get((node, g), 0.0), util_max_5m.get((node, g), 0.0))
                for g in g_indices
            ],
            default=0.0,
        )
        existing = tracked_jobs.get(jid)
        if existing and recent_peak >= util_threshold:
            orig_tl_min = int(existing["orig_time_limit_min"])
            base_comment = str(existing.get("base_comment") or "")
            cur_tl_min = max(1, cand["time_limit_sec"] // 60)
            updates = [f"Comment={base_comment}"]
            if existing.get("converged") and cur_tl_min < orig_tl_min:
                updates.append(f"TimeLimit={format_slurm_minutes(orig_tl_min)}")
            cmd = ["scontrol", "update", f"JobId={jid}", *updates]
            if dry_run:
                actions.append(f"[DRY-RUN] restore JobId={jid} ({cand['user']} {cand['job_name']}): {' '.join(updates)}")
            else:
                res_u = runner(cmd, 6)
                if res_u.returncode == 0:
                    counters["restored_total"] = int(counters.get("restored_total", 0)) + 1
                    rec_restored = tracked_jobs.pop(jid)
                    rec_restored["restored_at"] = now_str
                    rec_restored["restored_peak_util_pct"] = round(recent_peak * 100.0, 1)
                    state["history"].append(rec_restored)
                    append_audit(
                        state_dir,
                        {
                            "ts": now_str,
                            "action": "restore_on_activity",
                            "job_id": jid,
                            "user": cand["user"],
                            "job_name": cand["job_name"],
                            "node": node,
                            "gpus": g_indices,
                            "restored_time_limit_min": orig_tl_min,
                            "recent_peak_util_pct": round(recent_peak * 100.0, 1),
                        },
                    )
                    state_changed = True
                    actions.append(
                        f"restored JobId={jid} ({cand['user']} {cand['job_name']}) -> TimeLimit={orig_tl_min}m (peak={recent_peak*100:.1f}%)"
                    )
            continue

        # Evaluate 30-minute continuous idle condition
        if cand["runtime_sec"] < int(idle_minutes) * 60:
            continue

        window_ready = True
        max_30m_across_gpus = 0.0
        avg_30m_across_gpus = 0.0
        for g in g_indices:
            cnt_g = util_cnt.get((node, g), 0.0)
            if cnt_g < min_samples or (node, g) not in util_max or (node, g) not in util_avg:
                window_ready = False
                break
            max_30m_across_gpus = max(max_30m_across_gpus, util_max[(node, g)])
            avg_30m_across_gpus = max(avg_30m_across_gpus, util_avg[(node, g)])

        if not window_ready:
            continue
        if max_30m_across_gpus >= util_threshold or avg_30m_across_gpus >= util_threshold or recent_peak >= util_threshold:
            continue

        # Confirmed: >= idle_minutes runtime AND continuous <5% GPU utilization across ALL allocated GPUs!
        elapsed_min = max(1, (cand["runtime_sec"] + 59) // 60)
        cur_tl_min = max(1, cand["time_limit_sec"] // 60)
        cur_left_min = max(1, cand["time_left_sec"] // 60)
        base_comment = (
            str(existing["base_comment"])
            if existing is not None
            else strip_idle_comment(cand["comment"])
        )
        orig_tl_min = int(existing["orig_time_limit_min"]) if existing is not None else cur_tl_min

        target_tl_min = elapsed_min + int(grace_minutes)
        should_shrink = (existing is None or not existing.get("converged")) and (
            cur_tl_min > target_tl_min + CONVERGE_HYSTERESIS_MIN
        )
        already_converged = bool(existing and existing.get("converged"))
        eff_converged = already_converged or should_shrink
        eff_left_min = int(grace_minutes) if should_shrink else cur_left_min
        idle_obs_min = (
            max(int(idle_minutes), int((ts_now.timestamp() - existing.get("first_idle_epoch", now_ep)) // 60) + int(idle_minutes))
            if existing
            else int(idle_minutes)
        )
        new_comment = build_idle_comment(
            base_comment,
            idle_obs_min,
            avg_30m_across_gpus * 100.0,
            eff_left_min,
            eff_converged,
        )

        updates = []
        if new_comment != cand["comment"]:
            updates.append(f"Comment={new_comment}")
        if should_shrink:
            updates.append(f"TimeLimit={format_slurm_minutes(target_tl_min)}")

        if not updates:
            continue

        if dry_run:
            actions.append(
                f"[DRY-RUN] idle-converge JobId={jid} ({cand['user']} {cand['job_name']} @ {node} GPU {g_indices}): {' '.join(updates)}"
            )
            continue

        res_c = runner(["scontrol", "update", f"JobId={jid}", *updates], 6)
        if res_c.returncode == 0:
            if should_shrink:
                counters["converged_total"] = int(counters.get("converged_total", 0)) + 1
            tracked_jobs[jid] = {
                "job_id": jid,
                "user": cand["user"],
                "job_name": cand["job_name"],
                "kind": cand["kind"],
                "partition": cand["partition"],
                "node": node,
                "gpus": g_indices,
                "base_comment": base_comment,
                "orig_time_limit_min": orig_tl_min,
                "converged": eff_converged,
                "applied_time_limit_min": target_tl_min if should_shrink else (existing.get("applied_time_limit_min", cur_tl_min) if existing else cur_tl_min),
                "first_idle_at": existing.get("first_idle_at", now_str) if existing else now_str,
                "first_idle_epoch": existing.get("first_idle_epoch", now_ep) if existing else now_ep,
                "updated_at": now_str,
                "avg_30m_util_pct": round(avg_30m_across_gpus * 100.0, 2),
                "max_30m_util_pct": round(max_30m_across_gpus * 100.0, 2),
            }
            if existing is None or should_shrink:
                append_audit(
                    state_dir,
                    {
                        "ts": now_str,
                        "action": "idle_converge" if should_shrink else "idle_warn",
                        "job_id": jid,
                        "user": cand["user"],
                        "job_name": cand["job_name"],
                        "kind": cand["kind"],
                        "node": node,
                        "gpus": g_indices,
                        "orig_time_limit_min": orig_tl_min,
                        "new_time_limit_min": target_tl_min if should_shrink else cur_tl_min,
                        "avg_30m_util_pct": round(avg_30m_across_gpus * 100.0, 2),
                        "max_30m_util_pct": round(max_30m_across_gpus * 100.0, 2),
                    },
                )
            state_changed = True
            actions.append(
                f"idle-patrol JobId={jid} ({cand['user']} {cand['job_name']} @ {node} GPU {g_indices}): {' '.join(updates)}"
            )

    if state_changed and not dry_run:
        save_state(state_dir, state)
        sync_state_to_peer(state_dir, runner)

    warned_n = len(tracked_jobs)
    converged_active_n = sum(1 for r in tracked_jobs.values() if r.get("converged"))

    if prom_out_path is not None and not dry_run:
        prom_txt = format_patrol_prom(
            interactive_gpu_jobs=len(candidates),
            idle_warned_jobs=warned_n,
            converged_active_jobs=converged_active_n,
            converged_total=int(counters.get("converged_total", 0)),
            restored_total=int(counters.get("restored_total", 0)),
            now_epoch=now_ep,
        )
        atomic_write_text(prom_out_path, prom_txt, mode=0o644)

    return {
        "interactive_gpu_jobs": len(candidates),
        "idle_warned_jobs": warned_n,
        "converged_active_jobs": converged_active_n,
        "actions": actions,
    }


def run_self_test() -> int:
    assert parse_slurm_duration_seconds("45:00") == 2700
    assert parse_slurm_duration_seconds("08:00:00") == 28800
    assert parse_slurm_duration_seconds("2-00:00:00") == 172800
    assert parse_slurm_duration_seconds("UNLIMITED") is None
    assert format_slurm_minutes(105) == "01:45:00"
    assert format_slurm_minutes(1500) == "1-01:00:00"
    assert expand_gpu_idx_spec("0,2-3") == [0, 2, 3]
    assert classify_interactive_kind("dev-default", "opl-dev") == "opl-dev"
    assert classify_interactive_kind("ood-jupyter", "(null)") == "ood"
    assert classify_interactive_kind("DK-SCENE", "(null)") is None
    assert classify_interactive_kind("crcB_conch_v15_full", "(null)") is None

    sc_sample = (
        "JobId=9001 JobName=dev-default\n"
        "   BatchHost=gpu-tier2-01\n"
        "   AllocTRES=cpu=8,mem=64G,node=1,gres/gpu=1\n"
        "     Nodes=gpu-tier2-01 CPU_IDs=0-7 Mem=65536 GRES=gpu:rtx3090:1(IDX:2)\n"
    )
    assert parse_scontrol_job_gpu_indices(sc_sample) == ("gpu-tier2-01", [2], 1)

    with tempfile.TemporaryDirectory(prefix="opl_gpu_idle_patrol_test_") as td:
        sdir = Path(td) / "state"
        prom_out = Path(td) / "opl_gpu_idle_patrol.prom"

        jobs = {
            # 1) opl-dev GPU session running 45m, 8h TimeLimit (7h15m left), GPU #2 idle at 0.4% -> MUST converge to 105m (45+60)!
            "9001": {
                "user": "alice",
                "name": "dev-default",
                "part": "gpu-3090",
                "qos": "internal",
                "rt": "45:00",
                "tl": "08:00:00",
                "tleft": "07:15:00",
                "node": "gpu-tier2-01",
                "tres": "gres/gpu:1",
                "comment": "opl-dev",
                "idx": "2",
            },
            # 2) Batch training job running 4h on GPU #3, even if currently 0% util -> MUST NEVER be touched!
            "9002": {
                "user": "member20",
                "name": "crcB_conch_v15",
                "part": "gpu-3090",
                "qos": "internal",
                "rt": "04:00:00",
                "tl": "2-00:00:00",
                "tleft": "1-20:00:00",
                "node": "gpu-tier2-01",
                "tres": "gres/gpu:1",
                "comment": "(null)",
                "idx": "3",
            },
            # 3) Active OOD Jupyter GPU session running 50m on A100 GPU #1 with 62% util -> MUST NOT be flagged!
            "9003": {
                "user": "bob",
                "name": "ood-jupyter",
                "part": "gpu-a100",
                "qos": "collab_trusted",
                "rt": "50:00",
                "tl": "12:00:00",
                "tleft": "11:10:00",
                "node": "gpu-tier1-01",
                "tres": "gres/gpu:a100:1",
                "comment": "(null)",
                "idx": "1",
            },
        }
        mutations: List[List[str]] = []

        def fake_runner(cmd: List[str], timeout: int = 10) -> CmdResult:
            if cmd[0] == "squeue":
                lines = [
                    f"{jid}|{j['user']}|{j['name']}|{j['part']}|{j['qos']}|{j['rt']}|{j['tl']}|{j['tleft']}|{j['node']}|{j['tres']}|{j['comment']}"
                    for jid, j in jobs.items()
                ]
                return CmdResult(0, "\n".join(lines) + "\n", "")
            if cmd[:3] == ["scontrol", "show", "job"]:
                jid = cmd[-1]
                j = jobs[jid]
                body = (
                    f"JobId={jid} JobName={j['name']}\n"
                    f"   BatchHost={j['node']}\n"
                    f"   AllocTRES=cpu=8,mem=64G,node=1,gres/gpu=1\n"
                    f"     Nodes={j['node']} CPU_IDs=0-7 Mem=65536 GRES=gpu:1(IDX:{j['idx']})\n"
                )
                return CmdResult(0, body, "")
            if cmd[:2] == ["scontrol", "update"]:
                mutations.append(cmd)
                jid = cmd[2].split("=", 1)[1]
                for tok in cmd[3:]:
                    k, v = tok.split("=", 1)
                    if k == "Comment":
                        jobs[jid]["comment"] = v
                    elif k == "TimeLimit":
                        jobs[jid]["tl"] = v
                return CmdResult(0, "", "")
            if cmd[0] == "ip":
                return CmdResult(0, f" inet {VIP_DEFAULT}/24 scope global secondary bond0\n", "")
            if cmd[0] == "rsync":
                return CmdResult(0, "", "")
            raise AssertionError(f"Unexpected cmd: {cmd}")

        gpu_metrics = {
            ("gpu-tier2-01", 2): {"now": 0.004, "avg30": 0.004, "max30": 0.012, "cnt30": 45.0, "max5": 0.005},
            ("gpu-tier2-01", 3): {"now": 0.0, "avg30": 0.0, "max30": 0.0, "cnt30": 45.0, "max5": 0.0},
            ("gpu-tier1-01", 1): {"now": 0.62, "avg30": 0.58, "max30": 0.91, "cnt30": 45.0, "max5": 0.65},
        }

        def fake_prom(expr: str) -> List[Dict[str, Any]]:
            if "inference_active" in expr or "vllm_engine_up" in expr or "process_mem_bytes" in expr:
                return []
            field = "now"
            if "avg_over_time" in expr:
                field = "avg30"
            elif "count_over_time" in expr:
                field = "cnt30"
            elif "[5m]" in expr:
                field = "max5"
            elif "max_over_time" in expr:
                field = "max30"
            return [
                {"metric": {"node": n, "gpu": str(g)}, "value": [1798000000, str(vals[field])]}
                for (n, g), vals in gpu_metrics.items()
            ]

        t0 = dt.datetime(2026, 12, 24, 4, 0, 0, tzinfo=dt.timezone.utc)
        res1 = reconcile_once(
            runner=fake_runner,
            prom_query_fn=fake_prom,
            state_dir=sdir,
            prom_out_path=prom_out,
            now_dt=t0,
        )
        assert res1["interactive_gpu_jobs"] == 2  # 9001 and 9003 (9002 batch excluded!)
        assert res1["idle_warned_jobs"] == 1
        assert res1["converged_active_jobs"] == 1
        assert jobs["9001"]["tl"] == "01:45:00", jobs["9001"]  # 45m elapsed + 60m grace = 105m
        assert "opl-dev|opl_idle:30m_0.4pct_cap60m" == jobs["9001"]["comment"], jobs["9001"]["comment"]
        assert jobs["9002"]["tl"] == "2-00:00:00"  # batch job completely untouched!
        assert jobs["9003"]["tl"] == "12:00:00"  # active OOD job completely untouched!

        # Zero usernames leaked in Prometheus textfile!
        prom_body = prom_out.read_text(encoding="utf-8")
        assert "opl_gpu_idle_patrol_timelimit_converged_jobs 1" in prom_body
        for u_forbid in ("alice", "member20", "bob", "dev-default"):
            assert u_forbid not in prom_body

        # Now alice resumes GPU debugging on GPU #2 (util rises to 38%) -> MUST auto-restore original 08:00:00 TimeLimit & comment!
        gpu_metrics[("gpu-tier2-01", 2)]["now"] = 0.38
        gpu_metrics[("gpu-tier2-01", 2)]["max5"] = 0.38
        jobs["9001"]["rt"] = "50:00"
        jobs["9001"]["tleft"] = "55:00"
        res2 = reconcile_once(
            runner=fake_runner,
            prom_query_fn=fake_prom,
            state_dir=sdir,
            prom_out_path=prom_out,
            now_dt=t0 + dt.timedelta(minutes=5),
        )
        assert res2["idle_warned_jobs"] == 0
        assert res2["converged_active_jobs"] == 0
        assert jobs["9001"]["tl"] == "08:00:00", jobs["9001"]
        assert jobs["9001"]["comment"] == "opl-dev", jobs["9001"]
        prom_body2 = prom_out.read_text(encoding="utf-8")
        assert "opl_gpu_idle_patrol_restored_total 1" in prom_body2

    print(
        "PASS opl-gpu-idle-patrol --self-test: strict interactive filter, exact GPU IDX + 30m <5% proof, "
        "60m grace TimeLimit convergence, auto-restore on activity resume & zero-PII metrics verified."
    )
    return 0


def cmd_status(state_dir: Path, as_json: bool) -> int:
    state = load_state(state_dir)
    if as_json:
        print(json.dumps(state, ensure_ascii=False, indent=2))
        return 0
    jobs = state.get("jobs") or {}
    counters = state.get("counters") or {}
    print(
        f"GPU Idle Patrol | active_warned={len(jobs)} "
        f"| converged_total={counters.get('converged_total', 0)} "
        f"| restored_total={counters.get('restored_total', 0)}"
    )
    for jid, rec in sorted(jobs.items()):
        print(
            f"  - JobId={jid} user={rec.get('user')} name={rec.get('job_name')} "
            f"node={rec.get('node')} gpus={rec.get('gpus')} "
            f"orig_tl={rec.get('orig_time_limit_min')}m applied_tl={rec.get('applied_time_limit_min')}m "
            f"avg30={rec.get('avg_30m_util_pct')}%"
        )
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="opl-gpu-idle-patrol",
        description="VIP-guarded gentle interactive GPU idle patrol for OplCluster",
    )
    p.add_argument("--state-dir", default=DEFAULT_STATE_DIR)
    p.add_argument("--lock-file", default=DEFAULT_LOCK_FILE)
    p.add_argument("--prom-out", default=DEFAULT_PROM_OUT)
    p.add_argument("--prom-host", default=DEFAULT_PROM_HOST)
    p.add_argument("--prom-port", type=int, default=DEFAULT_PROM_PORT)
    p.add_argument("--idle-minutes", type=int, default=DEFAULT_IDLE_MINUTES)
    p.add_argument("--grace-minutes", type=int, default=DEFAULT_GRACE_MINUTES)
    p.add_argument("--util-threshold", type=float, default=DEFAULT_UTIL_THRESHOLD)
    p.add_argument("--vip", default=VIP_DEFAULT)
    p.add_argument("--ignore-vip", action="store_true")
    p.add_argument("--self-test", action="store_true")

    sub = p.add_subparsers(dest="command")
    pr = sub.add_parser("reconcile", help="Run one VIP-guarded patrol cycle")
    pr.add_argument("--dry-run", action="store_true")

    ps = sub.add_parser("status", help="Show active idle-warned/converged interactive GPU sessions")
    ps.add_argument("--json", action="store_true")
    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()

    cmd_name = args.command or "reconcile"
    state_dir = Path(args.state_dir)
    prom_out = Path(args.prom_out) if args.prom_out else None

    if cmd_name == "status":
        return cmd_status(state_dir, bool(getattr(args, "json", False)))

    dry_run = bool(getattr(args, "dry_run", False))
    if not args.ignore_vip and not has_vip(args.vip, default_runner):
        if prom_out is not None and not dry_run:
            cleanup_standby_prom(prom_out)
        return 0

    lock_fd = None
    try:
        lp = Path(args.lock_file)
        lp.parent.mkdir(parents=True, exist_ok=True)
        lock_fd = lp.open("w", encoding="utf-8")
        fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        return 0
    except OSError:
        lock_fd = None

    try:
        res = reconcile_once(
            runner=default_runner,
            prom_query_fn=lambda q: query_prometheus_http(q, host=args.prom_host, port=args.prom_port),
            state_dir=state_dir,
            prom_out_path=prom_out,
            idle_minutes=args.idle_minutes,
            grace_minutes=args.grace_minutes,
            util_threshold=args.util_threshold,
            dry_run=dry_run,
        )
        if res["actions"]:
            for line in res["actions"]:
                print(line)
        else:
            print(
                f"OK opl-gpu-idle-patrol: interactive_gpu_jobs={res['interactive_gpu_jobs']} "
                f"idle_warned={res['idle_warned_jobs']} converged={res['converged_active_jobs']}"
            )
        return 0
    finally:
        if lock_fd is not None:
            try:
                lock_fd.close()
            except OSError:
                pass


if __name__ == "__main__":
    sys.exit(main())
