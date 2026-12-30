#!/usr/bin/env python3
"""General-purpose HA-safe temporary Slurm QoS boost manager for OplCluster.

Deployed to /usr/local/sbin/opl-qos-boost on ctrl-01/02.
Provides time-bounded per-user (or per-user+partition) QoS boosts without touching
slurm.conf, enforces Assoc GrpTRES caps to prevent stacking original + boosted QoS,
and gracefully drains running jobs on expiry or revocation without killing them.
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
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
for _cand_dir in (str(SCRIPT_DIR), "/srv/opl-cluster/scripts"):
    if _cand_dir not in sys.path and os.path.isdir(_cand_dir):
        sys.path.insert(0, _cand_dir)
try:
    import opl_cluster_config as _cfg_bus
except Exception:  # pragma: no cover
    _cfg_bus = None

_CLUSTER_CFG = _cfg_bus.load_cluster_config() if _cfg_bus else {}
_GOV_POL = (_cfg_bus.load_policy("governance", _CLUSTER_CFG) if _cfg_bus else {}).get("qosBoost") or {}
_CTRL_CFG = _CLUSTER_CFG.get("controlPlane") or {}

VIP_DEFAULT = "" if ("vip" in _CTRL_CFG and _CTRL_CFG.get("vip") is None) else str(_CTRL_CFG.get("vip") or "192.0.2.86").strip()
DEFAULT_STATE_DIR = str(_GOV_POL.get("stateDir") or "/var/lib/opl-cluster-qos-boost")
DEFAULT_LOCK_FILE = str(_GOV_POL.get("lockFile") or "/run/opl-qos-boost.lock")
DEFAULT_SECRETS_DIR = str(_CTRL_CFG.get("secretsDir") or "/srv/opl-cluster/secrets").strip()
DEFAULT_BUDGET_GUARD_BIN = str(_GOV_POL.get("budgetGuardBin") or "/usr/local/sbin/opl-budget-guard").strip()
HA_KEY_PATH = str(_CTRL_CFG.get("haSyncKeyPath") or "/srv/opl-cluster/secrets/id_ed25519_ha_sync").strip()
CTRL_NODE_IPS = tuple(str(ip).strip() for ip in ((_CTRL_CFG.get("hostIps") or {}).values()) if str(ip).strip()) or (
    "192.0.2.82",
    "192.0.2.83",
)
CTRL_NIC = str(_CTRL_CFG.get("nic") or "bond0").strip()

HISTORY_LIMIT = int(_GOV_POL.get("historyLimit") or 200)
DEFAULT_EXPIRY_DAYS = int(_GOV_POL.get("defaultExpiryDays") or 30)
RESERVED_QOS = frozenset(
    str(q).strip()
    for q in (
        _GOV_POL.get("reservedQos")
        or ["normal", "admin", "internal", "collab_trusted", "collab_ext", "debug", "ppu_16g"]
    )
    if str(q).strip()
)
COLLAB_EXT_PREEMPT_PARENTS = tuple(
    str(q).strip()
    for q in (_GOV_POL.get("collabExtPreemptParents") or ["admin", "internal", "collab_trusted", "debug"])
    if str(q).strip()
)
DEFAULT_GPU_GRANT_SPECS: Dict[str, Dict[str, Any]] = {
    "cuda": {
        "group": "grp-gpu-cuda",
        "denied_partitions": [],
        "label": "CUDA",
        "allowed_gpu_label": "NVIDIA CUDA",
    },
    "3090": {
        "group": "grp-gpu-cuda",
        "denied_partitions": ["gpu", "gpu-a100", "gpu-pro6000"],
        "label": "仅3090",
        "allowed_gpu_label": "仅 RTX 3090 (gpu-3090)",
    },
    "a100": {
        "group": "grp-gpu-cuda",
        "denied_partitions": ["gpu", "gpu-3090", "gpu-pro6000"],
        "label": "仅A100",
        "allowed_gpu_label": "仅 A100 (gpu-a100)",
    },
    "ppu": {
        "group": "grp-gpu-ppu",
        "denied_partitions": [],
        "label": "PPU",
        "allowed_gpu_label": "PPU (gpu-ppu)",
    },
}
GPU_GRANT_SPECS: Dict[str, Dict[str, Any]] = (
    {str(k).strip().lower(): dict(v) for k, v in _GOV_POL["gpuGrantSpecs"].items() if isinstance(v, dict)}
    if isinstance(_GOV_POL.get("gpuGrantSpecs"), dict) and _GOV_POL["gpuGrantSpecs"]
    else dict(DEFAULT_GPU_GRANT_SPECS)
)
MEM_UNITS_MB = {
    "M": 1,
    "MB": 1,
    "G": 1024,
    "GB": 1024,
    "T": 1024 * 1024,
    "TB": 1024 * 1024,
    "P": 1024 * 1024 * 1024,
    "PB": 1024 * 1024 * 1024,
}
USERNAME_RE = re.compile(r"^[a-z0-9._-]+$")
PART_RE = re.compile(r"^[A-Za-z0-9._-]*$")
ACCT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
TRES_KEY_ORDER = ("cpu", "gres/gpu", "mem")


class BoostError(RuntimeError):
    """Domain error with user-facing message."""


class SlurmCmdError(BoostError):
    """Command invocation failed."""


@dataclasses.dataclass
class CmdResult:
    returncode: int
    stdout: str
    stderr: str


RunnerFn = Callable[[List[str], int], CmdResult]


def default_runner(cmd: List[str], timeout: int = 15) -> CmdResult:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return CmdResult(proc.returncode, proc.stdout or "", proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        raise SlurmCmdError(f"command timed out after {timeout}s: {' '.join(cmd)}") from exc
    except OSError as exc:
        raise SlurmCmdError(f"failed to execute {' '.join(cmd)}: {exc}") from exc


def now_utc() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def format_ts(ts: dt.datetime) -> str:
    return ts.astimezone(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_ts(raw: str) -> dt.datetime:
    s = raw.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(s)
    if parsed.tzinfo is None:
        local_tz = dt.datetime.now().astimezone().tzinfo or dt.timezone.utc
        parsed = parsed.replace(tzinfo=local_tz)
    return parsed.astimezone(dt.timezone.utc).replace(microsecond=0)


def parse_until(raw: str) -> dt.datetime:
    s = raw.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        s = s + "T23:59:59"
    elif re.fullmatch(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}", s):
        s = s.replace(" ", "T") + ":00"
    else:
        s = s.replace(" ", "T")
    try:
        return parse_ts(s)
    except ValueError as exc:
        raise BoostError(f"invalid --until timestamp '{raw}' (expected YYYY-MM-DD[THH:MM])") from exc


def parse_tres(raw: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for item in (raw or "").strip().split(","):
        item = item.strip()
        if not item or "=" not in item:
            continue
        k, v = item.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k and v:
            out[k] = v
    return out


def format_tres(tres: Dict[str, str]) -> str:
    if not tres:
        return ""
    keys = [k for k in TRES_KEY_ORDER if k in tres]
    keys.extend(sorted(k for k in tres if k not in TRES_KEY_ORDER))
    return ",".join(f"{k}={tres[k]}" for k in keys if tres[k] != "")


def parse_mem_mb(raw: str) -> int:
    s = raw.strip().upper()
    m = re.fullmatch(r"(\d+(?:\.\d+)?)\s*(M|MB|G|GB|T|TB|P|PB)?", s)
    if not m:
        raise BoostError(f"invalid memory value '{raw}' (expected e.g. 64G, 1T, +512G)")
    num = float(m.group(1))
    unit = m.group(2) or "M"
    return int(round(num * MEM_UNITS_MB[unit]))


def format_mem_mb(mb: int) -> str:
    if mb <= 0:
        raise BoostError(f"memory must be positive, got {mb}M")
    if mb % (1024 * 1024) == 0:
        return f"{mb // (1024 * 1024)}T"
    if mb % 1024 == 0:
        return f"{mb // 1024}G"
    return f"{mb}M"


def parse_int_or_delta(raw: str, label: str) -> Tuple[bool, int]:
    s = raw.strip()
    if s.startswith("+"):
        if not re.fullmatch(r"\+\d+", s):
            raise BoostError(f"invalid {label} delta '{raw}'")
        val = int(s[1:])
        if val <= 0:
            raise BoostError(f"{label} delta must be > 0, got '{raw}'")
        return True, val
    if not re.fullmatch(r"\d+", s):
        raise BoostError(f"invalid {label} value '{raw}'")
    return False, int(s)


def parse_mem_or_delta(raw: str) -> Tuple[bool, int]:
    s = raw.strip()
    if s.startswith("+"):
        mb = parse_mem_mb(s[1:])
        if mb <= 0:
            raise BoostError(f"memory delta must be > 0, got '{raw}'")
        return True, mb
    return False, parse_mem_mb(s)


def normalize_wall(raw: str) -> str:
    s = raw.strip()
    m = re.fullmatch(r"(\d+)([mMhHdD])", s)
    if m:
        num = int(m.group(1))
        unit = m.group(2).lower()
        if num <= 0:
            raise BoostError(f"wall duration must be > 0: '{raw}'")
        total_min = num if unit == "m" else (num * 60 if unit == "h" else num * 1440)
        days, rem = divmod(total_min, 1440)
        hh, mm = divmod(rem, 60)
        return f"{days}-{hh:02d}:{mm:02d}:00" if days > 0 else f"{hh:02d}:{mm:02d}:00"
    if re.fullmatch(r"\d+-\d{2}:\d{2}:\d{2}", s) or re.fullmatch(r"\d{2}:\d{2}:\d{2}", s):
        return s
    if s.upper() == "UNLIMITED":
        return "UNLIMITED"
    raise BoostError(f"invalid wall duration '{raw}' (expected e.g. 14d, 48h, 14-00:00:00)")


def parse_csv_list(raw: str) -> List[str]:
    out: List[str] = []
    seen = set()
    for item in (raw or "").split(","):
        s = item.strip()
        if s and s not in seen:
            out.append(s)
            seen.add(s)
    return out


def make_key(account: str, user: str, partition: str) -> str:
    return f"{account}:{user}:{partition}"


def make_boost_qos_name(user: str, partition: str) -> str:
    u_slug = re.sub(r"[^a-z0-9_]+", "_", user.lower()).strip("_")
    if partition:
        p_slug = re.sub(r"[^a-z0-9_]+", "_", partition.lower()).strip("_")
        name = f"boost_{u_slug}_{p_slug}"
    else:
        name = f"boost_{u_slug}"
    if name in RESERVED_QOS:
        raise BoostError(f"computed QoS name '{name}' collides with reserved QoS")
    return name


def validate_identifiers(user: str, account: Optional[str], partition: str) -> None:
    if not USERNAME_RE.fullmatch(user):
        raise BoostError(f"invalid username '{user}'")
    if account is not None and not ACCT_RE.fullmatch(account):
        raise BoostError(f"invalid account '{account}'")
    if partition and not PART_RE.fullmatch(partition):
        raise BoostError(f"invalid partition '{partition}'")


def has_vip(vip: str, runner: RunnerFn) -> bool:
    if not vip:
        return True
    try:
        res = runner(["ip", "-4", "addr", "show"], 5)
    except BoostError:
        return False
    return res.returncode == 0 and f" {vip}/" in res.stdout


def detect_peer_ip(runner: RunnerFn) -> Optional[str]:
    if len(CTRL_NODE_IPS) < 2:
        return None
    try:
        res = runner(["ip", "-4", "-o", "addr", "show", "dev", CTRL_NIC], 5)
    except BoostError:
        return None
    if res.returncode != 0:
        return None
    if f" {CTRL_NODE_IPS[0]}/" in res.stdout:
        return CTRL_NODE_IPS[1]
    if f" {CTRL_NODE_IPS[1]}/" in res.stdout:
        return CTRL_NODE_IPS[0]
    return None


def sync_state_to_peer(state_dir: Path, runner: RunnerFn) -> None:
    """Best-effort failover-safe HA sync of boost state dir to standby controller."""
    if not Path(HA_KEY_PATH).is_file():
        return
    peer = detect_peer_ip(runner)
    if not peer:
        return
    ssh_cmd = f"ssh -i {HA_KEY_PATH} -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8"
    target = f"root@{peer}:{str(state_dir).rstrip('/')}/"
    src = f"{str(state_dir).rstrip('/')}/"
    try:
        res = runner(["rsync", "-aH", "--delete", "-e", ssh_cmd, src, target], 15)
        if res.returncode != 0:
            print(
                f"WARN: HA peer rsync to {peer} exited {res.returncode}: {res.stderr.strip()}",
                file=sys.stderr,
            )
    except BoostError as exc:
        print(f"WARN: HA peer rsync to {peer} failed (fail-open): {exc}", file=sys.stderr)


def load_state(state_dir: Path) -> Dict[str, Any]:
    path = state_dir / "state.json"
    if not path.exists():
        return {"schema": 1, "records": {}, "history": []}
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise BoostError(f"corrupt state file: {path}")
    data.setdefault("schema", 1)
    data.setdefault("records", {})
    data.setdefault("history", [])
    return data


def save_state(state_dir: Path, state: Dict[str, Any]) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    # Keep history bounded
    hist = state.get("history", [])
    if len(hist) > HISTORY_LIMIT:
        state["history"] = hist[-HISTORY_LIMIT:]
    path = state_dir / "state.json"
    fd, tmp_name = tempfile.mkstemp(prefix=".state.json.tmp.", dir=str(state_dir))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(state, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o644)
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def append_audit(state_dir: Path, event: Dict[str, Any]) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    path = state_dir / "audit.jsonl"
    line = json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n"
    with path.open("a", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())
    try:
        os.chmod(path, 0o644)
    except OSError:
        pass


class FileLock:
    def __init__(self, lock_path: Path):
        self.lock_path = lock_path
        self.fh = None

    def __enter__(self) -> "FileLock":
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        self.fh = self.lock_path.open("w", encoding="utf-8")
        fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.fh is not None:
            try:
                fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
            finally:
                self.fh.close()
                self.fh = None


class SlurmClient:
    def __init__(self, runner: RunnerFn = default_runner, dry_run: bool = False):
        self.runner = runner
        self.dry_run = dry_run
        self.planned: List[List[str]] = []

    def _query(self, cmd: List[str], timeout: int = 15) -> str:
        res = self.runner(cmd, timeout)
        if res.returncode != 0:
            raise SlurmCmdError(
                f"query failed (rc={res.returncode}): {' '.join(cmd)} :: {(res.stderr or res.stdout).strip()}"
            )
        return res.stdout

    def _mutate(self, cmd: List[str], timeout: int = 15, allow_fail: bool = False) -> CmdResult:
        if self.dry_run:
            self.planned.append(cmd)
            return CmdResult(0, "", "")
        res = self.runner(cmd, timeout)
        if res.returncode != 0 and not allow_fail:
            raise SlurmCmdError(
                f"command failed (rc={res.returncode}): {' '.join(cmd)} :: {(res.stderr or res.stdout).strip()}"
            )
        return res

    def get_qos_spec(self, qos_name: str) -> Optional[Dict[str, str]]:
        out = self._query(
            [
                "sacctmgr",
                "-n",
                "-P",
                "show",
                "qos",
                f"name={qos_name}",
                "format=Name,Priority,Preempt,PreemptMode,Flags,GrpTRES,MaxTRESPU,MaxJobsPU,MaxSubmitPU,MaxWall",
            ]
        )
        for line in out.splitlines():
            s = line.strip()
            if not s:
                continue
            cols = s.split("|")
            if len(cols) < 10:
                cols.extend([""] * (10 - len(cols)))
            if cols[0].strip() == qos_name:
                return {
                    "name": cols[0].strip(),
                    "priority": cols[1].strip(),
                    "preempt": cols[2].strip(),
                    "preempt_mode": cols[3].strip(),
                    "flags": cols[4].strip(),
                    "grp_tres": cols[5].strip(),
                    "max_tres_pu": cols[6].strip(),
                    "max_jobs_pu": cols[7].strip(),
                    "max_submit_pu": cols[8].strip(),
                    "max_wall": cols[9].strip(),
                }
        return None

    def get_user_assocs(self, user: str) -> List[Dict[str, str]]:
        out = self._query(
            [
                "sacctmgr",
                "-n",
                "-P",
                "show",
                "assoc",
                "where",
                f"user={user}",
                "format=Account,User,Partition,QOS,DefaultQOS,GrpTRES,MaxTRES",
            ]
        )
        rows: List[Dict[str, str]] = []
        for line in out.splitlines():
            s = line.strip()
            if not s:
                continue
            cols = s.split("|")
            if len(cols) < 7:
                cols.extend([""] * (7 - len(cols)))
            rows.append(
                {
                    "account": cols[0].strip(),
                    "user": cols[1].strip(),
                    "partition": cols[2].strip(),
                    "qos": cols[3].strip(),
                    "default_qos": cols[4].strip(),
                    "grp_tres": cols[5].strip(),
                    "max_tres": cols[6].strip(),
                }
            )
        return rows

    def get_exact_assoc(self, account: str, user: str, partition: str) -> Optional[Dict[str, str]]:
        for row in self.get_user_assocs(user):
            if row["account"] == account and row["partition"] == partition:
                return row
        return None

    def list_sibling_partitions(self, account: str, user: str) -> List[str]:
        parts = []
        for row in self.get_user_assocs(user):
            if row["account"] == account and row["partition"]:
                parts.append(row["partition"])
        return sorted(set(parts))

    def ensure_qos(self, name: str, params: Dict[str, str]) -> None:
        existing = self.get_qos_spec(name)
        set_tokens = [f"{k}={v}" for k, v in params.items() if v is not None]
        if existing is None:
            cmd = ["sacctmgr", "-i", "add", "qos", name, "set", *set_tokens]
        else:
            cmd = ["sacctmgr", "-i", "modify", "qos", name, "set", *set_tokens]
        self._mutate(cmd)

    def delete_qos(self, name: str) -> None:
        if self.get_qos_spec(name) is None and not self.dry_run:
            return
        self._mutate(["sacctmgr", "-i", "delete", "qos", f"name={name}"])

    def update_qos_preempt(self, parent_qos: str, boost_qos: str, add: bool) -> bool:
        spec = self.get_qos_spec(parent_qos)
        if spec is None:
            return False
        cur = parse_csv_list(spec["preempt"])
        if add and boost_qos in cur:
            return False
        if not add and boost_qos not in cur:
            return False
        op = f"Preempt+={boost_qos}" if add else f"Preempt-={boost_qos}"
        self._mutate(["sacctmgr", "-i", "modify", "qos", parent_qos, "set", op])
        return True

    def add_partition_assoc(
        self,
        account: str,
        user: str,
        partition: str,
        qos_list: List[str],
        default_qos: str,
        grp_tres: str,
    ) -> None:
        cmd = [
            "sacctmgr",
            "-i",
            "add",
            "user",
            f"name={user}",
            f"account={account}",
            f"partition={partition}",
            f"QOS={','.join(qos_list)}",
            f"DefaultQOS={default_qos}",
        ]
        if grp_tres:
            cmd.append(f"GrpTRES={grp_tres}")
        self._mutate(cmd)

    def modify_assoc(
        self,
        account: str,
        user: str,
        partition: str,
        qos_list: Optional[List[str]] = None,
        default_qos: Optional[str] = None,
        grp_tres: Optional[str] = None,
    ) -> None:
        sets: List[str] = []
        if qos_list is not None:
            sets.append(f"QOS={','.join(qos_list)}")
        if default_qos is not None:
            sets.append(f"DefaultQOS={default_qos}")
        if grp_tres is not None:
            sets.append(f"GrpTRES={grp_tres}")
        if not sets:
            return
        cmd = [
            "sacctmgr",
            "-i",
            "modify",
            "user",
            "where",
            f"name={user}",
            f"account={account}",
            f"partition={partition}",
            "set",
            *sets,
        ]
        self._mutate(cmd)

    def delete_partition_assoc(self, account: str, user: str, partition: str) -> None:
        if not partition:
            raise BoostError("refusing to delete base association with empty partition")
        if self.get_exact_assoc(account, user, partition) is None and not self.dry_run:
            return
        self._mutate(
            [
                "sacctmgr",
                "-i",
                "delete",
                "user",
                "where",
                f"name={user}",
                f"account={account}",
                f"partition={partition}",
            ]
        )

    def list_user_jobs(self, user: str) -> List[Dict[str, str]]:
        # %i=JobID %P=Partition %q=QOS %a=Account %T=State
        res = self.runner(["squeue", "-h", "-u", user, "-o", "%i|%P|%q|%a|%T"], 5)
        if res.returncode != 0:
            raise SlurmCmdError(f"squeue failed for {user}: {(res.stderr or res.stdout).strip()}")
        jobs: List[Dict[str, str]] = []
        for line in res.stdout.splitlines():
            s = line.strip()
            if not s or "|" not in s:
                continue
            cols = s.split("|")
            if len(cols) < 5:
                continue
            jobs.append(
                {
                    "job_id": cols[0].strip(),
                    "partition": cols[1].strip(),
                    "qos": cols[2].strip(),
                    "account": cols[3].strip(),
                    "state": cols[4].strip().upper(),
                }
            )
        return jobs

    def update_job_qos(self, job_id: str, new_qos: str) -> bool:
        res = self._mutate(["scontrol", "update", f"jobid={job_id}", f"qos={new_qos}"], 5, allow_fail=True)
        return res.returncode == 0


def resolve_account_and_base_assoc(
    client: SlurmClient, user: str, account: Optional[str], partition: str
) -> Tuple[str, Dict[str, str], Optional[Dict[str, str]], bool]:
    assocs = client.get_user_assocs(user)
    if not assocs:
        raise BoostError(f"user '{user}' has no Slurm associations")

    base_candidates = [r for r in assocs if r["partition"] == ""]
    if account:
        acct = account
        base = next((r for r in base_candidates if r["account"] == acct), None)
        if base is None:
            raise BoostError(f"user '{user}' has no base association under account '{acct}'")
    else:
        if len(base_candidates) == 1:
            base = base_candidates[0]
            acct = base["account"]
        elif len(base_candidates) == 0:
            raise BoostError(f"user '{user}' has no base (partition='') association; specify --account")
        else:
            accts = ", ".join(sorted(r["account"] for r in base_candidates))
            raise BoostError(f"user '{user}' belongs to multiple accounts ({accts}); specify --account")

    if partition:
        exact = next((r for r in assocs if r["account"] == acct and r["partition"] == partition), None)
        existed = exact is not None
        return acct, base, exact, existed
    return acct, base, base, True


class IpaGroupClient:
    """Best-effort/Fail-Closed FreeIPA capability group helper using stdin kinit."""

    def __init__(self, runner: RunnerFn = default_runner, dry_run: bool = False, secrets_dir: str = DEFAULT_SECRETS_DIR):
        self.runner = runner
        self.dry_run = dry_run
        self.secrets_dir = secrets_dir
        self.planned: List[List[str]] = []
        self._container: Optional[str] = None

    def _detect_container(self) -> str:
        if self._container:
            return self._container
        res = self.runner(["podman", "ps", "--format", "{{.Names}}"], 10)
        if res.returncode != 0:
            raise BoostError(f"failed to list podman containers for FreeIPA: {res.stderr.strip()}")
        for ln in (res.stdout or "").splitlines():
            name = ln.strip()
            if name in ("freeipa-01", "freeipa-02") or name.startswith("freeipa-"):
                self._container = name
                return name
        raise BoostError("no running FreeIPA container (freeipa-01/02) found on this host")

    def _read_admin_pw(self) -> str:
        env_path = os.path.join(self.secrets_dir, "freeipa-admin.env")
        if not os.path.isfile(env_path):
            raise BoostError(f"FreeIPA admin env file not found: {env_path}")
        with open(env_path, "r", encoding="utf-8") as fh:
            for ln in fh:
                s = ln.strip()
                if s.startswith("IPA_ADMIN_PASSWORD="):
                    val = s.split("=", 1)[1].strip().strip('"').strip("'")
                    if val:
                        return val
        raise BoostError(f"IPA_ADMIN_PASSWORD missing in {env_path}")

    def _run_ipa_cmd(self, ipa_args: List[str], *, mutating: bool = False) -> CmdResult:
        if self.dry_run and mutating:
            self.planned.append(["ipa", *ipa_args])
            return CmdResult(0, "", "")
        cname = self._detect_container()
        if hasattr(self.runner, "ipa_groups"):
            return self.runner(["podman", "exec", cname, "ipa", *ipa_args], 15)
        pw = self._read_admin_pw()
        quoted_args = " ".join(f"'{a}'" for a in ipa_args)
        script = f'set -euo pipefail; read -r PW; printf "%s\\n" "$PW" | kinit admin >/dev/null; ipa {quoted_args}'
        try:
            proc = subprocess.run(
                ["podman", "exec", "-i", cname, "bash", "-c", script],
                input=pw + "\n",
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            return CmdResult(proc.returncode, proc.stdout or "", proc.stderr or "")
        except subprocess.TimeoutExpired as exc:
            raise BoostError(f"FreeIPA command timed out: ipa {quoted_args}") from exc
        except OSError as exc:
            raise BoostError(f"FreeIPA command failed: {exc}") from exc

    def is_member(self, group: str, user: str) -> bool:
        if self.dry_run and not hasattr(self.runner, "ipa_groups"):
            return False
        res = self._run_ipa_cmd(["group-show", group, "--raw"], mutating=False)
        if res.returncode != 0:
            raise BoostError(f"failed to inspect FreeIPA group '{group}': {res.stderr.strip()}")
        needle = f"uid={user},"
        for ln in (res.stdout or "").splitlines():
            s = ln.strip()
            if s.lower().startswith("member:") and needle in s:
                return True
        return False

    def add_member(self, group: str, user: str) -> None:
        res = self._run_ipa_cmd(["group-add-member", group, f"--users={user}"], mutating=True)
        if not self.dry_run and res.returncode != 0 and "already a member" not in (res.stdout + res.stderr).lower():
            raise BoostError(f"failed to add {user} to FreeIPA group '{group}': {(res.stderr or res.stdout).strip()}")

    def remove_member(self, group: str, user: str) -> None:
        res = self._run_ipa_cmd(["group-remove-member", group, f"--users={user}"], mutating=True)
        if not self.dry_run and res.returncode != 0 and "not a member" not in (res.stdout + res.stderr).lower():
            raise BoostError(f"failed to remove {user} from FreeIPA group '{group}': {(res.stderr or res.stdout).strip()}")


def trigger_budget_guard_reconcile(runner: RunnerFn, dry_run: bool = False) -> None:
    if dry_run or hasattr(runner, "ipa_groups"):
        return
    if not os.path.isfile(DEFAULT_BUDGET_GUARD_BIN):
        return
    try:
        res = runner([DEFAULT_BUDGET_GUARD_BIN, "reconcile", "--no-notify"], 20)
        if res.returncode != 0:
            print(f"WARN: budget guard reconcile returned rc={res.returncode}: {res.stderr.strip()}", file=sys.stderr)
    except Exception as exc:
        print(f"WARN: failed to trigger budget guard reconcile: {exc}", file=sys.stderr)


def compute_boost_qos_spec(
    base_spec: Dict[str, str],
    args: argparse.Namespace,
    is_collab_ext: bool,
) -> Tuple[Dict[str, str], Dict[str, str]]:
    """Compute new QoS set params and bounded MaxTRESPU dict from immutable baseline."""
    has_override = any(
        getattr(args, field, None) is not None
        for field in ("gpus", "cpus", "mem", "max_jobs", "max_submit", "wall", "priority")
    ) or bool(getattr(args, "grant_gpu", ""))
    base_tres = parse_tres(base_spec.get("max_tres_pu", ""))
    if not has_override and (base_spec["name"] == "admin" or not base_tres):
        raise BoostError(
            f"refusing empty boost on unlimited/admin baseline QoS '{base_spec['name']}'"
        )

    new_tres = dict(base_tres)

    if args.gpus is not None:
        is_delta, val = parse_int_or_delta(args.gpus, "--gpus")
        if is_delta:
            if "gres/gpu" not in base_tres:
                raise BoostError(
                    f"baseline QoS '{base_spec['name']}' has no gres/gpu cap; pass absolute --gpus N instead of {args.gpus}"
                )
            new_tres["gres/gpu"] = str(int(base_tres["gres/gpu"]) + val)
        else:
            new_tres["gres/gpu"] = str(val)

    if args.cpus is not None:
        is_delta, val = parse_int_or_delta(args.cpus, "--cpus")
        if is_delta:
            if "cpu" not in base_tres:
                raise BoostError(
                    f"baseline QoS '{base_spec['name']}' has no cpu cap; pass absolute --cpus N instead of {args.cpus}"
                )
            new_tres["cpu"] = str(int(base_tres["cpu"]) + val)
        else:
            new_tres["cpu"] = str(val)

    if args.mem is not None:
        is_delta, mb = parse_mem_or_delta(args.mem)
        if is_delta:
            if "mem" not in base_tres:
                raise BoostError(
                    f"baseline QoS '{base_spec['name']}' has no mem cap; pass absolute --mem SIZE instead of {args.mem}"
                )
            new_tres["mem"] = format_mem_mb(parse_mem_mb(base_tres["mem"]) + mb)
        else:
            new_tres["mem"] = format_mem_mb(mb)

    priority = base_spec.get("priority", "") or "0"
    if args.priority is not None:
        if args.priority < 0:
            raise BoostError("--priority must be >= 0")
        priority = str(args.priority)

    max_jobs = base_spec.get("max_jobs_pu", "")
    if args.max_jobs is not None:
        is_delta, val = parse_int_or_delta(args.max_jobs, "--max-jobs")
        if is_delta:
            if not max_jobs:
                raise BoostError(
                    f"baseline QoS '{base_spec['name']}' has no MaxJobsPU; pass absolute --max-jobs N"
                )
            max_jobs = str(int(max_jobs) + val)
        else:
            max_jobs = str(val)

    max_submit = base_spec.get("max_submit_pu", "")
    if args.max_submit is not None:
        is_delta, val = parse_int_or_delta(args.max_submit, "--max-submit")
        if is_delta:
            if not max_submit:
                raise BoostError(
                    f"baseline QoS '{base_spec['name']}' has no MaxSubmitPU; pass absolute --max-submit N"
                )
            max_submit = str(int(max_submit) + val)
        else:
            max_submit = str(val)

    max_wall = base_spec.get("max_wall", "")
    if args.wall is not None:
        max_wall = normalize_wall(args.wall)

    params: Dict[str, str] = {"Priority": priority}
    # collab_ext never copies the group-wide GrpTRES onto the boosted personal QoS
    if not is_collab_ext and base_spec.get("grp_tres"):
        params["GrpTRES"] = base_spec["grp_tres"]
    if base_spec.get("preempt"):
        params["Preempt"] = base_spec["preempt"]
    if base_spec.get("preempt_mode"):
        params["PreemptMode"] = base_spec["preempt_mode"]
    if base_spec.get("flags"):
        params["Flags"] = base_spec["flags"]
    if new_tres:
        params["MaxTRESPerUser"] = format_tres(new_tres)
    if max_jobs:
        params["MaxJobsPerUser"] = max_jobs
    if max_submit:
        params["MaxSubmitJobsPerUser"] = max_submit
    if max_wall:
        params["MaxWall"] = max_wall

    return params, new_tres


def compute_reset_grp_tres(applied_keys: Sequence[str], baseline_grp_tres: str) -> str:
    """Restore Assoc GrpTRES; clear any keys set by boost with -1 when baseline was empty."""
    base_map = parse_tres(baseline_grp_tres)
    keys = list(dict.fromkeys([*applied_keys, *base_map.keys()]))
    reset_map: Dict[str, str] = {}
    for k in keys:
        reset_map[k] = base_map[k] if k in base_map else "-1"
    return format_tres(reset_map)


def resolve_expiry(args: argparse.Namespace, base_time: dt.datetime, existing_expires: Optional[str]) -> dt.datetime:
    if getattr(args, "until", None):
        return parse_until(args.until)
    if getattr(args, "days", None) is not None:
        raw_days = str(args.days).strip()
        is_delta, days = parse_int_or_delta(raw_days, "--days")
        if days <= 0:
            raise BoostError("--days must be > 0")
        if is_delta and existing_expires:
            anchor = max(parse_ts(existing_expires), base_time)
            return anchor + dt.timedelta(days=days)
        return base_time + dt.timedelta(days=days)
    if existing_expires:
        return parse_ts(existing_expires)
    return base_time + dt.timedelta(days=DEFAULT_EXPIRY_DAYS)


def migrate_pending_jobs(
    client: SlurmClient,
    user: str,
    account: str,
    partition: str,
    from_qos: str,
    to_qos: str,
) -> List[str]:
    sibling_parts = set(client.list_sibling_partitions(account, user)) if partition == "" else set()
    migrated: List[str] = []
    for job in client.list_user_jobs(user):
        if job["state"] != "PENDING":
            continue
        if job["qos"] != from_qos:
            continue
        if job["account"] != account:
            continue
        if partition:
            if job["partition"] != partition:
                continue
        else:
            if job["partition"] in sibling_parts:
                continue
        if client.update_job_qos(job["job_id"], to_qos):
            migrated.append(job["job_id"])
    return migrated


def list_active_boost_jobs(client: SlurmClient, user: str, boost_qos: str) -> List[Dict[str, str]]:
    out = []
    for job in client.list_user_jobs(user):
        if job["qos"] == boost_qos and job["state"] != "PENDING":
            out.append(job)
    return out


def rollback_pending_boost_jobs(client: SlurmClient, user: str, boost_qos: str, to_qos: str) -> List[str]:
    moved: List[str] = []
    for job in client.list_user_jobs(user):
        if job["state"] == "PENDING" and job["qos"] == boost_qos:
            if client.update_job_qos(job["job_id"], to_qos):
                moved.append(job["job_id"])
    return moved


def finalize_terminal_record(
    client: SlurmClient,
    rec: Dict[str, Any],
    terminal_state: str,
    now_str: str,
    reason: str,
    *,
    ipa_client: Optional[IpaGroupClient] = None,
    remaining_records: Optional[Sequence[Dict[str, Any]]] = None,
) -> None:
    user = rec["user"]
    account = rec["account"]
    partition = rec["partition"]
    boost_qos = rec["boost_qos"]
    baseline = rec["baseline"]

    if partition and not baseline["existed_before"]:
        client.delete_partition_assoc(account, user, partition)
    else:
        applied_keys = list(rec.get("applied_grp_tres_keys", []))
        if not applied_keys:
            applied_keys = list(parse_tres(rec.get("applied_grp_tres", "")).keys())
        reset_grp = compute_reset_grp_tres(applied_keys, baseline.get("grp_tres", ""))
        if reset_grp:
            client.modify_assoc(account, user, partition, grp_tres=reset_grp)
            if not client.dry_run:
                after = client.get_exact_assoc(account, user, partition)
                if after is not None:
                    expected_base = parse_tres(baseline.get("grp_tres", ""))
                    actual_after = parse_tres(after.get("grp_tres", ""))
                    if actual_after != expected_base:
                        raise SlurmCmdError(
                            f"failed to restore Assoc GrpTRES for {account}:{user}:{partition}: "
                            f"got '{after.get('grp_tres', '')}', expected '{baseline.get('grp_tres', '')}'"
                        )

    for parent in rec.get("preempt_parents", []):
        client.update_qos_preempt(parent, boost_qos, add=False)

    client.delete_qos(boost_qos)

    removed_groups: List[str] = []
    if ipa_client is not None:
        other_recs = list(remaining_records or ())
        for g_info in rec.get("granted_ipa_groups") or []:
            if not isinstance(g_info, dict):
                continue
            g_name = str(g_info.get("group") or "").strip()
            if not g_name or g_info.get("existed_before", True):
                continue
            still_referenced = any(
                o.get("user") == user
                and o.get("key") != rec.get("key")
                and any(
                    isinstance(og, dict) and og.get("group") == g_name
                    for og in (o.get("granted_ipa_groups") or [])
                )
                for o in other_recs
            )
            if not still_referenced:
                ipa_client.remove_member(g_name, user)
                removed_groups.append(g_name)
    if removed_groups:
        rec["removed_ipa_groups"] = removed_groups

    rec["state"] = terminal_state
    rec["completed_at"] = now_str
    rec["close_reason"] = reason


def transition_to_revoke_or_expire(
    client: SlurmClient,
    state: Dict[str, Any],
    state_dir: Path,
    key: str,
    terminal_state: str,
    reason: str,
    now_str: str,
    *,
    ipa_client: Optional[IpaGroupClient] = None,
) -> str:
    rec = state["records"][key]
    user = rec["user"]
    account = rec["account"]
    partition = rec["partition"]
    boost_qos = rec["boost_qos"]
    baseline = rec["baseline"]
    base_default_qos = baseline["default_qos"]
    base_qos_list = list(baseline["qos_list"])

    # Step 1: Remove boost QoS from assoc so no new boosted jobs can enter
    if client.get_exact_assoc(account, user, partition) is not None or client.dry_run:
        client.modify_assoc(
            account,
            user,
            partition,
            qos_list=base_qos_list,
            default_qos=base_default_qos,
        )

    # Step 2: Move pending boosted jobs back to baseline default QoS
    moved_back = rollback_pending_boost_jobs(client, user, boost_qos, base_default_qos)

    # Step 3: Check non-PENDING boosted jobs; never kill running jobs
    active_jobs = list_active_boost_jobs(client, user, boost_qos)
    if active_jobs:
        # Tighten GrpTRES back to baseline MaxTRESPU so running boost + new base jobs cannot exceed baseline
        base_max_tres = parse_tres(baseline["base_qos_spec"].get("max_tres_pu", ""))
        tighten_tres = format_tres(base_max_tres)
        if tighten_tres:
            client.modify_assoc(account, user, partition, grp_tres=tighten_tres)
            merged_keys = list(
                dict.fromkeys([*rec.get("applied_grp_tres_keys", []), *base_max_tres.keys()])
            )
            rec["applied_grp_tres_keys"] = merged_keys
        rec["state"] = "draining"
        rec["target_terminal"] = terminal_state
        rec["drain_started_at"] = rec.get("drain_started_at") or now_str
        rec["close_reason"] = reason
        rec["updated_at"] = now_str
        rec["active_boost_job_ids"] = [j["job_id"] for j in active_jobs]
        audit = {
            "ts": now_str,
            "action": f"{terminal_state}_draining",
            "key": key,
            "boost_qos": boost_qos,
            "moved_pending_back": moved_back,
            "active_jobs": [j["job_id"] for j in active_jobs],
            "reason": reason,
        }
        if not client.dry_run:
            save_state(state_dir, state)
            append_audit(state_dir, audit)
        return "draining"

    # Step 4: No active boosted jobs -> clean up completely and move to history
    other_records = [r for k, r in state["records"].items() if k != key]
    finalize_terminal_record(
        client,
        rec,
        terminal_state,
        now_str,
        reason,
        ipa_client=ipa_client,
        remaining_records=other_records,
    )
    audit = {
        "ts": now_str,
        "action": terminal_state,
        "key": key,
        "boost_qos": boost_qos,
        "moved_pending_back": moved_back,
        "reason": reason,
    }
    if not client.dry_run:
        del state["records"][key]
        state["history"].append(rec)
        save_state(state_dir, state)
        append_audit(state_dir, audit)
    return terminal_state


def cmd_grant(args: argparse.Namespace, runner: RunnerFn, state_dir: Path, lock_file: Path, vip: str) -> int:
    user = args.user.strip()
    partition = (args.partition or "").strip()
    account_arg = args.account.strip() if args.account else None
    validate_identifiers(user, account_arg, partition)

    if not args.dry_run and not args.ignore_vip and not has_vip(vip, runner):
        raise BoostError(f"must run on VIP holder ({vip}); use `ssh ctrl-vip` or pass --ignore-vip")

    client = SlurmClient(runner=runner, dry_run=args.dry_run)
    ipa = IpaGroupClient(runner=runner, dry_run=args.dry_run)
    grant_gpu_mode = str(getattr(args, "grant_gpu", "") or "").strip().lower()
    if grant_gpu_mode and grant_gpu_mode not in GPU_GRANT_SPECS:
        raise BoostError(f"unsupported --grant-gpu mode '{grant_gpu_mode}' (expected: {', '.join(sorted(GPU_GRANT_SPECS))})")
    ts_now = now_utc()
    now_str = format_ts(ts_now)

    with FileLock(lock_file):
        state = load_state(state_dir)
        acct, base_assoc, exact_assoc, existed_before = resolve_account_and_base_assoc(
            client, user, account_arg, partition
        )
        key = make_key(acct, user, partition)
        existing_rec = state["records"].get(key)

        if existing_rec is not None:
            # Never overwrite immutable baseline snapshot on update / re-grant
            baseline = existing_rec["baseline"]
            boost_qos = existing_rec["boost_qos"]
            base_qos_spec = baseline["base_qos_spec"]
            base_default_qos = baseline["default_qos"]
            base_qos_list = list(baseline["qos_list"])
            prior_grp_keys = list(existing_rec.get("applied_grp_tres_keys", []))
            prior_preempt_parents = list(existing_rec.get("preempt_parents", []))
            existing_expires = existing_rec.get("expires_at")
            created_at = existing_rec.get("created_at", now_str)
        else:
            src_assoc = exact_assoc if exact_assoc is not None else base_assoc
            parent_rec = state["records"].get(make_key(acct, user, "")) if (partition and exact_assoc is None) else None
            if parent_rec is not None and src_assoc["default_qos"].startswith("boost_"):
                base_default_qos = parent_rec["baseline"]["default_qos"]
                base_qos_spec = parent_rec["baseline"]["base_qos_spec"]
                base_qos_list = list(parent_rec["baseline"]["qos_list"])
            else:
                base_default_qos = src_assoc["default_qos"]
                if not base_default_qos:
                    raise BoostError(f"association for {acct}:{user}:{partition} has empty DefaultQOS")
                if base_default_qos.startswith("boost_"):
                    raise BoostError(
                        f"association DefaultQOS is already '{base_default_qos}' without a tracked record; inspect manually"
                    )
                base_qos_spec = client.get_qos_spec(base_default_qos)
                if base_qos_spec is None:
                    raise BoostError(f"baseline QoS '{base_default_qos}' not found in slurmdbd")
                base_qos_list = parse_csv_list(src_assoc["qos"])
                if base_default_qos not in base_qos_list:
                    base_qos_list.append(base_default_qos)
            boost_qos = make_boost_qos_name(user, partition)
            baseline = {
                "default_qos": base_default_qos,
                "qos_list": base_qos_list,
                "grp_tres": src_assoc.get("grp_tres", ""),
                "existed_before": existed_before,
                "base_qos_spec": base_qos_spec,
            }
            prior_grp_keys = []
            prior_preempt_parents = []
            existing_expires = None
            created_at = now_str

        is_collab_ext = base_default_qos == "collab_ext"
        qos_params, new_tres = compute_boost_qos_spec(base_qos_spec, args, is_collab_ext=is_collab_ext)
        expires_dt = resolve_expiry(args, ts_now, existing_expires)
        if expires_dt <= ts_now:
            raise BoostError(f"expiry timestamp {format_ts(expires_dt)} must be in the future")

        granted_ipa_groups: List[Dict[str, Any]] = list(existing_rec.get("granted_ipa_groups") or []) if existing_rec else []
        gpu_grant_label = str(existing_rec.get("gpu_grant_label") or "") if existing_rec else ""
        allowed_gpu_label = str(existing_rec.get("allowed_gpu_label") or "") if existing_rec else ""
        denied_partitions: List[str] = list(existing_rec.get("denied_partitions") or []) if existing_rec else []
        eff_grant_mode = grant_gpu_mode or (str(existing_rec.get("gpu_grant_mode") or "") if existing_rec else "")
        if grant_gpu_mode:
            spec_g = GPU_GRANT_SPECS[grant_gpu_mode]
            g_name = str(spec_g["group"])
            existing_entry = next((x for x in granted_ipa_groups if isinstance(x, dict) and x.get("group") == g_name), None)
            if existing_entry is None:
                other_entry = next(
                    (
                        og
                        for ok, orec in state["records"].items()
                        if ok != key and orec.get("user") == user
                        for og in (orec.get("granted_ipa_groups") or [])
                        if isinstance(og, dict) and og.get("group") == g_name
                    ),
                    None,
                )
                if other_entry is not None:
                    existed_member = bool(other_entry.get("existed_before", True))
                else:
                    existed_member = ipa.is_member(g_name, user)
                    if not existed_member:
                        ipa.add_member(g_name, user)
                granted_ipa_groups.append({"group": g_name, "existed_before": existed_member})
            elif not existing_entry.get("existed_before", True):
                ipa.add_member(g_name, user)
            gpu_grant_label = str(spec_g.get("label") or grant_gpu_mode.upper())
            allowed_gpu_label = str(spec_g.get("allowed_gpu_label") or gpu_grant_label)
            denied_partitions = list(spec_g.get("denied_partitions") or [])

        # 1. Create or update boost QoS
        client.ensure_qos(boost_qos, qos_params)

        # 2. For collab_ext baseline, allow higher tiers to preempt the boost unless disabled
        preempt_parents = list(prior_preempt_parents)
        if is_collab_ext and not args.no_preemptable:
            for parent in COLLAB_EXT_PREEMPT_PARENTS:
                if parent == boost_qos:
                    continue
                if client.update_qos_preempt(parent, boost_qos, add=True) or (
                    args.dry_run and parent not in preempt_parents
                ):
                    if parent not in preempt_parents:
                        preempt_parents.append(parent)
        elif is_collab_ext and args.no_preemptable and preempt_parents:
            for parent in list(preempt_parents):
                client.update_qos_preempt(parent, boost_qos, add=False)
            preempt_parents = []

        # 3. Compute Assoc GrpTRES cap to prevent stacking original + boost + debug QoS
        grp_tres_str = format_tres(new_tres)
        applied_grp_keys = list(dict.fromkeys([*prior_grp_keys, *new_tres.keys()]))
        target_qos_list = list(base_qos_list)
        if boost_qos not in target_qos_list:
            target_qos_list.append(boost_qos)

        # 4. Update exact association (always explicit partition=...)
        if partition and not baseline["existed_before"] and client.get_exact_assoc(acct, user, partition) is None:
            client.add_partition_assoc(
                acct, user, partition, target_qos_list, boost_qos, grp_tres_str
            )
        else:
            client.modify_assoc(
                acct,
                user,
                partition,
                qos_list=target_qos_list,
                default_qos=boost_qos,
                grp_tres=grp_tres_str if grp_tres_str else None,
            )

        # 5. Migrate pending jobs on baseline default QoS to boost QoS
        migrated_jobs: List[str] = []
        if not args.no_migrate_pending:
            migrated_jobs = migrate_pending_jobs(
                client, user, acct, partition, base_default_qos, boost_qos
            )

        rec = {
            "key": key,
            "user": user,
            "account": acct,
            "partition": partition,
            "boost_qos": boost_qos,
            "state": "active",
            "created_at": created_at,
            "updated_at": now_str,
            "expires_at": format_ts(expires_dt),
            "reason": args.reason or (existing_rec.get("reason", "") if existing_rec else ""),
            "baseline": baseline,
            "boost_params": qos_params,
            "applied_grp_tres": grp_tres_str,
            "applied_grp_tres_keys": applied_grp_keys,
            "preempt_parents": preempt_parents,
            "granted_ipa_groups": granted_ipa_groups,
            "gpu_grant_mode": eff_grant_mode,
            "gpu_grant_label": gpu_grant_label,
            "allowed_gpu_label": allowed_gpu_label,
            "denied_partitions": denied_partitions,
            "target_terminal": "",
            "drain_started_at": "",
        }
        audit = {
            "ts": now_str,
            "action": "grant_update" if existing_rec else "grant",
            "key": key,
            "boost_qos": boost_qos,
            "expires_at": rec["expires_at"],
            "boost_max_tres_pu": qos_params.get("MaxTRESPerUser", ""),
            "assoc_grp_tres": grp_tres_str,
            "gpu_grant_mode": eff_grant_mode,
            "denied_partitions": denied_partitions,
            "migrated_pending_jobs": migrated_jobs,
            "reason": rec["reason"],
        }

        if args.dry_run:
            print(f"[DRY-RUN] grant {key} -> {boost_qos} (expires {rec['expires_at']})")
            print(f"  baseline QoS={base_default_qos} assoc_qos={','.join(base_qos_list)}")
            print(f"  boost params={json.dumps(qos_params, ensure_ascii=False)}")
            print(f"  assoc GrpTRES={grp_tres_str or '(unchanged)'}")
            if eff_grant_mode:
                print(f"  gpuGrant={eff_grant_mode} label={gpu_grant_label} deniedPartitions={denied_partitions}")
            for cmd in ipa.planned:
                print(f"  CMD(IPA): {' '.join(cmd)}")
            for cmd in client.planned:
                print(f"  CMD: {' '.join(cmd)}")
            return 0

        state["records"][key] = rec
        save_state(state_dir, state)
        append_audit(state_dir, audit)
        if not args.ignore_vip:
            sync_state_to_peer(state_dir, runner)
        if denied_partitions or granted_ipa_groups:
            trigger_budget_guard_reconcile(runner, dry_run=args.dry_run)

    extra_lbl = f" | GpuGrant={gpu_grant_label}" if gpu_grant_label else ""
    print(
        f"OK granted {boost_qos} for {key} | MaxTRESPU={qos_params.get('MaxTRESPerUser', '-')} "
        f"| AssocGrpTRES={grp_tres_str or '-'} | Priority={qos_params.get('Priority', '-')}{extra_lbl} "
        f"| Expires={rec['expires_at']} | MigratedPending={len(migrated_jobs)}"
    )
    return 0


def find_record_key(state: Dict[str, Any], user: str, account: Optional[str], partition: str) -> str:
    if account:
        k = make_key(account, user, partition)
        if k not in state["records"]:
            raise BoostError(f"no active/draining boost found for '{k}'")
        return k
    matches = [
        k for k, r in state["records"].items() if r["user"] == user and r["partition"] == partition
    ]
    if len(matches) == 1:
        return matches[0]
    if len(matches) == 0:
        raise BoostError(f"no active/draining boost found for user='{user}' partition='{partition}'")
    raise BoostError(f"multiple boost records matched ({', '.join(matches)}); specify --account")


def cmd_extend(args: argparse.Namespace, runner: RunnerFn, state_dir: Path, lock_file: Path, vip: str) -> int:
    user = args.user.strip()
    partition = (args.partition or "").strip()
    account_arg = args.account.strip() if args.account else None
    validate_identifiers(user, account_arg, partition)

    if not args.days and not args.until:
        raise BoostError("extend requires --days N|+N or --until YYYY-MM-DD[THH:MM]")
    if not args.dry_run and not args.ignore_vip and not has_vip(vip, runner):
        raise BoostError(f"must run on VIP holder ({vip}); use `ssh ctrl-vip` or pass --ignore-vip")

    client = SlurmClient(runner=runner, dry_run=args.dry_run)
    ts_now = now_utc()
    now_str = format_ts(ts_now)

    with FileLock(lock_file):
        state = load_state(state_dir)
        key = find_record_key(state, user, account_arg, partition)
        rec = state["records"][key]
        if rec["state"] != "active":
            raise BoostError(
                f"cannot extend '{key}' while in state '{rec['state']}'; re-run grant to re-activate"
            )
        new_exp = resolve_expiry(args, ts_now, rec["expires_at"])
        if new_exp <= ts_now:
            raise BoostError(f"new expiry {format_ts(new_exp)} must be in the future")
        old_exp = rec["expires_at"]
        rec["expires_at"] = format_ts(new_exp)
        rec["updated_at"] = now_str
        if args.reason:
            rec["reason"] = args.reason
        if args.dry_run:
            print(f"[DRY-RUN] extend {key}: {old_exp} -> {rec['expires_at']}")
            return 0
        save_state(state_dir, state)
        append_audit(
            state_dir,
            {
                "ts": now_str,
                "action": "extend",
                "key": key,
                "old_expires_at": old_exp,
                "new_expires_at": rec["expires_at"],
                "reason": args.reason or "",
            },
        )
        if not args.ignore_vip:
            sync_state_to_peer(state_dir, runner)

    print(f"OK extended {key}: {old_exp} -> {rec['expires_at']}")
    return 0


def cmd_revoke(args: argparse.Namespace, runner: RunnerFn, state_dir: Path, lock_file: Path, vip: str) -> int:
    user = args.user.strip()
    partition = (args.partition or "").strip()
    account_arg = args.account.strip() if args.account else None
    validate_identifiers(user, account_arg, partition)

    if not args.dry_run and not args.ignore_vip and not has_vip(vip, runner):
        raise BoostError(f"must run on VIP holder ({vip}); use `ssh ctrl-vip` or pass --ignore-vip")

    client = SlurmClient(runner=runner, dry_run=args.dry_run)
    ipa = IpaGroupClient(runner=runner, dry_run=args.dry_run)
    now_str = format_ts(now_utc())
    had_part_guard = False

    with FileLock(lock_file):
        state = load_state(state_dir)
        key = find_record_key(state, user, account_arg, partition)
        had_part_guard = bool(state["records"][key].get("denied_partitions") or state["records"][key].get("granted_ipa_groups"))
        outcome = transition_to_revoke_or_expire(
            client,
            state,
            state_dir,
            key,
            "revoked",
            args.reason or "manual revoke",
            now_str,
            ipa_client=ipa,
        )
        if args.dry_run:
            print(f"[DRY-RUN] revoke {key} -> {outcome}")
            for cmd in client.planned:
                print(f"  CMD: {' '.join(cmd)}")
            for cmd in ipa.planned:
                print(f"  CMD(IPA): {' '.join(cmd)}")
            return 0
        if not args.ignore_vip:
            sync_state_to_peer(state_dir, runner)
        if had_part_guard:
            trigger_budget_guard_reconcile(runner, dry_run=args.dry_run)

    print(f"OK revoke {key} -> {outcome}")
    return 0


def cmd_reconcile(args: argparse.Namespace, runner: RunnerFn, state_dir: Path, lock_file: Path, vip: str) -> int:
    if not args.ignore_vip and not has_vip(vip, runner):
        return 0

    client = SlurmClient(runner=runner, dry_run=args.dry_run)
    ipa = IpaGroupClient(runner=runner, dry_run=args.dry_run)
    ts_now = now_utc()
    now_str = format_ts(ts_now)
    changed = False
    need_budget_sync = False
    actions: List[str] = []

    with FileLock(lock_file):
        state = load_state(state_dir)
        for key in sorted(list(state["records"].keys())):
            rec = state["records"][key]
            st = rec["state"]
            if st == "draining":
                active_jobs = list_active_boost_jobs(client, rec["user"], rec["boost_qos"])
                if not active_jobs:
                    term = rec.get("target_terminal") or "expired"
                    if rec.get("denied_partitions") or rec.get("granted_ipa_groups"):
                        need_budget_sync = True
                    other_records = [r for k, r in state["records"].items() if k != key]
                    finalize_terminal_record(
                        client,
                        rec,
                        term,
                        now_str,
                        rec.get("close_reason") or "drain completed",
                        ipa_client=ipa,
                        remaining_records=other_records,
                    )
                    if not args.dry_run:
                        del state["records"][key]
                        state["history"].append(rec)
                        save_state(state_dir, state)
                        append_audit(
                            state_dir,
                            {
                                "ts": now_str,
                                "action": f"{term}_drained",
                                "key": key,
                                "boost_qos": rec["boost_qos"],
                            },
                        )
                    changed = True
                    actions.append(f"{key}: drained -> {term}")
                else:
                    actions.append(f"{key}: still draining ({len(active_jobs)} active jobs)")
            elif st == "active":
                exp = parse_ts(rec["expires_at"])
                if exp <= ts_now:
                    if rec.get("denied_partitions") or rec.get("granted_ipa_groups"):
                        need_budget_sync = True
                    outcome = transition_to_revoke_or_expire(
                        client,
                        state,
                        state_dir,
                        key,
                        "expired",
                        f"expired at {rec['expires_at']}",
                        now_str,
                        ipa_client=ipa,
                    )
                    changed = True
                    actions.append(f"{key}: expired -> {outcome}")
        if changed and not args.dry_run and not args.ignore_vip:
            sync_state_to_peer(state_dir, runner)
        if need_budget_sync and not args.dry_run:
            trigger_budget_guard_reconcile(runner, dry_run=args.dry_run)

    if actions:
        for line in actions:
            print(line)
    else:
        print("OK reconcile: no expiring or draining boosts.")
    return 0


def cmd_list(args: argparse.Namespace, state_dir: Path) -> int:
    state = load_state(state_dir)
    items = list(state["records"].values())
    if args.all:
        items = items + list(state.get("history", []))
    items.sort(key=lambda r: (r.get("state", ""), r.get("expires_at", ""), r.get("key", "")))
    if args.json:
        print(json.dumps(items, ensure_ascii=False, indent=2))
        return 0
    if not items:
        print("(no active/draining QoS boosts)" if not args.all else "(no QoS boost records)")
        return 0
    print(f"{'KEY':<28} {'BOOST_QOS':<22} {'STATE':<10} {'MAX_TRES_PU':<26} {'EXPIRES_AT':<22} REASON")
    for r in items:
        tres = r.get("boost_params", {}).get("MaxTRESPerUser", "-")
        glbl = r.get("gpu_grant_label") or ""
        tres_disp = f"{tres} [{glbl}]" if glbl else tres
        print(
            f"{r.get('key', '-'):<28} {r.get('boost_qos', '-'):<22} {r.get('state', '-'):<10} "
            f"{tres_disp:<26} {r.get('expires_at', '-'):<22} {r.get('reason', '')}"
        )
    return 0


def cmd_show(args: argparse.Namespace, state_dir: Path) -> int:
    user = args.user.strip()
    partition = (args.partition or "").strip()
    state = load_state(state_dir)
    matches = [
        r for r in state["records"].values() if r["user"] == user and (not partition or r["partition"] == partition)
    ]
    if not matches:
        raise BoostError(f"no active/draining boost found for user='{user}' partition='{partition}'")
    if args.json:
        print(json.dumps(matches if len(matches) > 1 else matches[0], ensure_ascii=False, indent=2))
        return 0
    for r in matches:
        print(json.dumps(r, ensure_ascii=False, indent=2))
    return 0


class FakeSlurm:
    """In-memory Slurm simulator for offline --self-test."""

    def __init__(self) -> None:
        self.ipa_groups: Dict[str, set] = {
            "grp-gpu-cuda": {"member09"},
            "grp-gpu-ppu": {"member09"},
        }
        self.qos: Dict[str, Dict[str, str]] = {
            "normal": {
                "name": "normal", "priority": "0", "preempt": "", "preempt_mode": "cluster",
                "flags": "", "grp_tres": "", "max_tres_pu": "", "max_jobs_pu": "",
                "max_submit_pu": "", "max_wall": "",
            },
            "admin": {
                "name": "admin", "priority": "10000", "preempt": "collab_ext", "preempt_mode": "requeue",
                "flags": "NoDecay", "grp_tres": "", "max_tres_pu": "", "max_jobs_pu": "",
                "max_submit_pu": "", "max_wall": "",
            },
            "internal": {
                "name": "internal", "priority": "1000", "preempt": "collab_ext", "preempt_mode": "requeue",
                "flags": "", "grp_tres": "", "max_tres_pu": "cpu=768,gres/gpu=8,mem=2T",
                "max_jobs_pu": "64", "max_submit_pu": "", "max_wall": "30-00:00:00",
            },
            "collab_trusted": {
                "name": "collab_trusted", "priority": "500", "preempt": "collab_ext", "preempt_mode": "requeue",
                "flags": "", "grp_tres": "", "max_tres_pu": "cpu=384,gres/gpu=4,mem=1T",
                "max_jobs_pu": "32", "max_submit_pu": "", "max_wall": "14-00:00:00",
            },
            "collab_ext": {
                "name": "collab_ext", "priority": "100", "preempt": "", "preempt_mode": "requeue",
                "flags": "DenyOnLimit", "grp_tres": "cpu=128,gres/gpu=2,mem=256G",
                "max_tres_pu": "cpu=32,gres/gpu=1,mem=64G", "max_jobs_pu": "3",
                "max_submit_pu": "6", "max_wall": "12:00:00",
            },
            "debug": {
                "name": "debug", "priority": "2000", "preempt": "collab_ext", "preempt_mode": "cluster",
                "flags": "DenyOnLimit", "grp_tres": "", "max_tres_pu": "cpu=32,gres/gpu=1,mem=128G",
                "max_jobs_pu": "1", "max_submit_pu": "", "max_wall": "02:00:00",
            },
            "ppu_16g": {
                "name": "ppu_16g", "priority": "500", "preempt": "collab_ext", "preempt_mode": "requeue",
                "flags": "", "grp_tres": "", "max_tres_pu": "cpu=384,gres/gpu=16,mem=2000G",
                "max_jobs_pu": "32", "max_submit_pu": "", "max_wall": "14-00:00:00",
            },
        }
        self.assocs: Dict[Tuple[str, str, str], Dict[str, str]] = {
            ("lab_trusted", "member09", ""): {
                "account": "lab_trusted", "user": "member09", "partition": "",
                "qos": "collab_trusted,debug", "default_qos": "collab_trusted",
                "grp_tres": "", "max_tres": "",
            },
            ("lab_trusted", "member09", "gpu-ppu"): {
                "account": "lab_trusted", "user": "member09", "partition": "gpu-ppu",
                "qos": "collab_trusted,debug,ppu_16g", "default_qos": "ppu_16g",
                "grp_tres": "", "max_tres": "",
            },
            ("lab_external", "extuser", ""): {
                "account": "lab_external", "user": "extuser", "partition": "",
                "qos": "collab_ext", "default_qos": "collab_ext",
                "grp_tres": "", "max_tres": "",
            },
            ("lab_admin", "opsadmin", ""): {
                "account": "lab_admin", "user": "opsadmin", "partition": "",
                "qos": "admin,internal,collab_trusted,collab_ext,debug", "default_qos": "admin",
                "grp_tres": "", "max_tres": "",
            },
        }
        self.jobs: List[Dict[str, str]] = [
            {"job_id": "5731", "partition": "gpu-a100", "qos": "collab_trusted", "account": "lab_trusted", "user": "member09", "state": "RUNNING"},
            {"job_id": "5665", "partition": "gpu-ppu", "qos": "ppu_16g", "account": "lab_trusted", "user": "member09", "state": "RUNNING"},
            {"job_id": "4851", "partition": "gpu-a100", "qos": "collab_trusted", "account": "lab_trusted", "user": "member09", "state": "PENDING"},
            {"job_id": "4852", "partition": "gpu-ppu", "qos": "collab_trusted", "account": "lab_trusted", "user": "member09", "state": "PENDING"},
        ]

    def _apply_qos_sets(self, q: Dict[str, str], tokens: List[str]) -> None:
        key_map = {
            "Priority": "priority",
            "Preempt": "preempt",
            "PreemptMode": "preempt_mode",
            "Flags": "flags",
            "GrpTRES": "grp_tres",
            "MaxTRESPerUser": "max_tres_pu",
            "MaxJobsPerUser": "max_jobs_pu",
            "MaxSubmitJobsPerUser": "max_submit_pu",
            "MaxWall": "max_wall",
        }
        for tok in tokens:
            if "+=" in tok:
                k, v = tok.split("+=", 1)
                if k == "Preempt":
                    cur = parse_csv_list(q["preempt"])
                    if v not in cur:
                        cur.append(v)
                    q["preempt"] = ",".join(cur)
            elif "-=" in tok:
                k, v = tok.split("-=", 1)
                if k == "Preempt":
                    cur = [x for x in parse_csv_list(q["preempt"]) if x != v]
                    q["preempt"] = ",".join(cur)
            elif "=" in tok:
                k, v = tok.split("=", 1)
                if k in key_map:
                    q[key_map[k]] = v

    def _apply_assoc_sets(self, a: Dict[str, str], tokens: List[str]) -> None:
        for tok in tokens:
            k, v = tok.split("=", 1)
            if k == "QOS":
                a["qos"] = ",".join(sorted(parse_csv_list(v)))
            elif k == "DefaultQOS":
                a["default_qos"] = v
            elif k == "GrpTRES":
                cur = parse_tres(a["grp_tres"])
                for tk, tv in parse_tres(v).items():
                    if tv == "-1":
                        cur.pop(tk, None)
                    else:
                        cur[tk] = tv
                a["grp_tres"] = format_tres(cur)

    def __call__(self, cmd: List[str], timeout: int = 15) -> CmdResult:
        if cmd[:4] == ["ip", "-4", "addr", "show"]:
            return CmdResult(0, f" inet {VIP_DEFAULT}/24 scope global secondary bond0\n", "")
        if cmd[:3] == ["podman", "ps", "--format"]:
            return CmdResult(0, "freeipa-01\n", "")
        if cmd[:4] == ["podman", "exec", "freeipa-01", "ipa"]:
            sub = cmd[4:]
            if sub[0] == "group-show":
                grp = sub[1]
                members = sorted(self.ipa_groups.get(grp, set()))
                out = "\n".join(f"member: uid={u},cn=users,cn=accounts,dc=example,dc=test" for u in members)
                return CmdResult(0, out + ("\n" if out else ""), "")
            if sub[0] == "group-add-member":
                grp = sub[1]
                usr = sub[2].split("=", 1)[1]
                self.ipa_groups.setdefault(grp, set()).add(usr)
                return CmdResult(0, "", "")
            if sub[0] == "group-remove-member":
                grp = sub[1]
                usr = sub[2].split("=", 1)[1]
                self.ipa_groups.setdefault(grp, set()).discard(usr)
                return CmdResult(0, "", "")
        if cmd[:2] == ["squeue", "-h"]:
            user = cmd[cmd.index("-u") + 1]
            lines = [
                f"{j['job_id']}|{j['partition']}|{j['qos']}|{j['account']}|{j['state']}"
                for j in self.jobs
                if j["user"] == user
            ]
            return CmdResult(0, "\n".join(lines) + ("\n" if lines else ""), "")
        if cmd[:2] == ["scontrol", "update"]:
            jid = next(x.split("=", 1)[1] for x in cmd if x.startswith("jobid="))
            new_qos = next(x.split("=", 1)[1] for x in cmd if x.startswith("qos="))
            for j in self.jobs:
                if j["job_id"] == jid:
                    j["qos"] = new_qos
                    return CmdResult(0, "", "")
            return CmdResult(1, "", "Invalid job id")
        if cmd[:5] == ["sacctmgr", "-n", "-P", "show", "qos"]:
            name = next(x.split("=", 1)[1] for x in cmd if x.startswith("name="))
            q = self.qos.get(name)
            if not q:
                return CmdResult(0, "", "")
            row = "|".join(
                [
                    q["name"], q["priority"], q["preempt"], q["preempt_mode"], q["flags"],
                    q["grp_tres"], q["max_tres_pu"], q["max_jobs_pu"], q["max_submit_pu"], q["max_wall"],
                ]
            )
            return CmdResult(0, row + "\n", "")
        if cmd[:5] == ["sacctmgr", "-n", "-P", "show", "assoc"]:
            user = next(x.split("=", 1)[1] for x in cmd if x.startswith("user="))
            lines = [
                "|".join([a["account"], a["user"], a["partition"], a["qos"], a["default_qos"], a["grp_tres"], a["max_tres"]])
                for a in self.assocs.values()
                if a["user"] == user
            ]
            return CmdResult(0, "\n".join(lines) + ("\n" if lines else ""), "")
        if cmd[:4] == ["sacctmgr", "-i", "add", "qos"]:
            name = cmd[4]
            self.qos[name] = {
                "name": name, "priority": "0", "preempt": "", "preempt_mode": "",
                "flags": "", "grp_tres": "", "max_tres_pu": "", "max_jobs_pu": "",
                "max_submit_pu": "", "max_wall": "",
            }
            self._apply_qos_sets(self.qos[name], cmd[6:])
            return CmdResult(0, "", "")
        if cmd[:4] == ["sacctmgr", "-i", "modify", "qos"]:
            name = cmd[4]
            self._apply_qos_sets(self.qos[name], cmd[6:])
            return CmdResult(0, "", "")
        if cmd[:4] == ["sacctmgr", "-i", "delete", "qos"]:
            name = next(x.split("=", 1)[1] for x in cmd if x.startswith("name="))
            self.qos.pop(name, None)
            return CmdResult(0, "", "")
        if cmd[:4] == ["sacctmgr", "-i", "add", "user"]:
            kv = dict(tok.split("=", 1) for tok in cmd[4:] if "=" in tok)
            key = (kv["account"], kv["name"], kv["partition"])
            self.assocs[key] = {
                "account": kv["account"], "user": kv["name"], "partition": kv["partition"],
                "qos": ",".join(sorted(parse_csv_list(kv.get("QOS", "")))),
                "default_qos": kv.get("DefaultQOS", ""),
                "grp_tres": kv.get("GrpTRES", ""),
                "max_tres": "",
            }
            return CmdResult(0, "", "")
        if cmd[:5] == ["sacctmgr", "-i", "modify", "user", "where"]:
            idx = cmd.index("set")
            wh = dict(tok.split("=", 1) for tok in cmd[5:idx] if "=" in tok)
            assert "partition" in wh, f"missing explicit partition= in {cmd}"
            key = (wh["account"], wh["name"], wh["partition"])
            self._apply_assoc_sets(self.assocs[key], cmd[idx + 1 :])
            return CmdResult(0, "", "")
        if cmd[:5] == ["sacctmgr", "-i", "delete", "user", "where"]:
            wh = dict(tok.split("=", 1) for tok in cmd[5:] if "=" in tok)
            assert "partition" in wh and wh["partition"], f"refuse delete without partition: {cmd}"
            self.assocs.pop((wh["account"], wh["name"], wh["partition"]), None)
            return CmdResult(0, "", "")
        raise AssertionError(f"unexpected command in FakeSlurm: {cmd}")


def run_self_test() -> int:
    # 1. Pure parser tests
    assert parse_mem_mb("1T") == 1024 * 1024
    assert format_mem_mb(parse_mem_mb("1T") + parse_mem_mb("512G")) == "1536G"
    assert normalize_wall("30d") == "30-00:00:00"
    assert normalize_wall("12h") == "12:00:00"
    assert parse_int_or_delta("+2", "--gpus") == (True, 2)
    assert make_boost_qos_name("member09", "") == "boost_member09"
    assert make_boost_qos_name("member09", "gpu-a100") == "boost_member09_gpu_a100"
    assert compute_reset_grp_tres(["cpu", "gres/gpu", "mem"], "") == "cpu=-1,gres/gpu=-1,mem=-1"

    fake = FakeSlurm()
    with tempfile.TemporaryDirectory() as td:
        sdir = Path(td) / "state"
        lock = Path(td) / "boost.lock"
        parser = build_parser()

        # 2. Grant +2 GPUs to member09 (base collab_trusted 4 -> 6), leaving gpu-ppu untouched
        a = parser.parse_args(["grant", "member09", "--gpus", "+2", "--days", "30", "--reason", "urgent"])
        assert cmd_grant(a, fake, sdir, lock, VIP_DEFAULT) == 0
        assert fake.qos["boost_member09"]["max_tres_pu"] == "cpu=384,gres/gpu=6,mem=1T"
        assert fake.qos["boost_member09"]["priority"] == "500"
        assert fake.assocs[("lab_trusted", "member09", "")]["grp_tres"] == "cpu=384,gres/gpu=6,mem=1T"
        assert fake.assocs[("lab_trusted", "member09", "")]["default_qos"] == "boost_member09"
        assert fake.assocs[("lab_trusted", "member09", "gpu-ppu")]["default_qos"] == "ppu_16g"
        assert fake.assocs[("lab_trusted", "member09", "gpu-ppu")]["grp_tres"] == ""
        jobs_by_id = {j["job_id"]: j for j in fake.jobs}
        assert jobs_by_id["4851"]["qos"] == "boost_member09"
        assert jobs_by_id["4852"]["qos"] == "collab_trusted"  # sibling gpu-ppu excluded

        # 3. Idempotent re-grant with +2 stays at 6 (never stacks to 8!)
        assert cmd_grant(a, fake, sdir, lock, VIP_DEFAULT) == 0
        assert fake.qos["boost_member09"]["max_tres_pu"] == "cpu=384,gres/gpu=6,mem=1T"
        assert fake.assocs[("lab_trusted", "member09", "")]["grp_tres"] == "cpu=384,gres/gpu=6,mem=1T"

        # 4. Expiry with RUNNING boosted job -> draining (tighten GrpTRES to 4, keep QoS, move pending back)
        jobs_by_id["4851"]["state"] = "RUNNING"
        fake.jobs.append({"job_id": "4999", "partition": "gpu-a100", "qos": "boost_member09", "account": "lab_trusted", "user": "member09", "state": "PENDING"})
        st = load_state(sdir)
        st["records"]["lab_trusted:member09:"]["expires_at"] = "2020-01-01T00:00:00Z"
        save_state(sdir, st)
        rc_args = parser.parse_args(["reconcile"])
        assert cmd_reconcile(rc_args, fake, sdir, lock, VIP_DEFAULT) == 0
        st = load_state(sdir)
        assert st["records"]["lab_trusted:member09:"]["state"] == "draining"
        assert "boost_member09" in fake.qos
        assert fake.assocs[("lab_trusted", "member09", "")]["default_qos"] == "collab_trusted"
        assert fake.assocs[("lab_trusted", "member09", "")]["grp_tres"] == "cpu=384,gres/gpu=4,mem=1T"
        assert next(j for j in fake.jobs if j["job_id"] == "4999")["qos"] == "collab_trusted"

        # 5. Once running job finishes, reconcile cleans up GrpTRES=-1, deletes QoS, archives history, and is idempotent
        fake.jobs = [j for j in fake.jobs if j["job_id"] != "4851"]
        assert cmd_reconcile(rc_args, fake, sdir, lock, VIP_DEFAULT) == 0
        st = load_state(sdir)
        assert "lab_trusted:member09:" not in st["records"]
        assert "boost_member09" not in fake.qos
        assert fake.assocs[("lab_trusted", "member09", "")]["grp_tres"] == ""
        assert st["history"][-1]["state"] == "expired"
        assert cmd_reconcile(rc_args, fake, sdir, lock, VIP_DEFAULT) == 0
        assert len(st["history"]) == 1

        # 6. collab_ext boost adds Preempt+=, drops group GrpTRES, and revoke cleans Preempt-=
        ext_a = parser.parse_args(["grant", "extuser", "--gpus", "+1", "--wall", "24h", "--days", "7"])
        assert cmd_grant(ext_a, fake, sdir, lock, VIP_DEFAULT) == 0
        assert fake.qos["boost_extuser"]["grp_tres"] == ""
        assert fake.qos["boost_extuser"]["max_tres_pu"] == "cpu=32,gres/gpu=2,mem=64G"
        assert fake.qos["boost_extuser"]["max_wall"] == "1-00:00:00"
        for p in COLLAB_EXT_PREEMPT_PARENTS:
            assert "boost_extuser" in parse_csv_list(fake.qos[p]["preempt"])
        ext_r = parser.parse_args(["revoke", "extuser"])
        assert cmd_revoke(ext_r, fake, sdir, lock, VIP_DEFAULT) == 0
        assert "boost_extuser" not in fake.qos
        for p in COLLAB_EXT_PREEMPT_PARENTS:
            assert "boost_extuser" not in parse_csv_list(fake.qos[p]["preempt"])

        # 7. Partition-scoped temporary association create + delete on revoke
        pa = parser.parse_args(["grant", "member09", "--partition", "gpu-a100", "--gpus", "6", "--days", "10"])
        assert cmd_grant(pa, fake, sdir, lock, VIP_DEFAULT) == 0
        assert ("lab_trusted", "member09", "gpu-a100") in fake.assocs
        assert fake.qos["boost_member09_gpu_a100"]["max_tres_pu"] == "cpu=384,gres/gpu=6,mem=1T"
        pr = parser.parse_args(["revoke", "member09", "--partition", "gpu-a100"])
        assert cmd_revoke(pr, fake, sdir, lock, VIP_DEFAULT) == 0
        assert ("lab_trusted", "member09", "gpu-a100") not in fake.assocs
        assert "boost_member09_gpu_a100" not in fake.qos

        # 8. Refuse empty boost on admin
        adm_a = parser.parse_args(["grant", "opsadmin", "--days", "7"])
        try:
            cmd_grant(adm_a, fake, sdir, lock, VIP_DEFAULT)
            raise AssertionError("expected empty admin boost to fail")
        except BoostError:
            pass

        # 9. Extend works and preserves baseline
        ex_g = parser.parse_args(["grant", "member09", "--gpus", "+2", "--days", "10"])
        assert cmd_grant(ex_g, fake, sdir, lock, VIP_DEFAULT) == 0
        old_exp = load_state(sdir)["records"]["lab_trusted:member09:"]["expires_at"]
        ex_e = parser.parse_args(["extend", "member09", "--days", "+5"])
        assert cmd_extend(ex_e, fake, sdir, lock, VIP_DEFAULT) == 0
        new_exp = load_state(sdir)["records"]["lab_trusted:member09:"]["expires_at"]
        assert parse_ts(new_exp) - parse_ts(old_exp) == dt.timedelta(days=5)
        assert cmd_revoke(parser.parse_args(["revoke", "member09"]), fake, sdir, lock, VIP_DEFAULT) == 0

        # 10. Temp FreeIPA GPU capability group: extuser gets 3090 (auto-added, denied_partitions set, auto-removed on revoke)
        assert "extuser" not in fake.ipa_groups["grp-gpu-cuda"]
        g3090 = parser.parse_args(["grant", "extuser", "--grant-gpu", "3090", "--gpus", "2", "--days", "30"])
        assert cmd_grant(g3090, fake, sdir, lock, VIP_DEFAULT) == 0
        assert "extuser" in fake.ipa_groups["grp-gpu-cuda"]
        rec_e = load_state(sdir)["records"]["lab_external:extuser:"]
        assert rec_e["granted_ipa_groups"] == [{"group": "grp-gpu-cuda", "existed_before": False}]
        assert rec_e["denied_partitions"] == ["gpu", "gpu-a100", "gpu-pro6000"]
        assert rec_e["gpu_grant_label"] == "仅3090"
        g3090_p = parser.parse_args(["grant", "extuser", "--partition", "gpu-3090", "--grant-gpu", "3090", "--gpus", "2", "--days", "30"])
        assert cmd_grant(g3090_p, fake, sdir, lock, VIP_DEFAULT) == 0
        assert cmd_revoke(parser.parse_args(["revoke", "extuser"]), fake, sdir, lock, VIP_DEFAULT) == 0
        assert "extuser" in fake.ipa_groups["grp-gpu-cuda"]
        assert cmd_revoke(parser.parse_args(["revoke", "extuser", "--partition", "gpu-3090"]), fake, sdir, lock, VIP_DEFAULT) == 0
        assert "extuser" not in fake.ipa_groups["grp-gpu-cuda"]

        # 11. Existing member of grp-gpu-cuda keeps group after revoke (existed_before=True)
        assert "member09" in fake.ipa_groups["grp-gpu-cuda"]
        gc = parser.parse_args(["grant", "member09", "--grant-gpu", "cuda", "--days", "10"])
        assert cmd_grant(gc, fake, sdir, lock, VIP_DEFAULT) == 0
        assert load_state(sdir)["records"]["lab_trusted:member09:"]["granted_ipa_groups"] == [{"group": "grp-gpu-cuda", "existed_before": True}]
        assert cmd_revoke(parser.parse_args(["revoke", "member09"]), fake, sdir, lock, VIP_DEFAULT) == 0
        assert "member09" in fake.ipa_groups["grp-gpu-cuda"]

    print("PASS opl-qos-boost --self-test: parsing, idempotency, draining, collab_ext preempt, partition assoc, temp IPA group refcount & admin guard verified.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="opl-qos-boost",
        description="HA-safe temporary Slurm QoS boost manager for OplCluster",
    )
    p.add_argument("--state-dir", default=DEFAULT_STATE_DIR)
    p.add_argument("--lock-file", default=DEFAULT_LOCK_FILE)
    p.add_argument("--vip", default=VIP_DEFAULT)
    p.add_argument("--ignore-vip", action="store_true")
    p.add_argument("--self-test", action="store_true")

    sub = p.add_subparsers(dest="command")

    pg = sub.add_parser("grant", help="Create or update a temporary QoS boost")
    pg.add_argument("user")
    pg.add_argument("--gpus", help="Absolute N or delta +N relative to baseline")
    pg.add_argument("--cpus", help="Absolute N or delta +N relative to baseline")
    pg.add_argument("--mem", help="Absolute SIZE or delta +SIZE relative to baseline (e.g. 1536G, +512G)")
    pg.add_argument("--max-jobs", dest="max_jobs", help="Absolute N or delta +N relative to baseline")
    pg.add_argument("--max-submit", dest="max_submit", help="Absolute N or delta +N relative to baseline")
    pg.add_argument("--wall", help="MaxWall override (e.g. 14d, 48h, 14-00:00:00)")
    pg.add_argument("--priority", type=int, help="Explicit priority override (defaults to baseline)")
    pg.add_argument("--days", help="Expiry days from now (or +N from max(expires, now))")
    pg.add_argument("--until", help="Explicit expiry timestamp YYYY-MM-DD[THH:MM]")
    pg.add_argument("--partition", default="", help="Optional single partition scope")
    pg.add_argument("--grant-gpu", dest="grant_gpu", choices=sorted(GPU_GRANT_SPECS.keys()), default="", help="Temporarily grant FreeIPA GPU capability group & optional card-type partition lock")
    pg.add_argument("--account", default=None, help="Slurm account (auto-resolved if unique)")
    pg.add_argument("--reason", default="", help="Audit reason")
    pg.add_argument("--no-migrate-pending", action="store_true")
    pg.add_argument("--no-preemptable", action="store_true")
    pg.add_argument("--dry-run", action="store_true")

    pe = sub.add_parser("extend", help="Extend expiry of an active boost")
    pe.add_argument("user")
    pe.add_argument("--days", help="New days from now or +N from current expiry")
    pe.add_argument("--until", help="Explicit new expiry timestamp YYYY-MM-DD[THH:MM]")
    pe.add_argument("--partition", default="")
    pe.add_argument("--account", default=None)
    pe.add_argument("--reason", default="")
    pe.add_argument("--dry-run", action="store_true")

    pr = sub.add_parser("revoke", help="Revoke an active boost with graceful draining")
    pr.add_argument("user")
    pr.add_argument("--partition", default="")
    pr.add_argument("--account", default=None)
    pr.add_argument("--reason", default="")
    pr.add_argument("--dry-run", action="store_true")

    pc = sub.add_parser("reconcile", help="Expire overdue boosts and finish draining cleanups (VIP-guarded)")
    pc.add_argument("--dry-run", action="store_true")

    pl = sub.add_parser("list", help="List active/draining boosts (or --all with history)")
    pl.add_argument("--all", action="store_true")
    pl.add_argument("--json", action="store_true")

    ps = sub.add_parser("show", help="Show detailed boost state for a user")
    ps.add_argument("user")
    ps.add_argument("--partition", default="")
    ps.add_argument("--json", action="store_true")

    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.self_test:
        return run_self_test()
    if not args.command:
        parser.print_help()
        return 2

    state_dir = Path(args.state_dir)
    lock_file = Path(args.lock_file)
    try:
        if args.command == "grant":
            return cmd_grant(args, default_runner, state_dir, lock_file, args.vip)
        if args.command == "extend":
            return cmd_extend(args, default_runner, state_dir, lock_file, args.vip)
        if args.command == "revoke":
            return cmd_revoke(args, default_runner, state_dir, lock_file, args.vip)
        if args.command == "reconcile":
            return cmd_reconcile(args, default_runner, state_dir, lock_file, args.vip)
        if args.command == "list":
            return cmd_list(args, state_dir)
        if args.command == "show":
            return cmd_show(args, state_dir)
        parser.error(f"unknown command: {args.command}")
        return 2
    except BoostError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
