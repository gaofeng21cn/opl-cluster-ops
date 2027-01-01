#!/usr/bin/env python3
"""OplCluster 迁移/疏散/双温池 to-archive 完成自动双端核验与四门禁安全清源守护脚本（部署于 ctrl-01/02 HA）。

特性与安全边界：
  1. 严格 VIP (192.0.2.86) + flock 单飞防重，仅当前活跃主控运行。
  2. 四门禁强校验：
     - 门禁一：冷池封存 DONE*.ok / PACK_SUMMARY.ok 齐备且对应归档 systemd 服务已成功退出（或无相关写进程）。
     - 门禁二：原位主本/在研归位回执完好在线（含跨池去重权威主本与 在研工作区归位回执）。
     - 门禁三：源目录零打开文件句柄 (/proc/*/fd & cwd)。
     - 门禁四：隐私与密钥目录预先核验 0700 root:root 权限；双温池清源路径硬锁定在
       /mnt/dfs/{dfs_pool2_share,dfs_pool1}/to-archive/<child>，物理隔离 /rawdata/ 与外接交付盘。
  3. 原子重命名移出原目录（双温池移至同文件系统顶层 `.opl_to_archive_purging_20261218/<slug>`，避免污染
     `--skip-items` 扫描），再以 `nice -n 19 ionice -c3 rm -rf` 异步回收；仅当回收目录完全清空后，最后
     原子落盘只读 `PURGED.*.ok`。
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import datetime
import fcntl
import json
import os
import shlex
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Sequence, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
for _cand_dir in (str(SCRIPT_DIR), "/srv/opl-cluster/scripts"):
    if _cand_dir not in sys.path and os.path.isdir(_cand_dir):
        sys.path.insert(0, _cand_dir)
try:
    import opl_cluster_config as _cfg_bus
except Exception:  # pragma: no cover
    _cfg_bus = None

_CLUSTER_CFG = _cfg_bus.load_cluster_config() if _cfg_bus else {}
_CLUSTER_ID = str(_CLUSTER_CFG.get("clusterId") or "opl-cluster").strip()
_GOV_POL = (_cfg_bus.load_policy("governance", _CLUSTER_CFG) if _cfg_bus else {}).get("evictAutopurge") or {}
_CTRL_CFG = _CLUSTER_CFG.get("controlPlane") or {}
_EDGE_CFG = _CLUSTER_CFG.get("edge") or {}

DEFAULT_VIP = "" if ("vip" in _CTRL_CFG and _CTRL_CFG.get("vip") is None) else str(_CTRL_CFG.get("vip") or "192.0.2.86").strip()
DEFAULT_NIC = str(_CTRL_CFG.get("nic") or "bond0").strip()
DEFAULT_LOCK = str(_GOV_POL.get("lockFile") or "/run/opl-evict-autopurge.lock")
DEFAULT_LOG = str(_GOV_POL.get("logFile") or "/var/log/opl-archive/opl-evict-autopurge.log")
DEFAULT_KEY = str(_CTRL_CFG.get("collectorKeyPath") or "/srv/opl-cluster/secrets/id_ed25519_collector")
DEFAULT_SSH_USER = str(_CTRL_CFG.get("defaultSshUser") or "opsadmin")
EDGE_HOST = str(_EDGE_CFG.get("host") or "edge-01").strip()
LOG_ROTATE_BYTES = int(_GOV_POL.get("logRotateBytes") or (10 * 1024 * 1024))

ALLOWED_TO_ARCHIVE_PREFIXES: Tuple[str, ...] = tuple(
    _GOV_POL["allowedToArchivePrefixes"]
    if "allowedToArchivePrefixes" in _GOV_POL
    else (
        "/mnt/dfs/dfs_pool2_share/to-archive/",
        "/mnt/dfs/dfs_pool1/to-archive/",
    )
)
ALLOWED_TO_ARCHIVE_PURGING_PREFIXES: Tuple[str, ...] = tuple(
    _GOV_POL["allowedToArchivePurgingPrefixes"]
    if "allowedToArchivePurgingPrefixes" in _GOV_POL
    else (
        "/mnt/dfs/dfs_pool2_share/.opl_to_archive_purging_20261218/",
        "/mnt/dfs/dfs_pool1/.opl_to_archive_purging_20261218/",
    )
)
FORBIDDEN_PATH_SUBSTRINGS: Tuple[str, ...] = tuple(
    _GOV_POL["forbiddenPathSubstrings"]
    if "forbiddenPathSubstrings" in _GOV_POL
    else ("/rawdata/", "/mnt/external-delivery")
)

@dataclass(frozen=True)
class DellEvictSpec:
    name: str
    src_host: str
    src_path: str
    purging_path: str
    purge_unit: str
    evict_service: str
    arch_host: str
    arch_path: str
    data_subdir: str
    purged_marker_name: str
    privacy_0700: bool
    symlink_target: Optional[str]
    edge_check_path: Optional[str]


@dataclass(frozen=True)
class ArchGateSpec:
    arch_host: str
    required_ok: Tuple[str, ...]
    inactive_services: Tuple[str, ...] = ()
    privacy_0700_dirs: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ToArchivePurgeSpec:
    name: str
    src_host: str
    src_path: str
    purging_path: str
    purge_unit: str
    arch_gates: Tuple[ArchGateSpec, ...]
    warm_required_paths: Tuple[str, ...]
    marker_arch_host: str
    marker_dir: str
    marker_name: str
    marker_priv_0700: bool = False


def _load_dell_evict_specs(pol: Dict) -> Tuple[DellEvictSpec, ...]:
    out = []
    for item in pol.get("dellSpecs") or []:
        if isinstance(item, dict):
            out.append(DellEvictSpec(
                name=str(item["name"]),
                src_host=str(item["src_host"]),
                src_path=str(item["src_path"]),
                purging_path=str(item["purging_path"]),
                purge_unit=str(item["purge_unit"]),
                evict_service=str(item["evict_service"]),
                arch_host=str(item["arch_host"]),
                arch_path=str(item["arch_path"]),
                data_subdir=str(item.get("data_subdir") or ""),
                purged_marker_name=str(item["purged_marker_name"]),
                privacy_0700=bool(item.get("privacy_0700", False)),
                symlink_target=item.get("symlink_target"),
                edge_check_path=item.get("edge_check_path"),
            ))
    return tuple(out)


def _load_to_archive_specs(pol: Dict) -> Tuple[ToArchivePurgeSpec, ...]:
    out = []
    for item in pol.get("toArchiveSpecs") or []:
        if isinstance(item, dict):
            gates = tuple(
                ArchGateSpec(
                    arch_host=str(g["arch_host"]),
                    required_ok=tuple(g.get("required_ok") or ()),
                    inactive_services=tuple(g.get("inactive_services") or ()),
                    privacy_0700_dirs=tuple(g.get("privacy_0700_dirs") or ()),
                )
                for g in (item.get("arch_gates") or [])
                if isinstance(g, dict)
            )
            out.append(ToArchivePurgeSpec(
                name=str(item["name"]),
                src_host=str(item["src_host"]),
                src_path=str(item["src_path"]),
                purging_path=str(item["purging_path"]),
                purge_unit=str(item["purge_unit"]),
                arch_gates=gates,
                warm_required_paths=tuple(item.get("warm_required_paths") or ()),
                marker_arch_host=str(item["marker_arch_host"]),
                marker_dir=str(item["marker_dir"]),
                marker_name=str(item["marker_name"]),
                marker_priv_0700=bool(item.get("marker_priv_0700", False)),
            ))
    return tuple(out)


CACHE_ABUSE_SPEC: Optional[Dict] = dict(_GOV_POL["cacheSpec"]) if isinstance(_GOV_POL.get("cacheSpec"), dict) else None
DELL_EVICT_SPECS: Tuple[DellEvictSpec, ...] = _load_dell_evict_specs(_GOV_POL)
TO_ARCHIVE_PURGE_SPECS: Tuple[ToArchivePurgeSpec, ...] = _load_to_archive_specs(_GOV_POL)

_REMOTE_DIR_STATS_PY = r"""
import json, os, stat, sys
p = sys.argv[1]
purging = sys.argv[2]
exclude_top_markers = len(sys.argv) > 3 and sys.argv[3] == "1"
norm_p = os.path.normpath(p)
exists = os.path.lexists(p)
is_link = os.path.islink(p)
is_dir = os.path.isdir(p) and not is_link
purging_exists = os.path.lexists(purging) if purging else False
mode_oct = None
uid = gid = None
if exists:
    st = os.lstat(p)
    mode_oct = st.st_mode & 0o777
    uid, gid = st.st_uid, st.st_gid
reg_files = 0
reg_bytes = 0
if is_dir:
    for dp, _, fns in os.walk(p, followlinks=False):
        is_top = os.path.normpath(dp) == norm_p
        for fn in fns:
            if exclude_top_markers and is_top and (
                fn == "DONE.ok"
                or (fn.startswith("DONE.") and fn.endswith(".ok"))
                or (fn.startswith("PURGED.") and fn.endswith(".ok"))
            ):
                continue
            fp = os.path.join(dp, fn)
            try:
                fst = os.lstat(fp)
            except FileNotFoundError:
                continue
            if stat.S_ISREG(fst.st_mode):
                reg_files += 1
                reg_bytes += fst.st_size
print(json.dumps({
    "exists": exists,
    "is_link": is_link,
    "is_dir": is_dir,
    "purging_exists": purging_exists,
    "mode": mode_oct,
    "uid": uid,
    "gid": gid,
    "reg_files": reg_files,
    "reg_bytes": reg_bytes,
}))
"""

_REMOTE_OPEN_HANDLES_PY = r"""
import glob, os, sys
prefix = sys.argv[1].rstrip("/") + "/"
self_proc = "/proc/" + str(os.getpid()) + "/"
hits = []
for fd in glob.glob("/proc/[0-9]*/fd/*"):
    if fd.startswith(self_proc):
        continue
    try:
        tgt = os.readlink(fd)
        if tgt == prefix.rstrip("/") or tgt.startswith(prefix):
            hits.append(fd + "->" + tgt)
            if len(hits) >= 5:
                break
    except OSError:
        pass
if not hits:
    for cwd in glob.glob("/proc/[0-9]*/cwd"):
        if cwd.startswith(self_proc):
            continue
        try:
            tgt = os.readlink(cwd)
            if tgt == prefix.rstrip("/") or tgt.startswith(prefix):
                hits.append(cwd + "->" + tgt)
                if len(hits) >= 5:
                    break
        except OSError:
            pass
if hits:
    print("\n".join(hits))
"""


def _validate_to_archive_spec(
    spec: ToArchivePurgeSpec,
    allowed_src_prefixes: Optional[Sequence[str]] = None,
    allowed_purging_prefixes: Optional[Sequence[str]] = None,
    forbidden_substrings: Optional[Sequence[str]] = None,
) -> None:
    src_prefs = ALLOWED_TO_ARCHIVE_PREFIXES if allowed_src_prefixes is None else allowed_src_prefixes
    pg_prefs = ALLOWED_TO_ARCHIVE_PURGING_PREFIXES if allowed_purging_prefixes is None else allowed_purging_prefixes
    forbid_subs = FORBIDDEN_PATH_SUBSTRINGS if forbidden_substrings is None else forbidden_substrings
    norm_src = os.path.normpath(spec.src_path)
    norm_pg = os.path.normpath(spec.purging_path)
    if not any(norm_src.startswith(pref) and len(norm_src) > len(pref) for pref in src_prefs):
        raise ValueError(f"Unsafe to-archive src_path rejected by boundary guard: {spec.src_path}")
    if "/" in norm_src[len(next(pref for pref in src_prefs if norm_src.startswith(pref))):]:
        # Sub-paths under to-archive/<top> are not top-level specs here
        raise ValueError(f"Expected direct child of to-archive in ToArchivePurgeSpec: {spec.src_path}")
    if not any(norm_pg.startswith(pref) and len(norm_pg) > len(pref) for pref in pg_prefs):
        raise ValueError(f"Unsafe purging_path rejected (must live outside /to-archive/): {spec.purging_path}")
    for forbidden in forbid_subs:
        if forbidden in norm_src or forbidden in norm_pg:
            raise ValueError(f"Forbidden partner/rawdata path rejected: {spec.name}")


def rotate_log_if_needed(log_path: str) -> None:
    try:
        if os.path.isfile(log_path) and os.path.getsize(log_path) >= LOG_ROTATE_BYTES:
            for idx in (3, 2, 1):
                src = f"{log_path}.{idx}"
                if idx == 3 and os.path.exists(src):
                    os.remove(src)
                elif os.path.exists(src):
                    os.replace(src, f"{log_path}.{idx + 1}")
            os.replace(log_path, f"{log_path}.1")
    except OSError:
        pass


class Logger:
    def __init__(self, log_path: Optional[str]) -> None:
        self.log_path = log_path
        if log_path:
            os.makedirs(os.path.dirname(log_path), exist_ok=True)
            rotate_log_if_needed(log_path)

    def info(self, msg: str) -> None:
        line = f"[{datetime.datetime.now().strftime('%Y-%m-%dT%H:%M:%S')}] {msg}"
        print(line, flush=True)
        if self.log_path:
            try:
                with open(self.log_path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
            except OSError:
                pass


def is_vip_active(vip: str, nic: str) -> bool:
    if not vip:
        return True
    proc = subprocess.run(
        ["ip", "-4", "-o", "addr", "show", "dev", nic],
        capture_output=True,
        text=True,
        timeout=5,
    )
    return proc.returncode == 0 and any(vip == tok.split("/", 1)[0] for tok in proc.stdout.split())


class SshRunner:
    """Thin SE-R1 bounded SSH sudo runner."""

    def __init__(self, identity_file: str, ssh_user: str = DEFAULT_SSH_USER) -> None:
        self.identity_file = identity_file
        self.ssh_user = ssh_user

    def run(self, host: str, script: str, timeout: int = 120) -> Tuple[int, str, str]:
        cmd = [
            "ssh",
            "-i",
            self.identity_file,
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "ConnectTimeout=10",
            f"{self.ssh_user}@{host}",
            "sudo -n bash -s",
        ]
        proc = subprocess.run(cmd, input=script, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


_SHELL_HELPERS = "\n".join([
    "_is_active() { local v; v=$(systemctl is-active \"$1\" 2>/dev/null || true); v=${v%%$'\\n'*}; v=${v//[[:space:]]/}; printf '%s' \"${v:-inactive}\"; }",
    "_show_prop() { local v; v=$(systemctl show -p \"$1\" --value \"$2\" 2>/dev/null || true); v=${v%%$'\\n'*}; v=${v//[[:space:]]/}; printf '%s' \"${v:-unknown}\"; }",
    "_pgrep_cnt() { local v; v=$(pgrep -u \"$1\" -c 2>/dev/null || true); v=${v%%$'\\n'*}; v=${v//[[:space:]]/}; printf '%s' \"${v:-0}\"; }",
])


def _parse_kv_tokens(output: str) -> Dict[str, str]:
    """Parse KEY=VALUE tokens across multi-line SSH stdout while skipping JSON payload lines."""
    kv: Dict[str, str] = {}
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("{") or line.startswith("META_JSON="):
            continue
        for tok in line.split():
            if "=" in tok:
                k, v = tok.split("=", 1)
                if k.isidentifier():
                    kv[k] = v
    return kv


def _extract_json_payload(output: str) -> Optional[Dict]:
    """Extract tagged META_JSON={...} or trailing {...} JSON object from multi-line SSH stdout."""
    for raw_line in reversed(output.splitlines()):
        line = raw_line.strip()
        if not line:
            continue
        candidate: Optional[str] = None
        if line.startswith("META_JSON="):
            candidate = line[len("META_JSON="):].strip()
        elif line.startswith("{"):
            candidate = line
        if candidate is not None:
            try:
                parsed = json.loads(candidate)
            except json.JSONDecodeError:
                return None
            return parsed if isinstance(parsed, dict) else None
    return None


def _write_readonly_marker_cmd(marker_path: str, parent_dir: str, content: str, priv_mode: str, dir_lock_mode: Optional[str]) -> str:
    tmp = f"{marker_path}.tmp"
    return "\n".join([
        "set -euo pipefail",
        f"chmod u+w {shlex.quote(parent_dir)}",
        f"cat <<'EOF_MARK' > {shlex.quote(tmp)}\n{content.rstrip()}\nEOF_MARK",
        f"chown root:root {shlex.quote(tmp)}",
        f"chmod {priv_mode} {shlex.quote(tmp)}",
        f"mv -f {shlex.quote(tmp)} {shlex.quote(marker_path)}",
        f"chmod {dir_lock_mode} {shlex.quote(parent_dir)}" if dir_lock_mode else f"chmod a-w {shlex.quote(parent_dir)}",
    ])


def _build_edge_dir_check_cmd(edge_dir: str, probe_user: str = DEFAULT_SSH_USER) -> str:
    """Run NFSv4 directory readability check as non-root lab user so root_squash on 0750 exports does not block uid 0."""
    inner = (
        f"set -euo pipefail; [ -d {shlex.quote(edge_dir)} ] "
        f"&& ls -A1 {shlex.quote(edge_dir)} 2>/dev/null | head -n 1 | grep -q ."
    )
    return f"runuser -u {shlex.quote(probe_user)} -- bash -c {shlex.quote(inner)}"


def _build_edge_symlink_check_cmd(edge_path: str, probe_user: str = DEFAULT_SSH_USER) -> str:
    """Verify NFSv4 symlink cutover as non-root lab user with parent READDIR cache revalidation."""
    parent_dir = os.path.dirname(edge_path.rstrip("/")) or "/"
    inner = (
        "for _try in 1 2 3 4 5; do "
        f"ls -A1 {shlex.quote(parent_dir)} >/dev/null 2>&1 || true; "
        f"if [ -L {shlex.quote(edge_path)} ] && [ -d {shlex.quote(edge_path + '/')} ] "
        f"&& ls -A1 {shlex.quote(edge_path + '/')} 2>/dev/null | head -n 1 | grep -q .; then exit 0; fi; "
        "sleep 1; "
        "done; exit 1"
    )
    return f"runuser -u {shlex.quote(probe_user)} -- bash -c {shlex.quote(inner)}"


def evaluate_cache_abuse(runner, apply: bool, log: Logger, spec_override: Optional[Dict] = None) -> str:
    s = spec_override if spec_override is not None else CACHE_ABUSE_SPEC
    if not s:
        return "disabled"
    done_markers = " ".join(shlex.quote(p) for p in s["required_ok"])
    z02_probe = "\n".join([
        "set -euo pipefail",
        _SHELL_HELPERS,
        f"active=$(_show_prop ActiveState {shlex.quote(s['batch2_service'])})",
        f"result=$(_show_prop Result {shlex.quote(s['batch2_service'])})",
        "ok=1",
        f"for f in {done_markers}; do [ -s \"$f\" ] || ok=0; done",
        f"purged=$([ -f {shlex.quote(s['purged_marker'])} ] && echo 1 || echo 0)",
        "echo \"ACTIVE=${active} RESULT=${result} OK=${ok} PURGED=${purged}\"",
    ])
    rc, out, err = runner.run(s["arch_host"], z02_probe, timeout=30)
    if rc != 0:
        log.info(f"[{s['name']}] WARN z02 probe failed: {err}")
        return "probe_error"
    kv = _parse_kv_tokens(out)
    if kv.get("PURGED") == "1":
        log.info(f"[{s['name']}] SKIP already sealed {s['purged_marker']}")
        return "already_purged"
    if kv.get("ACTIVE") != "inactive" or kv.get("RESULT") != "success" or kv.get("OK") != "1":
        log.info(f"[{s['name']}] WAIT batch2 or 4 DONE seals pending ({' '.join(out.split())})")
        return "waiting_seal"

    a100_probe = "\n".join([
        "set -euo pipefail",
        _SHELL_HELPERS,
        f"src_e=$([ -e {shlex.quote(s['src_path'])} ] && echo 1 || echo 0)",
        f"pg_e=$([ -e {shlex.quote(s['purging_path'])} ] && echo 1 || echo 0)",
        f"punit=$(_is_active {shlex.quote(s['purge_unit'])})",
        "procs=$(_pgrep_cnt 2035)",
        f"fds=$(python3 -c {shlex.quote(_REMOTE_OPEN_HANDLES_PY)} {shlex.quote(s['src_path'])} | wc -l | tr -d ' \\t\\r\\n')",
        "echo \"SRC=${src_e} PURGING=${pg_e} PUNIT=${punit} PROCS=${procs} FDS=${fds}\"",
    ])
    rc, out, err = runner.run(s["src_host"], a100_probe, timeout=30)
    if rc != 0:
        log.info(f"[{s['name']}] WARN a100 probe failed: {err}")
        return "probe_error"
    akv = _parse_kv_tokens(out)

    if akv.get("SRC") == "0" and akv.get("PURGING") == "0" and akv.get("PUNIT") != "active":
        if not apply:
            log.info(f"[{s['name']}] DRY-RUN ready to stamp {s['purged_marker']}")
            return "dry_run_ready"
        content = f"PURGED_AT={datetime.datetime.now().strftime('%Y-%m-%dT%H:%M:%S')} SRC={s['src_host']}:{s['src_path']} REPRO_DIR={s['edge_repro_dir']} SEALED=1"
        cmd = _write_readonly_marker_cmd(s["purged_marker"], s["purged_marker_dir"], content, "0400", "0700")
        rc, _, err = runner.run(s["arch_host"], cmd, timeout=30)
        if rc != 0:
            raise RuntimeError(f"Failed stamping {s['purged_marker']}: {err}")
        log.info(f"[{s['name']}] STAMPED {s['purged_marker']}")
        return "stamped_purged"

    if akv.get("SRC") == "0" and akv.get("PURGING") == "1":
        if not apply:
            log.info(f"[{s['name']}] DRY-RUN purging already in progress ({s['purging_path']})")
            return "purging_async"
        if akv.get("PUNIT") != "active":
            resume_cmd = (
                f"systemd-run --unit={shlex.quote(s['purge_unit'].removesuffix('.service'))} "
                f"--description='Auto-purge verified /cache/retired20' -- nice -n 19 ionice -c3 rm -rf {shlex.quote(s['purging_path'])}"
            )
            runner.run(s["src_host"], resume_cmd, timeout=30)
        log.info(f"[{s['name']}] PURGING async in progress on {s['src_host']}")
        return "purging_async"

    if akv.get("PROCS") != "0" or akv.get("FDS") != "0":
        log.info(f"[{s['name']}] HOLD open handles or active uid 2035 procs on {s['src_host']}: {' '.join(out.split())}")
        return "held_open"

    probe_user = getattr(runner, "ssh_user", DEFAULT_SSH_USER)
    edge_mount_chk = _build_edge_dir_check_cmd(s["edge_repro_dir"], probe_user=probe_user)
    rc_em, _, err_em = runner.run(s["edge_host"], edge_mount_chk, timeout=20)
    if rc_em != 0:
        log.info(f"[{s['name']}] WARN edge-01 repro mount unreachable: {err_em}")
        return "probe_error"

    pool1p_host = s.get("pool1p_host", s["edge_host"])
    pool1p_repro_dir = s.get("pool1p_repro_dir", s["edge_repro_dir"])
    repro_stats_cmd = "\n".join([
        "set -euo pipefail",
        f"d={shlex.quote(pool1p_repro_dir)}",
        "[ -d \"$d\" ]",
        "rf=$(getfattr --only-values -n dfs.dir.rfiles \"$d\" 2>/dev/null || echo 0)",
        "rb=$(getfattr --only-values -n dfs.dir.rbytes \"$d\" 2>/dev/null || echo 0)",
        "if [ \"${rf:-0}\" -gt 0 ] 2>/dev/null; then",
        "  printf 'META_JSON={\"exists\": true, \"is_link\": false, \"is_dir\": true, \"purging_exists\": false, \"reg_files\": %s, \"reg_bytes\": %s}\\n' \"$rf\" \"$rb\"",
        "else",
        f"  meta=$(python3 -c {shlex.quote(_REMOTE_DIR_STATS_PY)} \"$d\" '')",
        "  printf 'META_JSON=%s\\n' \"$meta\"",
        "fi",
    ])
    rc, out_edge, err_edge = runner.run(pool1p_host, repro_stats_cmd, timeout=180)
    if rc != 0:
        log.info(f"[{s['name']}] WARN {pool1p_host} repro stats failed: {err_edge}")
        return "probe_error"
    rstats = _extract_json_payload(out_edge)
    if rstats is None:
        log.info(f"[{s['name']}] WARN {pool1p_host} malformed JSON stats payload")
        return "probe_error"
    if rstats["reg_files"] < s["min_repro_files"] or rstats["reg_bytes"] < s["min_repro_bytes"]:
        log.info(f"[{s['name']}] WAIT repro on pool1p insufficient: {rstats}")
        return "waiting_repro"

    if not apply:
        log.info(f"[{s['name']}] DRY-RUN verified ({rstats['reg_files']} files / {rstats['reg_bytes']} B); would move & purge {s['src_path']}")
        return "dry_run_ready"

    purge_cmd = "\n".join([
        "set -euo pipefail",
        f"if [ -e {shlex.quote(s['src_path'])} ] && [ ! -L {shlex.quote(s['src_path'])} ]; then",
        f"  mv {shlex.quote(s['src_path'])} {shlex.quote(s['purging_path'])}",
        "fi",
        f"if ! systemctl is-active --quiet {shlex.quote(s['purge_unit'])} 2>/dev/null && [ -e {shlex.quote(s['purging_path'])} ]; then",
        f"  systemd-run --unit={shlex.quote(s['purge_unit'].removesuffix('.service'))} --description='Auto-purge verified /cache/retired20' -- nice -n 19 ionice -c3 rm -rf {shlex.quote(s['purging_path'])}",
        "fi",
    ])
    rc, _, err = runner.run(s["src_host"], purge_cmd, timeout=30)
    if rc != 0:
        raise RuntimeError(f"Failed initiating purge on {s['src_host']}: {err}")
    log.info(f"[{s['name']}] PURGING async started on {s['src_host']} -> {s['purging_path']}")
    return "purging_async"


def evaluate_dell_evict(spec: DellEvictSpec, runner, apply: bool, log: Logger) -> str:
    done_path = f"{spec.arch_path}/DONE.ok"
    marker_path = f"{spec.arch_path}/{spec.purged_marker_name}"
    arch_payload = f"{spec.arch_path}/{spec.data_subdir}" if spec.data_subdir else spec.arch_path

    arch_preprobe = "\n".join([
        "set -euo pipefail",
        _SHELL_HELPERS,
        f"done_ok=$([ -s {shlex.quote(done_path)} ] && echo 1 || echo 0)",
        f"purged=$([ -f {shlex.quote(marker_path)} ] && echo 1 || echo 0)",
        f"svc_active=$(_is_active {shlex.quote(spec.evict_service)})",
        f"busy=$(ps -eo args | awk -v pat={shlex.quote(spec.arch_path)} '(/fpsync/ || /rsync/) && index($0, pat) && !/awk/ {{c++}} END {{print c+0}}')",
        f"wrap_stat=$(stat -c '%a:%u:%g' {shlex.quote(spec.arch_path)} 2>/dev/null || echo '0:0:0')",
        "echo \"DONE=${done_ok} PURGED=${purged} SVC=${svc_active} BUSY=${busy} WRAP=${wrap_stat}\"",
    ])
    rc, out, err = runner.run(spec.arch_host, arch_preprobe, timeout=30)
    if rc != 0:
        log.info(f"[{spec.name}] WARN {spec.arch_host} preprobe failed: {err}")
        return "probe_error"
    kv = _parse_kv_tokens(out)
    summary_line = " ".join(out.split())

    if kv.get("PURGED") == "1":
        log.info(f"[{spec.name}] SKIP already sealed {marker_path}")
        return "already_purged"
    if kv.get("DONE") != "1" or kv.get("BUSY") != "0":
        log.info(f"[{spec.name}] WAIT DONE.ok or active copy still running ({summary_line})")
        return "waiting_seal"

    if spec.privacy_0700:
        wmode, wuid, wgid = kv.get("WRAP", "0:0:0").split(":")
        if (int(wmode, 8) & 0o077) != 0 or wuid != "0" or wgid != "0":
            log.info(f"[{spec.name}] HOLD privacy dir {spec.arch_path} not 0700 root:root ({kv.get('WRAP')})")
            return "privacy_mismatch"

    arch_stats_cmd = "\n".join([
        "set -euo pipefail",
        f"meta=$(python3 -c {shlex.quote(_REMOTE_DIR_STATS_PY)} {shlex.quote(arch_payload)} {shlex.quote(spec.arch_path)} 1)",
        "printf 'META_JSON=%s\\n' \"$meta\"",
    ])
    rc, aout, aerr = runner.run(spec.arch_host, arch_stats_cmd, timeout=180)
    if rc != 0:
        log.info(f"[{spec.name}] WARN {spec.arch_host} stats failed: {aerr}")
        return "probe_error"
    astats = _extract_json_payload(aout)
    if astats is None:
        log.info(f"[{spec.name}] WARN {spec.arch_host} malformed JSON stats payload")
        return "probe_error"

    src_probe = "\n".join([
        "set -euo pipefail",
        _SHELL_HELPERS,
        f"punit=$(_is_active {shlex.quote(spec.purge_unit)})",
        f"fds=$(python3 -c {shlex.quote(_REMOTE_OPEN_HANDLES_PY)} {shlex.quote(spec.src_path)} | wc -l | tr -d ' \\t\\r\\n')",
        f"meta=$(python3 -c {shlex.quote(_REMOTE_DIR_STATS_PY)} {shlex.quote(spec.src_path)} {shlex.quote(spec.purging_path)})",
        "echo \"PUNIT=${punit} FDS=${fds}\"",
        "printf 'META_JSON=%s\\n' \"$meta\"",
    ])
    rc, sout, serr = runner.run(spec.src_host, src_probe, timeout=180)
    if rc != 0:
        log.info(f"[{spec.name}] WARN {spec.src_host} probe failed: {serr}")
        return "probe_error"
    skv = _parse_kv_tokens(sout)
    sstats = _extract_json_payload(sout)
    if sstats is None:
        log.info(f"[{spec.name}] WARN {spec.src_host} malformed JSON stats payload")
        return "probe_error"

    probe_user = getattr(runner, "ssh_user", DEFAULT_SSH_USER)
    src_ready_for_stamp = (not sstats["exists"]) if spec.symlink_target is None else sstats["is_link"]
    if src_ready_for_stamp and not sstats["purging_exists"] and skv.get("PUNIT") != "active":
        if spec.symlink_target and spec.edge_check_path:
            edge_chk = _build_edge_symlink_check_cmd(spec.edge_check_path, probe_user=probe_user)
            erc, _, eerr = runner.run(EDGE_HOST, edge_chk, timeout=25)
            if erc != 0:
                log.info(f"[{spec.name}] HOLD {EDGE_HOST} symlink check failed on {spec.edge_check_path}: {eerr}")
                return "symlink_broken"
        if not apply:
            log.info(f"[{spec.name}] DRY-RUN ready to stamp {marker_path}")
            return "dry_run_ready"
        content = (
            f"PURGED_AT={datetime.datetime.now().strftime('%Y-%m-%dT%H:%M:%S')} LABEL={spec.name} "
            f"SRC={spec.src_host}:{spec.src_path} SYMLINK={spec.symlink_target or 'none'} "
            f"FILES={astats['reg_files']} BYTES={astats['reg_bytes']}"
        )
        cmd = _write_readonly_marker_cmd(
            marker_path,
            spec.arch_path,
            content,
            "0400" if spec.privacy_0700 else "0444",
            "0700" if spec.privacy_0700 else None,
        )
        rc, _, err = runner.run(spec.arch_host, cmd, timeout=30)
        if rc != 0:
            raise RuntimeError(f"Failed stamping {marker_path}: {err}")
        log.info(f"[{spec.name}] STAMPED {marker_path}")
        return "stamped_purged"

    if not sstats["is_dir"] and sstats["purging_exists"]:
        if spec.symlink_target and not sstats["is_link"]:
            if sstats["exists"]:
                log.info(f"[{spec.name}] HOLD unexpected non-symlink path at {spec.src_path} while {spec.purging_path} exists")
                return "symlink_broken"
            if not apply:
                log.info(f"[{spec.name}] DRY-RUN missing symlink {spec.src_path} while {spec.purging_path} exists; repair required before purge")
                return "symlink_broken"
            repair_cmd = "\n".join([
                "set -euo pipefail",
                f"[ ! -e {shlex.quote(spec.src_path)} ] && [ ! -L {shlex.quote(spec.src_path)} ] && [ -d {shlex.quote(spec.purging_path)} ]",
                f"ln -s {shlex.quote(spec.symlink_target)} {shlex.quote(spec.src_path)}",
            ])
            rrc, _, rerr = runner.run(spec.src_host, repair_cmd, timeout=30)
            if rrc != 0:
                log.info(f"[{spec.name}] HOLD failed restoring missing symlink {spec.src_path}: {rerr}")
                return "symlink_broken"
            if spec.edge_check_path:
                edge_chk = _build_edge_symlink_check_cmd(spec.edge_check_path, probe_user=probe_user)
                erc, _, eerr = runner.run(EDGE_HOST, edge_chk, timeout=25)
                if erc != 0:
                    rb_cmd = f"rm -f {shlex.quote(spec.src_path)} && mv {shlex.quote(spec.purging_path)} {shlex.quote(spec.src_path)}"
                    runner.run(spec.src_host, rb_cmd, timeout=30)
                    log.info(f"[{spec.name}] HOLD edge symlink unreachable after repair on {spec.edge_check_path}: {eerr}")
                    return "symlink_broken"
        if not apply:
            log.info(f"[{spec.name}] DRY-RUN purging already in progress ({spec.purging_path})")
            return "purging_async"
        resume_lines = ["set -euo pipefail"]
        if spec.symlink_target:
            resume_lines.append(f"[ -L {shlex.quote(spec.src_path)} ]")
        resume_lines.extend([
            f"if ! systemctl is-active --quiet {shlex.quote(spec.purge_unit)} 2>/dev/null && [ -e {shlex.quote(spec.purging_path)} ]; then",
            f"  systemd-run --unit={shlex.quote(spec.purge_unit.removesuffix('.service'))} -- nice -n 19 ionice -c3 rm -rf {shlex.quote(spec.purging_path)}",
            "fi",
        ])
        resume_cmd = "\n".join(resume_lines)
        runner.run(spec.src_host, resume_cmd, timeout=30)
        log.info(f"[{spec.name}] PURGING async resumed on {spec.src_host}")
        return "purging_async"

    if skv.get("FDS", "0") != "0":
        log.info(f"[{spec.name}] HOLD open handles on {spec.src_host}:{spec.src_path} (fds={skv.get('FDS')})")
        return "held_open"

    if sstats["reg_files"] != astats["reg_files"] or sstats["reg_bytes"] != astats["reg_bytes"]:
        log.info(f"[{spec.name}] HOLD parity mismatch: src={sstats['reg_files']}/{sstats['reg_bytes']} arch={astats['reg_files']}/{astats['reg_bytes']}")
        return "parity_mismatch"

    if not apply:
        mode = f"symlink->{spec.symlink_target}" if spec.symlink_target else "direct-purge"
        log.info(f"[{spec.name}] DRY-RUN parity verified ({sstats['reg_files']} files / {sstats['reg_bytes']} B); ready for {mode}")
        return "dry_run_ready"

    swap_lines = [
        "set -euo pipefail",
        f"[ -d {shlex.quote(spec.src_path)} ] && [ ! -L {shlex.quote(spec.src_path)} ]",
        f"mv {shlex.quote(spec.src_path)} {shlex.quote(spec.purging_path)}",
    ]
    if spec.symlink_target:
        swap_lines.append(
            f"ln -s {shlex.quote(spec.symlink_target)} {shlex.quote(spec.src_path)} "
            f"|| {{ mv {shlex.quote(spec.purging_path)} {shlex.quote(spec.src_path)}; exit 1; }}"
        )
    rc, _, err = runner.run(spec.src_host, "\n".join(swap_lines), timeout=30)
    if rc != 0:
        raise RuntimeError(f"Failed atomic mv/symlink on {spec.src_host}: {err}")

    if spec.symlink_target and spec.edge_check_path:
        edge_chk = _build_edge_symlink_check_cmd(spec.edge_check_path, probe_user=probe_user)
        erc, _, eerr = runner.run(EDGE_HOST, edge_chk, timeout=25)
        if erc != 0:
            rb_cmd = f"rm -f {shlex.quote(spec.src_path)} && mv {shlex.quote(spec.purging_path)} {shlex.quote(spec.src_path)}"
            runner.run(spec.src_host, rb_cmd, timeout=30)
            raise RuntimeError(f"Rolled back {spec.name}: edge symlink unreachable ({eerr})")

    del_cmd = f"systemd-run --unit={shlex.quote(spec.purge_unit.removesuffix('.service'))} -- nice -n 19 ionice -c3 rm -rf {shlex.quote(spec.purging_path)}"
    rc, _, err = runner.run(spec.src_host, del_cmd, timeout=30)
    if rc != 0:
        raise RuntimeError(f"Failed starting rm on {spec.src_host}: {err}")
    log.info(f"[{spec.name}] SWAPPED & PURGING async on {spec.src_host}")
    return "purging_async"


def evaluate_to_archive_purge(spec: ToArchivePurgeSpec, runner, apply: bool, log: Logger) -> str:
    """Evaluate 4-Gate warm-pool to-archive auto-purge without O(N) os.walk on million-file trees."""
    _validate_to_archive_spec(spec)
    marker_path = f"{spec.marker_dir.rstrip('/')}/{spec.marker_name}"
    src_base = os.path.basename(spec.src_path.rstrip("/"))

    # Gate 1 & Gate 4: Probe cold archive host(s) for PURGED marker, DONE*.ok files, service exit, 0 busy writers, and 0700 privacy
    for idx, gate in enumerate(spec.arch_gates):
        req_str = " ".join(shlex.quote(p) for p in gate.required_ok)
        svc_checks = []
        for s_idx, svc in enumerate(gate.inactive_services):
            svc_checks.append(f"s_act_{s_idx}=$(_show_prop ActiveState {shlex.quote(svc)})")
            svc_checks.append(f"s_res_{s_idx}=$(_show_prop Result {shlex.quote(svc)})")
            svc_checks.append(f"[ \"$s_act_{s_idx}\" = \"inactive\" ] && [ \"$s_res_{s_idx}\" = \"success\" ] || svc_ok=0")
        priv_checks = []
        for p_idx, pdir in enumerate(gate.privacy_0700_dirs):
            priv_checks.append(f"pst_{p_idx}=$(stat -c '%a:%u:%g' {shlex.quote(pdir)} 2>/dev/null || echo '777:99:99')")
            priv_checks.append(
                f"python3 -c 'import sys; m,u,g=sys.argv[1].split(\":\"); sys.exit(0 if ((int(m,8)&0o077)==0 and u==\"0\" and g==\"0\") else 1)' \"$pst_{p_idx}\" || priv_ok=0"
            )
        check_purged_here = (gate.arch_host == spec.marker_arch_host) and (idx == 0 or all(g.arch_host != spec.marker_arch_host for g in spec.arch_gates[:idx]))
        probe_lines = [
            "set -euo pipefail",
            _SHELL_HELPERS,
            "to_ok=1",
            f"for f in {req_str}; do [ -s \"$f\" ] || to_ok=0; done",
            "svc_ok=1",
            *svc_checks,
            "priv_ok=1",
            *priv_checks,
            f"busy=$(ps -eo args | awk -v pat={shlex.quote(src_base)} '(/mksquashfs/ || /sqfstar/ || /fpsync/ || /rsync/) && index($0, pat) && !/awk/ {{c++}} END {{print c+0}}')",
            f"purged=$([ -f {shlex.quote(marker_path)} ] && echo 1 || echo 0)" if check_purged_here else "purged=0",
            "echo \"TO_OK=${to_ok} SVC_OK=${svc_ok} PRIV_OK=${priv_ok} BUSY=${busy} PURGED=${purged}\"",
        ]
        rc, out, err = runner.run(gate.arch_host, "\n".join(probe_lines), timeout=30)
        if rc != 0:
            log.info(f"[{spec.name}] WARN {gate.arch_host} gate probe failed: {err}")
            return "probe_error"
        kv = _parse_kv_tokens(out)
        if check_purged_here and kv.get("PURGED") == "1":
            log.info(f"[{spec.name}] SKIP already sealed {marker_path}")
            return "already_purged"
        if kv.get("PRIV_OK") != "1" and kv.get("TO_OK") == "1":
            log.info(f"[{spec.name}] HOLD privacy 0700 check failed on {gate.arch_host}")
            return "privacy_mismatch"
        if kv.get("TO_OK") != "1" or kv.get("SVC_OK") != "1" or kv.get("BUSY") != "0":
            log.info(f"[{spec.name}] WAIT cold gate on {gate.arch_host} ({' '.join(out.split())})")
            return "waiting_seal"

    # If marker_arch_host wasn't among arch_gates (unlikely), check marker separately
    if all(g.arch_host != spec.marker_arch_host for g in spec.arch_gates):
        rc_m, out_m, _ = runner.run(
            spec.marker_arch_host,
            f"[ -f {shlex.quote(marker_path)} ] && echo PURGED=1 || echo PURGED=0",
            timeout=20,
        )
        if rc_m == 0 and _parse_kv_tokens(out_m).get("PURGED") == "1":
            log.info(f"[{spec.name}] SKIP already sealed {marker_path}")
            return "already_purged"

    # Gate 2 & Gate 3: O(1) warm-pool probe (no os.walk)
    warm_reqs = " ".join(shlex.quote(p) for p in spec.warm_required_paths)
    warm_check_line = f"for wp in {warm_reqs}; do [ -e \"$wp\" ] || warm_ok=0; done" if spec.warm_required_paths else "true"
    unit_no_ext = spec.purge_unit.removesuffix(".service")
    warm_probe = "\n".join([
        "set -euo pipefail",
        _SHELL_HELPERS,
        f"src_e=$([ -e {shlex.quote(spec.src_path)} ] && [ ! -L {shlex.quote(spec.src_path)} ] && echo 1 || echo 0)",
        f"pg_e=$([ -e {shlex.quote(spec.purging_path)} ] && echo 1 || echo 0)",
        f"punit=$(_is_active {shlex.quote(spec.purge_unit)})",
        "warm_ok=1",
        warm_check_line,
        f"fds=$(python3 -c {shlex.quote(_REMOTE_OPEN_HANDLES_PY)} {shlex.quote(spec.src_path)} | wc -l | tr -d ' \\t\\r\\n')",
        f"rbytes=$(getfattr --only-values -n dfs.dir.rbytes {shlex.quote(spec.src_path)} 2>/dev/null || echo 0)",
        f"rfiles=$(getfattr --only-values -n dfs.dir.rfiles {shlex.quote(spec.src_path)} 2>/dev/null || echo 0)",
        "echo \"TSRC=${src_e} TPURGING=${pg_e} PUNIT=${punit} WARM_OK=${warm_ok} FDS=${fds} RBYTES=${rbytes} RFILES=${rfiles}\"",
    ])
    rc, wout, werr = runner.run(spec.src_host, warm_probe, timeout=30)
    if rc != 0:
        log.info(f"[{spec.name}] WARN {spec.src_host} warm probe failed: {werr}")
        return "probe_error"
    wkv = _parse_kv_tokens(wout)

    # State A: source & purging dir both gone and unit inactive -> stamp PURGED.<name>.ok
    if wkv.get("TSRC") == "0" and wkv.get("TPURGING") == "0" and wkv.get("PUNIT") != "active":
        if not apply:
            log.info(f"[{spec.name}] DRY-RUN ready to stamp {marker_path}")
            return "dry_run_ready"
        content = (
            f"PURGED_AT={datetime.datetime.now().strftime('%Y-%m-%dT%H:%M:%S')} LABEL={spec.name} "
            f"SRC={spec.src_host}:{spec.src_path} SEALED=1"
        )
        cmd = _write_readonly_marker_cmd(
            marker_path,
            spec.marker_dir,
            content,
            "0400" if spec.marker_priv_0700 else "0444",
            "0700" if spec.marker_priv_0700 else None,
        )
        rc, _, err = runner.run(spec.marker_arch_host, cmd, timeout=30)
        if rc != 0:
            raise RuntimeError(f"Failed stamping {marker_path}: {err}")
        log.info(f"[{spec.name}] STAMPED {marker_path}")
        return "stamped_purged"

    # State B: already moved to purging_path -> ensure async rm unit is active
    if wkv.get("TSRC") == "0" and wkv.get("TPURGING") == "1":
        if not apply:
            log.info(f"[{spec.name}] DRY-RUN purging already in progress ({spec.purging_path})")
            return "purging_async"
        if wkv.get("PUNIT") != "active":
            resume_cmd = (
                f"systemd-run --unit={shlex.quote(unit_no_ext)} "
                f"nice -n 19 ionice -c3 rm -rf {shlex.quote(spec.purging_path)}"
            )
            runner.run(spec.src_host, resume_cmd, timeout=30)
        log.info(f"[{spec.name}] PURGING async in progress on {spec.src_host}")
        return "purging_async"

    # State C: source directory still exists -> verify warm primary survival & 0 open handles before atomic mv + async rm
    if wkv.get("WARM_OK") != "1":
        log.info(f"[{spec.name}] HOLD warm primary/repatriation path missing on {spec.src_host}")
        return "warm_missing"
    if wkv.get("FDS") != "0":
        log.info(f"[{spec.name}] HOLD open handles on {spec.src_host}:{spec.src_path} (fds={wkv.get('FDS')})")
        return "held_open"

    if not apply:
        log.info(
            f"[{spec.name}] DRY-RUN 4-gate verified (rfiles={wkv.get('RFILES')}, rbytes={wkv.get('RBYTES')}); ready to purge {spec.src_path}"
        )
        return "dry_run_ready"

    purge_parent = os.path.dirname(spec.purging_path)
    start_cmd = "\n".join([
        "set -euo pipefail",
        f"mkdir -p {shlex.quote(purge_parent)}",
        f"chown root:root {shlex.quote(purge_parent)} && chmod 0700 {shlex.quote(purge_parent)}",
        f"if [ -d {shlex.quote(spec.src_path)} ] && [ ! -L {shlex.quote(spec.src_path)} ]; then",
        f"  mv {shlex.quote(spec.src_path)} {shlex.quote(spec.purging_path)}",
        "fi",
        f"if ! systemctl is-active --quiet {shlex.quote(spec.purge_unit)} 2>/dev/null && [ -e {shlex.quote(spec.purging_path)} ]; then",
        f"  systemd-run --unit={shlex.quote(unit_no_ext)} nice -n 19 ionice -c3 rm -rf {shlex.quote(spec.purging_path)}",
        "fi",
    ])
    rc, _, err = runner.run(spec.src_host, start_cmd, timeout=30)
    if rc != 0:
        raise RuntimeError(f"Failed initiating warm-pool purge on {spec.src_host}:{spec.src_path}: {err}")
    log.info(
        f"[{spec.name}] PURGING async started on {spec.src_host}: {spec.src_path} -> {spec.purging_path} (rbytes={wkv.get('RBYTES')})"
    )
    return "purging_async"


def run_cycle(
    runner,
    apply: bool,
    log: Logger,
    to_archive_specs: Optional[Sequence[ToArchivePurgeSpec]] = None,
    a100_spec: Optional[Dict] = None,
    dell_specs: Optional[Sequence[DellEvictSpec]] = None,
) -> Dict[str, str]:
    eff_a100 = CACHE_ABUSE_SPEC if a100_spec is None else a100_spec
    eff_dell = DELL_EVICT_SPECS if dell_specs is None else dell_specs
    eff_ta = TO_ARCHIVE_PURGE_SPECS if to_archive_specs is None else to_archive_specs
    results = {}
    if eff_a100:
        results[eff_a100["name"]] = evaluate_cache_abuse(runner, apply=apply, log=log, spec_override=eff_a100)
    for spec in eff_dell:
        results[spec.name] = evaluate_dell_evict(spec, runner, apply=apply, log=log)
    for tspec in eff_ta:
        results[tspec.name] = evaluate_to_archive_purge(tspec, runner, apply=apply, log=log)
    return results


def _run_self_test() -> int:
    import tempfile
    return _run_self_test_body(tempfile)


def _run_self_test_body(tempfile) -> int:
    # 1. Verify synthetic CACHE_ABUSE_SPEC, DELL_EVICT_SPECS & TO_ARCHIVE_PURGE_SPECS loaded from governance-policy.json
    assert CACHE_ABUSE_SPEC is not None, "Expected synthetic cacheSpec in governance-policy.json"
    req_ok_set = set(CACHE_ABUSE_SPEC["required_ok"])
    assert "/pool/archive-z01/abuse-reclaimed/batch01/DONE.alpha_seal.ok" in req_ok_set
    assert "/pool/archive-z01/abuse-reclaimed/batch01/DONE.beta_seal.ok" in req_ok_set
    assert len(DELL_EVICT_SPECS) == 3 and len(TO_ARCHIVE_PURGE_SPECS) == 2

    # 2. Verify _REMOTE_DIR_STATS_PY top-level DONE*.ok / PURGED.*.ok exclusion while preserving nested DONE.ok
    with tempfile.TemporaryDirectory(prefix="opl_dirstats_test_") as sdir:
        os.makedirs(os.path.join(sdir, "sample_sub"), exist_ok=True)
        with open(os.path.join(sdir, "top_payload.fq"), "wb") as fh:
            fh.write(b"A" * 100)
        with open(os.path.join(sdir, "sample_sub", "nested_payload.fq"), "wb") as fh:
            fh.write(b"B" * 250)
        with open(os.path.join(sdir, "sample_sub", "DONE.ok"), "wb") as fh:
            fh.write(b"C" * 50)
        with open(os.path.join(sdir, "DONE.ok"), "wb") as fh:
            fh.write(b"D" * 179)
        with open(os.path.join(sdir, "DONE.batch.ok"), "wb") as fh:
            fh.write(b"E" * 120)
        with open(os.path.join(sdir, "PURGED.d01.ok"), "wb") as fh:
            fh.write(b"F" * 140)

        raw_all = subprocess.run(
            [sys.executable, "-c", _REMOTE_DIR_STATS_PY, sdir, ""],
            capture_output=True,
            text=True,
            check=True,
        )
        parsed_all = json.loads(raw_all.stdout)
        assert parsed_all["reg_files"] == 6 and parsed_all["reg_bytes"] == 839, parsed_all

        raw_excl = subprocess.run(
            [sys.executable, "-c", _REMOTE_DIR_STATS_PY, sdir, "", "1"],
            capture_output=True,
            text=True,
            check=True,
        )
        parsed_excl = json.loads(raw_excl.stdout)
        assert parsed_excl["reg_files"] == 3 and parsed_excl["reg_bytes"] == 400, parsed_excl

    # 3. Boundary Guard Tests: confirm all configured TO_ARCHIVE_PURGE_SPECS pass and unsafe paths fail-close
    for tspec in TO_ARCHIVE_PURGE_SPECS:
        _validate_to_archive_spec(tspec)
    for bad_src, bad_pg in [
        ("/pool/pool1p/rawdata/cohort_batch_01", "/pool/pool1p/.opl_to_archive_purging/x"),
        ("/mnt/external-delivery/unverified_batch", "/pool/pool2p/.opl_to_archive_purging/x"),
        ("/pool/pool2p/to-archive/alpha", "/pool/pool2p/to-archive/.purging_inside_to_archive"),
    ]:
        bad_spec = ToArchivePurgeSpec(
            name="bad",
            src_host="192.0.2.11",
            src_path=bad_src,
            purging_path=bad_pg,
            purge_unit="opl-bad.service",
            arch_gates=(),
            warm_required_paths=(),
            marker_arch_host="stor-01",
            marker_dir="/pool/archive-z01/x",
            marker_name="PURGED.bad.ok",
        )
        try:
            _validate_to_archive_spec(bad_spec)
            raise AssertionError(f"Expected boundary guard failure for {bad_src} / {bad_pg}")
        except ValueError:
            pass

    # 4. State-machine transitions & 4-gate adversarial checks (waiting_seal, held_open, probe_error, privacy_mismatch, warm_missing, rollback, stamp)
    class FakeRunner:
        def __init__(self, state):
            self.state = state
            self.calls = []

        def _match_to_arch(self, script: str) -> str:
            for ts in TO_ARCHIVE_PURGE_SPECS:
                if ts.src_path in script or ts.purging_path in script or ts.marker_name in script:
                    return ts.name
            return "unknown"

        def _match_dell(self, script: str) -> str:
            for ds in DELL_EVICT_SPECS:
                if ds.src_path in script or ds.purging_path in script or ds.arch_path in script or ds.purged_marker_name in script:
                    return ds.name
            return "unknown"

        def run(self, host: str, script: str, timeout: int = 120):
            self.calls.append((host, script))
            if "TO_OK=${to_ok}" in script:
                nm = self._match_to_arch(script)
                purged = "1" if self.state.get("ta_purged_" + nm) else "0"
                to_ok = "1" if self.state.get("ta_done_all", True) else "0"
                priv_ok = "0" if self.state.get("ta_priv_fail_for") == nm else "1"
                return 0, f"TO_OK={to_ok} SVC_OK={to_ok} PRIV_OK={priv_ok} BUSY=0 PURGED={purged}", ""
            if "TSRC=${src_e}" in script:
                nm = self._match_to_arch(script)
                st = self.state.setdefault("ta_src_" + nm, {"src": "1", "pg": "0"})
                warm_ok = "0" if self.state.get("ta_warm_fail_for") == nm else "1"
                return 0, f"TSRC={st['src']} TPURGING={st['pg']} PUNIT=inactive WARM_OK={warm_ok} FDS=0 RBYTES=2048 RFILES=8", ""
            if ".opl_to_archive_purging/" in script and "mv " in script:
                nm = self._match_to_arch(script)
                self.state["ta_src_" + nm] = {"src": "0", "pg": "1"}
                return 0, "", ""
            if "EOF_MARK" in script and any(ts.marker_name in script for ts in TO_ARCHIVE_PURGE_SPECS):
                nm = self._match_to_arch(script)
                if nm == "work1_to_archive_alpha":
                    assert "chmod 0400 " in script and "chmod 0700 " in script and "chmod -R " not in script
                self.state["ta_purged_" + nm] = True
                return 0, "", ""
            if "ACTIVE=${active}" in script:
                for req_p in CACHE_ABUSE_SPEC["required_ok"]:
                    assert req_p in script
                return 0, f"ACTIVE=inactive RESULT=success OK={self.state.get('cache_ok', '1')} PURGED={self.state.get('cache_purged', '0')}", ""
            if "PROCS=${procs}" in script:
                return 0, f"SRC={self.state.get('cache_src', '1')} PURGING={self.state.get('cache_pg', '0')} PUNIT=inactive PROCS=0 FDS=0", ""
            if CACHE_ABUSE_SPEC["edge_repro_dir"] in script and "EOF_MARK" not in script:
                payload = json.dumps({"exists": True, "is_link": False, "is_dir": True, "purging_exists": False, "mode": 493, "uid": 0, "gid": 0, "reg_files": 500, "reg_bytes": 4194304})
                return 0, f"META_JSON={payload}", ""
            if CACHE_ABUSE_SPEC["purged_marker"] in script and "EOF_MARK" in script:
                assert "REPRO_DIR=" in script and "chmod 0400 " in script and "chmod 0700 " in script
                self.state["cache_purged"] = "1"
                return 0, "", ""
            # DellEvictSpec probes
            nm = self._match_dell(script)
            if "DONE=${done_ok}" in script:
                done = "1" if self.state.get("dell_done_all", True) else "0"
                purged = "1" if self.state.get("dell_purged_" + nm) else "0"
                wrap = "700:0:0" if nm == "d01_cold_evict" else "755:0:0"
                return 0, f"DONE={done} PURGED={purged} SVC=inactive BUSY=0 WRAP={wrap}", ""
            if "PUNIT=${punit} FDS=${fds}" in script:
                if self.state.get("corrupt_src_json_for") == nm:
                    return 0, "PUNIT=inactive FDS=0\nMETA_JSON={corrupt", ""
                fds = "1" if self.state.get("dell_open_fds_for") == nm else "0"
                meta = json.dumps({"exists": True, "is_link": False, "is_dir": True, "purging_exists": False, "mode": 493, "uid": 0, "gid": 0, "reg_files": 12, "reg_bytes": 4096})
                return 0, f"PUNIT=inactive FDS={fds}\nMETA_JSON={meta}", ""
            if "META_JSON=" in script and nm != "unknown":
                meta = json.dumps({"exists": True, "is_link": False, "is_dir": True, "purging_exists": False, "mode": 493, "uid": 0, "gid": 0, "reg_files": 12, "reg_bytes": 4096})
                return 0, f"META_JSON={meta}", ""
            if "EDGE_TARGET_OK=" in script:
                return 0, "EDGE_TARGET_OK=1", ""
            return 0, "", ""

    log = Logger(None)
    st_wait = {"cache_ok": "0", "dell_done_all": False, "ta_done_all": False}
    r_wait = run_cycle(FakeRunner(st_wait), apply=False, log=log)
    assert r_wait["cache_reclaim_demo"] == "waiting_seal"
    assert r_wait["d01_cold_evict"] == "waiting_seal"
    assert r_wait["work1_to_archive_alpha"] == "waiting_seal"

    st_adv = {
        "cache_ok": "1",
        "dell_done_all": True,
        "ta_done_all": True,
        "ta_priv_fail_for": "work1_to_archive_alpha",
        "ta_warm_fail_for": "work2_to_archive_beta",
        "corrupt_src_json_for": "d02_symlink_evict",
        "dell_open_fds_for": "d03_open_evict",
    }
    r_adv = run_cycle(FakeRunner(st_adv), apply=False, log=log)
    assert r_adv["d02_symlink_evict"] == "probe_error", r_adv
    assert r_adv["d03_open_evict"] == "held_open", r_adv
    assert r_adv["work1_to_archive_alpha"] == "privacy_mismatch", r_adv
    assert r_adv["work2_to_archive_beta"] == "warm_missing", r_adv

    st_stamp = {"cache_ok": "1", "cache_src": "0", "cache_pg": "0", "dell_done_all": True, "ta_done_all": True}
    for ts in TO_ARCHIVE_PURGE_SPECS:
        st_stamp["ta_src_" + ts.name] = {"src": "0", "pg": "0"}
    r_stamp = run_cycle(FakeRunner(st_stamp), apply=True, log=log)
    assert r_stamp["cache_reclaim_demo"] == "stamped_purged", r_stamp
    assert r_stamp["work1_to_archive_alpha"] == "stamped_purged", r_stamp
    assert r_stamp["work2_to_archive_beta"] == "stamped_purged", r_stamp

    # INV-S04-03: symlink_target missing on re-entry must repair symlink (or hold), never rm -rf blindly
    sym_spec = next(ds for ds in DELL_EVICT_SPECS if ds.symlink_target)
    class BrokenLinkRunner:
        def __init__(self, edge_ok: bool):
            self.edge_ok = edge_ok
            self.calls = []
        def run(self, host: str, script: str, timeout: int = 120):
            self.calls.append((host, script))
            if "DONE=${done_ok}" in script:
                return 0, "DONE=1 PURGED=0 SVC=inactive BUSY=0 WRAP=755:0:0", ""
            if "PUNIT=${punit} FDS=${fds}" in script:
                meta = json.dumps({"exists": False, "is_link": False, "is_dir": False, "purging_exists": True, "mode": 0, "uid": 0, "gid": 0, "reg_files": 0, "reg_bytes": 0})
                return 0, f"PUNIT=inactive FDS=0\nMETA_JSON={meta}", ""
            if "META_JSON=" in script:
                meta = json.dumps({"exists": True, "is_link": False, "is_dir": True, "purging_exists": False, "mode": 493, "uid": 0, "gid": 0, "reg_files": 12, "reg_bytes": 4096})
                return 0, f"META_JSON={meta}", ""
            if host == EDGE_HOST and "for _try in 1 2 3 4 5;" in script:
                return (0, "", "") if self.edge_ok else (1, "", "edge_unreachable")
            return 0, "", ""
    bl_dry = BrokenLinkRunner(edge_ok=True)
    assert evaluate_dell_evict(sym_spec, bl_dry, apply=False, log=log) == "symlink_broken"
    assert not any("rm -rf" in sc for _, sc in bl_dry.calls)
    bl_fail = BrokenLinkRunner(edge_ok=False)
    assert evaluate_dell_evict(sym_spec, bl_fail, apply=True, log=log) == "symlink_broken"
    assert not any("rm -rf" in sc for _, sc in bl_fail.calls)
    assert any("mv " in sc for _, sc in bl_fail.calls)
    bl_fix = BrokenLinkRunner(edge_ok=True)
    assert evaluate_dell_evict(sym_spec, bl_fix, apply=True, log=log) == "purging_async"
    assert any("ln -s " in sc for _, sc in bl_fix.calls)
    assert any("[ -L " in sc and "rm -rf" in sc for _, sc in bl_fix.calls)

    print("PASS opl-evict-autopurge self-test: 4-gate seals, boundary guard, top-level marker exclusion, held-open/privacy/warm guards & readonly stamp verified.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="Execute purge and PURGED.ok stamping")
    parser.add_argument("--dry-run", action="store_true", help="Inspect states without modifying remote hosts (default)")
    parser.add_argument("--vip", default=DEFAULT_VIP)
    parser.add_argument("--nic", default=DEFAULT_NIC)
    parser.add_argument("--no-vip-check", action="store_true")
    parser.add_argument("--identity-file", default=DEFAULT_KEY)
    parser.add_argument("--ssh-user", default=DEFAULT_SSH_USER)
    parser.add_argument("--lock-file", default=DEFAULT_LOCK)
    parser.add_argument("--log-file", default=DEFAULT_LOG)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return _run_self_test()

    apply_mode = bool(args.apply and not args.dry_run)
    if apply_mode and not args.no_vip_check and not is_vip_active(args.vip, args.nic):
        print(f"[standby] VIP {args.vip} not held on {args.nic}, skip opl-evict-autopurge")
        return 0

    os.makedirs(os.path.dirname(args.lock_file), exist_ok=True)
    with open(args.lock_file, "w", encoding="utf-8") as lfh:
        try:
            fcntl.flock(lfh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("[skip] opl-evict-autopurge lock held by active instance")
            return 0
        log = Logger(args.log_file if apply_mode else None)
        runner = SshRunner(identity_file=args.identity_file, ssh_user=args.ssh_user)
        res = run_cycle(runner, apply=apply_mode, log=log)
        print(json.dumps(res, ensure_ascii=False))
        return 0


if __name__ == "__main__":
    sys.exit(main())
