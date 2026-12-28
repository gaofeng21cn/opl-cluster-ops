#!/usr/bin/env python3
"""统一归档调度与控制台 (ctrl-mgt 控制面单入口 · 配置由 cluster.json + archive-policy.json 驱动).

功能：
  - `status`:  并发采集归档与边缘节点在跑归档服务 (systemd)、ZFS 水位与压缩比、日志尾部
  - `submit`:  自动选择低水位健康 ZFS 池，建 Dataset (lz4/1M/atime=off) 并投递 systemd 持久化归档作业
  - `seal`:    执行 Step 4 (chmod -R a-w + zfs snapshot @sealed_YYYYMMDD + zfs set readonly=on) 并刷新检索索引
  - `reindex`: 触发边缘门户节点增量刷新 SQLite FTS5 归档索引库
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import concurrent.futures
import datetime
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from opl_cluster_config import atomic_write_json, clear_config_cache, load_cluster_config, load_policy

ARCHIVE_HOSTS: List[str] = []
EXTRA_HOSTS: List[str] = []
POOL_HOSTS: Tuple[str, ...] = ()
DEFAULT_PORTAL_HOST: str = "edge-01"
PORTAL_INDEX_SERVICE: str = "opl-archive-index.service"
COLLECTOR_KEY: str = "/srv/opl-cluster/secrets/id_ed25519_collector"
UNIT_PREFIX: str = "opl-arch-"
JOB_SCRIPT_PREFIX: str = "/usr/local/sbin/opl-arch-job-"
REMOTE_ARCHIVE_BIN: str = "/usr/local/sbin/opl-archive.py"
ARCHIVE_LOG_DIR: str = "/var/log/opl-archive"
MAX_POOL_CAP_PCT: int = 85
ZFS_POOL_CANDIDATES: Tuple[str, ...] = ("dg1", "dg2", "dg3", "dg4", "dg5")
EXTRA_UNIT_GLOBS: Tuple[str, ...] = ("mig-*",)
DEGRADED_POOLS_BLACKLIST: Dict[str, Set[str]] = {}
HOST_MAP: Dict[str, Dict[str, Any]] = {}
CATEGORIES: List[str] = []
CATEGORY_POOL_POLICY: Dict[str, Dict[str, Tuple[str, ...]]] = {}


def reload_runtime_config(config_path: Optional[str | Path] = None) -> Dict[str, Any]:
    """从 cluster.json 与 archive-policy.json 加载归档控制器拓扑与选池策略。"""
    global ARCHIVE_HOSTS, EXTRA_HOSTS, POOL_HOSTS, DEFAULT_PORTAL_HOST
    global PORTAL_INDEX_SERVICE, COLLECTOR_KEY, UNIT_PREFIX, JOB_SCRIPT_PREFIX
    global REMOTE_ARCHIVE_BIN, ARCHIVE_LOG_DIR, MAX_POOL_CAP_PCT, ZFS_POOL_CANDIDATES, EXTRA_UNIT_GLOBS
    global DEGRADED_POOLS_BLACKLIST, HOST_MAP, CATEGORIES, CATEGORY_POOL_POLICY

    cluster_cfg = load_cluster_config(config_path)
    arch_pol = load_policy("archive", cluster_cfg)
    ctrl_pol = arch_pol.get("controller") or {}

    ARCHIVE_HOSTS = [str(h) for h in (ctrl_pol.get("archiveHosts") or []) if str(h).strip()]
    EXTRA_HOSTS = [str(h) for h in (ctrl_pol.get("extraStatusHosts") or []) if str(h).strip()]
    POOL_HOSTS = tuple(str(h) for h in (ctrl_pol.get("poolHosts") or ARCHIVE_HOSTS) if str(h).strip())
    DEFAULT_PORTAL_HOST = str(ctrl_pol.get("portalHost") or (cluster_cfg.get("edge") or {}).get("host") or "edge-01")
    PORTAL_INDEX_SERVICE = str(ctrl_pol.get("portalIndexService") or "opl-archive-index.service")
    COLLECTOR_KEY = str(
        (cluster_cfg.get("controlPlane") or {}).get("collectorKeyPath")
        or "/srv/opl-cluster/secrets/id_ed25519_collector"
    )
    UNIT_PREFIX = str(ctrl_pol.get("unitPrefix") or "opl-arch-")
    JOB_SCRIPT_PREFIX = str(ctrl_pol.get("jobScriptPrefix") or "/usr/local/sbin/opl-arch-job-")
    REMOTE_ARCHIVE_BIN = str(ctrl_pol.get("remoteArchiveBin") or "/usr/local/sbin/opl-archive.py")
    ARCHIVE_LOG_DIR = str(ctrl_pol.get("archiveLogDir") or "/var/log/opl-archive").rstrip("/")
    MAX_POOL_CAP_PCT = int(ctrl_pol.get("maxPoolCapPct") or 85)
    ZFS_POOL_CANDIDATES = tuple(
        str(p) for p in (ctrl_pol.get("zfsPoolCandidates") or ("dg1", "dg2", "dg3", "dg4", "dg5")) if str(p).strip()
    )
    EXTRA_UNIT_GLOBS = tuple(
        str(g) for g in (ctrl_pol.get("extraUnitGlobs") or ("mig-*",)) if str(g).strip()
    ) or ("mig-*",)
    raw_bl = ctrl_pol.get("degradedPoolsBlacklist") or {}
    DEGRADED_POOLS_BLACKLIST = {
        str(h): {str(p) for p in (ps or []) if str(p).strip()}
        for h, ps in raw_bl.items()
        if isinstance(ps, list)
    }
    raw_hm = ctrl_pol.get("hostMap") or {}
    HOST_MAP = {str(h): dict(meta) for h, meta in raw_hm.items() if isinstance(meta, dict)}
    CATEGORIES = [
        str(c)
        for c in (
            ctrl_pol.get("categories")
            or ["raw", "paper", "former-users", "abuse-reclaimed", "pre-reinstall", "software-vault"]
        )
        if str(c).strip()
    ]
    raw_cpp = ctrl_pol.get("categoryPoolPolicy") or {}
    CATEGORY_POOL_POLICY = {
        str(cat): {
            str(host): tuple(str(p) for p in (pools or []) if str(p).strip())
            for host, pools in hmap.items()
            if isinstance(pools, (list, tuple))
        }
        for cat, hmap in raw_cpp.items()
        if isinstance(hmap, dict)
    }
    return cluster_cfg


reload_runtime_config()


def _build_status_remote_script() -> str:
    pools_arg = " ".join(shlex.quote(p) for p in ZFS_POOL_CANDIDATES)
    unit_glob = shlex.quote(f"{UNIT_PREFIX}*")
    log_glob = f"{ARCHIVE_LOG_DIR}/*.log"
    extra_globs = " ".join(shlex.quote(str(g)) for g in EXTRA_UNIT_GLOBS if str(g).strip())
    return (
        "\nset +e\n"
        'echo "HOST=$(hostname)"\n'
        "echo \"LOAD=$(cat /proc/loadavg 2>/dev/null | awk '{print $1}')\"\n"
        "if command -v zpool >/dev/null 2>&1; then\n"
        '  echo "--- ZFS ---"\n'
        f"  zfs get -H -o name,value compression,recordsize,compressratio,used,available,readonly {pools_arg} 2>/dev/null | paste - - - - - - | awk '{{print $1, \"comp=\" $2, \"rec=\" $4, \"ratio=\" $6, \"used=\" $8, \"avail=\" $10, \"ro=\" $12}}'\n"
        "fi\n"
        'echo "--- SYSTEMD ---"\n'
        f"systemctl list-units --all {unit_glob} {extra_globs} --no-legend --no-pager 2>/dev/null | awk '{{print $1 \"|\" $3 \"|\" $4}}'\n"
        'echo "--- TMUX ---"\n'
        'tmux ls 2>/dev/null || echo "none"\n'
        'echo "--- LOGTAILS ---"\n'
        f"for f in {log_glob}; do\n"
        '  [ -f "$f" ] || continue\n'
        "  line=$(tail -n 2 \"$f\" 2>/dev/null | tr '\\n' ' ' | cut -c1-150)\n"
        '  echo "$(basename "$f"): $line"\n'
        "done\n"
    )


def build_ssh_args(host, timeout=20, input_mode=False):
    meta = HOST_MAP.get(host)
    use_collector = os.path.isfile(COLLECTOR_KEY) and meta is not None
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8"]
    if not input_mode:
        pass
    if use_collector:
        cmd.extend(["-i", COLLECTOR_KEY, "-o", "StrictHostKeyChecking=no"])
        if meta.get("legacy_ssh"):
            cmd.extend([
                "-o", "HostKeyAlgorithms=+ssh-rsa",
                "-o", "KexAlgorithms=+diffie-hellman-group14-sha1",
            ])
        dest = "{}@{}".format(meta["user"], meta["ip"])
    else:
        dest = host
    return cmd, dest


def run_ssh(host, cmd, timeout=20, input_bytes=None):
    ssh_args, dest = build_ssh_args(host, timeout=timeout, input_mode=(input_bytes is not None))
    meta = HOST_MAP.get(host, {})
    try:
        if os.path.isfile(COLLECTOR_KEY) and meta.get("sudo") and input_bytes is None:
            p = subprocess.run(
                ssh_args + [dest, "sudo -n bash -c " + shlex.quote(cmd)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
            )
        else:
            p = subprocess.run(
                ssh_args + [dest, cmd],
                input=input_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout,
            )
        return (
            host,
            p.returncode,
            p.stdout.decode("utf-8", errors="replace").strip(),
            p.stderr.decode("utf-8", errors="replace").strip(),
        )
    except Exception as exc:
        return host, -1, "", str(exc)


def _is_pool_blacklisted(host: str, pool_or_dataset: str) -> bool:
    root_pool = pool_or_dataset.strip("/").split("/", 1)[0]
    return root_pool in DEGRADED_POOLS_BLACKLIST.get(host, set())


def _allowed_pools_for(host, category):
    if not category or category not in CATEGORY_POOL_POLICY:
        return ZFS_POOL_CANDIDATES
    return CATEGORY_POOL_POLICY[category].get(host, ())


def select_best_pool(host=None, category=None):
    if host:
        candidates = [host]
    elif category and category in CATEGORY_POOL_POLICY:
        candidates = [h for h in POOL_HOSTS if h in CATEGORY_POOL_POLICY[category]]
    else:
        candidates = list(POOL_HOSTS)

    pool_regex = "^(" + "|".join(re.escape(p) for p in ZFS_POOL_CANDIDATES) + r")\b" if ZFS_POOL_CANDIDATES else r"^dg[1-5]\b"
    best = None
    for h in candidates:
        allowed_pools = set(_allowed_pools_for(h, category))
        if not allowed_pools:
            continue
        rc, out, err = run_ssh(
            h,
            "zpool list -H -o name,cap,health,free | grep -E {} || true; "
            "echo __RO__; zfs list -H -d 0 -o name,readonly 2>/dev/null | grep -E {} || true".format(
                shlex.quote(pool_regex), shlex.quote(pool_regex)
            ),
            timeout=15,
        )[1:]
        if rc != 0:
            raise RuntimeError("Failed querying zpool on {}: {}".format(h, err))
        ro_pools = set()
        in_ro = False
        zpool_lines = []
        for line in out.splitlines():
            if line.strip() == "__RO__":
                in_ro = True
                continue
            if in_ro:
                parts = line.split()
                if len(parts) >= 2 and parts[1].strip().lower() == "on":
                    ro_pools.add(parts[0])
            else:
                zpool_lines.append(line)
        for line in zpool_lines:
            parts = line.split()
            if len(parts) < 4:
                continue
            dg, cap_s, health, free_s = parts[0], parts[1], parts[2], parts[3]
            if _is_pool_blacklisted(h, dg):
                continue
            if dg in ro_pools:
                continue
            if dg not in allowed_pools:
                continue
            if health != "ONLINE":
                continue
            cap_val = int(cap_s.rstrip("%"))
            if cap_val >= MAX_POOL_CAP_PCT:
                continue
            score = cap_val
            if best is None or score < best["cap"]:
                best = {"host": h, "pool": dg, "cap": cap_val, "free": free_s}
    if not best:
        raise RuntimeError(
            "No ONLINE ZFS pool with <{}% usage found for category={} on {}".format(
                MAX_POOL_CAP_PCT, category, candidates
            )
        )
    return best


def build_submit_script(args, target_host, dataset_name):
    mount_path = "/{}".format(dataset_name)
    src_clean = args.src_dir.rstrip("/")
    remote_flag = ""
    if args.src_host:
        remote_flag = " --remote-host {}".format(shlex.quote(args.src_host))
        if args.remote_sudo:
            remote_flag += " --remote-sudo"

    if args.archive_class == "A":
        return (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "mkdir -p {logd} {mp}\n"
            "exec >> {logd}/{jn}.log 2>&1\n"
            "echo \"=== START Class-A {ds} at $(date -Iseconds) ===\"\n"
            "python3 {abin} sync-class-a --src-dir {src} --dst-dir {mp} --workers {wk} --verify-source{rf}\n"
            "chmod -R a-w {mp}\n"
            "touch {mp}/DONE.ok\n"
            "echo \"=== COMPLETE Class-A {ds} at $(date -Iseconds) ===\"\n"
        ).format(
            logd=ARCHIVE_LOG_DIR,
            abin=REMOTE_ARCHIVE_BIN,
            mp=shlex.quote(mount_path),
            jn=args.job_name,
            src=shlex.quote(src_clean),
            wk=args.workers,
            rf=remote_flag,
            ds=dataset_name,
        )

    return (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "mkdir -p {logd} {mp}/packed\n"
        "exec >> {logd}/{jn}.log 2>&1\n"
        "echo \"=== START Class-B {ds} at $(date -Iseconds) ===\"\n"
        "python3 {abin} pack --src-dir {src} --dst-dir {mp}/packed --prefix {px} --shards {sh} --workers {wk} --processors {pr} --verify-source{rf} --title {ti}\n"
        "chmod -R a-w {mp}\n"
        "touch {mp}/DONE.ok\n"
        "echo \"=== COMPLETE Class-B {ds} at $(date -Iseconds) ===\"\n"
    ).format(
        logd=ARCHIVE_LOG_DIR,
        abin=REMOTE_ARCHIVE_BIN,
        mp=shlex.quote(mount_path),
        jn=args.job_name,
        src=shlex.quote(src_clean),
        px=shlex.quote(args.job_name),
        sh=shlex.quote(str(args.shards)),
        wk=args.workers,
        pr=args.processors,
        rf=remote_flag,
        ti=shlex.quote(args.title or args.job_name),
        ds=dataset_name,
    )


def cmd_status(args):
    hosts = ARCHIVE_HOSTS + EXTRA_HOSTS
    status_script = _build_status_remote_script()
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(hosts))) as ex:
        futs = [ex.submit(run_ssh, h, status_script, 20) for h in hosts]
        results = [f.result() for f in futs]

    for host, rc, out, err in results:
        print("================ {} (rc={}) ================".format(host, rc))
        if out:
            print(out)
        if err and rc != 0:
            print("ERR:", err)
    return 0


def cmd_submit(args):
    if not re.match(r"^[A-Za-z0-9._-]+$", args.job_name):
        raise ValueError("--job-name must match ^[A-Za-z0-9._-]+$")
    if args.target_host and args.target_pool:
        target_host = args.target_host
        pool = args.target_pool
    else:
        chosen = select_best_pool(args.target_host, category=args.category)
        target_host = chosen["host"]
        pool = args.target_pool or chosen["pool"]
    if _is_pool_blacklisted(target_host, pool):
        raise RuntimeError("Refusing to write to DEGRADED {}/{}".format(target_host, pool))

    dataset = "{}/{}/{}".format(pool, args.category, args.job_name)
    unit_name = "{}{}.service".format(UNIT_PREFIX, args.job_name)
    unit_script_path = "{}{}.sh".format(JOB_SCRIPT_PREFIX, args.job_name)
    log_path = "{}/{}.log".format(ARCHIVE_LOG_DIR, args.job_name)
    script_body = build_submit_script(args, target_host, dataset)

    setup_cmd = (
        "set -euo pipefail; "
        "mkdir -p {logd}; "
        "zfs list -H {ds} >/dev/null 2>&1 || zfs create -p -o compression=lz4 -o recordsize=1M -o atime=off -o xattr=sa {ds}; "
        "cat > {sp}; chmod 0755 {sp}; "
        "cat > /etc/systemd/system/{un} <<'EOF_UNIT'\n"
        "[Unit]\n"
        "Description=OPL Archive Job {jn}\n"
        "After=network-online.target zfs-mount.service\n\n"
        "[Service]\n"
        "Type=simple\n"
        "ExecStart={sp}\n"
        "Restart=no\n"
        "TimeoutStopSec=30\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
        "EOF_UNIT\n"
        "systemctl daemon-reload; "
        "systemctl reset-failed {un} 2>/dev/null || true; "
        "systemctl start {un}"
    ).format(
        logd=shlex.quote(ARCHIVE_LOG_DIR),
        ds=shlex.quote(dataset),
        sp=shlex.quote(unit_script_path),
        un=shlex.quote(unit_name),
        jn=args.job_name,
    )

    if args.dry_run:
        print("[DRY-RUN] target_host={} dataset={} unit={}".format(target_host, dataset, unit_name))
        print(script_body)
        return 0

    _, rc, _, err = run_ssh(target_host, setup_cmd, timeout=30, input_bytes=script_body.encode("utf-8"))
    if rc != 0:
        raise RuntimeError("Submit failed on {}: {}".format(target_host, err))
    print("SUBMITTED unit={} on {} dataset={} log={}".format(unit_name, target_host, dataset, log_path))
    return 0


def cmd_seal(args):
    host = args.host
    ds = args.dataset.strip("/")
    if _is_pool_blacklisted(host, ds):
        raise RuntimeError("Refusing to seal DEGRADED {}".format(ds.split("/", 1)[0]))
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M")
    cmd = (
        "set -euo pipefail; "
        "zfs list -H {ds} >/dev/null; "
        "[ -d /{ds} ]; "
        "chmod -R a-w /{ds}; "
        "sync; "
        "zfs snapshot {ds}@sealed_{st}; "
        "zfs set readonly=on {ds}; "
        "zfs get -H -o name,property,value readonly {ds}"
    ).format(ds=shlex.quote(ds), st=stamp)
    _, rc, out, err = run_ssh(host, cmd, timeout=120)
    if rc != 0:
        raise RuntimeError("Seal failed on {}:{}: {}".format(host, ds, err))
    print(out)
    if not args.skip_reindex:
        cmd_reindex(args)
    return 0


def cmd_reindex(args):
    _, rc, out, err = run_ssh(
        DEFAULT_PORTAL_HOST,
        "sudo -n systemctl start {}".format(PORTAL_INDEX_SERVICE),
        timeout=120,
    )
    if rc != 0:
        print("WARN reindex failed on {}: {}".format(DEFAULT_PORTAL_HOST, err), file=sys.stderr)
        return 1
    print("REINDEX_TRIGGERED on {} {}".format(DEFAULT_PORTAL_HOST, out))
    return 0


def run_self_test():
    reload_runtime_config()
    ns = argparse.Namespace(
        job_name="test_batch_01",
        category="raw",
        archive_class="B",
        src_host="user@192.0.2.14",
        remote_sudo=True,
        src_dir="/data/test",
        shards="auto",
        workers=2,
        processors=8,
        title="Test Batch",
    )
    s_b = build_submit_script(ns, "stor-zfs-01", "dg1/raw/test_batch_01")
    assert "opl-archive.py pack" in s_b and "--remote-sudo" in s_b
    ns.archive_class = "A"
    s_a = build_submit_script(ns, "stor-zfs-01", "dg1/raw/test_batch_01")
    assert "opl-archive.py sync-class-a" in s_a and "--verify-source" in s_a
    assert _allowed_pools_for("stor-01", "raw") == ("archive_z01",)
    assert _allowed_pools_for("stor-01", "paper") == ("archive_z01",)
    assert _is_pool_blacklisted("stor-01", "archive_z99") and not _is_pool_blacklisted("stor-01", "archive_z01")

    # 验证自定义 cluster.json + archive-policy.json 覆盖
    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        atomic_write_json(
            tdir / "configs" / "cluster.json",
            {
                "schemaVersion": 1,
                "clusterId": "acme-hpc",
                "controlPlane": {"secretsDir": "/srv/acme-hpc/secrets"},
                "edge": {"host": "edge-01", "ip": "192.0.2.20"},
            },
        )
        atomic_write_json(
            tdir / "configs" / "policies" / "archive-policy.json",
            {
                "schemaVersion": 1,
                "controller": {
                    "archiveHosts": ["arch-01"],
                    "poolHosts": ["arch-01"],
                    "portalHost": "edge-01",
                    "unitPrefix": "acme-arch-",
                    "zfsPoolCandidates": ["tank1", "tank2"],
                    "degradedPoolsBlacklist": {"arch-01": ["tank9"]},
                    "categoryPoolPolicy": {"raw": {"arch-01": ["tank1"]}},
                },
            },
        )
        clear_config_cache()
        reload_runtime_config(tdir / "configs" / "cluster.json")
        assert POOL_HOSTS == ("arch-01",)
        assert DEFAULT_PORTAL_HOST == "edge-01"
        assert COLLECTOR_KEY == "/srv/acme-hpc/secrets/id_ed25519_collector"
        assert UNIT_PREFIX == "acme-arch-"
        assert _allowed_pools_for("arch-01", "raw") == ("tank1",)
        assert _is_pool_blacklisted("arch-01", "tank9/raw/x")
    clear_config_cache()
    reload_runtime_config()
    print("PASS opl-archive-ctl --self-test")
    return 0


def main():
    reload_runtime_config()
    if "--self-test" in sys.argv[1:]:
        return run_self_test()

    parser = argparse.ArgumentParser(description="Unified archive controller")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("status", help="Show live archive jobs, ZFS pools and .sqsh metrics across nodes")

    p_sub = sub.add_parser("submit", help="Create ZFS dataset and start systemd archive job")
    p_sub.add_argument("--job-name", required=True)
    p_sub.add_argument("--category", choices=CATEGORIES, required=True)
    p_sub.add_argument("--archive-class", choices=["A", "B"], default="B")
    p_sub.add_argument("--src-dir", required=True)
    p_sub.add_argument("--src-host", default=None, help="Optional user@host for remote SSH pull")
    p_sub.add_argument("--remote-sudo", action="store_true")
    p_sub.add_argument("--target-host", default=None, choices=list(POOL_HOSTS))
    p_sub.add_argument("--target-pool", default=None)
    p_sub.add_argument("--shards", default="auto")
    p_sub.add_argument("--workers", type=int, default=2)
    p_sub.add_argument("--processors", type=int, default=8)
    p_sub.add_argument("--title", default=None)
    p_sub.add_argument("--dry-run", action="store_true")

    p_seal = sub.add_parser("seal", help="Lock RO, snapshot and set ZFS readonly=on")
    p_seal.add_argument("host", choices=list(POOL_HOSTS))
    p_seal.add_argument("dataset", help="e.g. dg1/raw/argo_wgbs_batch3_20261215")
    p_seal.add_argument("--skip-reindex", action="store_true")

    sub.add_parser("reindex", help="Trigger archive FTS5 index rebuild on portal host")

    args = parser.parse_args()
    if args.command == "status":
        return cmd_status(args)
    if args.command == "submit":
        return cmd_submit(args)
    if args.command == "seal":
        return cmd_seal(args)
    if args.command == "reindex":
        return cmd_reindex(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
