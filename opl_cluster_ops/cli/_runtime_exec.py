"""Shared isolated execution runner for `serve` and `run` CLI subcommands."""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

from opl_cluster_ops.core.config import resolve_instance_paths
from opl_cluster_ops.runtime import RUNTIME_ROOT, RUN_TARGETS, SERVE_TARGETS, RuntimeTarget, resolve_runtime_target


def extract_instance_flag(raw_args: Sequence[str]) -> Tuple[Optional[str], List[str]]:
    """Extract `--instance <dir>` or `--instance=<dir>` while preserving all target-specific flags."""
    instance_val: Optional[str] = None
    forwarded: List[str] = []
    i = 0
    n = len(raw_args)
    while i < n:
        arg = raw_args[i]
        if arg == "--instance":
            if i + 1 >= n:
                raise ValueError("--instance requires a directory or cluster.json path argument")
            instance_val = raw_args[i + 1]
            i += 2
            continue
        if arg.startswith("--instance="):
            instance_val = arg.split("=", 1)[1]
            i += 1
            continue
        forwarded.append(arg)
        i += 1
    return instance_val, forwarded


def build_runtime_env(instance_arg: Optional[str], *, is_self_test: bool = False) -> Tuple[Dict[str, str], Optional[Path]]:
    env = dict(os.environ)
    env.pop("OPL_USE_CLUSTER_OPS_ENGINE", None)
    if is_self_test:
        st_root = RUNTIME_ROOT / "_selftest_instance"
        env.pop("OPL_POLICIES_DIR", None)
        if (st_root / "configs" / "cluster.json").is_file():
            env["OPL_CLUSTER_INSTANCE"] = str(st_root)
            env["OPL_CLUSTER_CONFIG"] = str(st_root / "configs" / "cluster.json")
            return env, st_root
        env.pop("OPL_CLUSTER_INSTANCE", None)
        env.pop("OPL_CLUSTER_CONFIG", None)
        return env, None
    inst_root: Optional[Path] = None
    if instance_arg:
        root, cfg_path = resolve_instance_paths(instance_arg)
        inst_root = root
        env["OPL_CLUSTER_INSTANCE"] = str(root)
        env["OPL_CLUSTER_CONFIG"] = str(cfg_path)
    return env, inst_root


def normalize_service_args(target: RuntimeTarget, args: List[str]) -> List[str]:
    """Allow unified `--host` and `--port` flags across both `alert-bridge` and `archive-portal`."""
    if target.name != "alert-bridge":
        return args
    out: List[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--host" and i + 1 < len(args):
            out.extend(["--http-host", args[i + 1]])
            i += 2
        elif a.startswith("--host="):
            out.append("--http-host=" + a.split("=", 1)[1])
            i += 1
        elif a == "--port" and i + 1 < len(args):
            out.extend(["--http-port", args[i + 1]])
            i += 2
        elif a.startswith("--port="):
            out.append("--http-port=" + a.split("=", 1)[1])
            i += 1
        else:
            out.append(a)
            i += 1
    return out


def execute_runtime_target(kind: str, rest_argv: Sequence[str], *, use_exec: bool = False) -> int:
    if not rest_argv or rest_argv[0] in ("-h", "--help", "--list"):
        _print_catalog_help(kind)
        return 0

    target_name = rest_argv[0]
    try:
        target = resolve_runtime_target(kind, target_name)
    except KeyError as exc:
        sys.stderr.write(str(exc).strip("'") + "\n")
        return 2

    try:
        instance_arg, forwarded = extract_instance_flag(list(rest_argv[1:]))
    except ValueError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    if kind == "serve":
        forwarded = normalize_service_args(target, forwarded)

    is_self_test = "--self-test" in forwarded
    env, inst_root = build_runtime_env(instance_arg, is_self_test=is_self_test)
    script_path = target.abs_path
    if not script_path.is_file():
        sys.stderr.write(f"Runtime entrypoint missing on disk: {script_path}\n")
        return 1

    if target.is_shell:
        cmd = [shutil.which("bash") or "/bin/bash", str(script_path), *forwarded]
    else:
        cmd = [sys.executable, "-I", str(script_path), *forwarded]

    cwd = str(inst_root) if (inst_root and inst_root.is_dir()) else None
    if use_exec and os.environ.get("OPL_CLUSTER_OPS_NO_EXEC", "").strip() != "1":
        if cwd:
            os.chdir(cwd)
        sys.stdout.flush()
        sys.stderr.flush()
        os.execvpe(cmd[0], cmd, env)

    proc = subprocess.Popen(cmd, env=env, cwd=cwd)

    def _forward_sig(signum: int, _frame: object) -> None:
        if proc.poll() is None:
            try:
                proc.send_signal(signum)
            except OSError:
                pass

    prev_int = signal.getsignal(signal.SIGINT)
    prev_term = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGINT, _forward_sig)
    signal.signal(signal.SIGTERM, _forward_sig)
    try:
        return proc.wait()
    finally:
        signal.signal(signal.SIGINT, prev_int)
        signal.signal(signal.SIGTERM, prev_term)


def _print_catalog_help(kind: str) -> None:
    if kind == "serve":
        print("usage: opl-cluster-ops serve <service> [--instance <dir>] [service_args ...]\n")
        print("Persistent production HTTP/UDP services:")
        for t in SERVE_TARGETS:
            print(f"  {t.name:22s} [{t.pillar}] {t.summary}")
    else:
        print("usage: opl-cluster-ops run <module> [--instance <dir>] [module_args ...]\n")
        print("Production operational & collection modules (32 targets across 5 Pillars):")
        by_pillar: Dict[str, List[RuntimeTarget]] = {}
        for t in RUN_TARGETS:
            by_pillar.setdefault(t.pillar, []).append(t)
        for pillar in ("telemetry", "notify", "archive", "governance", "edge_stack"):
            items = by_pillar.get(pillar) or []
            print(f"\n  [{pillar}] ({len(items)} modules)")
            for t in items:
                print(f"    {t.name:22s} {t.summary}")
