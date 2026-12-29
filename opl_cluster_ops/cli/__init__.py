"""CLI subcommands for `opl-cluster-ops`: `init`, `validate`, `render`, `sync`, `doctor`, `serve`, `run`."""

from __future__ import annotations

import copy
import json
import os
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from opl_cluster_ops.core.adapters import build_adapter_suite
from opl_cluster_ops.core.atomic import atomic_write_json, atomic_write_text, run_command_bounded
from opl_cluster_ops.core.config import (
    DEFAULT_POLICIES,
    build_profile_cluster_config,
    load_cluster_config,
    load_policy,
    resolve_instance_paths,
    validate_instance_bundle,
)
from opl_cluster_ops.core.renderer import render_template_text, write_rendered_bundle
from opl_cluster_ops.cli.run_cmd import cmd_run
from opl_cluster_ops.cli.serve_cmd import cmd_serve
from opl_cluster_ops.pillars.edge_stack.stack_renderer import render_instance_artifacts

TEMPLATES_ROOT = Path(__file__).resolve().parent.parent.parent / "templates"
INSTANCE_TMPL_ROOT = TEMPLATES_ROOT / "instance-repo"

_SECRET_PATTERNS = (
    re.compile(" ".join(("-----BEGIN", "(?:[A-Z0-9]+ )?PRIVATE", "KEY-----"))),
    re.compile(r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|xox[baprs]-[A-Za-z0-9-]{20,})\b"),
)


def _default_inventory_for_profile(profile: str) -> Dict[str, Any]:
    prof = profile.upper()
    nodes: List[Dict[str, Any]] = [
        {
            "nodeId": "gpu-node-01",
            "hostName": "gpu-node-01",
            "displayName": "Accelerator gpu-node-01",
            "hardwareGroup": "hw-accel",
            "hardwareGroupLabel": "AI Accelerator Nodes",
            "roleLabel": "4x 80GB GPU",
            "nodeMode": "interactive",
            "ip": "192.0.2.31",
            "ok": True,
            "cpuCores": 128,
            "cpuUtilPct1m": 12.5,
            "memoryUsedGib": 64.0,
            "memoryTotalGib": 512.0,
            "partitions": ["gpu"],
            "gpus": [
                {"index": 0, "name": "GPU 80GB", "utilPct": 75.0, "memUsedMib": 40960.0, "memTotalMib": 81920.0, "ownerDetails": [{"userId": "alice", "displayName": "Alice", "vramMib": 40960.0, "source": "cgroup_v2"}]},
                {"index": 1, "name": "GPU 80GB", "utilPct": 0.0, "memUsedMib": 0.0, "memTotalMib": 81920.0, "ownerDetails": []},
            ],
        }
    ]
    partitions: List[Dict[str, Any]] = [
        {"id": "gpu", "label": "GPU Accelerator Queue", "isDefault": prof == "S", "isSubsetOf": None, "nodeIds": ["gpu-node-01"], "pendingJobs": 0}
    ]
    if prof in {"M", "L"}:
        nodes.append(
            {
                "nodeId": "cpu-node-01",
                "hostName": "cpu-node-01",
                "displayName": "CPU cpu-node-01",
                "hardwareGroup": "hw-cpu",
                "hardwareGroupLabel": "Standard CPU Nodes",
                "roleLabel": "96C/256G CPU",
                "nodeMode": "batch",
                "ip": "192.0.2.32",
                "ok": True,
                "cpuCores": 96,
                "cpuUtilPct1m": 25.0,
                "memoryUsedGib": 48.0,
                "memoryTotalGib": 256.0,
                "partitions": ["cpu"],
                "gpus": [],
            }
        )
        partitions.insert(0, {"id": "cpu", "label": "CPU Default Queue", "isDefault": True, "isSubsetOf": None, "nodeIds": ["cpu-node-01"], "pendingJobs": 0})

    members = [
        {"username": "alice", "uid": 2001, "gid": 2001, "displayName": "Alice Researcher", "email": "alice@example.test", "state": "active"},
        {"username": "bob", "uid": 2002, "gid": 2002, "displayName": "Bob Fellow", "email": "bob@example.test", "state": "active"},
    ]
    return {"nodes": nodes, "partitions": partitions, "members": members}


def cmd_init(
    target_dir: str,
    *,
    profile: str = "M",
    cluster_id: str = "acme-hpc",
    brand: str = "ACME Research Lab",
    hostname: str = "hpc.example.test",
    force: bool = False,
) -> int:
    dest = Path(target_dir).resolve()
    cfg_file = dest / "configs" / "cluster.json"
    if cfg_file.exists() and not force:
        sys.stderr.write(f"Refusing to overwrite existing instance at {dest} without --force\n")
        return 1

    cfg = build_profile_cluster_config(profile, cluster_id=cluster_id, org_name=brand, public_hostname=hostname)
    atomic_write_json(cfg_file, cfg)

    for pol_name, pol_default in DEFAULT_POLICIES.items():
        atomic_write_json(dest / "configs" / "policies" / f"{pol_name}-policy.json", copy.deepcopy(pol_default))

    inv = _default_inventory_for_profile(profile)
    atomic_write_json(dest / "inventory" / "nodes.json", inv["nodes"])
    atomic_write_json(dest / "inventory" / "partitions.json", inv["partitions"])
    atomic_write_json(dest / "inventory" / "members.json", inv["members"])

    ctx = {
        "CLUSTER_ID": cluster_id,
        "PROFILE": profile.upper(),
        "ORG_NAME": brand,
        "PORTAL_URL": cfg["brand"]["portalUrl"],
    }
    readme_tmpl = (INSTANCE_TMPL_ROOT / "README.md.tmpl").read_text(encoding="utf-8")
    gitignore_tmpl = (INSTANCE_TMPL_ROOT / "gitignore.tmpl").read_text(encoding="utf-8")
    secret_chk = (INSTANCE_TMPL_ROOT / "scripts" / "check-no-secrets.py").read_text(encoding="utf-8")
    ci_wf = (INSTANCE_TMPL_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")

    atomic_write_text(dest / "README.md", render_template_text(readme_tmpl, ctx))
    atomic_write_text(dest / ".gitignore", gitignore_tmpl)
    atomic_write_text(dest / "scripts" / "check-no-secrets.py", secret_chk, mode=0o755)
    atomic_write_text(dest / ".github" / "workflows" / "ci.yml", ci_wf)
    atomic_write_text(dest / "extensions" / ".gitkeep", "")
    atomic_write_text(dest / "overlays" / ".gitkeep", "")

    print(json.dumps({"ok": True, "action": "init", "instanceDir": str(dest), "clusterId": cluster_id, "profile": profile.upper()}))
    return 0


def cmd_validate(instance_dir: Optional[str] = None, *, allow_runtime_secrets: bool = False) -> int:
    report = validate_instance_bundle(instance_dir or Path.cwd())
    inst_root = Path(report["instanceRoot"])
    skip_secrets_dir: Optional[Path] = None
    if allow_runtime_secrets:
        report["allowRuntimeSecrets"] = True
        cfg_secrets_dir = ""
        try:
            cfg = load_cluster_config(inst_root, allow_skeleton_fallback=True)
            cfg_secrets_dir = str((cfg.get("controlPlane") or {}).get("secretsDir") or "").strip()
        except Exception:
            cfg_secrets_dir = ""
        cand_secrets = (inst_root / "secrets").resolve()
        if cfg_secrets_dir:
            raw_sec = Path(cfg_secrets_dir)
            if not raw_sec.is_absolute():
                cand_secrets = (inst_root / raw_sec).resolve()
            else:
                try:
                    raw_sec.resolve().relative_to(inst_root.resolve())
                    cand_secrets = raw_sec.resolve()
                except ValueError:
                    cand_secrets = (inst_root / "secrets").resolve()
        skip_secrets_dir = cand_secrets

    # Also enforce zero embedded secrets across the instance repository
    if inst_root.is_dir():
        for cur, dirnames, filenames in os.walk(inst_root):
            cur_resolved = Path(cur).resolve()
            next_dirs: List[str] = []
            for d in dirnames:
                if d in {".git", ".rendered", "__pycache__", ".venv"}:
                    continue
                if skip_secrets_dir is not None and (cur_resolved / d).resolve() == skip_secrets_dir:
                    continue
                next_dirs.append(d)
            dirnames[:] = next_dirs
            for fn in filenames:
                fp = Path(cur) / fn
                try:
                    txt = fp.read_text(encoding="utf-8")
                except (UnicodeDecodeError, OSError):
                    continue
                for pat in _SECRET_PATTERNS:
                    if pat.search(txt):
                        report["ok"] = False
                        report["errors"].append(f"Embedded secret material detected in {fp.relative_to(inst_root)}")

    if not report["ok"]:
        sys.stderr.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        return 1
    print(json.dumps(report, ensure_ascii=False))
    return 0


def cmd_render(instance_dir: Optional[str], out_dir: str, *, check_only: bool = False) -> int:
    val = validate_instance_bundle(instance_dir or Path.cwd())
    if not val["ok"]:
        sys.stderr.write("Instance validation failed before render:\n" + json.dumps(val, ensure_ascii=False, indent=2) + "\n")
        return 1

    inst_root = Path(val["instanceRoot"])
    artifacts = render_instance_artifacts(inst_root)
    manifest = write_rendered_bundle(
        out_dir,
        artifacts,
        cluster_id=str(val["clusterId"]),
        profile=str(val["profile"]),
        check_only=check_only,
    )
    if check_only and not manifest.clean:
        sys.stderr.write(
            json.dumps(
                {"ok": False, "action": "render_check", "driftedFiles": manifest.drifted_files},
                ensure_ascii=False,
                indent=2,
            )
            + "\n"
        )
        return 1

    print(
        json.dumps(
            {
                "ok": True,
                "action": "render_check" if check_only else "render",
                "clusterId": manifest.cluster_id,
                "profile": manifest.profile,
                "artifactCount": manifest.artifact_count,
                "outDir": str(Path(out_dir).resolve()),
            },
            ensure_ascii=False,
        )
    )
    return 0


def cmd_doctor(instance_dir: Optional[str] = None, *, offline: bool = False) -> int:
    checks: List[Dict[str, Any]] = []

    # 1. Python runtime >= 3.9
    py_ok = sys.version_info >= (3, 9)
    checks.append({"check": "python_runtime_ge_3_9", "ok": py_ok, "detail": sys.version.split()[0]})

    # 2. SQLite WAL + FTS5 availability
    fts_ok = False
    try:
        conn = sqlite3.connect(":memory:")
        conn.execute("CREATE VIRTUAL TABLE t USING fts5(x);")
        conn.close()
        fts_ok = True
    except sqlite3.Error as exc:
        checks.append({"check": "sqlite_fts5", "ok": False, "detail": str(exc)})
    else:
        checks.append({"check": "sqlite_fts5", "ok": True, "detail": sqlite3.sqlite_version})

    # 3. Instance validation
    val = validate_instance_bundle(instance_dir or Path.cwd())
    checks.append({"check": "instance_schema_bundle", "ok": bool(val["ok"]), "errors": val["errors"]})

    if not offline and val["ok"]:
        inst_root, _ = resolve_instance_paths(instance_dir)
        cfg = load_cluster_config(inst_root)
        for host, ip in sorted((cfg.get("controlPlane", {}).get("hostIps") or {}).items()):
            res = run_command_bounded(["ping", "-c", "1", "-W", "1", str(ip)], timeout_sec=3.0)
            checks.append({"check": f"ping_{host}", "ok": res.returncode == 0, "ip": ip})

    overall_ok = py_ok and fts_ok and bool(val["ok"]) and all(bool(c["ok"]) for c in checks)
    payload = {"ok": overall_ok, "offline": bool(offline), "checks": checks}
    if not overall_ok:
        sys.stderr.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        return 1
    print(json.dumps(payload, ensure_ascii=False))
    return 0


def cmd_sync(
    instance_dir: Optional[str] = None,
    *,
    apply_changes: bool = False,
    confirm_yes: bool = False,
    source_dir: Optional[str] = None,
) -> int:
    val = validate_instance_bundle(instance_dir or Path.cwd())
    if not val["ok"]:
        sys.stderr.write(json.dumps(val, ensure_ascii=False, indent=2) + "\n")
        return 1

    inst_root = Path(val["instanceRoot"])
    cfg = load_cluster_config(inst_root)
    gov_pol = load_policy("governance", instance_dir=inst_root, cluster_cfg=cfg)
    suite = build_adapter_suite(cfg, gov_pol)
    dry_run = not apply_changes

    if apply_changes:
        confirmed = confirm_yes or os.environ.get("OPL_CONFIRM_APPLY", "").strip() == "1"
        if not confirmed:
            sys.stderr.write("Refusing --apply without explicit --yes or OPL_CONFIRM_APPLY=1\n")
            return 1
        for ip in (cfg.get("controlPlane", {}).get("hostIps") or {}).values():
            if str(ip).startswith(("192.0.2.", "198.51.100.", "203.0.113.")):
                sys.stderr.write(f"Refusing live --apply against RFC 5737 documentation address {ip}\n")
                return 1

    bundle_src = str(Path(source_dir).resolve()) if source_dir else str(inst_root / ".rendered")
    plan = suite.control_plane_sync.build_sync_plan(bundle_src, dry_run=dry_run)

    if apply_changes:
        for step in plan["steps"]:
            res = run_command_bounded(step["argv"], timeout_sec=60.0)
            if res.returncode != 0:
                sys.stderr.write(f"Sync failed on {step['host']}: {res.stderr}\n")
                return 1

    print(json.dumps({"ok": True, "action": "sync", "plan": plan}, ensure_ascii=False))
    return 0


__all__ = [
    "cmd_doctor",
    "cmd_init",
    "cmd_render",
    "cmd_run",
    "cmd_serve",
    "cmd_sync",
    "cmd_validate",
]
