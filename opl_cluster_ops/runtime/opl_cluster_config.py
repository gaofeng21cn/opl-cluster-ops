#!/usr/bin/env python3
"""Runtime configuration adapter & CLI inspector routing uniformly through `opl_cluster_ops.core.config`."""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

_PKG_ROOT = Path(__file__).resolve().parents[2]
if str(_PKG_ROOT) not in sys.path:
    sys.path.insert(0, str(_PKG_ROOT))

from opl_cluster_ops.core.config import (  # noqa: E402
    DEFAULT_POLICIES,
    STRUCTURAL_CLUSTER_SKELETON,
    atomic_write_json,
    build_cold_query_aliases,
    build_pool_labels,
    build_pool_search_aliases,
    clear_config_cache,
    get_config_value,
    load_engine_lock,
    load_runtime_cluster_config as load_cluster_config,
    load_runtime_policy as load_policy,
    resolve_cluster_config_path,
    resolve_instance_path,
    resolve_instance_root,
)

__all__ = [
    "DEFAULT_POLICIES",
    "STRUCTURAL_CLUSTER_SKELETON",
    "atomic_write_json",
    "build_cold_query_aliases",
    "build_pool_labels",
    "build_pool_search_aliases",
    "clear_config_cache",
    "get_config_value",
    "load_cluster_config",
    "load_engine_lock",
    "load_policy",
    "resolve_cluster_config_path",
    "resolve_instance_path",
    "resolve_instance_root",
    "try_load_external_engine",
]


def try_load_external_engine(explicit_engine_path: Optional[str | os.PathLike[str]] = None) -> Optional[Any]:
    import opl_cluster_ops
    return opl_cluster_ops


def run_self_test() -> int:
    clear_config_cache()
    with tempfile.TemporaryDirectory(prefix="opl_cfg_bus_test_") as td:
        tdir = Path(td)
        custom_p = tdir / "cluster.json"
        atomic_write_json(
            custom_p,
            {
                "schemaVersion": 1,
                "clusterId": "acme-hpc",
                "profile": "S",
                "brand": {
                    "orgName": "ACME Research Lab",
                    "shortName": "ACME-HPC",
                    "portalUrl": "https://hpc.example.test/ops-portal/",
                    "docsUrl": "https://hpc.example.test/docs/",
                },
                "domain": {
                    "internalDnsDomain": "cluster.example.test",
                },
                "edge": {
                    "host": "edge-01",
                    "ip": "192.0.2.20",
                },
                "storagePools": {
                    "work1": {
                        "mount": "/pool/work1",
                        "shortTitle": "Work Pool #1",
                        "coldQueryAliases": ["work#1"],
                        "coldQueryTarget": "work1",
                    }
                },
            },
        )
        custom_cfg = load_cluster_config(custom_p)
        assert custom_cfg["clusterId"] == "acme-hpc"
        assert custom_cfg["brand"]["parentName"] == "ACME Research Lab"
        assert custom_cfg["brand"]["costUrl"].endswith("/cost/")
        assert custom_cfg["edge"]["watchdogSourceId"] == "acme-hpc-edge-01"
        assert custom_cfg["telemetry"]["llmInternalHostname"] == "llm.cluster.example.test"
        assert custom_cfg["telemetry"]["paths"]["computeSnapshot"] == "/run/acme-hpc-compute-status.json"
        assert custom_cfg["telemetry"]["bmcVaultPrefixes"] == {}
        assert list(custom_cfg["storagePools"].keys()) == ["work1"]
        for p_name in ("notify", "digest", "governance", "archive"):
            pol = load_policy(p_name, custom_cfg)
            assert pol["schemaVersion"] == 1, p_name
        n_pol = load_policy("notify", custom_cfg)
        assert n_pol["barkGroup"] == "ACME-HPC"
        assert n_pol["userAgent"] == "ACME-HPC-AlertBridge/1.0"
        assert build_cold_query_aliases(custom_cfg) == {"work#1": "work1"}
        assert build_pool_search_aliases(custom_cfg) == {"work1": "work pool #1 /pool/work1"}
        assert build_pool_labels(custom_cfg)["work1"] == "Work Pool #1"

        missing_cfg = load_cluster_config(tdir / "nonexistent-cluster.json")
        assert missing_cfg["clusterId"] == "example-hpc"
        assert missing_cfg["_meta"]["loadedFromFile"] is False

    clear_config_cache()
    print("PASS opl_cluster_config --self-test: unified opl_cluster_ops.core.config bus verified.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="OPL Cluster Configuration Bus Inspector")
    parser.add_argument("--config", default="", help="Optional path to cluster.json")
    parser.add_argument("--policy", choices=["", "notify", "digest", "governance", "archive"], default="")
    parser.add_argument("--get", default="", help="Dot-separated field path to query (e.g. controlPlane.vip)")
    parser.add_argument("--default", default="", help="Fallback string when --get field is empty or missing")
    parser.add_argument("--print-json", action="store_true", help="Print resolved JSON payload")
    parser.add_argument("--self-test", action="store_true", help="Run offline unit self-test")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    cfg: Dict[str, Any] = load_cluster_config(args.config or None)
    out: Any = load_policy(args.policy, cfg) if args.policy else cfg
    if args.get:
        val = get_config_value(out, args.get, None)
        if val is None or val == "":
            sys.stdout.write(str(args.default))
            if args.default:
                sys.stdout.write("\n")
            return 0
        if args.print_json or isinstance(val, (dict, list)):
            print(json.dumps(val, ensure_ascii=False))
        elif isinstance(val, bool):
            print("true" if val else "false")
        else:
            print(str(val))
        return 0

    if args.print_json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        meta = cfg.get("_meta") or {}
        print(
            f"OK clusterId={cfg.get('clusterId')} profile={cfg.get('profile')} "
            f"loadedFromFile={meta.get('loadedFromFile')} path={meta.get('configPath')}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
