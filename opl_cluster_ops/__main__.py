"""Command-line entrypoint for `python3 -m opl_cluster_ops`."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional, Sequence

from opl_cluster_ops import __version__
from opl_cluster_ops.cli import cmd_doctor, cmd_init, cmd_render, cmd_run, cmd_serve, cmd_sync, cmd_validate
from opl_cluster_ops.runtime import RUN_REGISTRY, SERVE_REGISTRY


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="opl-cluster-ops",
        description="Zero-dependency declarative control-plane & production runtime engine for research HPC & AI GPU clusters.",
    )
    parser.add_argument("--version", action="version", version=f"opl-cluster-ops {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="Scaffold a declarative private cluster instance repository")
    p_init.add_argument("target_dir", help="Destination directory for the new instance repo")
    p_init.add_argument("--profile", choices=["s", "m", "l", "S", "M", "L"], default="m", help="Cluster profile tier (S/M/L)")
    p_init.add_argument("--cluster-id", default="acme-hpc", help="Lowercase cluster identifier")
    p_init.add_argument("--brand", default="ACME Research Lab", help="Organization display name")
    p_init.add_argument("--hostname", default="hpc.example.test", help="Public portal hostname")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing instance files")

    p_val = sub.add_parser("validate", help="Validate cluster.json, policies, inventory, and zero-secret rules")
    p_val.add_argument("--instance", default=None, help="Path to instance repo root or cluster.json")
    p_val.add_argument(
        "--allow-runtime-secrets",
        action="store_true",
        help="Skip the runtime secrets/ directory (only) when validating a live control-plane checkout",
    )

    p_ren = sub.add_parser("render", help="Deterministically render Prometheus, Alertmanager, systemd, portal overlays, OOD, and HA configs")
    p_ren.add_argument("--instance", default=None, help="Path to instance repo root")
    p_ren.add_argument("--out", required=True, help="Output directory for rendered artifacts")
    p_ren.add_argument("--check", action="store_true", help="Verify existing rendered directory has zero drift without writing")

    p_doc = sub.add_parser("doctor", help="Run runtime, SQLite FTS5, schema, and control-plane readiness diagnostics")
    p_doc.add_argument("--instance", default=None, help="Path to instance repo root")
    p_doc.add_argument("--offline", action="store_true", help="Skip live network/SSH probes")

    p_syn = sub.add_parser("sync", help="Preview or execute control-plane synchronization (defaults strictly to --dry-run)")
    p_syn.add_argument("--instance", default=None, help="Path to instance repo root")
    p_syn.add_argument("--source", default=None, help="Rendered bundle directory (defaults to <instance>/.rendered)")
    mode_grp = p_syn.add_mutually_exclusive_group()
    mode_grp.add_argument("--dry-run", action="store_true", default=True, help="Preview rsync/HA plan without live mutations (default)")
    mode_grp.add_argument("--apply", action="store_true", help="Execute live sync (requires --yes or OPL_CONFIRM_APPLY=1)")
    p_syn.add_argument("--yes", action="store_true", help="Explicit confirmation for --apply")

    p_srv = sub.add_parser(
        "serve",
        help=f"Run persistent production HTTP/UDP services ({', '.join(sorted(SERVE_REGISTRY))})",
    )
    p_srv.add_argument("service", choices=sorted(SERVE_REGISTRY), help="Service name")
    p_srv.add_argument("--instance", default=None, help="Path to instance repo root or cluster.json")

    p_run = sub.add_parser(
        "run",
        help=f"Execute any of the {len(RUN_REGISTRY)} production collection, notify, archive, governance, or edge-stack modules",
    )
    p_run.add_argument("module", choices=sorted(RUN_REGISTRY), help="Production runtime module name")
    p_run.add_argument("--instance", default=None, help="Path to instance repo root or cluster.json")

    return parser


def main(argv: Optional[Sequence[str]] = None, *, allow_exec: bool = False) -> int:
    raw_list: List[str] = list(sys.argv[1:] if argv is None else argv)
    if raw_list and raw_list[0] == "serve":
        return cmd_serve(raw_list[1:], use_exec=allow_exec)
    if raw_list and raw_list[0] == "run":
        return cmd_run(raw_list[1:], use_exec=allow_exec)

    parser = build_parser()
    args = parser.parse_args(raw_list)

    if args.command == "init":
        return cmd_init(
            args.target_dir,
            profile=args.profile,
            cluster_id=args.cluster_id,
            brand=args.brand,
            hostname=args.hostname,
            force=bool(args.force),
        )
    if args.command == "validate":
        return cmd_validate(args.instance, allow_runtime_secrets=bool(args.allow_runtime_secrets))
    if args.command == "render":
        return cmd_render(args.instance, args.out, check_only=bool(args.check))
    if args.command == "doctor":
        return cmd_doctor(args.instance, offline=bool(args.offline))
    if args.command == "sync":
        return cmd_sync(
            args.instance,
            apply_changes=bool(args.apply),
            confirm_yes=bool(args.yes),
            source_dir=args.source,
        )
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main(allow_exec=True))
