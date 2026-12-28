"""Policy-driven Archive v2 cold sealing controller & small-file remediation state machine.

Key Closure #2 (ADR-10): Zero private path/project filter strings. All categories, exclusions,
capacity caps (`maxPoolCapPct`), and degraded-pool blacklists come strictly from `archive-policy.json`.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Union

from opl_cluster_ops.core.atomic import MonotonicStateStore, atomic_write_bytes, atomic_write_json


class ArchiveCapacityGuardError(RuntimeError):
    """Raised when target archive pool exceeds `maxPoolCapPct`."""


class ArchiveDegradedPoolError(RuntimeError):
    """Raised when source or target storage pool is degraded or blacklisted."""


class ArchiveRollbackError(RuntimeError):
    """Raised when an incoming manifest epoch is older than the committed bundle epoch."""


SMALLFILE_TRANSITIONS = {
    "discovered": {"staged"},
    "staged": {"packed"},
    "packed": {"verified"},
    "verified": {"switched"},
    "switched": {"cleaned"},
    "cleaned": set(),
}


def plan_cold_archive_bundle(
    cluster_cfg: Mapping[str, Any],
    archive_policy: Mapping[str, Any],
    *,
    bundle_id: str,
    category: str,
    source_dir: str,
    target_pool_id: str,
    target_pool_used_pct: float,
    target_pool_health: str = "ONLINE",
    manifest_epoch: int = 1,
    existing_manifest_epoch: int = 0,
    dry_run: bool = True,
) -> Dict[str, Any]:
    ctrl = archive_policy.get("controller") or {}
    allowed_cats = list(ctrl.get("categories") or ())
    if allowed_cats and category not in allowed_cats:
        raise ValueError(f"Archive category {category!r} not in allowed policy categories {allowed_cats}")

    blacklist = ctrl.get("degradedPoolsBlacklist") or {}
    if target_pool_id in blacklist or target_pool_health.upper() not in {"ONLINE", "OK", "HEALTHY"}:
        raise ArchiveDegradedPoolError(
            f"Target pool {target_pool_id!r} is degraded or blacklisted (health={target_pool_health!r})"
        )

    max_cap = int(ctrl.get("maxPoolCapPct", 80))
    if float(target_pool_used_pct) >= float(max_cap):
        raise ArchiveCapacityGuardError(
            f"Target pool {target_pool_id!r} usage {target_pool_used_pct:.1f}% >= maxPoolCapPct {max_cap}%"
        )

    if int(manifest_epoch) <= int(existing_manifest_epoch):
        raise ArchiveRollbackError(
            f"Anti-rollback triggered for {bundle_id!r}: incoming epoch {manifest_epoch} <= committed {existing_manifest_epoch}"
        )

    arch_root = str(cluster_cfg.get("paths", {}).get("archiveRoot", "/pool/archive")).rstrip("/")
    sqsh_path = f"{arch_root}/{category}/{bundle_id}.sqsh"
    manifest_path = f"{arch_root}/{category}/{bundle_id}.manifest.json"
    excludes = [str(x) for x in (ctrl.get("excludeGlobs") or ())]
    mksquashfs_argv = ["mksquashfs", source_dir, sqsh_path, "-comp", "zstd", "-noappend"]
    for pat in excludes:
        mksquashfs_argv.extend(["-wildcards", "-e", pat])

    return {
        "bundleId": bundle_id,
        "category": category,
        "manifestEpoch": int(manifest_epoch),
        "sourceDir": source_dir,
        "targetPoolId": target_pool_id,
        "squashfsPath": sqsh_path,
        "manifestPath": manifest_path,
        "dryRun": bool(dry_run),
        "mksquashfsArgv": mksquashfs_argv,
    }


class SmallfileRemediator:
    """Six-stage small-file squashfs remediation enforcing SM-R3 readback before source cleanup."""

    def __init__(self, state_db_path: Union[str, Path]) -> None:
        self._store = MonotonicStateStore(state_db_path, SMALLFILE_TRANSITIONS, terminal_states={"cleaned"})

    def execute_verified_pack_and_seal(
        self,
        job_id: str,
        *,
        source_payload: bytes,
        bundle_output_path: Union[str, Path],
        manifest_output_path: Union[str, Path],
        worker_id: str = "smallfile-worker",
        now_ts: Optional[float] = None,
    ) -> Dict[str, Any]:
        rec = self._store.create_or_claim(job_id, "discovered", worker_id=worker_id, now_ts=now_ts)
        rec = self._store.transition(job_id, "staged", expected_epoch=rec["epoch"], worker_id=worker_id, now_ts=now_ts)

        bundle_path = atomic_write_bytes(bundle_output_path, source_payload)
        digest = hashlib.sha256(source_payload).hexdigest()
        atomic_write_json(manifest_output_path, {"jobId": job_id, "sha256": digest, "bytes": len(source_payload)})

        rec = self._store.transition(job_id, "packed", expected_epoch=rec["epoch"], worker_id=worker_id, now_ts=now_ts)
        # SM-R3: verify readback & exact SHA-256 receipt before advancing watermark to verified/switched/cleaned
        rec = self._store.transition(
            job_id,
            "verified",
            expected_epoch=rec["epoch"],
            worker_id=worker_id,
            watermark=f"verified:{digest[:16]}",
            readback_path=bundle_path,
            expected_sha256=digest,
            now_ts=now_ts,
        )
        rec = self._store.transition(job_id, "switched", expected_epoch=rec["epoch"], worker_id=worker_id, now_ts=now_ts)
        rec = self._store.transition(
            job_id,
            "cleaned",
            expected_epoch=rec["epoch"],
            worker_id=worker_id,
            watermark=f"cleaned:{digest[:16]}",
            readback_path=bundle_path,
            expected_sha256=digest,
            now_ts=now_ts,
        )
        return rec
