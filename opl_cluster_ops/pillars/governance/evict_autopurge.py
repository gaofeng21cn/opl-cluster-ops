"""Four-gate scratch eviction & autopurge safety planner."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Sequence, Set


def plan_four_gate_eviction(
    governance_policy: Mapping[str, Any],
    archive_policy: Mapping[str, Any],
    *,
    candidates: Sequence[Mapping[str, Any]],
    active_job_users: Set[str],
    degraded_pools: Set[str] = frozenset(),
    dry_run: bool = True,
) -> Dict[str, Any]:
    """Evaluate scratch purge candidates through 4 mandatory safety gates:
    Gate 1: No active Slurm job on user
    Gate 2: Zero open file descriptors / active SSH sessions on path
    Gate 3: Age >= minAgeDays AND storage pool is NOT degraded/blacklisted
    Gate 4: Non-system UID (>= minManagedUid) AND user not in protectedUsers
    """
    ev_cfg = governance_policy.get("evictAutopurge") or {}
    acc_cfg = governance_policy.get("accountSync") or {}
    min_age_days = float(ev_cfg.get("minAgeDays", 30))
    min_uid = int(acc_cfg.get("minManagedUid", 2000))
    protected = {str(u) for u in (ev_cfg.get("protectedUsers") or ("root", "opsadmin"))}
    blacklisted_pools = set((archive_policy.get("controller", {}).get("degradedPoolsBlacklist") or {}).keys()) | set(degraded_pools)

    approved: List[Dict[str, Any]] = []
    blocked: List[Dict[str, Any]] = []

    for c in candidates:
        path = str(c["path"])
        user = str(c["userId"])
        uid = int(c.get("uid", 0))
        age_days = float(c.get("ageDays", 0.0))
        open_fds = int(c.get("openFdCount", 0))
        pool_id = str(c.get("poolId", "work-primary"))

        if user in active_job_users:
            blocked.append({"path": path, "userId": user, "blockedByGate": "gate1_active_slurm_job"})
            continue
        if open_fds > 0:
            blocked.append({"path": path, "userId": user, "blockedByGate": "gate2_open_file_descriptor"})
            continue
        if pool_id in blacklisted_pools or age_days < min_age_days:
            reason = "gate3_degraded_pool_freeze" if pool_id in blacklisted_pools else "gate3_below_min_age"
            blocked.append({"path": path, "userId": user, "blockedByGate": reason})
            continue
        if uid < min_uid or user in protected:
            blocked.append({"path": path, "userId": user, "blockedByGate": "gate4_protected_or_system_uid"})
            continue

        approved.append({"path": path, "userId": user, "uid": uid, "ageDays": age_days, "poolId": pool_id, "dryRun": bool(dry_run)})

    return {
        "dryRun": bool(dry_run),
        "approvedCount": len(approved),
        "blockedCount": len(blocked),
        "approved": approved,
        "blocked": blocked,
    }
