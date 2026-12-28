"""Temporary Slurm QoS boost planner with reserved-QoS protection and mandatory expiry."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Mapping, Optional


def plan_qos_boost(
    governance_policy: Mapping[str, Any],
    *,
    user_id: str,
    target_qos: str,
    duration_days: Optional[int] = None,
    now_dt: Optional[datetime] = None,
    dry_run: bool = True,
) -> Dict[str, Any]:
    cfg = governance_policy.get("qosBoost") or {}
    if not cfg.get("enabled", True):
        raise RuntimeError("qosBoost is disabled by governance-policy.json")

    reserved = {str(q) for q in (cfg.get("reservedQos") or ("normal", "ops_bg"))}
    if target_qos in reserved:
        raise ValueError(f"Target QoS {target_qos!r} is in reservedQos ({sorted(reserved)}) and cannot be used as a temporary boost target")

    days = int(duration_days if duration_days is not None else cfg.get("defaultExpiryDays", 3))
    if days < 1 or days > 30:
        raise ValueError(f"Boost duration_days must be between 1 and 30, got {days}")

    anchor = now_dt or datetime.now(timezone.utc)
    expires_at = (anchor + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")

    return {
        "userId": user_id,
        "targetQos": target_qos,
        "durationDays": days,
        "expiresAt": expires_at,
        "dryRun": bool(dry_run),
        "applyArgv": ["sacctmgr", "-i", "modify", "user", f"where", f"name={user_id}", "set", f"QOS+={target_qos}"],
        "rollbackArgv": ["sacctmgr", "-i", "modify", "user", "where", f"name={user_id}", "set", f"QOS-={target_qos}"],
    }
