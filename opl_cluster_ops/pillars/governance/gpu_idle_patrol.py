"""Gentle interactive GPU idle patrol state machine (30m warn / 60m auto-restoring lease convergence)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence, Union

from opl_cluster_ops.core.atomic import MonotonicStateStore

IDLE_LEASE_TRANSITIONS = {
    "active": {"warned", "released"},
    "warned": {"active", "converged", "released"},
    "converged": {"active", "released"},
    "released": set(),
}


class GpuIdlePatrolEngine:
    """Tracks interactive GPU sessions and emits non-destructive warn/converge/restore plans."""

    def __init__(self, governance_policy: Mapping[str, Any], *, state_db_path: Union[str, Path]) -> None:
        self._cfg = dict(governance_policy.get("gpuIdlePatrol") or {})
        self._store = MonotonicStateStore(state_db_path, IDLE_LEASE_TRANSITIONS, terminal_states={"released"})

    def evaluate_leases(
        self,
        sessions: Sequence[Mapping[str, Any]],
        *,
        now_ts: float,
    ) -> List[Dict[str, Any]]:
        if not self._cfg.get("enabled", True):
            return []
        warn_sec = float(self._cfg.get("idleMinutes", 30)) * 60.0
        converge_sec = float(self._cfg.get("graceMinutes", 60)) * 60.0
        floor_pct = float(self._cfg.get("utilThresholdRatio", 0.05)) * 100.0

        actions: List[Dict[str, Any]] = []
        for s in sessions:
            lease_id = str(s["leaseId"])
            ended = bool(s.get("ended", False))
            util_pct = float(s.get("utilPct", 0.0))
            idle_sec = float(s.get("idleDurationSec", 0.0))
            user_id = str(s.get("userId", "unknown"))
            node_id = str(s.get("nodeId", "gpu-node-01"))

            existing = self._store.get(lease_id)
            if ended:
                if existing and existing["state"] != "released":
                    rec = self._store.transition(
                        lease_id,
                        "released",
                        expected_epoch=existing["epoch"],
                        worker_id="gpu-idle-patrol",
                        seal_terminal=True,
                        now_ts=now_ts,
                    )
                    actions.append({"leaseId": lease_id, "userId": user_id, "nodeId": node_id, "action": "seal_released", "state": rec["state"]})
                continue

            rec = self._store.create_or_claim(lease_id, "active", worker_id="gpu-idle-patrol", now_ts=now_ts)
            cur_state = rec["state"]

            # Activity resumed -> auto-restore immediately
            if util_pct >= floor_pct:
                if cur_state in {"warned", "converged"}:
                    rec = self._store.transition(
                        lease_id,
                        "active",
                        expected_epoch=rec["epoch"],
                        worker_id="gpu-idle-patrol",
                        payload_updates={"restoredAt": now_ts},
                        now_ts=now_ts,
                    )
                    actions.append({"leaseId": lease_id, "userId": user_id, "nodeId": node_id, "action": "auto_restore_lease", "state": rec["state"]})
                continue

            if idle_sec >= converge_sec and cur_state in {"warned", "active"}:
                if cur_state == "active":
                    rec = self._store.transition(lease_id, "warned", expected_epoch=rec["epoch"], worker_id="gpu-idle-patrol", now_ts=now_ts)
                rec = self._store.transition(
                    lease_id,
                    "converged",
                    expected_epoch=rec["epoch"],
                    worker_id="gpu-idle-patrol",
                    payload_updates={"convergedAt": now_ts},
                    now_ts=now_ts,
                )
                actions.append({"leaseId": lease_id, "userId": user_id, "nodeId": node_id, "action": "converge_lease_60m", "state": rec["state"]})
            elif idle_sec >= warn_sec and cur_state == "active":
                rec = self._store.transition(
                    lease_id,
                    "warned",
                    expected_epoch=rec["epoch"],
                    worker_id="gpu-idle-patrol",
                    payload_updates={"warnedAt": now_ts},
                    now_ts=now_ts,
                )
                actions.append({"leaseId": lease_id, "userId": user_id, "nodeId": node_id, "action": "notify_idle_30m", "state": rec["state"]})

        return actions
