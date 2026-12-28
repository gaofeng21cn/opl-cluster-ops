"""WAL SQLite usage accounting & Cost Ledger Contract v2 builder."""

from __future__ import annotations

import contextlib
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Union

from opl_cluster_ops.core.atomic import open_wal_sqlite
from opl_cluster_ops.core.schema_validator import validate_json_schema


class CostLedgerStore:
    """WAL SQLite usage accounting store enforcing SE-R3 pragmas and hot composite indexes."""

    def __init__(self, db_path: Union[str, Path]) -> None:
        self._db_path = Path(db_path)
        self._init_schema()

    def _init_schema(self) -> None:
        conn = open_wal_sqlite(self._db_path)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS usage_samples (
                    sample_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    display_name TEXT NOT NULL,
                    recorded_ts INTEGER NOT NULL,
                    gpu_hours REAL NOT NULL DEFAULT 0.0,
                    idle_gpu_hours REAL NOT NULL DEFAULT 0.0,
                    cpu_core_hours REAL NOT NULL DEFAULT 0.0,
                    storage_gib REAL NOT NULL DEFAULT 0.0
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_usage_samples_user_ts ON usage_samples(user_id, recorded_ts);"
            )
            conn.execute("COMMIT;")
        except BaseException:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def record_sample(
        self,
        *,
        sample_id: str,
        user_id: str,
        display_name: str,
        recorded_ts: int,
        gpu_hours: float = 0.0,
        idle_gpu_hours: float = 0.0,
        cpu_core_hours: float = 0.0,
        storage_gib: float = 0.0,
    ) -> None:
        conn = open_wal_sqlite(self._db_path)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                INSERT INTO usage_samples(sample_id, user_id, display_name, recorded_ts, gpu_hours, idle_gpu_hours, cpu_core_hours, storage_gib)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(sample_id) DO UPDATE SET
                    gpu_hours = excluded.gpu_hours,
                    idle_gpu_hours = excluded.idle_gpu_hours,
                    cpu_core_hours = excluded.cpu_core_hours,
                    storage_gib = excluded.storage_gib;
                """,
                (sample_id, user_id, display_name, int(recorded_ts), float(gpu_hours), float(idle_gpu_hours), float(cpu_core_hours), float(storage_gib)),
            )
            conn.execute("COMMIT;")
        except BaseException:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def summarize_window(self, since_ts: int) -> List[Dict[str, Any]]:
        conn = open_wal_sqlite(self._db_path)
        try:
            rows = conn.execute(
                """
                SELECT user_id,
                       MAX(display_name) AS display_name,
                       SUM(gpu_hours) AS gpu_hours,
                       SUM(idle_gpu_hours) AS idle_gpu_hours,
                       SUM(cpu_core_hours) AS cpu_core_hours,
                       MAX(storage_gib) AS storage_gib
                FROM usage_samples
                WHERE recorded_ts >= ?
                GROUP BY user_id
                ORDER BY user_id ASC;
                """,
                (int(since_ts),),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()


def build_cost_ledger_v2(
    cluster_cfg: Mapping[str, Any],
    *,
    user_summaries: Sequence[Mapping[str, Any]],
    storage_volumes: Sequence[Mapping[str, Any]],
    gpu_hour_rate: float = 12.0,
    cpu_core_hour_rate: float = 0.08,
    storage_gib_monthly_rate: float = 0.05,
    currency: str = "CNY",
    currency_symbol: str = "¥",
    collected_at: Optional[str] = None,
    collector_host: Optional[str] = None,
) -> Dict[str, Any]:
    now_iso = collected_at or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    cp_hosts = cluster_cfg.get("controlPlane", {}).get("hosts") or ["ctrl-01"]
    dns_dom = cluster_cfg.get("domain", {}).get("internalDnsDomain", "cluster.example.test")
    eff_collector = collector_host or f"{cp_hosts[0]}.{dns_dom}"

    user_resources: List[Dict[str, Any]] = []
    by_user_7d: Dict[str, Dict[str, Any]] = {}
    grand_total = 0.0

    for u in user_summaries:
        uid = str(u["user_id"])
        disp = str(u.get("display_name", uid))
        g_hrs = float(u.get("gpu_hours", 0.0))
        idle_hrs = float(u.get("idle_gpu_hours", 0.0))
        c_hrs = float(u.get("cpu_core_hours", 0.0))
        s_gib = float(u.get("storage_gib", 0.0))

        gpu_cost = round(g_hrs * gpu_hour_rate, 2)
        idle_waste = round(idle_hrs * gpu_hour_rate, 2)
        cpu_cost = round(c_hrs * cpu_core_hour_rate, 2)
        stor_cost = round(s_gib * storage_gib_monthly_rate, 2)
        tot_cost = round(gpu_cost + cpu_cost + stor_cost, 2)
        grand_total = round(grand_total + tot_cost, 2)

        bill_7d = {
            "totalYuan": tot_cost,
            "gpuYuan": gpu_cost,
            "cpuYuan": cpu_cost,
            "storageMonthlyYuan": stor_cost,
            "idleGpuWasteYuan": idle_waste,
        }
        by_user_7d[uid] = bill_7d
        user_resources.append(
            {
                "userId": uid,
                "userKey": uid,
                "account": uid,
                "user": disp,
                "displayName": disp,
                "cpuCoresUsed": float(u.get("cpuCoresUsed", 0.0)),
                "memUsedGib": float(u.get("memUsedGib", 0.0)),
                "gpuCards": int(u.get("gpuCards", 0)),
                "aiCardCount": int(u.get("gpuCards", 0)),
                "gpuVramGib": float(u.get("gpuVramGib", 0.0)),
                "aiVramUsedGib": float(u.get("gpuVramGib", 0.0)),
                "storageUsedGib": s_gib,
                "billing": {"7d": bill_7d},
            }
        )

    ledger: Dict[str, Any] = {
        "schemaVersion": 2,
        "collectedAt": now_iso,
        "collectorHost": eff_collector,
        "domains": {
            "ledger": {"status": "ok", "collectedAt": now_iso, "ageSec": 0, "staleAfterSec": 1800, "error": ""},
            "storageFacts": {"status": "ok", "collectedAt": now_iso, "ageSec": 0, "staleAfterSec": 1200, "error": ""},
            "tokenSync": {"status": "ok", "collectedAt": now_iso, "ageSec": 0, "staleAfterSec": 1800, "error": ""},
        },
        "storageVolumes": [dict(v) for v in storage_volumes],
        "userResources": user_resources,
        "cloudCost": {
            "currency": currency,
            "currencySymbol": currency_symbol,
            "defaultWindow": "7d",
            "windows": {
                "7d": {
                    "summary": {"personalTotalYuan": grand_total},
                    "byUser": by_user_7d,
                }
            },
        },
    }
    validate_json_schema(ledger, schema_name="cost-ledger.v2")
    return ledger
