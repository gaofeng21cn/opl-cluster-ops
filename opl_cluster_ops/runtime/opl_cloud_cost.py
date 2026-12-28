#!/usr/bin/env python3
"""OplCluster 等效云计算成本计量与时间积分核算引擎（标准库零依赖）。

核心能力：
1. SQLite WAL 时序账本（SE-R3 四件套 + 单事务原子写入）：
   - 按 15 分钟节流记录每位成员的共享热池 / 本地高速盘容量快照；
   - 按 2 分钟采集心跳累加非公共推理 GPU 低算力空占（<=5% 利用率）卡时；
   - 自动淘汰 400 天前原始采样（SE-R5 有界存储）。
2. 存储容量 × 时长精确梯形积分：
   - 对已落盘时序窗口做精确梯形积分，输出 GiB·天 / TiB·天；
   - 对账本启用前（不早于 Slurm 记账起始且最多回溯 7 天）的首日窗口缺口，
     采用最早一次实测在盘快照按天折算并如实标注实测天数与估算天数。
3. Slurm `sacct` 多时间窗切分核算：
   - 同一次单调用拉取全量作业并按 `近 7 天 / 本月 / 近 30 天 / 累计` 精确切分重叠时长；
   - GPU 作业按卡型折算（含宿主机 CPU/RAM），纯 CPU 作业按核时 + 超配内存折算，绝不重复计费。
4. 零云厂商命名输出：对外字段与文案统一使用“云计算成本”口径。
"""

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import datetime as dt
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)
import opl_cluster_config  # noqa: E402

REPO_ROOT = os.path.dirname(SCRIPT_DIR)
_CLUSTER_CFG = opl_cluster_config.load_cluster_config()
_TELEM_PATHS = ((_CLUSTER_CFG.get("telemetry") or {}).get("paths")) or {}
DEFAULT_RATES_PATH = str(
    opl_cluster_config.resolve_instance_path(
        _TELEM_PATHS.get("ratesFile") or os.path.join("inventory", "cloud-cost-rates.json"),
        _CLUSTER_CFG,
    )
)
DEFAULT_IDENTITY_MAP_PATH = str(
    opl_cluster_config.resolve_instance_path(
        _TELEM_PATHS.get("oodIdentityMapFile") or os.path.join("inventory", "ood-identity-map.json"),
        _CLUSTER_CFG,
    )
)
FALLBACK_IDENTITY_MAP_PATH = os.path.join(os.sep, "etc", "opl-ood-identity-map.json")
DEFAULT_LEDGER_DB = str(
    _TELEM_PATHS.get("meteringDb")
    or os.path.join(os.sep, "var", "lib", "%s-metering" % (_CLUSTER_CFG.get("clusterId") or "opl-cluster"), "usage-ledger.db")
)
CST_TZ = dt.timezone(dt.timedelta(hours=8))

DEFAULT_RATES = {
    "currency": "CNY",
    "currencySymbol": "¥",
    "monthDays": 30.0,
    "compute": {
        "cpuCoreHour": 0.25,
        "memBaseGibPerCore": 4.0,
        "memExtraGibHour": 0.02,
        "gpuHour": {
            "a100": 25.0,
            "ppu": 18.0,
            "pro6000": 18.0,
            "rtx3090": 6.0,
            "default": 18.0,
        },
    },
    "storageGibMonth": {
        "shared_hot": 0.35,
        "local_fast": 0.50,
        "cold_archive": 0.033,
    },
    "token": {
        "usdToCny": 7.2,
    },
}

WINDOW_DEFS = (
    ("7d", "近 7 天"),
    ("month", "本月"),
    ("30d", "近 30 天"),
    ("all", "累计"),
)


def load_rates(rates_path=None):
    path = rates_path or DEFAULT_RATES_PATH
    cfg = json.loads(json.dumps(DEFAULT_RATES))
    if path and os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict):
                for k in ("currency", "currencySymbol", "monthDays"):
                    if k in loaded:
                        cfg[k] = loaded[k]
                if isinstance(loaded.get("compute"), dict):
                    for k, v in loaded["compute"].items():
                        if k == "gpuHour" and isinstance(v, dict):
                            cfg["compute"]["gpuHour"].update(v)
                        else:
                            cfg["compute"][k] = v
                if isinstance(loaded.get("storageGibMonth"), dict):
                    cfg["storageGibMonth"].update(loaded["storageGibMonth"])
                if isinstance(loaded.get("token"), dict):
                    cfg["token"].update(loaded["token"])
        except Exception as exc:
            sys.stderr.write("[opl-cloud-cost] WARN: failed to load rates %s: %s\n" % (path, exc))
    return cfg


def open_ledger_db(db_path):
    """Open SQLite connection with production pragmas (SE-R3)."""
    parent = os.path.dirname(os.path.abspath(db_path)) if db_path != ":memory:" else ""
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


def ensure_ledger_schema(conn):
    conn.execute(
        "CREATE TABLE IF NOT EXISTS meta ("
        "  key TEXT PRIMARY KEY,"
        "  value TEXT NOT NULL"
        ");"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS storage_samples ("
        "  ts INTEGER NOT NULL,"
        "  user_id TEXT NOT NULL,"
        "  shared_gib REAL NOT NULL,"
        "  local_gib REAL NOT NULL,"
        "  PRIMARY KEY (ts, user_id)"
        ");"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_storage_user_ts "
        "ON storage_samples (user_id, ts);"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS gpu_hold_samples ("
        "  ts INTEGER NOT NULL,"
        "  user_id TEXT NOT NULL,"
        "  gpu_model TEXT NOT NULL,"
        "  hold_cards REAL NOT NULL,"
        "  interval_sec REAL NOT NULL,"
        "  PRIMARY KEY (ts, user_id, gpu_model)"
        ");"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_gpu_hold_user_ts "
        "ON gpu_hold_samples (user_id, ts);"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS gpu_observed_samples ("
        "  ts INTEGER NOT NULL,"
        "  user_id TEXT NOT NULL,"
        "  gpu_model TEXT NOT NULL,"
        "  cards REAL NOT NULL,"
        "  interval_sec REAL NOT NULL,"
        "  PRIMARY KEY (ts, user_id, gpu_model)"
        ");"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_gpu_obs_user_ts "
        "ON gpu_observed_samples (user_id, ts);"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS slurm_jobs_cache ("
        "  job_id TEXT PRIMARY KEY,"
        "  user_id TEXT NOT NULL,"
        "  start_ts REAL NOT NULL,"
        "  end_ts REAL NOT NULL,"
        "  elapsed_sec REAL NOT NULL,"
        "  cpus INTEGER NOT NULL,"
        "  mem_gb REAL NOT NULL,"
        "  gpu_cnt INTEGER NOT NULL,"
        "  gpu_model TEXT NOT NULL"
        ");"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_slurm_jobs_end "
        "ON slurm_jobs_cache (end_ts);"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS slurm_archive_rollup ("
        "  user_id TEXT NOT NULL,"
        "  gpu_model TEXT NOT NULL,"
        "  cpu_core_hours REAL NOT NULL,"
        "  mem_extra_gb_hours REAL NOT NULL,"
        "  gpu_hours REAL NOT NULL,"
        "  jobs_count INTEGER NOT NULL,"
        "  PRIMARY KEY (user_id, gpu_model)"
        ");"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS gateway_token_windows ("
        "  win_key TEXT NOT NULL,"
        "  user_id TEXT NOT NULL,"
        "  cost_usd REAL NOT NULL,"
        "  requests INTEGER NOT NULL,"
        "  total_tokens INTEGER NOT NULL,"
        "  PRIMARY KEY (win_key, user_id)"
        ");"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS gateway_token_daily ("
        "  day_cst TEXT NOT NULL,"
        "  user_id TEXT NOT NULL,"
        "  cost_usd REAL NOT NULL,"
        "  requests INTEGER NOT NULL,"
        "  total_tokens INTEGER NOT NULL,"
        "  PRIMARY KEY (day_cst, user_id)"
        ");"
    )
    conn.execute(
        "CREATE TABLE IF NOT EXISTS daily_usage_rollup ("
        "  day_cst TEXT NOT NULL,"
        "  day_start_ts INTEGER NOT NULL,"
        "  user_id TEXT NOT NULL,"
        "  shared_gib_days REAL NOT NULL,"
        "  local_gib_days REAL NOT NULL,"
        "  gpu_hold_json TEXT NOT NULL,"
        "  gpu_obs_json TEXT NOT NULL,"
        "  PRIMARY KEY (day_cst, user_id)"
        ");"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_daily_rollup_start_ts "
        "ON daily_usage_rollup (day_start_ts);"
    )


def load_identity_map(map_path=None):
    """Load explicit external email -> POSIX username allowlist."""
    candidates = []
    if map_path:
        candidates.append(map_path)
    candidates.extend([DEFAULT_IDENTITY_MAP_PATH, FALLBACK_IDENTITY_MAP_PATH])
    for cand in candidates:
        if not cand or not os.path.isfile(cand):
            continue
        try:
            with open(cand, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            exact = data.get("exactMappings")
            if isinstance(exact, dict):
                out = {}
                for k, v in exact.items():
                    ek = str(k or "").strip().lower()
                    pv = str(v or "").strip()
                    if ek and pv:
                        out[ek] = pv
                if out:
                    return out
        except Exception as exc:
            sys.stderr.write("[opl-cloud-cost] WARN: failed to load identity map %s: %s\n" % (cand, exc))
    return {}


def sync_gateway_token_usage(
    db_path,
    now_epoch,
    identity_map,
    gateway_url="",
    gateway_token="",
    proxy_url="",
    min_interval_sec=300,
    timeout_sec=8.0,
    aliases=None,
    excluded_users=None,
    retention_days=400,
    payload_override=None,
):
    """Fetch aggregated Gateway token usage outside SQLite lock and persist atomically (Fail-Open)."""
    if not db_path or not identity_map:
        return {"synced": False, "reason": "disabled"}
    if payload_override is None and (not gateway_url or not gateway_token):
        return {"synced": False, "reason": "unconfigured"}

    now_i = int(round(float(now_epoch)))
    if payload_override is None and os.path.isfile(db_path):
        conn_chk = None
        try:
            conn_chk = open_ledger_db(db_path)
            ensure_ledger_schema(conn_chk)
            last_ts = _get_meta_int(conn_chk, "last_gateway_sync_ts")
            if last_ts is not None and (now_i - last_ts) < int(min_interval_sec):
                return {"synced": False, "reason": "throttled"}
        except Exception as exc:
            sys.stderr.write("[opl-cloud-cost] WARN: gateway throttle check failed: %s\n" % exc)
        finally:
            if conn_chk is not None:
                try:
                    conn_chk.close()
                except Exception:
                    pass

    payload = payload_override
    if payload is None:
        try:
            req = urllib.request.Request(
                gateway_url,
                headers={
                    "Authorization": "Bearer %s" % gateway_token,
                    "Accept": "application/json",
                    "User-Agent": "opl-cloud-cost/1",
                },
            )
            if proxy_url:
                opener = urllib.request.build_opener(
                    urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
                )
            else:
                opener = urllib.request.build_opener()
            with opener.open(req, timeout=float(timeout_sec)) as resp:
                if getattr(resp, "status", 200) != 200:
                    raise RuntimeError("HTTP %s" % getattr(resp, "status", "error"))
                payload = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:
            sys.stderr.write("[opl-cloud-cost] WARN: gateway token usage fetch failed (keeping cached ledger): %s\n" % str(exc)[:180])
            return {"synced": False, "reason": "fetch_error"}

    if not isinstance(payload, dict) or not isinstance(payload.get("windows"), dict):
        sys.stderr.write("[opl-cloud-cost] WARN: gateway token usage payload invalid (keeping cached ledger)\n")
        return {"synced": False, "reason": "invalid_payload"}

    alias_map = aliases or {}
    excluded_set = set(excluded_users or ())
    norm_id_map = {str(k).strip().lower(): str(v).strip() for k, v in identity_map.items() if k and v}

    win_agg = {}
    for win_key, _ in WINDOW_DEFS:
        raw_map = payload["windows"].get(win_key)
        if not isinstance(raw_map, dict):
            continue
        for raw_em, rec in raw_map.items():
            em = str(raw_em or "").strip().lower()
            if em not in norm_id_map or not isinstance(rec, dict):
                continue
            posix_u = norm_id_map[em]
            norm_u = alias_map.get(posix_u, posix_u)
            if not norm_u or norm_u in excluded_set or posix_u in excluded_set:
                continue
            cost_usd = max(0.0, float(rec.get("costUsd") or 0.0))
            reqs = max(0, int(rec.get("requests") or 0))
            toks = max(0, int(rec.get("totalTokens") or 0))
            if cost_usd <= 0.0 and reqs <= 0 and toks <= 0:
                continue
            acc = win_agg.setdefault((win_key, norm_u), [0.0, 0, 0])
            acc[0] += cost_usd
            acc[1] += reqs
            acc[2] += toks

    daily_agg = {}
    for item in payload.get("daily") or []:
        if not isinstance(item, dict):
            continue
        em = str(item.get("email") or "").strip().lower()
        day = str(item.get("day") or "").strip()
        if not day or em not in norm_id_map:
            continue
        posix_u = norm_id_map[em]
        norm_u = alias_map.get(posix_u, posix_u)
        if not norm_u or norm_u in excluded_set or posix_u in excluded_set:
            continue
        cost_usd = max(0.0, float(item.get("costUsd") or 0.0))
        reqs = max(0, int(item.get("requests") or 0))
        toks = max(0, int(item.get("totalTokens") or 0))
        if cost_usd <= 0.0 and reqs <= 0 and toks <= 0:
            continue
        acc = daily_agg.setdefault((day, norm_u), [0.0, 0, 0])
        acc[0] += cost_usd
        acc[1] += reqs
        acc[2] += toks

    synced_at = str(payload.get("generatedAt") or _format_iso_cst(now_i))
    cutoff_day = dt.datetime.fromtimestamp(now_i - int(retention_days) * 86400, tz=CST_TZ).strftime("%Y-%m-%d")

    conn = None
    try:
        conn = open_ledger_db(db_path)
        ensure_ledger_schema(conn)
        conn.execute("BEGIN IMMEDIATE;")
        conn.execute("DELETE FROM gateway_token_windows;")
        if win_agg:
            conn.executemany(
                "INSERT INTO gateway_token_windows (win_key, user_id, cost_usd, requests, total_tokens) "
                "VALUES (?, ?, ?, ?, ?)",
                [(wk, uid, round(vals[0], 4), int(vals[1]), int(vals[2])) for (wk, uid), vals in sorted(win_agg.items())],
            )
        if daily_agg:
            conn.executemany(
                "INSERT INTO gateway_token_daily (day_cst, user_id, cost_usd, requests, total_tokens) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(day_cst, user_id) DO UPDATE SET "
                "  cost_usd = excluded.cost_usd,"
                "  requests = excluded.requests,"
                "  total_tokens = excluded.total_tokens",
                [(d_k, uid, round(vals[0], 4), int(vals[1]), int(vals[2])) for (d_k, uid), vals in sorted(daily_agg.items())],
            )
        conn.execute("DELETE FROM gateway_token_daily WHERE day_cst < ?", (cutoff_day,))
        _set_meta(conn, "last_gateway_sync_ts", now_i)
        _set_meta(conn, "gateway_synced_at", synced_at)
        conn.execute("COMMIT;")
        return {"synced": True, "windowRows": len(win_agg), "dailyRows": len(daily_agg), "syncedAt": synced_at}
    except Exception as exc:
        if conn is not None:
            try:
                conn.execute("ROLLBACK;")
            except Exception:
                pass
        sys.stderr.write("[opl-cloud-cost] WARN: gateway ledger write failed: %s\n" % exc)
        return {"synced": False, "reason": "db_error"}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def load_gateway_token_data(db_path, conn=None, include_daily=False, min_day_cst=None):
    """Load cached Gateway token window aggregates, last sync timestamp, and optional daily rows."""
    out = {}
    synced_at = None
    daily_by_day = {}
    if conn is None and (not db_path or not os.path.isfile(db_path)):
        return (out, synced_at, daily_by_day) if include_daily else (out, synced_at)
    owns_conn = conn is None
    c = conn
    try:
        if owns_conn:
            c = open_ledger_db(db_path)
            ensure_ledger_schema(c)
        row_sa = c.execute("SELECT value FROM meta WHERE key = 'gateway_synced_at'").fetchone()
        if row_sa and row_sa[0]:
            synced_at = str(row_sa[0])
        for wk, uid, cost_usd, reqs, toks in c.execute(
            "SELECT win_key, user_id, cost_usd, requests, total_tokens FROM gateway_token_windows"
        ):
            out.setdefault(str(wk), {})[str(uid)] = {
                "costUsd": float(cost_usd),
                "requests": int(reqs),
                "totalTokens": int(toks),
            }
        if include_daily:
            if min_day_cst:
                d_rows = c.execute(
                    "SELECT day_cst, user_id, cost_usd, requests, total_tokens "
                    "FROM gateway_token_daily WHERE day_cst >= ? ORDER BY day_cst ASC",
                    (str(min_day_cst),),
                ).fetchall()
            else:
                d_rows = c.execute(
                    "SELECT day_cst, user_id, cost_usd, requests, total_tokens "
                    "FROM gateway_token_daily ORDER BY day_cst ASC"
                ).fetchall()
            for d_str, uid, cost_usd, reqs, toks in d_rows:
                daily_by_day.setdefault(str(d_str), {})[str(uid)] = {
                    "costUsd": float(cost_usd),
                    "requests": int(reqs),
                    "totalTokens": int(toks),
                }
    except Exception as exc:
        sys.stderr.write("[opl-cloud-cost] WARN: gateway ledger read failed: %s\n" % exc)
    finally:
        if owns_conn and c is not None:
            try:
                c.close()
            except Exception:
                pass
    if include_daily:
        return out, synced_at, daily_by_day
    return out, synced_at


def _get_meta_int(conn, key):
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    if row and str(row[0]).strip().isdigit():
        return int(str(row[0]).strip())
    return None


def _set_meta(conn, key, value):
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, str(value)),
    )


def record_samples(
    db_path,
    now_epoch,
    user_storage_map,
    gpu_hold_observations=None,
    gpu_observed_observations=None,
    min_storage_interval_sec=900,
    retention_days=400,
    conn=None,
    max_gpu_interval_sec=300.0,
):
    """Record throttled storage snapshots and 2-min GPU idle-hold & active occupancy observations."""
    if not db_path and conn is None:
        return {"recorded": False, "reason": "disabled"}

    now_i = int(round(float(now_epoch)))
    owns_conn = conn is None
    try:
        if owns_conn:
            conn = open_ledger_db(db_path)
            ensure_ledger_schema(conn)
        conn.execute("BEGIN IMMEDIATE;")

        started_ts = _get_meta_int(conn, "metering_started_epoch")
        if started_ts is None:
            started_ts = now_i
            _set_meta(conn, "metering_started_epoch", started_ts)

        last_stor_ts = _get_meta_int(conn, "last_storage_sample_ts")
        last_gpu_ts = _get_meta_int(conn, "last_gpu_sample_ts")

        wrote_storage = False
        if last_stor_ts is None or (now_i - last_stor_ts) >= int(min_storage_interval_sec):
            # Include any active user currently known plus users from the most recent sample who dropped to 0
            known_prev = set()
            if last_stor_ts is not None:
                for row in conn.execute(
                    "SELECT user_id FROM storage_samples WHERE ts = ? AND (shared_gib > 0 OR local_gib > 0)",
                    (last_stor_ts,),
                ):
                    known_prev.add(str(row[0]))

            rows_to_write = []
            all_uids = set(user_storage_map.keys()) | known_prev
            for uid in sorted(all_uids):
                sh, lo = user_storage_map.get(uid, (0.0, 0.0))
                rows_to_write.append((now_i, uid, round(max(0.0, float(sh)), 3), round(max(0.0, float(lo)), 3)))

            if rows_to_write:
                conn.executemany(
                    "INSERT INTO storage_samples (ts, user_id, shared_gib, local_gib) "
                    "VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(ts, user_id) DO UPDATE SET "
                    "  shared_gib = excluded.shared_gib, "
                    "  local_gib = excluded.local_gib",
                    rows_to_write,
                )
            _set_meta(conn, "last_storage_sample_ts", now_i)
            wrote_storage = True

            cutoff = now_i - int(retention_days) * 86400
            conn.execute("DELETE FROM storage_samples WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM gpu_hold_samples WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM gpu_observed_samples WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM daily_usage_rollup WHERE day_start_ts < ?", (cutoff,))

        interval_sec = 120.0 if last_gpu_ts is None else min(max(0.0, float(now_i - last_gpu_ts)), float(max_gpu_interval_sec))
        _set_meta(conn, "last_gpu_sample_ts", now_i)

        wrote_gpu = False
        if gpu_hold_observations and interval_sec > 0.0:
            gpu_rows = []
            for (uid, gmodel), cards in sorted(gpu_hold_observations.items()):
                cval = round(max(0.0, float(cards)), 4)
                if cval > 0.0:
                    gpu_rows.append((now_i, uid, gmodel, cval, round(interval_sec, 1)))
            if gpu_rows:
                conn.executemany(
                    "INSERT INTO gpu_hold_samples (ts, user_id, gpu_model, hold_cards, interval_sec) "
                    "VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(ts, user_id, gpu_model) DO UPDATE SET "
                    "  hold_cards = excluded.hold_cards, "
                    "  interval_sec = excluded.interval_sec",
                    gpu_rows,
                )
                wrote_gpu = True

        wrote_obs = False
        if gpu_observed_observations and interval_sec > 0.0:
            obs_rows = []
            for (uid, gmodel), cards in sorted(gpu_observed_observations.items()):
                cval = round(max(0.0, float(cards)), 4)
                if cval > 0.0:
                    obs_rows.append((now_i, uid, gmodel, cval, round(interval_sec, 1)))
            if obs_rows:
                conn.executemany(
                    "INSERT INTO gpu_observed_samples (ts, user_id, gpu_model, cards, interval_sec) "
                    "VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(ts, user_id, gpu_model) DO UPDATE SET "
                    "  cards = excluded.cards, "
                    "  interval_sec = excluded.interval_sec",
                    obs_rows,
                )
                wrote_obs = True

        conn.execute("COMMIT;")
        return {
            "recorded": True,
            "meteringStartedEpoch": started_ts,
            "wroteStorage": wrote_storage,
            "wroteGpuHold": wrote_gpu,
            "wroteGpuObs": wrote_obs,
        }
    except Exception as exc:
        if conn is not None:
            try:
                conn.execute("ROLLBACK;")
            except Exception:
                pass
        sys.stderr.write("[opl-cloud-cost] WARN: ledger write skipped (%s): %s\n" % (db_path, exc))
        return {"recorded": False, "error": str(exc)[:160]}
    finally:
        if owns_conn and conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _cst_day_start_ts(epoch_val):
    dt_cst = dt.datetime.fromtimestamp(float(epoch_val), tz=CST_TZ)
    return int(dt_cst.replace(hour=0, minute=0, second=0, microsecond=0).timestamp())


def _first_cst_midnight_on_or_after(epoch_val):
    d0 = _cst_day_start_ts(epoch_val)
    return d0 if float(d0) >= float(epoch_val) else (d0 + 86400)


def _integrate_points_subinterval(dedup_pts, seg_start, seg_end):
    """Exact piecewise-linear trapezoidal integral of (shared_gib, local_gib) on [seg_start, seg_end]."""
    if seg_end <= seg_start or not dedup_pts:
        return 0.0, 0.0
    s_a = float(seg_start)
    s_b = float(seg_end)
    prior = [p for p in dedup_pts if p[0] <= s_a]
    inside = [p for p in dedup_pts if s_a < p[0] < s_b]
    post = [p for p in dedup_pts if p[0] >= s_b]

    series = []
    if prior:
        p_last = prior[-1]
        nxt = inside[0] if inside else (post[0] if post else None)
        if nxt is not None:
            sh0, lo0 = _interp_at(p_last, nxt, s_a)
            series.append((s_a, sh0, lo0))
        else:
            series.append((s_a, float(p_last[1]), float(p_last[2])))

    for p in inside:
        series.append((float(p[0]), float(p[1]), float(p[2])))

    if post:
        p_post = post[0]
        if float(p_post[0]) == s_b:
            if series:
                series.append((s_b, float(p_post[1]), float(p_post[2])))
        elif series:
            p_prev = inside[-1] if inside else prior[-1]
            sh1, lo1 = _interp_at(p_prev, p_post, s_b)
            series.append((s_b, sh1, lo1))
    elif series:
        if series[-1][0] < s_b:
            series.append((s_b, float(series[-1][1]), float(series[-1][2])))

    if len(series) < 2:
        return 0.0, 0.0

    sh_gd = 0.0
    lo_gd = 0.0
    for i in range(len(series) - 1):
        t0, sh0, lo0 = series[i]
        t1, sh1, lo1 = series[i + 1]
        dt_d = max(0.0, (t1 - t0) / 86400.0)
        sh_gd += 0.5 * (sh0 + sh1) * dt_d
        lo_gd += 0.5 * (lo0 + lo1) * dt_d
    return sh_gd, lo_gd


def _fetch_storage_points_for_ranges(conn, ranges):
    """Load deduplicated storage_samples only for requested [start_ts, end_ts] intervals plus 1 neighbor each side."""
    merged = []
    for a_raw, b_raw in sorted(ranges, key=lambda x: x[0]):
        a_i = int(a_raw)
        b_i = int(round(float(b_raw))) + 1
        if b_i <= a_i:
            continue
        if merged and a_i <= merged[-1][1] + 3600:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b_i))
        else:
            merged.append((a_i, b_i))

    pts_by_user = {}
    for a_i, b_i in merged:
        for uid, ts_v, sh, lo in conn.execute(
            "SELECT s.user_id, s.ts, s.shared_gib, s.local_gib "
            "FROM storage_samples s "
            "INNER JOIN ("
            "  SELECT user_id, MAX(ts) AS max_ts "
            "  FROM storage_samples WHERE ts < ? GROUP BY user_id"
            ") p ON s.user_id = p.user_id AND s.ts = p.max_ts",
            (a_i,),
        ):
            pts_by_user.setdefault(str(uid), {})[int(ts_v)] = (int(ts_v), float(sh), float(lo))

        for uid, ts_v, sh, lo in conn.execute(
            "SELECT user_id, ts, shared_gib, local_gib "
            "FROM storage_samples WHERE ts >= ? AND ts <= ? ORDER BY user_id, ts ASC",
            (a_i, b_i),
        ):
            pts_by_user.setdefault(str(uid), {})[int(ts_v)] = (int(ts_v), float(sh), float(lo))

        for uid, ts_v, sh, lo in conn.execute(
            "SELECT s.user_id, s.ts, s.shared_gib, s.local_gib "
            "FROM storage_samples s "
            "INNER JOIN ("
            "  SELECT user_id, MIN(ts) AS min_ts "
            "  FROM storage_samples WHERE ts > ? GROUP BY user_id"
            ") n ON s.user_id = n.user_id AND s.ts = n.min_ts",
            (b_i,),
        ):
            pts_by_user.setdefault(str(uid), {})[int(ts_v)] = (int(ts_v), float(sh), float(lo))

    return {uid: [tmap[k] for k in sorted(tmap.keys())] for uid, tmap in pts_by_user.items()}


def _fetch_gpu_rows_for_ranges(conn, table_name, col_name, ranges):
    merged = []
    for a_raw, b_raw in sorted(ranges, key=lambda x: x[0]):
        a_i = int(a_raw)
        b_i = int(round(float(b_raw))) + 1
        if b_i <= a_i:
            continue
        if merged and a_i <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], b_i))
        else:
            merged.append((a_i, b_i))

    seen = {}
    sql = (
        "SELECT ts, user_id, gpu_model, %s, interval_sec "
        "FROM %s WHERE ts >= ? AND ts <= ? ORDER BY ts ASC" % (col_name, table_name)
    )
    for a_i, b_i in merged:
        for ts_v, uid, gm, val, iv in conn.execute(sql, (a_i, b_i)):
            seen[(int(ts_v), str(uid), str(gm))] = (int(ts_v), str(uid), str(gm), float(val), float(iv))
    return [seen[k] for k in sorted(seen.keys())]


def sync_daily_usage_rollups(db_path, now_epoch, conn=None):
    """Materialize sealed CST calendar days (ended >=24h ago) into daily_usage_rollup (SM-R2/SM-R3, SE-R1)."""
    if not db_path and conn is None:
        return 0
    owns_conn = conn is None
    c = conn
    try:
        if owns_conn:
            if not os.path.isfile(db_path):
                return 0
            c = open_ledger_db(db_path)
            ensure_ledger_schema(c)

        started_ts = _get_meta_int(c, "metering_started_epoch")
        if started_ts is None:
            return 0
        first_sealable = _first_cst_midnight_on_or_after(started_ts)
        today_00_cst = _cst_day_start_ts(now_epoch)
        seal_until = int(today_00_cst - 86400)
        if seal_until < first_sealable + 86400:
            return 0

        prev_sealed = _get_meta_int(c, "daily_rollup_sealed_ts")
        unsealed_from = max(first_sealable, prev_sealed if prev_sealed is not None else first_sealable)
        if seal_until <= unsealed_from:
            return 0

        pts_by_user = _fetch_storage_points_for_ranges(c, [(unsealed_from, seal_until)])
        hold_rows = _fetch_gpu_rows_for_ranges(c, "gpu_hold_samples", "hold_cards", [(unsealed_from, seal_until)])
        obs_rows = _fetch_gpu_rows_for_ranges(c, "gpu_observed_samples", "cards", [(unsealed_from, seal_until)])

        hold_by_day_user = {}
        for ts_v, uid, gm, hc, iv in hold_rows:
            if unsealed_from <= ts_v < seal_until:
                d_start = _cst_day_start_ts(ts_v)
                gm_k = gm or "default"
                m_map = hold_by_day_user.setdefault((d_start, uid), {})
                m_map[gm_k] = m_map.get(gm_k, 0.0) + (hc * iv) / 3600.0

        obs_by_day_user = {}
        for ts_v, uid, gm, cd, iv in obs_rows:
            if unsealed_from <= ts_v < seal_until:
                d_start = _cst_day_start_ts(ts_v)
                gm_k = gm or "default"
                m_map = obs_by_day_user.setdefault((d_start, uid), {})
                m_map[gm_k] = m_map.get(gm_k, 0.0) + (cd * iv) / 3600.0

        all_uids = set(pts_by_user.keys()) | set(k[1] for k in hold_by_day_user.keys()) | set(k[1] for k in obs_by_day_user.keys())
        rows_to_upsert = []
        d_cur = unsealed_from
        days_sealed = 0
        while d_cur + 86400 <= seal_until:
            d_end = d_cur + 86400
            day_str = dt.datetime.fromtimestamp(float(d_cur), tz=CST_TZ).strftime("%Y-%m-%d")
            for uid in sorted(all_uids):
                u_pts = pts_by_user.get(uid) or []
                sh_gd, lo_gd = _integrate_points_subinterval(u_pts, d_cur, d_end)
                h_map = hold_by_day_user.get((d_cur, uid)) or {}
                o_map = obs_by_day_user.get((d_cur, uid)) or {}
                if sh_gd <= 1e-6 and lo_gd <= 1e-6 and not h_map and not o_map:
                    continue
                h_json = json.dumps({k: round(v, 6) for k, v in sorted(h_map.items()) if v > 0}, separators=(",", ":"))
                o_json = json.dumps({k: round(v, 6) for k, v in sorted(o_map.items()) if v > 0}, separators=(",", ":"))
                rows_to_upsert.append((day_str, int(d_cur), uid, round(sh_gd, 6), round(lo_gd, 6), h_json, o_json))
            d_cur = d_end
            days_sealed += 1

        c.execute("BEGIN IMMEDIATE;")
        if rows_to_upsert:
            c.executemany(
                "INSERT OR REPLACE INTO daily_usage_rollup "
                "(day_cst, day_start_ts, user_id, shared_gib_days, local_gib_days, gpu_hold_json, gpu_obs_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                rows_to_upsert,
            )
        _set_meta(c, "daily_rollup_sealed_ts", int(seal_until))
        c.execute("COMMIT;")
        return days_sealed
    except Exception as exc:
        if c is not None:
            try:
                c.execute("ROLLBACK;")
            except Exception:
                pass
        sys.stderr.write("[opl-cloud-cost] WARN: daily rollup sync skipped (%s): %s\n" % (db_path, exc))
        return 0
    finally:
        if owns_conn and c is not None:
            try:
                c.close()
            except Exception:
                pass


def load_ledger_window_data(db_path, min_win_start, now_epoch, conn=None, window_starts=None):
    """Read sealed daily rollups + bounded unsealed/boundary raw samples in O(1) hot time."""
    if conn is None and (not db_path or not os.path.isfile(db_path)):
        return None
    owns_conn = conn is None
    c = conn
    try:
        if owns_conn:
            c = open_ledger_db(db_path)
            ensure_ledger_schema(c)
        started_ts = _get_meta_int(c, "metering_started_epoch")
        sealed_to = _get_meta_int(c, "daily_rollup_sealed_ts")
        first_sealable = _first_cst_midnight_on_or_after(started_ts) if started_ts is not None else None

        has_sealed = bool(
            started_ts is not None
            and first_sealable is not None
            and sealed_to is not None
            and sealed_to >= first_sealable + 86400
        )

        daily_rollups = []
        if has_sealed:
            for d_str, d_ts, uid, sh_gd, lo_gd, h_json, o_json in c.execute(
                "SELECT day_cst, day_start_ts, user_id, shared_gib_days, local_gib_days, gpu_hold_json, gpu_obs_json "
                "FROM daily_usage_rollup WHERE day_start_ts >= ? AND day_start_ts < ? ORDER BY day_start_ts ASC",
                (int(min(min_win_start, first_sealable)), int(sealed_to)),
            ):
                try:
                    h_map = json.loads(h_json) if h_json else {}
                except Exception:
                    h_map = {}
                try:
                    o_map = json.loads(o_json) if o_json else {}
                except Exception:
                    o_map = {}
                daily_rollups.append(
                    {
                        "day": str(d_str),
                        "dayStartTs": int(d_ts),
                        "userId": str(uid),
                        "sharedGibDays": float(sh_gd),
                        "localGibDays": float(lo_gd),
                        "gpuHoldByModel": h_map if isinstance(h_map, dict) else {},
                        "gpuObsByModel": o_map if isinstance(o_map, dict) else {},
                    }
                )

            raw_ranges = [(int(sealed_to), float(now_epoch))]
            if started_ts < first_sealable:
                raw_ranges.append((int(min(min_win_start, started_ts)), int(first_sealable)))
            raw_ranges.append((int(started_ts), int(started_ts) + 1))
            for ws in (window_starts or ()):
                ws_f = float(ws)
                if first_sealable < ws_f < sealed_to:
                    b_day = _cst_day_start_ts(ws_f)
                    if b_day < ws_f < b_day + 86400:
                        raw_ranges.append((b_day, b_day + 86400))
            storage_by_user = _fetch_storage_points_for_ranges(c, raw_ranges)
            gpu_holds = _fetch_gpu_rows_for_ranges(c, "gpu_hold_samples", "hold_cards", raw_ranges)
            gpu_obs = _fetch_gpu_rows_for_ranges(c, "gpu_observed_samples", "cards", raw_ranges)
        else:
            raw_ranges = [(int(min_win_start), float(now_epoch))]
            if started_ts is not None and started_ts < min_win_start:
                raw_ranges.append((int(started_ts), int(started_ts) + 1))
            storage_by_user = _fetch_storage_points_for_ranges(c, raw_ranges)
            gpu_holds = _fetch_gpu_rows_for_ranges(c, "gpu_hold_samples", "hold_cards", raw_ranges)
            gpu_obs = _fetch_gpu_rows_for_ranges(c, "gpu_observed_samples", "cards", raw_ranges)

        return {
            "meteringStartedEpoch": started_ts,
            "sealedFromTs": int(first_sealable) if has_sealed else None,
            "sealedToTs": int(sealed_to) if has_sealed else None,
            "dailyRollups": daily_rollups,
            "storageByUser": storage_by_user,
            "gpuHoldRows": gpu_holds,
            "gpuObsRows": gpu_obs,
        }
    except Exception as exc:
        sys.stderr.write("[opl-cloud-cost] WARN: ledger read failed (%s): %s\n" % (db_path, exc))
        return None
    finally:
        if owns_conn and c is not None:
            try:
                c.close()
            except Exception:
                pass


def gpu_rows_iter(rows):
    for row in rows:
        yield row


def _interp_at(p1, p2, target_ts):
    t1, sh1, lo1 = p1
    t2, sh2, lo2 = p2
    if t2 <= t1:
        return float(sh2), float(lo2)
    ratio = max(0.0, min(1.0, float(target_ts - t1) / float(t2 - t1)))
    return sh1 + (sh2 - sh1) * ratio, lo1 + (lo2 - lo1) * ratio


def integrate_user_storage(
    points,
    cur_shared,
    cur_local,
    win_start,
    now_epoch,
    metering_started_epoch,
    billing_floor_epoch,
    max_bootstrap_days=7.0,
):
    """Integrate (shared_gib_days, local_gib_days, tracked_days, est_days) for one user."""
    track_start = max(float(win_start), float(metering_started_epoch))
    now_f = float(now_epoch)

    # 1. Tracked trapezoidal integration on [track_start, now_f]
    sorted_pts = sorted(points or [], key=lambda x: x[0])
    # Deduplicate same timestamp, keeping latest
    dedup_pts = []
    for pt in sorted_pts:
        if dedup_pts and dedup_pts[-1][0] == pt[0]:
            dedup_pts[-1] = pt
        else:
            dedup_pts.append(pt)

    series = []
    prior = [p for p in dedup_pts if p[0] <= track_start]
    after = [p for p in dedup_pts if track_start < p[0] < now_f]

    if prior:
        p_last = prior[-1]
        if after:
            sh0, lo0 = _interp_at(p_last, after[0], track_start)
            series.append((track_start, sh0, lo0))
        else:
            series.append((track_start, float(p_last[1]), float(p_last[2])))
    elif after:
        # User first appeared inside tracked window -> start from first sample (0 before it)
        pass

    for p in after:
        series.append((float(p[0]), float(p[1]), float(p[2])))

    if not series and (cur_shared > 0 or cur_local > 0) and now_f > track_start:
        # No historical DB rows at all (e.g. dry-run without DB or first run)
        series.append((track_start, float(cur_shared), float(cur_local)))

    if series:
        if series[-1][0] < now_f:
            series.append((now_f, float(cur_shared), float(cur_local)))
        else:
            series[-1] = (now_f, float(cur_shared), float(cur_local))

    tracked_shared_gd = 0.0
    tracked_local_gd = 0.0
    for i in range(len(series) - 1):
        t_a, sh_a, lo_a = series[i]
        t_b, sh_b, lo_b = series[i + 1]
        dt_days = max(0.0, (t_b - t_a) / 86400.0)
        tracked_shared_gd += 0.5 * (sh_a + sh_b) * dt_days
        tracked_local_gd += 0.5 * (lo_a + lo_b) * dt_days

    tracked_days = max(0.0, (now_f - track_start) / 86400.0)

    # 2. Pre-ledger Day-1 bootstrap gap [gap_start, metering_started_epoch]
    est_days = 0.0
    est_shared_gd = 0.0
    est_local_gd = 0.0
    if metering_started_epoch > win_start:
        cap_start = float(metering_started_epoch) - max_bootstrap_days * 86400.0
        gap_floor = max(float(win_start), float(billing_floor_epoch or win_start), cap_start)
        if metering_started_epoch > gap_floor:
            est_days = (float(metering_started_epoch) - gap_floor) / 86400.0
            if dedup_pts:
                base_sh, base_lo = float(dedup_pts[0][1]), float(dedup_pts[0][2])
            else:
                base_sh, base_lo = float(cur_shared), float(cur_local)
            est_shared_gd = base_sh * est_days
            est_local_gd = base_lo * est_days

    return {
        "sharedGibDays": tracked_shared_gd + est_shared_gd,
        "localGibDays": tracked_local_gd + est_local_gd,
        "trackedDays": tracked_days,
        "estimatedDays": est_days,
    }


def _parse_slurm_ts(raw_str):
    s = str(raw_str or "").strip()
    if not s or s.lower() in ("unknown", "none", "n/a", "-"):
        return None
    try:
        # Handle YYYY-MM-DDTHH:MM:SS (naive -> CST)
        dt_obj = dt.datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")
        return dt_obj.replace(tzinfo=CST_TZ).timestamp()
    except ValueError:
        return None


def _parse_mem_gb(raw_val):
    s = str(raw_val or "").strip().upper()
    if not s:
        return 0.0
    try:
        if s.endswith("G"):
            return float(s[:-1])
        if s.endswith("M"):
            return float(s[:-1]) / 1024.0
        if s.endswith("T"):
            return float(s[:-1]) * 1024.0
        if s.endswith("K"):
            return float(s[:-1]) / (1024.0 * 1024.0)
        return float(s)
    except ValueError:
        return 0.0


def classify_gpu_model(gpu_token, partition, nodelist):
    combo = ("%s %s %s" % (gpu_token or "", partition or "", nodelist or "")).lower()
    if "ppu" in combo:
        return "ppu"
    if "pro6000" in combo:
        return "pro6000"
    if "a100" in combo:
        return "a100"
    if "3090" in combo:
        return "rtx3090"
    return "default"


def _parse_tres(tres_str):
    mem_gb = 0.0
    typed_gpus = []
    generic_gpus = 0
    for item in str(tres_str or "").split(","):
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k == "mem":
            mem_gb = _parse_mem_gb(v)
        elif k.startswith("gres/gpu:"):
            if v.isdigit() and int(v) > 0:
                typed_gpus.append((k.split(":", 1)[1].strip(), int(v)))
        elif k == "gres/gpu":
            if v.isdigit() and int(v) > 0:
                generic_gpus = int(v)
    if typed_gpus:
        gpu_cnt = sum(cnt for _, cnt in typed_gpus)
        gpu_tok = typed_gpus[0][0]
    else:
        gpu_cnt = generic_gpus
        gpu_tok = ""
    return mem_gb, gpu_cnt, gpu_tok


def compute_window_bounds(now_epoch, earliest_epoch=None):
    now_f = float(now_epoch)
    now_cst = dt.datetime.fromtimestamp(now_f, tz=CST_TZ)
    month_start_cst = now_cst.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    w_7d = now_f - 7.0 * 86400.0
    w_month = month_start_cst.timestamp()
    w_30d = now_f - 30.0 * 86400.0
    w_all = min(float(earliest_epoch) if earliest_epoch else w_7d, w_7d)
    return {
        "7d": (w_7d, now_f),
        "month": (w_month, now_f),
        "30d": (w_30d, now_f),
        "all": (w_all, now_f),
    }


def parse_sacct_jobs(
    sacct_text,
    now_epoch,
    aliases=None,
    excluded_users=None,
):
    """Parse `sacct -D -X -P --noheader -o JobID,User,Partition,State,AllocCPUS,ElapsedRaw,AllocTRES,NodeList,Start,End`, keying requeued segments by JobID@start_ts."""
    alias_map = aliases or {}
    excluded = set(excluded_users or ())
    jobs = []
    earliest_ts = None

    for ln in (sacct_text or "").splitlines():
        s = ln.strip()
        if not s:
            continue
        cols = s.split("|")
        if len(cols) < 10:
            continue
        jid, raw_user, part, state, cpus_s, elap_s, tres, nodes, start_s, end_s = [c.strip() for c in cols[:10]]
        if not raw_user or "." in jid:
            continue
        norm_u = alias_map.get(raw_user, raw_user)
        if not norm_u or norm_u == "root" or norm_u in excluded or norm_u.isdigit():
            continue

        elap_sec = int(elap_s) if elap_s.isdigit() else 0
        if elap_sec <= 0:
            continue
        cpus = int(cpus_s) if cpus_s.isdigit() else 0
        start_ts = _parse_slurm_ts(start_s)
        if start_ts is None:
            continue
        end_ts = _parse_slurm_ts(end_s)
        if end_ts is None or end_ts < start_ts:
            end_ts = min(float(now_epoch), start_ts + float(elap_sec))
        if end_ts <= start_ts:
            end_ts = start_ts + float(elap_sec)

        if earliest_ts is None or start_ts < earliest_ts:
            earliest_ts = start_ts

        mem_gb, gpu_cnt, gpu_tok = _parse_tres(tres)
        gpu_model = classify_gpu_model(gpu_tok, part, nodes) if gpu_cnt > 0 else ""

        seg_key = "%s@%d" % (jid, int(round(start_ts)))
        jobs.append(
            {
                "jobId": seg_key,
                "user": norm_u,
                "startTs": start_ts,
                "endTs": end_ts,
                "elapsedSec": float(elap_sec),
                "cpus": cpus,
                "memGb": mem_gb,
                "gpuCnt": gpu_cnt,
                "gpuModel": gpu_model,
                "running": state.upper().startswith(("RUNNING", "COMPLETING")),
            }
        )
    return jobs, earliest_ts


def query_sacct_status(since_date="2026-12-01", timeout=15.0):
    """Run `sacct -D` once and return (stdout_text, ok_bool)."""
    try:
        proc = subprocess.run(
            [
                "sacct",
                "-a",
                "-D",
                "-S",
                since_date,
                "-X",
                "-P",
                "--noheader",
                "-o",
                "JobID,User,Partition,State,AllocCPUS,ElapsedRaw,AllocTRES,NodeList,Start,End",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            universal_newlines=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode == 0:
            return (proc.stdout or ""), True
    except Exception:
        pass
    return "", False


def query_sacct_text(since_date="2026-12-01", timeout=15.0):
    out, _ = query_sacct_status(since_date=since_date, timeout=timeout)
    return out


def sync_and_load_slurm_jobs(
    db_path,
    now_epoch,
    sacct_text=None,
    aliases=None,
    excluded_users=None,
    record_db=False,
    bootstrap_since="2026-12-01",
    rollup_age_days=45.0,
    mem_base_per_core=4.0,
    conn=None,
):
    """Incrementally sync Slurm jobs into SQLite, roll up aged jobs (>45d), and merge cache + live jobs."""
    alias_map = aliases or {}
    excluded = set(excluded_users or ())
    now_f = float(now_epoch)

    prev_sync_ts = None
    prev_earliest_ts = None
    prev_rollup_cutoff = None
    has_db = bool(conn is not None or (db_path and (record_db or os.path.isfile(db_path))))

    if sacct_text is None and (conn is not None or (db_path and os.path.isfile(db_path))):
        owns_ro = conn is None
        conn_ro = conn
        try:
            if owns_ro:
                conn_ro = open_ledger_db(db_path)
                ensure_ledger_schema(conn_ro)
            prev_sync_ts = _get_meta_int(conn_ro, "last_sacct_sync_ts")
            schema_ver = _get_meta_int(conn_ro, "slurm_cache_schema_version") or 1
            if schema_ver < 2:
                prev_sync_ts = None
        except Exception:
            prev_sync_ts = None
        finally:
            if owns_ro and conn_ro is not None:
                try:
                    conn_ro.close()
                except Exception:
                    pass

    if sacct_text is not None:
        raw_sacct = sacct_text
        sacct_ok = True
    else:
        if prev_sync_ts is not None and prev_sync_ts > 0:
            since_ts = max(0, prev_sync_ts - 2 * 86400)
            since_date = dt.datetime.fromtimestamp(float(since_ts), tz=CST_TZ).strftime("%Y-%m-%d")
        else:
            since_date = bootstrap_since
        raw_sacct, sacct_ok = query_sacct_status(since_date=since_date)

    live_jobs, live_earliest = parse_sacct_jobs(
        raw_sacct,
        now_f,
        aliases=alias_map,
        excluded_users=excluded,
    )

    if not has_db:
        return live_jobs, [], live_earliest

    rollup_before = now_f - float(rollup_age_days) * 86400.0
    shared_conn = conn
    if record_db and sacct_ok:
        owns_wr = shared_conn is None
        conn = shared_conn
        try:
            if owns_wr:
                conn = open_ledger_db(db_path)
                ensure_ledger_schema(conn)
            conn.execute("BEGIN IMMEDIATE;")

            schema_ver = _get_meta_int(conn, "slurm_cache_schema_version") or 1
            if schema_ver < 2:
                legacy_rows = conn.execute(
                    "SELECT job_id, user_id, start_ts, end_ts, elapsed_sec, cpus, mem_gb, gpu_cnt, gpu_model "
                    "FROM slurm_jobs_cache WHERE instr(job_id, '@') = 0"
                ).fetchall()
                if legacy_rows:
                    migrated_rows = [
                        (
                            "%s@%d" % (str(r[0]), int(round(float(r[2])))),
                            r[1],
                            r[2],
                            r[3],
                            r[4],
                            r[5],
                            r[6],
                            r[7],
                            r[8],
                        )
                        for r in legacy_rows
                    ]
                    conn.execute("DELETE FROM slurm_jobs_cache WHERE instr(job_id, '@') = 0")
                    conn.executemany(
                        "INSERT OR REPLACE INTO slurm_jobs_cache "
                        "(job_id, user_id, start_ts, end_ts, elapsed_sec, cpus, mem_gb, gpu_cnt, gpu_model) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        migrated_rows,
                    )
                _set_meta(conn, "slurm_cache_schema_version", 2)

            row_prev = conn.execute("SELECT value FROM meta WHERE key = 'slurm_rollup_cutoff_ts'").fetchone()
            if row_prev:
                try:
                    prev_rollup_cutoff = float(row_prev[0])
                except ValueError:
                    prev_rollup_cutoff = None

            row_earl = conn.execute("SELECT value FROM meta WHERE key = 'slurm_earliest_ts'").fetchone()
            if row_earl:
                try:
                    prev_earliest_ts = float(row_earl[0])
                except ValueError:
                    prev_earliest_ts = None

            to_cache = []
            new_earliest = prev_earliest_ts
            for j in live_jobs:
                if new_earliest is None or j["startTs"] < new_earliest:
                    new_earliest = j["startTs"]
                # Skip jobs already finalized and folded into slurm_archive_rollup on an earlier pass
                if prev_rollup_cutoff is not None and (not j["running"]) and j["endTs"] < prev_rollup_cutoff:
                    continue
                if (not j["running"]) and j["endTs"] <= (now_f - 300.0):
                    to_cache.append(
                        (
                            j["jobId"],
                            j["user"],
                            float(j["startTs"]),
                            float(j["endTs"]),
                            float(j["elapsedSec"]),
                            int(j["cpus"]),
                            float(j["memGb"]),
                            int(j["gpuCnt"]),
                            j["gpuModel"],
                        )
                    )
            if to_cache:
                conn.executemany(
                    "INSERT OR REPLACE INTO slurm_jobs_cache "
                    "(job_id, user_id, start_ts, end_ts, elapsed_sec, cpus, mem_gb, gpu_cnt, gpu_model) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    to_cache,
                )

            if new_earliest is not None:
                _set_meta(conn, "slurm_earliest_ts", "%.3f" % new_earliest)

            aged_rows = conn.execute(
                "SELECT user_id, elapsed_sec, cpus, mem_gb, gpu_cnt, gpu_model "
                "FROM slurm_jobs_cache WHERE end_ts < ?",
                (rollup_before,),
            ).fetchall()
            if aged_rows:
                agg_rollup = {}
                for r_uid, r_elap, r_cpus, r_mem, r_gcnt, r_gm in aged_rows:
                    elap_h = max(0.0, float(r_elap) / 3600.0)
                    if int(r_gcnt) > 0:
                        gm_key = str(r_gm or "default")
                        rec_r = agg_rollup.setdefault((str(r_uid), gm_key), [0.0, 0.0, 0.0, 0])
                        rec_r[2] += float(r_gcnt) * elap_h
                        rec_r[3] += 1
                    else:
                        rec_r = agg_rollup.setdefault((str(r_uid), ""), [0.0, 0.0, 0.0, 0])
                        c_h = float(r_cpus) * elap_h
                        extra_m = max(0.0, float(r_mem) - float(mem_base_per_core) * float(r_cpus))
                        rec_r[0] += c_h
                        rec_r[1] += extra_m * elap_h
                        rec_r[3] += 1
                rollup_params = [
                    (u_k, gm_k, round(vals[0], 6), round(vals[1], 6), round(vals[2], 6), int(vals[3]))
                    for (u_k, gm_k), vals in sorted(agg_rollup.items())
                ]
                conn.executemany(
                    "INSERT INTO slurm_archive_rollup "
                    "(user_id, gpu_model, cpu_core_hours, mem_extra_gb_hours, gpu_hours, jobs_count) "
                    "VALUES (?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(user_id, gpu_model) DO UPDATE SET "
                    "  cpu_core_hours = slurm_archive_rollup.cpu_core_hours + excluded.cpu_core_hours, "
                    "  mem_extra_gb_hours = slurm_archive_rollup.mem_extra_gb_hours + excluded.mem_extra_gb_hours, "
                    "  gpu_hours = slurm_archive_rollup.gpu_hours + excluded.gpu_hours, "
                    "  jobs_count = slurm_archive_rollup.jobs_count + excluded.jobs_count",
                    rollup_params,
                )
                conn.execute("DELETE FROM slurm_jobs_cache WHERE end_ts < ?", (rollup_before,))

            eff_cutoff = rollup_before if prev_rollup_cutoff is None else max(prev_rollup_cutoff, rollup_before)
            _set_meta(conn, "slurm_rollup_cutoff_ts", "%.3f" % eff_cutoff)
            _set_meta(conn, "last_sacct_sync_ts", int(round(now_f)))
            conn.execute("COMMIT;")
        except Exception as exc:
            if conn is not None:
                try:
                    conn.execute("ROLLBACK;")
                except Exception:
                    pass
            sys.stderr.write("[opl-cloud-cost] WARN: slurm cache write skipped (%s): %s\n" % (db_path, exc))
        finally:
            if owns_wr and conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    # Read cached recent jobs + rolled-up aggregates
    jobs_by_id = {}
    rollup_rows = []
    earliest_ts = live_earliest
    if shared_conn is not None or (db_path and os.path.isfile(db_path)):
        owns_r = shared_conn is None
        conn_r = shared_conn
        try:
            if owns_r:
                conn_r = open_ledger_db(db_path)
                ensure_ledger_schema(conn_r)
            row_earl = conn_r.execute("SELECT value FROM meta WHERE key = 'slurm_earliest_ts'").fetchone()
            if row_earl:
                try:
                    ev = float(row_earl[0])
                    if earliest_ts is None or ev < earliest_ts:
                        earliest_ts = ev
                except ValueError:
                    pass
            row_cut = conn_r.execute("SELECT value FROM meta WHERE key = 'slurm_rollup_cutoff_ts'").fetchone()
            if row_cut:
                try:
                    prev_rollup_cutoff = float(row_cut[0])
                except ValueError:
                    pass

            for jid, raw_u, st_ts, en_ts, elap_s, cpus_v, mem_v, gcnt_v, gm_v in conn_r.execute(
                "SELECT job_id, user_id, start_ts, end_ts, elapsed_sec, cpus, mem_gb, gpu_cnt, gpu_model "
                "FROM slurm_jobs_cache"
            ):
                norm_u = alias_map.get(str(raw_u), str(raw_u))
                if not norm_u or norm_u == "root" or norm_u in excluded or norm_u.isdigit():
                    continue
                if earliest_ts is None or float(st_ts) < earliest_ts:
                    earliest_ts = float(st_ts)
                jid_str = str(jid)
                if "@" not in jid_str:
                    jid_str = "%s@%d" % (jid_str, int(round(float(st_ts))))
                jobs_by_id[jid_str] = {
                    "jobId": jid_str,
                    "user": norm_u,
                    "startTs": float(st_ts),
                    "endTs": float(en_ts),
                    "elapsedSec": float(elap_s),
                    "cpus": int(cpus_v),
                    "memGb": float(mem_v),
                    "gpuCnt": int(gcnt_v),
                    "gpuModel": str(gm_v or ""),
                    "running": False,
                }

            for raw_u, gm_v, ch_v, mh_v, gh_v, jc_v in conn_r.execute(
                "SELECT user_id, gpu_model, cpu_core_hours, mem_extra_gb_hours, gpu_hours, jobs_count "
                "FROM slurm_archive_rollup"
            ):
                norm_u = alias_map.get(str(raw_u), str(raw_u))
                if not norm_u or norm_u == "root" or norm_u in excluded or norm_u.isdigit():
                    continue
                rollup_rows.append(
                    (norm_u, str(gm_v or ""), float(ch_v), float(mh_v), float(gh_v), int(jc_v))
                )
        except Exception as exc:
            sys.stderr.write("[opl-cloud-cost] WARN: slurm cache read failed (%s): %s\n" % (db_path, exc))
        finally:
            if owns_r and conn_r is not None:
                try:
                    conn_r.close()
                except Exception:
                    pass

    for j in live_jobs:
        if prev_rollup_cutoff is not None and (not j["running"]) and j["endTs"] < prev_rollup_cutoff and j["jobId"] not in jobs_by_id:
            continue
        jobs_by_id[j["jobId"]] = j

    return list(jobs_by_id.values()), rollup_rows, earliest_ts


def _format_iso_cst(epoch_val):
    if epoch_val is None:
        return None
    return dt.datetime.fromtimestamp(float(epoch_val), tz=CST_TZ).isoformat(timespec="seconds")


def build_public_pools_summary(
    public_dfs_items,
    shared_volumes,
    pve_hosts,
    rates,
):
    """Aggregate shared public/archive storage & dedicated inference nodes monthly equivalent cost."""
    stor_rates = rates["storageGibMonth"]
    gpu_rates = rates["compute"]["gpuHour"]
    hours_per_month = 24.0 * float(rates.get("monthDays", 30.0))

    items = []
    shared_public_gib = 0.0
    for item in public_dfs_items or []:
        gib = max(0.0, float(item.get("usedGib") or 0.0))
        if gib < 0.05:
            continue
        shared_public_gib += gib
        items.append(
            {
                "id": str(item.get("id") or item.get("label") or "public"),
                "category": "shared_public",
                "label": str(item.get("label") or "公共数据目录"),
                "usedGib": round(gib, 2),
                "monthlyYuan": round(gib * float(stor_rates["shared_hot"]), 2),
            }
        )

    cold_archive_gib = 0.0
    for vol in shared_volumes or []:
        if vol.get("poolRole") == "cold_archive" or vol.get("readOnly"):
            gib = max(0.0, float(vol.get("usedGib") or 0.0))
            if gib <= 0.0:
                continue
            cold_archive_gib += gib
            items.append(
                {
                    "id": str(vol.get("id") or "cold-archive"),
                    "category": "cold_archive",
                    "label": str(vol.get("label") or "冷归档库"),
                    "usedGib": round(gib, 2),
                    "monthlyYuan": round(gib * float(stor_rates["cold_archive"]), 2),
                }
            )

    public_llm_cards = 0
    public_llm_monthly = 0.0
    for host in pve_hosts or []:
        if host.get("nodeMode") == "inference_service" and host.get("ok"):
            gpus = host.get("gpus") or []
            cnt = len(gpus)
            if cnt > 0:
                gname = gpus[0].get("name", "") if isinstance(gpus[0], dict) else ""
                gmodel = classify_gpu_model(gname, "", host.get("id", ""))
                rate_h = float(gpu_rates.get(gmodel, gpu_rates["default"]))
                m_yuan = cnt * hours_per_month * rate_h
                public_llm_cards += cnt
                public_llm_monthly += m_yuan
                items.append(
                    {
                        "id": str(host.get("id") or "inference"),
                        "category": "public_llm",
                        "label": "%s (%d卡公共推理)" % (host.get("id") or "推理服务", cnt),
                        "cards": cnt,
                        "monthlyYuan": round(m_yuan, 2),
                    }
                )

    shared_pub_monthly = shared_public_gib * float(stor_rates["shared_hot"])
    cold_arch_monthly = cold_archive_gib * float(stor_rates["cold_archive"])
    items.sort(key=lambda x: x.get("monthlyYuan", 0.0), reverse=True)

    return {
        "sharedPublicGib": round(shared_public_gib, 2),
        "sharedPublicMonthlyYuan": round(shared_pub_monthly, 2),
        "coldArchiveGib": round(cold_archive_gib, 2),
        "coldArchiveMonthlyYuan": round(cold_arch_monthly, 2),
        "publicLlmCards": public_llm_cards,
        "publicLlmMonthlyYuan": round(public_llm_monthly, 2),
        "totalMonthlyYuan": round(shared_pub_monthly + cold_arch_monthly + public_llm_monthly, 2),
        "items": items[:24],
    }


def compute_cloud_cost_report(
    now_epoch,
    user_storage_split,
    sacct_text=None,
    ledger_db_path=None,
    rates=None,
    aliases=None,
    excluded_users=None,
    public_dfs_items=None,
    shared_volumes=None,
    pve_hosts=None,
    gpu_hold_observations=None,
    gpu_observed_observations=None,
    record_db=False,
    min_storage_interval_sec=900,
    gateway_token_windows=None,
    gateway_linked_users=None,
    gateway_synced_at=None,
    max_gpu_interval_sec=300.0,
):
    """Compute full 4-window personal cloud cost + public pools summary."""
    rates_cfg = rates or load_rates()
    now_f = float(now_epoch)
    comp_rates = rates_cfg["compute"]
    mem_base_per_core = float(comp_rates["memBaseGibPerCore"])

    shared_conn = None
    eff_gw_daily = {}
    trend_min_day_cst = dt.datetime.fromtimestamp(now_f - 15.0 * 86400.0, tz=CST_TZ).strftime("%Y-%m-%d")
    try:
        if ledger_db_path and (record_db or os.path.isfile(ledger_db_path)):
            try:
                shared_conn = open_ledger_db(ledger_db_path)
                ensure_ledger_schema(shared_conn)
            except Exception:
                shared_conn = None

        if record_db and ledger_db_path:
            record_samples(
                ledger_db_path,
                now_f,
                user_storage_split,
                gpu_hold_observations=gpu_hold_observations,
                gpu_observed_observations=gpu_observed_observations,
                min_storage_interval_sec=min_storage_interval_sec,
                conn=shared_conn,
                max_gpu_interval_sec=max_gpu_interval_sec,
            )
            sync_daily_usage_rollups(ledger_db_path, now_f, conn=shared_conn)

        jobs, rollup_rows, slurm_earliest = sync_and_load_slurm_jobs(
            ledger_db_path,
            now_f,
            sacct_text=sacct_text,
            aliases=aliases,
            excluded_users=excluded_users,
            record_db=bool(record_db and ledger_db_path),
            mem_base_per_core=mem_base_per_core,
            conn=shared_conn,
        )

        prelim_bounds = compute_window_bounds(now_f, earliest_epoch=slurm_earliest)
        min_win_start = min(b[0] for b in prelim_bounds.values())
        prelim_starts = [b[0] for b in prelim_bounds.values()]
        prelim_starts.append(float(_cst_day_start_ts(now_f) - 13 * 86400))
        ledger_data = (
            load_ledger_window_data(
                ledger_db_path,
                min_win_start,
                now_f,
                conn=shared_conn,
                window_starts=prelim_starts,
            )
            if ledger_db_path
            else None
        )

        if gateway_token_windows is None and ledger_db_path:
            eff_gw_windows, eff_gw_synced_at, eff_gw_daily = load_gateway_token_data(
                ledger_db_path,
                conn=shared_conn,
                include_daily=True,
                min_day_cst=trend_min_day_cst,
            )
        else:
            eff_gw_windows = gateway_token_windows or {}
            eff_gw_synced_at = gateway_synced_at
    finally:
        if shared_conn is not None:
            try:
                shared_conn.close()
            except Exception:
                pass

    metering_started = (
        float(ledger_data["meteringStartedEpoch"])
        if ledger_data and ledger_data.get("meteringStartedEpoch") is not None
        else now_f
    )
    all_earliest_candidates = [x for x in (slurm_earliest, metering_started) if x is not None]
    global_earliest = min(all_earliest_candidates) if all_earliest_candidates else (now_f - 7.0 * 86400.0)
    bounds = compute_window_bounds(now_f, earliest_epoch=global_earliest)
    billing_floor = slurm_earliest if slurm_earliest is not None else metering_started

    gpu_rates = comp_rates["gpuHour"]
    stor_rates = rates_cfg["storageGibMonth"]
    usd_to_cny = float((rates_cfg.get("token") or {}).get("usdToCny", 7.2))
    month_days = float(rates_cfg.get("monthDays", 30.0))
    cpu_rate_h = float(comp_rates["cpuCoreHour"])
    mem_extra_rate_h = float(comp_rates["memExtraGibHour"])
    shared_rate_mo = float(stor_rates["shared_hot"])
    local_rate_mo = float(stor_rates["local_fast"])

    storage_by_user = ledger_data["storageByUser"] if ledger_data else {}
    gpu_hold_rows = ledger_data["gpuHoldRows"] if ledger_data else []
    gpu_obs_rows = ledger_data.get("gpuObsRows", []) if ledger_data else []
    sealed_from_ts = ledger_data.get("sealedFromTs") if ledger_data else None
    sealed_to_ts = ledger_data.get("sealedToTs") if ledger_data else None
    daily_rollups = ledger_data.get("dailyRollups", []) if ledger_data else []

    excluded_set = set(excluded_users or ())
    alias_map = aliases or {}
    linked_set = set()
    for raw_lu in gateway_linked_users or ():
        nlu = alias_map.get(raw_lu, raw_lu)
        if nlu and nlu not in excluded_set and raw_lu not in excluded_set:
            linked_set.add(nlu)

    gw_users = set()
    for _wk, _umap in (eff_gw_windows or {}).items():
        if isinstance(_umap, dict):
            gw_users.update(_umap.keys())

    candidate_users = (
        set(user_storage_split.keys())
        | set(storage_by_user.keys())
        | set(dr["userId"] for dr in daily_rollups)
        | set(j["user"] for j in jobs)
        | set(r[0] for r in rollup_rows)
        | set(r[1] for r in gpu_obs_rows)
        | set(r[1] for r in gpu_hold_rows)
        | gw_users
    )
    all_users = set()
    for raw_u in candidate_users:
        norm_u = alias_map.get(raw_u, raw_u)
        if norm_u and norm_u not in excluded_set and raw_u not in excluded_set:
            all_users.add(norm_u)
    windows_out = {}

    for win_key, win_label in WINDOW_DEFS:
        w_start, w_end = bounds[win_key]
        # For "all" window, start at earliest actual record if within last 30d
        eff_days = max(0.01, (w_end - w_start) / 86400.0)

        by_user = {}

        def _ensure_u(uid):
            return by_user.setdefault(
                uid,
                {
                    "totalYuan": 0.0,
                    "cpuYuan": 0.0,
                    "gpuYuan": 0.0,
                    "storageYuan": 0.0,
                    "tokenYuan": 0.0,
                    "tokenUsd": 0.0,
                    "tokenRequests": 0,
                    "tokenTotalTokens": 0,
                    "tokenLinked": False,
                    "storageMonthlyYuan": 0.0,
                    "idleGpuWasteYuan": 0.0,
                    "idleGpuHours": 0.0,
                    "cpuCoreHours": 0.0,
                    "memExtraGbHours": 0.0,
                    "gpuHoursTotal": 0.0,
                    "nonSlurmGpuHours": 0.0,
                    "gpuHoursByModel": {},
                    "storageTibDays": 0.0,
                    "jobsCount": 0,
                },
            )

        # 0. Fold historical rolled-up Slurm aggregates (>45d) into "all" window
        if win_key == "all":
            for r_uid, r_gm, r_ch, r_mh, r_gh, r_jc in rollup_rows:
                if r_uid not in all_users:
                    continue
                urec = _ensure_u(r_uid)
                urec["jobsCount"] += int(r_jc)
                if r_gh > 0.0:
                    gm = r_gm or "default"
                    urec["gpuHoursTotal"] += r_gh
                    urec["gpuHoursByModel"][gm] = urec["gpuHoursByModel"].get(gm, 0.0) + r_gh
                    urec["gpuYuan"] += r_gh * float(gpu_rates.get(gm, gpu_rates["default"]))
                if r_ch > 0.0 or r_mh > 0.0:
                    urec["cpuCoreHours"] += r_ch
                    urec["memExtraGbHours"] += r_mh
                    urec["cpuYuan"] += r_ch * cpu_rate_h + r_mh * mem_extra_rate_h

        # 1. Aggregate Slurm compute jobs clipped to [w_start, w_end]
        for j in jobs:
            ov_start = max(j["startTs"], w_start)
            ov_end = min(j["endTs"], w_end)
            if ov_end <= ov_start:
                continue
            span = max(1.0, j["endTs"] - j["startTs"])
            frac = max(0.0, min(1.0, (ov_end - ov_start) / span))
            elap_h = (j["elapsedSec"] / 3600.0) * frac
            if elap_h <= 0.0:
                continue
            urec = _ensure_u(j["user"])
            urec["jobsCount"] += 1
            if j["gpuCnt"] > 0:
                g_h = float(j["gpuCnt"]) * elap_h
                gm = j["gpuModel"] or "default"
                g_cost = g_h * float(gpu_rates.get(gm, gpu_rates["default"]))
                urec["gpuHoursTotal"] += g_h
                urec["gpuHoursByModel"][gm] = urec["gpuHoursByModel"].get(gm, 0.0) + g_h
                urec["gpuYuan"] += g_cost
            else:
                c_h = float(j["cpus"]) * elap_h
                extra_mem_gb = max(0.0, float(j["memGb"]) - mem_base_per_core * float(j["cpus"]))
                m_h = extra_mem_gb * elap_h
                urec["cpuCoreHours"] += c_h
                urec["memExtraGbHours"] += m_h
                urec["cpuYuan"] += c_h * cpu_rate_h + m_h * mem_extra_rate_h

        track_w_start = max(float(w_start), float(metering_started))
        cov_start = None
        cov_end = None
        if sealed_from_ts is not None and sealed_to_ts is not None and sealed_to_ts > track_w_start:
            cand_cs = max(int(sealed_from_ts), int(_first_cst_midnight_on_or_after(track_w_start)))
            cand_ce = min(int(sealed_to_ts), int(_cst_day_start_ts(w_end)))
            if cand_ce >= cand_cs + 86400:
                cov_start = cand_cs
                cov_end = cand_ce

        def _in_uncovered_gpu_ts(ts_val):
            if ts_val < w_start or ts_val > w_end:
                return False
            if cov_start is not None and cov_start <= ts_val < cov_end:
                return False
            return True

        # 2. Aggregate GPU idle-hold & total observed GPU occupancy in [w_start, w_end] (O(1) sealed days + boundary raw)
        raw_hold_by_user = {}
        obs_hours_by_user_model = {}
        obs_users = set()
        rolled_stor_by_user = {}

        if cov_start is not None:
            for dr in daily_rollups:
                dts = dr["dayStartTs"]
                if cov_start <= dts < cov_end:
                    raw_uid = dr["userId"]
                    norm_u = alias_map.get(raw_uid, raw_uid)
                    if raw_uid in excluded_set or norm_u not in all_users:
                        continue
                    if dr["sharedGibDays"] > 0.0 or dr["localGibDays"] > 0.0:
                        rs = rolled_stor_by_user.setdefault(norm_u, [0.0, 0.0])
                        rs[0] += dr["sharedGibDays"]
                        rs[1] += dr["localGibDays"]
                    for gm, h_hrs in dr["gpuHoldByModel"].items():
                        h_v = float(h_hrs)
                        if h_v > 0.0:
                            rec_h = raw_hold_by_user.setdefault(norm_u, [0.0, 0.0])
                            rec_h[0] += h_v
                            rec_h[1] += h_v * float(gpu_rates.get(gm, gpu_rates["default"]))
                    for gm, g_hrs in dr["gpuObsByModel"].items():
                        g_v = float(g_hrs)
                        if g_v > 0.0:
                            key_om = (norm_u, gm or "default")
                            obs_hours_by_user_model[key_om] = obs_hours_by_user_model.get(key_om, 0.0) + g_v
                            obs_users.add(norm_u)

        for ts_v, raw_uid, gm, hc, iv in gpu_hold_rows:
            norm_u = alias_map.get(raw_uid, raw_uid)
            if _in_uncovered_gpu_ts(ts_v) and raw_uid not in excluded_set and norm_u in all_users:
                h_hrs = (hc * iv) / 3600.0
                h_yuan = h_hrs * float(gpu_rates.get(gm, gpu_rates["default"]))
                rec_h = raw_hold_by_user.setdefault(norm_u, [0.0, 0.0])
                rec_h[0] += h_hrs
                rec_h[1] += h_yuan

        for ts_v, raw_uid, gm, cards, iv in gpu_obs_rows:
            norm_u = alias_map.get(raw_uid, raw_uid)
            if _in_uncovered_gpu_ts(ts_v) and raw_uid not in excluded_set and norm_u in all_users:
                g_hrs = (cards * iv) / 3600.0
                if g_hrs > 0.0:
                    key_om = (norm_u, gm or "default")
                    obs_hours_by_user_model[key_om] = obs_hours_by_user_model.get(key_om, 0.0) + g_hrs
                    obs_users.add(norm_u)

        for norm_u in obs_users:
            urec_obs = _ensure_u(norm_u)
            for (ou, ogm), obs_h in sorted(obs_hours_by_user_model.items()):
                if ou != norm_u:
                    continue
                sacct_h = float(urec_obs["gpuHoursByModel"].get(ogm, 0.0))
                if obs_h > sacct_h + 1e-4:
                    delta_h = obs_h - sacct_h
                    urec_obs["gpuHoursByModel"][ogm] = obs_h
                    urec_obs["gpuHoursTotal"] += delta_h
                    urec_obs["nonSlurmGpuHours"] += delta_h
                    urec_obs["gpuYuan"] += delta_h * float(gpu_rates.get(ogm, gpu_rates["default"]))

        # 3. Integrate storage capacity × duration + fold Gateway LLM token usage
        gw_win_map = eff_gw_windows.get(win_key) if isinstance(eff_gw_windows, dict) else {}
        if not isinstance(gw_win_map, dict):
            gw_win_map = {}

        max_tracked_d = 0.0
        max_est_d = 0.0
        for uid in all_users:
            cur_sh, cur_lo = user_storage_split.get(uid, (0.0, 0.0))
            pts = storage_by_user.get(uid, [])
            if cov_start is None:
                st_res = integrate_user_storage(
                    pts,
                    cur_sh,
                    cur_lo,
                    w_start,
                    w_end,
                    metering_started,
                    billing_floor,
                )
            else:
                dedup_pts = []
                for pt in sorted(pts or [], key=lambda x: x[0]):
                    if dedup_pts and dedup_pts[-1][0] == pt[0]:
                        dedup_pts[-1] = pt
                    else:
                        dedup_pts.append(pt)
                pts_with_now = list(dedup_pts)
                if pts_with_now or cur_sh > 0 or cur_lo > 0:
                    if not pts_with_now:
                        pts_with_now.append((track_w_start, float(cur_sh), float(cur_lo)))
                    if pts_with_now[-1][0] < w_end:
                        pts_with_now.append((float(w_end), float(cur_sh), float(cur_lo)))
                    elif pts_with_now[-1][0] == w_end:
                        pts_with_now[-1] = (float(w_end), float(cur_sh), float(cur_lo))
                sh_left, lo_left = _integrate_points_subinterval(pts_with_now, track_w_start, cov_start)
                sh_mid, lo_mid = rolled_stor_by_user.get(uid, (0.0, 0.0))
                sh_right, lo_right = _integrate_points_subinterval(pts_with_now, cov_end, w_end)
                tracked_d = max(0.0, (float(w_end) - track_w_start) / 86400.0)
                est_d = 0.0
                est_sh = 0.0
                est_lo = 0.0
                if metering_started > w_start:
                    cap_s = float(metering_started) - 7.0 * 86400.0
                    gap_f = max(float(w_start), float(billing_floor or w_start), cap_s)
                    if metering_started > gap_f:
                        est_d = (float(metering_started) - gap_f) / 86400.0
                        if dedup_pts:
                            b_sh, b_lo = float(dedup_pts[0][1]), float(dedup_pts[0][2])
                        else:
                            b_sh, b_lo = float(cur_sh), float(cur_lo)
                        est_sh = b_sh * est_d
                        est_lo = b_lo * est_d
                st_res = {
                    "sharedGibDays": sh_left + sh_mid + sh_right + est_sh,
                    "localGibDays": lo_left + lo_mid + lo_right + est_lo,
                    "trackedDays": tracked_d,
                    "estimatedDays": est_d,
                }
            max_tracked_d = max(max_tracked_d, st_res["trackedDays"])
            max_est_d = max(max_est_d, st_res["estimatedDays"])

            stor_cost = (
                st_res["sharedGibDays"] * shared_rate_mo + st_res["localGibDays"] * local_rate_mo
            ) / month_days
            stor_monthly = cur_sh * shared_rate_mo + cur_lo * local_rate_mo
            tib_days = (st_res["sharedGibDays"] + st_res["localGibDays"]) / 1024.0

            gw_rec = gw_win_map.get(uid) or {}
            tok_usd = max(0.0, float(gw_rec.get("costUsd") or 0.0))
            tok_reqs = max(0, int(gw_rec.get("requests") or 0))
            tok_tokens = max(0, int(gw_rec.get("totalTokens") or 0))
            tok_yuan = round(tok_usd * usd_to_cny, 2)
            tok_linked = bool(uid in linked_set or tok_usd > 0.0 or tok_reqs > 0)

            urec = by_user.get(uid)
            if urec is None and stor_cost < 0.01 and stor_monthly < 0.01 and tok_yuan < 0.01 and tok_reqs == 0:
                continue
            if urec is None:
                urec = _ensure_u(uid)

            urec["storageYuan"] = stor_cost
            urec["storageMonthlyYuan"] = stor_monthly
            urec["storageTibDays"] = tib_days
            urec["tokenUsd"] = tok_usd
            urec["tokenYuan"] = tok_yuan
            urec["tokenRequests"] = tok_reqs
            urec["tokenTotalTokens"] = tok_tokens
            urec["tokenLinked"] = tok_linked

            if uid in raw_hold_by_user:
                raw_h, raw_y = raw_hold_by_user[uid]
                if urec["gpuYuan"] > 0.0:
                    urec["idleGpuHours"] = min(raw_h, urec["gpuHoursTotal"])
                    urec["idleGpuWasteYuan"] = min(raw_y, urec["gpuYuan"])

            urec["totalYuan"] = urec["cpuYuan"] + urec["gpuYuan"] + urec["storageYuan"] + urec["tokenYuan"]

        # Round and summarize
        tot_cpu = tot_gpu = tot_stor = tot_tok = tot_tok_usd = tot_waste = tot_waste_h = tot_stor_mo = 0.0
        tot_gpu_h = tot_cpu_h = 0.0
        tot_tok_reqs = 0
        tot_tok_tokens = 0
        tok_billed_cnt = 0
        active_compute_cnt = 0
        cleaned_by_user = {}
        for uid, urec in by_user.items():
            total_y = round(urec["totalYuan"], 2)
            stor_mo_y = round(urec["storageMonthlyYuan"], 2)
            tok_y = round(urec["tokenYuan"], 2)
            tok_r = int(urec["tokenRequests"])
            tok_t = int(urec["tokenTotalTokens"])
            if total_y < 0.01 and stor_mo_y < 0.01 and urec["jobsCount"] == 0 and tok_r == 0:
                continue
            tot_cpu += urec["cpuYuan"]
            tot_gpu += urec["gpuYuan"]
            tot_stor += urec["storageYuan"]
            tot_tok += tok_y
            tot_tok_usd += urec["tokenUsd"]
            tot_tok_reqs += tok_r
            tot_tok_tokens += tok_t
            tot_gpu_h += float(urec["gpuHoursTotal"])
            tot_cpu_h += float(urec["cpuCoreHours"])
            tot_waste += urec["idleGpuWasteYuan"]
            tot_waste_h += urec["idleGpuHours"]
            tot_stor_mo += urec["storageMonthlyYuan"]
            if urec["cpuYuan"] + urec["gpuYuan"] >= 0.01:
                active_compute_cnt += 1
            if tok_y >= 0.01 or tok_r > 0:
                tok_billed_cnt += 1

            active_eff_days = max(0.25, min(eff_days, (w_end - max(w_start, float(global_earliest))) / 86400.0))
            cleaned_by_user[uid] = {
                "totalYuan": total_y,
                "dailyAvgYuan": round(total_y / active_eff_days, 2),
                "cpuYuan": round(urec["cpuYuan"], 2),
                "gpuYuan": round(urec["gpuYuan"], 2),
                "storageYuan": round(urec["storageYuan"], 2),
                "tokenYuan": tok_y,
                "tokenUsd": round(urec["tokenUsd"], 4),
                "tokenRequests": tok_r,
                "tokenTotalTokens": tok_t,
                "tokenLinked": bool(urec["tokenLinked"]),
                "storageMonthlyYuan": stor_mo_y,
                "idleGpuWasteYuan": round(urec["idleGpuWasteYuan"], 2),
                "idleGpuHours": round(urec["idleGpuHours"], 2),
                "cpuCoreHours": round(urec["cpuCoreHours"], 2),
                "memExtraGbHours": round(urec["memExtraGbHours"], 1),
                "gpuHoursTotal": round(urec["gpuHoursTotal"], 2),
                "nonSlurmGpuHours": round(urec["nonSlurmGpuHours"], 2),
                "gpuHoursByModel": {
                    k: round(v, 2) for k, v in sorted(urec["gpuHoursByModel"].items()) if v >= 0.01
                },
                "storageTibDays": round(urec["storageTibDays"], 2),
                "jobsCount": int(urec["jobsCount"]),
            }

        grand_tot = round(tot_cpu + tot_gpu + tot_stor + tot_tok, 2)
        win_active_days = max(0.25, min(eff_days, (w_end - max(w_start, float(global_earliest))) / 86400.0))
        windows_out[win_key] = {
            "label": win_label,
            "startAt": _format_iso_cst(w_start),
            "endAt": _format_iso_cst(w_end),
            "effectiveDays": round(eff_days, 2),
            "activeSpanDays": round(win_active_days, 2),
            "storageTrackedDays": round(max_tracked_d, 2),
            "storageEstimatedDays": round(max_est_d, 2),
            "summary": {
                "personalTotalYuan": grand_tot,
                "dailyAvgYuan": round(grand_tot / win_active_days, 2),
                "cpuYuan": round(tot_cpu, 2),
                "gpuYuan": round(tot_gpu, 2),
                "storageYuan": round(tot_stor, 2),
                "tokenYuan": round(tot_tok, 2),
                "tokenUsd": round(tot_tok_usd, 4),
                "tokenRequests": int(tot_tok_reqs),
                "tokenTotalTokens": int(tot_tok_tokens),
                "tokenBilledUsers": int(tok_billed_cnt),
                "gpuHoursTotal": round(tot_gpu_h, 1),
                "cpuCoreHours": round(tot_cpu_h, 1),
                "idleGpuWasteYuan": round(tot_waste, 2),
                "idleGpuHours": round(tot_waste_h, 2),
                "storageMonthlyYuan": round(tot_stor_mo, 2),
                "activeBilledUsers": active_compute_cnt,
                "totalBilledUsers": len(cleaned_by_user),
            },
            "byUser": cleaned_by_user,
        }

    w30_obj = windows_out.get("30d") or {}
    if float(w30_obj.get("activeSpanDays") or 0.0) >= 8.0:
        w30_sum_daily = float((w30_obj.get("summary") or {}).get("dailyAvgYuan") or 0.0)
        w30_users = w30_obj.get("byUser") or {}
        for cmp_wk in ("7d", "month"):
            cw = windows_out.get(cmp_wk)
            if not cw or float(cw.get("effectiveDays") or 0.0) < 0.5:
                continue
            if w30_sum_daily >= 10.0:
                cur_sd = float(cw["summary"].get("dailyAvgYuan") or 0.0)
                cw["summary"]["vs30dPct"] = round(((cur_sd - w30_sum_daily) / w30_sum_daily) * 100.0, 1)
            for uid, u_obj in (cw.get("byUser") or {}).items():
                b30 = float((w30_users.get(uid) or {}).get("dailyAvgYuan") or 0.0)
                if b30 >= 5.0:
                    cur_ud = float(u_obj.get("dailyAvgYuan") or 0.0)
                    u_obj["vs30dPct"] = round(((cur_ud - b30) / b30) * 100.0, 1)

    today_00_cst = _cst_day_start_ts(now_f)
    earliest_day_00 = _cst_day_start_ts(max(global_earliest, today_00_cst - 13 * 86400))
    rollup_by_day = {}
    for dr in daily_rollups:
        rollup_by_day.setdefault(dr["dayStartTs"], []).append(dr)

    daily_trend = []
    d_cursor = earliest_day_00
    while d_cursor <= today_00_cst:
        d_next = min(now_f, float(d_cursor + 86400))
        if d_next > d_cursor + 60.0:
            day_str = dt.datetime.fromtimestamp(float(d_cursor), tz=CST_TZ).strftime("%Y-%m-%d")
            d_comp = 0.0
            d_sacct_gpu_by_um = {}
            for j in jobs:
                ov_s = max(j["startTs"], float(d_cursor))
                ov_e = min(j["endTs"], d_next)
                if ov_e <= ov_s:
                    continue
                span = max(1.0, j["endTs"] - j["startTs"])
                elap_h = (j["elapsedSec"] / 3600.0) * max(0.0, min(1.0, (ov_e - ov_s) / span))
                if elap_h <= 0.0:
                    continue
                if j["gpuCnt"] > 0:
                    gh = float(j["gpuCnt"]) * elap_h
                    gm = j["gpuModel"] or "default"
                    d_comp += gh * float(gpu_rates.get(gm, gpu_rates["default"]))
                    d_sacct_gpu_by_um[(j["user"], gm)] = d_sacct_gpu_by_um.get((j["user"], gm), 0.0) + gh
                else:
                    ch = float(j["cpus"]) * elap_h
                    ex_m = max(0.0, float(j["memGb"]) - mem_base_per_core * float(j["cpus"])) * elap_h
                    d_comp += ch * cpu_rate_h + ex_m * mem_extra_rate_h

            d_stor = 0.0
            d_waste = 0.0
            is_day_sealed = bool(
                sealed_from_ts is not None
                and sealed_to_ts is not None
                and sealed_from_ts <= d_cursor
                and (d_cursor + 86400) <= sealed_to_ts
            )
            d_obs_by_um = {}
            if is_day_sealed:
                for dr in rollup_by_day.get(d_cursor, ()):
                    norm_u = alias_map.get(dr["userId"], dr["userId"])
                    if dr["userId"] in excluded_set or norm_u not in all_users:
                        continue
                    d_stor += (dr["sharedGibDays"] * shared_rate_mo + dr["localGibDays"] * local_rate_mo) / month_days
                    for gm, h_v in dr["gpuHoldByModel"].items():
                        d_waste += float(h_v) * float(gpu_rates.get(gm, gpu_rates["default"]))
                    for gm, o_v in dr["gpuObsByModel"].items():
                        d_obs_by_um[(norm_u, gm or "default")] = d_obs_by_um.get((norm_u, gm or "default"), 0.0) + float(o_v)
            else:
                span_d = max(0.0, (d_next - float(d_cursor)) / 86400.0)
                for uid in all_users:
                    cur_sh, cur_lo = user_storage_split.get(uid, (0.0, 0.0))
                    pts = storage_by_user.get(uid, [])
                    if pts:
                        st_d = integrate_user_storage(
                            pts, cur_sh, cur_lo, float(d_cursor), d_next, metering_started, billing_floor
                        )
                        d_stor += (st_d["sharedGibDays"] * shared_rate_mo + st_d["localGibDays"] * local_rate_mo) / month_days
                    elif cur_sh > 0 or cur_lo > 0:
                        d_stor += ((cur_sh * shared_rate_mo + cur_lo * local_rate_mo) / month_days) * span_d
                for ts_v, raw_uid, gm, hc, iv in gpu_hold_rows:
                    norm_u = alias_map.get(raw_uid, raw_uid)
                    if d_cursor <= ts_v < d_next and raw_uid not in excluded_set and norm_u in all_users:
                        d_waste += ((hc * iv) / 3600.0) * float(gpu_rates.get(gm, gpu_rates["default"]))
                for ts_v, raw_uid, gm, cd, iv in gpu_obs_rows:
                    norm_u = alias_map.get(raw_uid, raw_uid)
                    if d_cursor <= ts_v < d_next and raw_uid not in excluded_set and norm_u in all_users:
                        d_obs_by_um[(norm_u, gm or "default")] = d_obs_by_um.get((norm_u, gm or "default"), 0.0) + (cd * iv) / 3600.0

            for (ou, ogm), obs_h in d_obs_by_um.items():
                sac_h = d_sacct_gpu_by_um.get((ou, ogm), 0.0)
                if obs_h > sac_h + 1e-4:
                    d_comp += (obs_h - sac_h) * float(gpu_rates.get(ogm, gpu_rates["default"]))

            d_waste = min(d_waste, d_comp)
            d_tok = 0.0
            for raw_du, drec in (eff_gw_daily.get(day_str) or {}).items():
                norm_du = alias_map.get(raw_du, raw_du)
                if raw_du not in excluded_set and norm_du in all_users:
                    d_tok += max(0.0, float(drec.get("costUsd") or 0.0)) * usd_to_cny

            daily_trend.append(
                {
                    "day": day_str,
                    "totalYuan": round(d_comp + d_stor + d_tok, 2),
                    "computeYuan": round(d_comp, 2),
                    "storageYuan": round(d_stor, 2),
                    "tokenYuan": round(d_tok, 2),
                    "idleWasteYuan": round(d_waste, 2),
                    "isPartial": bool(d_cursor == today_00_cst),
                }
            )
        d_cursor += 86400

    public_pools = build_public_pools_summary(
        public_dfs_items=public_dfs_items,
        shared_volumes=shared_volumes,
        pve_hosts=pve_hosts,
        rates=rates_cfg,
    )

    return {
        "currency": rates_cfg.get("currency", "CNY"),
        "currencySymbol": rates_cfg.get("currencySymbol", "¥"),
        "defaultWindow": "7d",
        "meteringStartedAt": _format_iso_cst(metering_started),
        "slurmEarliestAt": _format_iso_cst(slurm_earliest),
        "gatewaySyncedAt": eff_gw_synced_at,
        "rates": {
            "cpuCoreHour": cpu_rate_h,
            "memExtraGibHour": mem_extra_rate_h,
            "gpuHour": dict(gpu_rates),
            "storageGibMonth": dict(stor_rates),
            "tokenUsdToCny": usd_to_cny,
        },
        "dailyTrend": daily_trend,
        "windows": windows_out,
        "publicPools": public_pools,
    }


def run_self_test():
    rates = load_rates()
    assert rates["compute"]["cpuCoreHour"] == 0.25
    assert rates["compute"]["gpuHour"]["a100"] == 25.0
    assert rates["storageGibMonth"]["shared_hot"] == 0.35

    with tempfile.TemporaryDirectory(prefix="opl_cost_test_") as td:
        db_path = os.path.join(td, "usage-ledger.db")
        t0 = dt.datetime(2026, 12, 14, 12, 0, 0, tzinfo=CST_TZ).timestamp()
        t1 = t0 + 86400.0
        t2 = t1 + 86400.0  # now = Dec 16 12:00 CST

        # 1. Dynamic storage drop mid-window: member09 2000 -> 1000 -> 1000 GiB shared_hot
        #    Plus historical retired user sample ("retired05") in SQLite to verify excluded_users filtering
        r1 = record_samples(
            db_path,
            t0,
            {"member09": (2000.0, 0.0), "member01": (100.0, 400.0), "retired05": (1800.0, 0.0)},
            gpu_hold_observations={("member01", "a100"): 2.0, ("retired05", "a100"): 1.0},
            min_storage_interval_sec=900,
        )
        assert r1["recorded"] is True and r1["wroteStorage"] is True and r1["wroteGpuHold"] is True

        # Throttled storage write within 15 min still updates GPU hold
        r_mid = record_samples(
            db_path,
            t0 + 120.0,
            {"member09": (1500.0, 0.0), "member01": (100.0, 400.0), "retired05": (1800.0, 0.0)},
            gpu_hold_observations={("member01", "a100"): 1.0},
            min_storage_interval_sec=900,
        )
        assert r_mid["wroteStorage"] is False and r_mid["wroteGpuHold"] is True

        # Next day drop
        r2 = record_samples(
            db_path,
            t1,
            {"member09": (1000.0, 0.0), "member01": (100.0, 400.0)},
            min_storage_interval_sec=900,
        )
        assert r2["wroteStorage"] is True

        # 2. Cross-boundary sacct job (starts Dec 8, ends Dec 10 -> half in 7d if now=Dec 16 12:00?
        #    7d window = [Dec 9 12:00, Dec 16 12:00]; job [Dec 9 00:00, Dec 10 00:00] = 24h, 12h overlaps!)
        sacct_sample = "\n".join(
            [
                "101|member09|gpu-ppu|COMPLETED|96|36000|billing=96,cpu=96,gres/gpu=16,mem=1800G,node=1|gpu-xpu-01|2026-12-15T10:00:00|2026-12-15T20:00:00",
                "102|member01|gpu-a100|COMPLETED|16|14400|billing=16,cpu=16,gres/gpu:a100=4,gres/gpu=4,mem=160G,node=1|gpu-tier1-01|2026-12-16T02:00:00|2026-12-16T06:00:00",
                "103|member05|cpu|COMPLETED|20|86400|billing=20,cpu=20,mem=160G,node=1|cpu-bigmem-01|2026-12-09T00:00:00|2026-12-10T00:00:00",
                "104|retired20|gpu-a100|COMPLETED|8|3600|billing=8,cpu=8,gres/gpu:a100=2,mem=80G,node=1|gpu-tier1-01|2026-12-15T01:00:00|2026-12-15T02:00:00",
                "105|root|cpu|COMPLETED|4|3600|billing=4,cpu=4,mem=8G,node=1|cpu-compute-01|2026-12-15T01:00:00|2026-12-15T02:00:00",
            ]
        )

        rep = compute_cloud_cost_report(
            now_epoch=t2,
            user_storage_split={"member09": (1000.0, 0.0), "member01": (100.0, 400.0), "member05": (2000.0, 0.0)},
            sacct_text=sacct_sample,
            ledger_db_path=db_path,
            rates=rates,
            aliases={"member01_alt": "member01"},
            excluded_users={"retired20", "retired05"},
            public_dfs_items=[{"id": "pub-raw", "label": "rawdata", "usedGib": 102400.0}],
            shared_volumes=[{"id": "z01", "label": "z01", "usedGib": 204800.0, "poolRole": "cold_archive", "readOnly": True}],
            pve_hosts=[{"id": "gpu-ws-01", "ok": True, "nodeMode": "inference_service", "gpus": [{"name": "RTX PRO 6000"}] * 8}],
            record_db=False,
        )

        w7 = rep["windows"]["7d"]
        by_u = w7["byUser"]
        for _wk, _win in rep["windows"].items():
            assert "retired20" not in _win["byUser"] and "retired05" not in _win["byUser"] and "root" not in _win["byUser"]
            assert abs(sum(v["totalYuan"] for v in _win["byUser"].values()) - _win["summary"]["personalTotalYuan"]) < 0.1

        # GPU job must NOT double-bill CPU; 16 PPU * 10h * 18 = 2880
        assert abs(by_u["member09"]["gpuHoursTotal"] - 160.0) < 0.01
        assert abs(by_u["member09"]["gpuYuan"] - 2880.0) < 0.01
        assert by_u["member09"]["cpuYuan"] == 0.0

        # A100 typed+generic TRES must NOT double-count: 4 cards * 4h = 16 card-h -> 400 Yuan
        assert abs(by_u["member01"]["gpuHoursTotal"] - 16.0) < 0.01
        assert abs(by_u["member01"]["gpuYuan"] - 400.0) < 0.01
        assert by_u["member01"]["idleGpuWasteYuan"] > 0.0 and by_u["member01"]["idleGpuWasteYuan"] <= by_u["member01"]["gpuYuan"]

        # Cross-boundary job 103: 50% overlap (12h of 24h) -> 20*12=240 CPUh * 0.25 = 60.0; extra mem=(160-80)*12=960 * 0.02 = 19.2 -> 79.2
        assert abs(by_u["member05"]["cpuCoreHours"] - 240.0) < 0.1
        assert abs(by_u["member05"]["cpuYuan"] - 79.2) < 0.1

        # Trapezoidal storage check for member09:
        # tracked [Dec14 12:00 .. Dec16 12:00] = avg(2000,1000)*1 + avg(1000,1000)*1 = 2500 GiB·d
        # bootstrap gap [Dec12 12:00 .. Dec14 12:00] = 2000 GiB * 2d = 4000 GiB·d (total 6500 GiB·d? Wait: earliest_ts = Dec 9 00:00, capped at 7d before Dec 14 12:00 = Dec 9 12:00 -> 5 days gap * 2000 = 10000 + 2500 = 12500 GiB·d -> 12500*0.35/30 = 145.83)
        assert by_u["member09"]["storageTibDays"] > 10.0
        assert abs(by_u["member09"]["storageMonthlyYuan"] - 350.0) < 0.01

        # Verify zero vendor leakage in output JSON
        dumped = json.dumps(rep, ensure_ascii=False)
        for forbidden in ("阿里云", "Alibaba", "AutoDL", "AWS", "腾讯云"):
            assert forbidden not in dumped, "Forbidden vendor token leaked: %s" % forbidden

    # 3. Adversarial tests: non-Slurm GPU occupancy fallback, no double-bill for Slurm GPU users, & >45d job rollup idempotency
    with tempfile.TemporaryDirectory(prefix="opl_cost_adv_") as td2:
        db2 = os.path.join(td2, "adv-ledger.db")
        t_now = dt.datetime(2026, 12, 17, 12, 0, 0, tzinfo=CST_TZ).timestamp()
        t_obs_base = t_now - 3600.0
        for step in range(11):
            ts_tick = t_obs_base + step * 300.0
            record_samples(
                db2,
                ts_tick,
                {"member20": (100.0, 0.0), "member01": (100.0, 0.0)},
                gpu_hold_observations={("member20", "rtx3090"): 2.0, ("member01", "a100"): 1.0},
                gpu_observed_observations={("member20", "rtx3090"): 2.0, ("member01", "a100"): 1.0},
                min_storage_interval_sec=900,
            )
        t_old_start = t_now - 50.0 * 86400.0 - 7200.0
        t_old_end = t_now - 50.0 * 86400.0
        old_s_str = dt.datetime.fromtimestamp(t_old_start, tz=CST_TZ).strftime("%Y-%m-%dT%H:%M:%S")
        old_e_str = dt.datetime.fromtimestamp(t_old_end, tz=CST_TZ).strftime("%Y-%m-%dT%H:%M:%S")
        rec_s_str = dt.datetime.fromtimestamp(t_now - 4200.0, tz=CST_TZ).strftime("%Y-%m-%dT%H:%M:%S")
        rec_e_str = dt.datetime.fromtimestamp(t_now - 600.0, tz=CST_TZ).strftime("%Y-%m-%dT%H:%M:%S")
        adv_sacct = "\n".join(
            [
                "9001|member21|cpu|COMPLETED|10|7200|cpu=10,mem=40G|cpu-node-01|%s|%s" % (old_s_str, old_e_str),
                "9002|member01|gpu-a100|COMPLETED|8|3600|cpu=8,mem=80G,gres/gpu:a100=4|gpu-tier1-01|%s|%s" % (rec_s_str, rec_e_str),
            ]
        )
        rep1 = compute_cloud_cost_report(
            now_epoch=t_now,
            user_storage_split={"member20": (100.0, 0.0), "member01": (100.0, 0.0), "member21": (100.0, 0.0)},
            sacct_text=adv_sacct,
            ledger_db_path=db2,
            rates=rates,
            aliases={},
            excluded_users={"retired20"},
            record_db=True,
        )
        # Re-run identically to verify >45d rollup idempotency (must NOT double-count member21)
        rep2 = compute_cloud_cost_report(
            now_epoch=t_now,
            user_storage_split={"member20": (100.0, 0.0), "member01": (100.0, 0.0), "member21": (100.0, 0.0)},
            sacct_text=adv_sacct,
            ledger_db_path=db2,
            rates=rates,
            aliases={},
            excluded_users={"retired20"},
            record_db=True,
        )
        w7_adv = rep2["windows"]["7d"]["byUser"]
        wall_adv = rep2["windows"]["all"]["byUser"]
        assert w7_adv["member20"]["nonSlurmGpuHours"] > 1.5, w7_adv["member20"]
        assert abs(w7_adv["member20"]["gpuYuan"] - w7_adv["member20"]["nonSlurmGpuHours"] * 6.0) < 0.2
        assert w7_adv["member20"]["idleGpuWasteYuan"] > 5.0, w7_adv["member20"]
        assert w7_adv["member01"]["nonSlurmGpuHours"] == 0.0 and abs(w7_adv["member01"]["gpuHoursTotal"] - 4.0) < 0.01
        assert abs(wall_adv["member21"]["cpuCoreHours"] - 20.0) < 0.01
        assert abs(rep1["windows"]["all"]["byUser"]["member21"]["cpuCoreHours"] - 20.0) < 0.01
        assert w7_adv.get("member21", {}).get("cpuCoreHours", 0.0) == 0.0
        conn_chk = open_ledger_db(db2)
        cached_cnt = conn_chk.execute("SELECT COUNT(*) FROM slurm_jobs_cache").fetchone()[0]
        rollup_cnt = conn_chk.execute("SELECT COUNT(*) FROM slurm_archive_rollup").fetchone()[0]
        legacy_cnt = conn_chk.execute("SELECT COUNT(*) FROM slurm_jobs_cache WHERE instr(job_id, '@') = 0").fetchone()[0]
        schema_v = _get_meta_int(conn_chk, "slurm_cache_schema_version")
        conn_chk.close()
        assert cached_cnt == 1 and rollup_cnt == 1 and legacy_cnt == 0 and schema_v == 2, (
            cached_cnt,
            rollup_cnt,
            legacy_cnt,
            schema_v,
        )

    # 4. Adversarial test: Slurm requeue segments (`sacct -D`) + v1->v2 DB migration & one-time backfill
    with tempfile.TemporaryDirectory(prefix="opl_cost_requeue_") as td3:
        db3 = os.path.join(td3, "requeue-ledger.db")
        seg1_start = dt.datetime(2026, 12, 15, 21, 39, 28, tzinfo=CST_TZ).timestamp()
        seg1_end = dt.datetime(2026, 12, 19, 4, 50, 50, tzinfo=CST_TZ).timestamp()
        seg2_start = dt.datetime(2026, 12, 19, 9, 20, 48, tzinfo=CST_TZ).timestamp()
        t_req_now = seg2_start + 802.0
        old_end = t_req_now - 7200.0
        old_start = old_end - 3600.0
        old_s_str = dt.datetime.fromtimestamp(old_start, tz=CST_TZ).strftime("%Y-%m-%dT%H:%M:%S")
        old_e_str = dt.datetime.fromtimestamp(old_end, tz=CST_TZ).strftime("%Y-%m-%dT%H:%M:%S")

        # Seed a legacy v1 DB row (bare job_id without '@') and recent last_sacct_sync_ts
        conn_v1 = open_ledger_db(db3)
        ensure_ledger_schema(conn_v1)
        conn_v1.execute(
            "INSERT INTO slurm_jobs_cache "
            "(job_id, user_id, start_ts, end_ts, elapsed_sec, cpus, mem_gb, gpu_cnt, gpu_model) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("777", "member09", old_start, old_end, 3600.0, 16, 100.0, 2, "ppu"),
        )
        _set_meta(conn_v1, "last_sacct_sync_ts", int(round(t_req_now - 600.0)))
        conn_v1.commit()
        conn_v1.close()

        # Simulate GPU observed samples overlapping seg1; Slurm attribution must prevent double-billing
        for tick in range(6):
            record_samples(
                db3,
                seg1_start + tick * 600.0,
                {"member09": (100.0, 0.0)},
                gpu_hold_observations={("member09", "ppu"): 16.0},
                gpu_observed_observations={("member09", "ppu"): 16.0},
                min_storage_interval_sec=900,
            )

        requeue_sacct = "\n".join(
            [
                "777|member09|gpu-ppu|COMPLETED|16|3600|cpu=16,mem=100G,gres/gpu:ppu=2|gpu-xpu-01|%s|%s" % (old_s_str, old_e_str),
                "884|member09|gpu-ppu|NODE_FAIL|96|285082|billing=96,cpu=96,gres/gpu=16,mem=1800G,node=1|gpu-xpu-01|2026-12-15T21:39:28|2026-12-19T04:50:50",
                "884|member09|gpu-ppu|RUNNING|96|802|billing=96,cpu=96,gres/gpu=16,mem=1800G,node=1|gpu-xpu-01|2026-12-19T09:20:48|Unknown",
            ]
        )

        seen_since = []
        orig_query = globals()["query_sacct_status"]
        try:
            def _mock_query_sacct(since_date="2026-12-01", timeout=15.0):
                seen_since.append(since_date)
                return requeue_sacct, True

            globals()["query_sacct_status"] = _mock_query_sacct
            rep_req1 = compute_cloud_cost_report(
                now_epoch=t_req_now,
                user_storage_split={"member09": (100.0, 0.0)},
                sacct_text=None,
                ledger_db_path=db3,
                rates=rates,
                aliases={},
                excluded_users=set(),
                record_db=True,
            )
            rep_req2 = compute_cloud_cost_report(
                now_epoch=t_req_now,
                user_storage_split={"member09": (100.0, 0.0)},
                sacct_text=None,
                ledger_db_path=db3,
                rates=rates,
                aliases={},
                excluded_users=set(),
                record_db=True,
            )
        finally:
            globals()["query_sacct_status"] = orig_query

        assert seen_since == ["2026-12-01", "2026-12-17"], seen_since
        u_lin = rep_req2["windows"]["7d"]["byUser"]["member09"]
        # Expected Slurm GPU hours = 2*(3600/3600) + 16*((285082 + 802)/3600)
        exp_884_h = 16.0 * (285082.0 + 802.0) / 3600.0
        exp_total_h = 2.0 + exp_884_h
        assert u_lin["nonSlurmGpuHours"] == 0.0, u_lin
        assert abs(u_lin["gpuHoursTotal"] - exp_total_h) < 0.05, (u_lin["gpuHoursTotal"], exp_total_h)
        assert abs(rep_req1["windows"]["7d"]["byUser"]["member09"]["gpuHoursTotal"] - exp_total_h) < 0.05

        conn_v2 = open_ledger_db(db3)
        bare_cnt = conn_v2.execute("SELECT COUNT(*) FROM slurm_jobs_cache WHERE instr(job_id, '@') = 0").fetchone()[0]
        cached_ids = [r[0] for r in conn_v2.execute("SELECT job_id FROM slurm_jobs_cache ORDER BY job_id").fetchall()]
        ver_v2 = _get_meta_int(conn_v2, "slurm_cache_schema_version")
        conn_v2.close()
        assert bare_cnt == 0 and ver_v2 == 2, (bare_cnt, ver_v2)
        assert cached_ids == ["777@%d" % int(round(old_start)), "884@%d" % int(round(seg1_start))], cached_ids

    # 5. Gateway LLM token usage allowlist mapping, alias merge, pure-token user admission & fail-open retention
    with tempfile.TemporaryDirectory(prefix="opl_cost_gw_") as td4:
        db4 = os.path.join(td4, "gw-ledger.db")
        t_gw = dt.datetime(2026, 12, 20, 21, 0, 0, tzinfo=CST_TZ).timestamp()
        id_map = {
            "member01_alt@example.test": "member01",
            "member14@example.test": "member14",
            "alumni02@example.test": "alumni02",
        }
        gw_payload = {
            "schemaVersion": 1,
            "generatedAt": "2026-12-20T13:00:00Z",
            "windows": {
                "7d": {
                    "member01_alt@example.test": {"costUsd": 10.0, "requests": 50, "totalTokens": 12000},
                    "member14@example.test": {"costUsd": 2.5, "requests": 9, "totalTokens": 4000},
                    "external@example.org": {"costUsd": 999.0, "requests": 1000, "totalTokens": 999999},
                },
                "month": {
                    "member01_alt@example.test": {"costUsd": 20.0, "requests": 80, "totalTokens": 24000},
                    "member14@example.test": {"costUsd": 5.0, "requests": 15, "totalTokens": 8000},
                },
                "30d": {
                    "member01_alt@example.test": {"costUsd": 25.0, "requests": 90, "totalTokens": 28000},
                    "member14@example.test": {"costUsd": 5.0, "requests": 15, "totalTokens": 8000},
                },
                "all": {
                    "member01_alt@example.test": {"costUsd": 100.0, "requests": 300, "totalTokens": 90000},
                    "member14@example.test": {"costUsd": 50.0, "requests": 120, "totalTokens": 40000},
                },
            },
            "daily": [
                {"day": "2026-12-20", "email": "member01_alt@example.test", "costUsd": 1.25, "requests": 6, "totalTokens": 1500},
                {"day": "2026-12-20", "email": "external@example.org", "costUsd": 88.0, "requests": 50, "totalTokens": 50000},
            ],
        }
        res_sync = sync_gateway_token_usage(
            db4,
            t_gw,
            id_map,
            aliases={"member01_alt": "member01"},
            excluded_users={"retired20"},
            payload_override=gw_payload,
        )
        assert res_sync["synced"] is True and res_sync["windowRows"] == 8 and res_sync["dailyRows"] == 1

        # Fail-open check: invalid payload must preserve previously cached data
        res_bad = sync_gateway_token_usage(
            db4,
            t_gw + 600,
            id_map,
            min_interval_sec=0,
            payload_override={"broken": True},
        )
        assert res_bad["synced"] is False

        rep_gw = compute_cloud_cost_report(
            now_epoch=t_gw,
            user_storage_split={"member01": (100.0, 0.0), "alumni02": (100.0, 0.0)},
            sacct_text="",
            ledger_db_path=db4,
            rates=rates,
            aliases={"member01_alt": "member01"},
            excluded_users={"retired20"},
            gateway_linked_users=set(id_map.values()),
            record_db=False,
        )
        assert rep_gw["gatewaySyncedAt"] == "2026-12-20T13:00:00Z"
        assert rep_gw["rates"]["tokenUsdToCny"] == 7.2
        w7_gw = rep_gw["windows"]["7d"]
        by_u_gw = w7_gw["byUser"]
        assert "external@example.org" not in by_u_gw
        assert abs(by_u_gw["member01"]["tokenYuan"] - 72.0) < 0.01
        assert by_u_gw["member01"]["tokenUsd"] == 10.0 and by_u_gw["member01"]["tokenLinked"] is True
        assert by_u_gw["member01"]["tokenTotalTokens"] == 12000
        assert abs(by_u_gw["member14"]["tokenYuan"] - 18.0) < 0.01
        assert by_u_gw["member14"]["tokenTotalTokens"] == 4000
        assert abs(by_u_gw["member14"]["totalYuan"] - 18.0) < 0.01
        assert by_u_gw["alumni02"]["tokenYuan"] == 0.0 and by_u_gw["alumni02"]["tokenLinked"] is True
        assert abs(w7_gw["summary"]["tokenYuan"] - 90.0) < 0.01
        assert w7_gw["summary"]["tokenRequests"] == 59 and w7_gw["summary"]["tokenBilledUsers"] == 2
        assert w7_gw["summary"]["tokenTotalTokens"] == 16000
        assert abs(sum(v["totalYuan"] for v in by_u_gw.values()) - w7_gw["summary"]["personalTotalYuan"]) < 0.05

        gw_dump = json.dumps(rep_gw, ensure_ascii=False)
        for forbidden in ("阿里云", "Alibaba", "AutoDL", "AWS", "腾讯云", "MFAPI", "AI4Bio", "NVABio", "APIYI"):
            assert forbidden not in gw_dump, "Forbidden vendor token leaked: %s" % forbidden

    # 6. Adversarial SM-R4 test: 12-day sealed daily_usage_rollup exact equivalence vs raw unrolled DB + idempotency + dailyTrend
    with tempfile.TemporaryDirectory(prefix="opl_cost_daily_rollup_") as td5:
        db_raw = os.path.join(td5, "raw-only.db")
        db_roll = os.path.join(td5, "rolled.db")
        t_start = dt.datetime(2026, 12, 5, 10, 0, 0, tzinfo=CST_TZ).timestamp()
        t_end = dt.datetime(2026, 12, 18, 15, 30, 0, tzinfo=CST_TZ).timestamp()
        cur_t = t_start
        step_idx = 0
        while cur_t <= t_end:
            lin_sh = 4000.0 if cur_t < (t_start + 6 * 86400) else 1200.0
            cai_lo = 600.0 + (step_idx % 5) * 20.0
            hold_obs = {("member01", "a100"): 1.0} if (step_idx % 3 == 0) else None
            obs_obs = {("member01", "a100"): 2.0} if (step_idx % 2 == 0) else None
            for db_t in (db_raw, db_roll):
                record_samples(
                    db_t,
                    cur_t,
                    {"member09": (lin_sh, 0.0), "member01": (200.0, cai_lo)},
                    gpu_hold_observations=hold_obs,
                    gpu_observed_observations=obs_obs,
                    min_storage_interval_sec=900,
                )
            cur_t += 21600.0
            step_idx += 1

        rep_raw = compute_cloud_cost_report(
            now_epoch=t_end,
            user_storage_split={"member09": (1200.0, 0.0), "member01": (200.0, 640.0)},
            sacct_text="",
            ledger_db_path=db_raw,
            rates=rates,
            record_db=False,
        )
        sealed_days_1 = sync_daily_usage_rollups(db_roll, t_end)
        sealed_days_2 = sync_daily_usage_rollups(db_roll, t_end)
        assert sealed_days_1 >= 10 and sealed_days_2 == 0, (sealed_days_1, sealed_days_2)
        rep_roll = compute_cloud_cost_report(
            now_epoch=t_end,
            user_storage_split={"member09": (1200.0, 0.0), "member01": (200.0, 640.0)},
            sacct_text="",
            ledger_db_path=db_roll,
            rates=rates,
            record_db=False,
        )
        for wk in ("7d", "month", "30d", "all"):
            s_raw = rep_raw["windows"][wk]["summary"]["personalTotalYuan"]
            s_roll = rep_roll["windows"][wk]["summary"]["personalTotalYuan"]
            assert abs(s_raw - s_roll) <= 0.02, (wk, s_raw, s_roll)
            for uid in ("member09", "member01"):
                u_raw = rep_raw["windows"][wk]["byUser"][uid]["totalYuan"]
                u_roll = rep_roll["windows"][wk]["byUser"][uid]["totalYuan"]
                assert abs(u_raw - u_roll) <= 0.02, (wk, uid, u_raw, u_roll)
        assert rep_roll["windows"]["7d"]["byUser"]["member09"].get("vs30dPct", 0.0) < -15.0, rep_roll["windows"]["7d"]["byUser"]["member09"]
        assert len(rep_roll.get("dailyTrend") or []) >= 12, len(rep_roll.get("dailyTrend") or [])

    print("PASS opl_cloud_cost self-test: WAL single-conn ledger, O(1) sealed daily_usage_rollup, 14d dailyTrend, trapezoidal storage, sacct -D requeue, 45d rollup, non-Slurm GPU fallback, Gateway token merge & zero vendor leak verified.")
    return 0


def main():
    parser = argparse.ArgumentParser(description="OplCluster 云计算成本计量引擎")
    parser.add_argument("--self-test", action="store_true", help="运行离线单元测试")
    args = parser.parse_args()
    if args.self_test:
        return run_self_test()
    return 0


if __name__ == "__main__":
    sys.exit(main())
