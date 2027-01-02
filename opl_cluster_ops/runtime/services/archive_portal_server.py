#!/usr/bin/env python3
"""OplCluster 只读归档全文检索与取回指引门户 (Python 标准库 + SQLite FTS5，0-RTT 首屏瘦身直出 + 冷归档按需懒加载 + ETag/304 + 统一存储命名标准)."""

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import gzip
import hashlib
import html
import http.client
import json
import os
import re
import sqlite3
import sys
import tempfile
import threading
import urllib.parse
from collections import OrderedDict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_FILE_PARENTS = Path(__file__).resolve().parents
_REPO_SCRIPTS_DIR = (_FILE_PARENTS[3] if len(_FILE_PARENTS) > 3 else _FILE_PARENTS[-1]) / "scripts"
if _REPO_SCRIPTS_DIR.is_dir() and str(_REPO_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_REPO_SCRIPTS_DIR))

try:
    import opl_cluster_config as _opl_cfg
except ImportError:
    _opl_cfg = None  # 独立容器内未挂载 scripts/ 时回退内置与环境变量配置

_DEFAULT_POOL_SEARCH_ALIASES: dict = {}
_DEFAULT_COLD_QUERY_ALIASES: dict = {}

DB_PATH = os.environ.get("ARCHIVE_DB_PATH", "/data/archive_index.db")
CATALOG_JSON_PATH = os.environ.get("DATA_CATALOG_PATH", "/data/data-catalog.json")
PORT = int(os.environ.get("PORT", "8088"))
BROWSER_URL = os.environ.get("BROWSER_URL", "/pun/sys/dashboard/files/fs/pool/archive")
DEFAULT_SIF = os.environ.get("DEFAULT_SIF_PATH", "/pool/pool1p/shared/containers/alpine_3.20.sif")

_CATALOG_LOCK = threading.Lock()
_CATALOG_CACHE = {"mtime_ns": -1, "size": -1, "data": None}

_BUNDLE_LOCK = threading.Lock()
_BUNDLE_SIG = None
_BUNDLE_CACHE = OrderedDict()
_BUNDLE_CACHE_MAX = 96

_RO_TLS = threading.local()

_POOL_SEARCH_ALIASES = dict(_DEFAULT_POOL_SEARCH_ALIASES)
_COLD_QUERY_ALIASES = dict(_DEFAULT_COLD_QUERY_ALIASES)
_WARM_ACTIVE_MEMBER_POOLS = ("pool1p", "pool2p")
_COLD_ARCHIVE_MEMBER_POOLS = ("archive-z02", "archive-only")
_LEGACY_EXCLUDED_STATUSES = ("active-reclaimed", "retired-admin", "legacy-host", "legacy-dfs")
_RAW_INDEX_HTML_TEMPLATE = ""
INDEX_HTML_TEMPLATE = ""


def _render_index_html(cluster_cfg, arch_pol):
    if not _RAW_INDEX_HTML_TEMPLATE:
        return ""
    brand_cfg = cluster_cfg.get("brand") or {}
    domain_cfg = cluster_cfg.get("domain") or {}
    paths_cfg = cluster_cfg.get("paths") or {}
    storage_pools = cluster_cfg.get("storagePools") or {}
    portal_pol = arch_pol.get("portal") or {}
    vpools = portal_pol.get("virtualPools") or {}

    brand_parent = str(brand_cfg.get("parentName") or brand_cfg.get("shortName") or brand_cfg.get("orgName") or "OPL Cluster").strip()
    public_host = str(domain_cfg.get("publicHostname") or "hpc.example.test").strip()
    logo_url = str(brand_cfg.get("logoUrl") or "/public/opl-cluster-logo.svg").strip()
    catalog_dir = str(paths_cfg.get("catalogDir") or "/pool/pool1p/shared/CATALOG/").strip()

    warm_keys = list(_WARM_ACTIVE_MEMBER_POOLS)
    def _pool_meta(pid, fallback_title, fallback_mount):
        spec = storage_pools.get(pid) if isinstance(storage_pools.get(pid), dict) else {}
        return (
            str(spec.get("shortTitle") or fallback_title),
            str(spec.get("mount") or fallback_mount),
            str(spec.get("targetHost") or ""),
        )

    p1_id = warm_keys[0] if len(warm_keys) > 0 else "pool1p"
    p2_id = warm_keys[1] if len(warm_keys) > 1 else "pool2p"
    p1_title, p1_mount, p1_host = _pool_meta(p1_id, "Pool #1 AI区", f"/pool/{p1_id}")
    p2_title, p2_mount, p2_host = _pool_meta(p2_id, "Pool #2 基因区", f"/pool/{p2_id}")

    pool_options = ['      <option value="">全部存储分区</option>']
    for pid, spec in storage_pools.items():
        if not isinstance(spec, dict) or spec.get("role") == "cold_archive_legacy":
            continue
        if pid in warm_keys or pid == "archive-z02":
            st = str(spec.get("shortTitle") or pid)
            mnt = str(spec.get("mount") or f"/pool/{pid}")
            pool_options.append(f'      <option value="{html.escape(str(pid), quote=True)}">{html.escape(st)} ({html.escape(mnt)})</option>')
    if "multi-pool" in vpools or not pool_options[1:]:
        mp_title = str((vpools.get("multi-pool") or {}).get("shortTitle") or "跨池多副本")
        pool_options.append(f'      <option value="multi-pool">{html.escape(mp_title)}资产</option>')

    pool_labels_js = {}
    for pid, spec in storage_pools.items():
        if isinstance(spec, dict) and spec.get("shortTitle"):
            pool_labels_js[str(pid)] = str(spec["shortTitle"])
    for vpid, vspec in vpools.items():
        if isinstance(vspec, dict) and vspec.get("shortTitle"):
            pool_labels_js[str(vpid)] = str(vspec["shortTitle"])
    pool_labels_js.setdefault("unassigned", "未分配主池")
    host_repls = []
    for pid, spec in storage_pools.items():
        if not isinstance(spec, dict):
            continue
        st = str(spec.get("shortTitle") or "").strip()
        th = str(spec.get("targetHost") or "").strip()
        if th and st:
            host_repls.append([th, st])
        if pid and st:
            host_repls.append([str(pid), st])
    p1_short_badge = p1_title.split()[0] if " " in p1_title else p1_title
    p2_short_badge = p2_title.split()[0] if " " in p2_title else p2_title
    if " #" in p1_title:
        p1_short_badge = p1_title.split(" ", 2)[0] + " " + p1_title.split(" ", 2)[1]
    if " #" in p2_title:
        p2_short_badge = p2_title.split(" ", 2)[0] + " " + p2_title.split(" ", 2)[1]

    out = _RAW_INDEX_HTML_TEMPLATE
    out = out.replace("__BROWSER_URL__", html.escape(BROWSER_URL, quote=True))
    out = out.replace("OPL Cluster", html.escape(brand_parent))
    out = out.replace("hpc.example.test", html.escape(public_host))
    out = out.replace("/public/opl-cluster-logo.svg", html.escape(logo_url, quote=True))

    # Replace pool filter options block cleanly
    out = re.sub(
        r'(<select id="poolFilter"[^>]*>\n)(.*?)(\n    </select>)',
        lambda m: m.group(1) + "\n".join(pool_options) + m.group(3),
        out,
        count=1,
        flags=re.S,
    )
    out = out.replace("Pool #1 AI区 (/pool/pool1p)", f"{html.escape(p1_title)} ({html.escape(p1_mount)})")
    out = out.replace("Pool #2 基因区 (/pool/pool2p)", f"{html.escape(p2_title)} ({html.escape(p2_mount)})")
    out = out.replace("Pool #1 AI区", html.escape(p1_title))
    out = out.replace("Pool #2 基因区", html.escape(p2_title))
    out = out.replace("Pool #1/#2", html.escape(f"{p1_short_badge} / {p2_short_badge}"))
    out = out.replace("Pool #1 · Pool #2", html.escape(f"{p1_short_badge} · {p2_short_badge}"))
    out = out.replace("Pool #1 精选", html.escape(f"{p1_short_badge} 精选"))
    out = out.replace("/pool/pool1p/shared/CATALOG/", html.escape(catalog_dir))
    out = out.replace(
        "/pool/pool1p/shared/CATALOG/inventory/mpi-argo-index.csv",
        html.escape(catalog_dir.rstrip("/") + "/inventory/mpi-argo-index.csv"),
    )
    out = out.replace(
        "/pool/pool1p/shared/CATALOG/inventory/data-integrity-and-gaps.csv",
        html.escape(catalog_dir.rstrip("/") + "/inventory/data-integrity-and-gaps.csv"),
    )
    out = out.replace("/pool/pool1p/", html.escape(p1_mount.rstrip("/") + "/"))
    out = out.replace("/pool/pool2p/", html.escape(p2_mount.rstrip("/") + "/"))
    out = out.replace("m.pool1p_active_gib", f"(m[{json.dumps(p1_id + '_active_gib')}] ?? m.pool1p_active_gib ?? '0')")
    out = out.replace("m.pool2p_active_gib", f"(m[{json.dumps(p2_id + '_active_gib')}] ?? m.pool2p_active_gib ?? '0')")
    out = out.replace("m.pool2p_ext_gib", f"(m[{json.dumps(p2_id + '_ext_gib')}] ?? m.pool2p_ext_gib ?? '0')")

    if pool_labels_js:
        out = re.sub(
            r"const POOL_LABELS = \{.*?\};",
            "const POOL_LABELS = " + json.dumps(pool_labels_js, ensure_ascii=False, indent=2) + ";",
            out,
            count=1,
            flags=re.S,
        )
    if host_repls:
        inject_js = (
            "  var _oplHostMap = " + json.dumps(host_repls, ensure_ascii=False) + ";\n"
            "  for (var _hi = 0; _hi < _oplHostMap.length; _hi++) {\n"
            "    var _k = _oplHostMap[_hi][0], _v = _oplHostMap[_hi][1];\n"
            "    if (_k) s = s.replace(new RegExp('\\\\b' + _k.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&') + '(?:-0[1-3])?\\\\b', 'gi'), _v);\n"
            "  }\n"
        )
        out = out.replace("  if (!s) return '';\n", "  if (!s) return '';\n" + inject_js, 1)
    # Localize legacy status key label if overridden
    if _LEGACY_EXCLUDED_STATUSES:
        last_st = _LEGACY_EXCLUDED_STATUSES[-1]
        if last_st != "legacy-dfs":
            out = out.replace("'legacy-dfs': '旧存储遗留'", f"{json.dumps(last_st)}: '旧存储遗留'")
    return out


def _atomic_write_json(path, payload):
    if _opl_cfg is not None and hasattr(_opl_cfg, "atomic_write_json"):
        _opl_cfg.atomic_write_json(path, payload)
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    raw = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    with tmp.open("w", encoding="utf-8") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.chmod(tmp, 0o644)
    os.replace(tmp, target)


def _load_optional_json(env_var):
    raw_p = os.environ.get(env_var, "").strip()
    if not raw_p or not os.path.isfile(raw_p):
        return {}
    try:
        with open(raw_p, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def reload_runtime_config(config_path=None, policy_path=None):
    """从 cluster.json + archive-policy.json 动态构建存储池检索别名与运行时默认路径。"""
    global DB_PATH, CATALOG_JSON_PATH, PORT, BROWSER_URL, DEFAULT_SIF
    global _BUNDLE_CACHE_MAX, _POOL_SEARCH_ALIASES, _COLD_QUERY_ALIASES
    global _WARM_ACTIVE_MEMBER_POOLS, _COLD_ARCHIVE_MEMBER_POOLS, _LEGACY_EXCLUDED_STATUSES, INDEX_HTML_TEMPLATE

    if _opl_cfg is not None:
        cluster_cfg = _opl_cfg.load_cluster_config(config_path)
        arch_pol = _opl_cfg.load_policy("archive", cluster_cfg, explicit_path=policy_path)
        pool_aliases = _opl_cfg.build_pool_search_aliases(cluster_cfg, arch_pol)
        cold_aliases = _opl_cfg.build_cold_query_aliases(cluster_cfg)
    else:
        cluster_cfg = _load_optional_json("OPL_CLUSTER_CONFIG")
        arch_pol = _load_optional_json("OPL_ARCHIVE_POLICY")
        pools_raw = cluster_cfg.get("storagePools")
        if isinstance(pools_raw, dict) and pools_raw:
            pool_aliases = {}
            cold_aliases = {}
            for pid, pspec in pools_raw.items():
                if not isinstance(pspec, dict):
                    continue
                sa = pspec.get("searchAliases")
                if isinstance(sa, list) and sa:
                    pool_aliases[str(pid)] = " ".join(str(x).strip().lower() for x in sa if str(x).strip())
                tgt = str(pspec.get("coldQueryTarget") or pspec.get("targetHost") or pid).strip()
                for ca in (pspec.get("coldQueryAliases") or []):
                    nk = re.sub(r"\s+", "", str(ca or "").strip().lower())
                    if nk and tgt:
                        cold_aliases[nk] = tgt
            for vpid, vspec in (((arch_pol.get("portal") or {}).get("virtualPools")) or {}).items():
                if isinstance(vspec, dict) and isinstance(vspec.get("searchAliases"), list):
                    pool_aliases[str(vpid)] = " ".join(
                        str(x).strip().lower() for x in vspec["searchAliases"] if str(x).strip()
                    )
        else:
            pool_aliases = dict(_DEFAULT_POOL_SEARCH_ALIASES)
            cold_aliases = dict(_DEFAULT_COLD_QUERY_ALIASES)

    brand_cfg = cluster_cfg.get("brand") or {}
    paths_cfg = cluster_cfg.get("paths") or {}
    portal_pol = arch_pol.get("portal") or {}

    DB_PATH = os.environ.get("ARCHIVE_DB_PATH") or str(portal_pol.get("defaultDbPath") or "/data/archive_index.db")
    CATALOG_JSON_PATH = os.environ.get("DATA_CATALOG_PATH") or str(
        portal_pol.get("defaultCatalogJsonPath") or "/data/data-catalog.json"
    )
    PORT = int(os.environ.get("PORT") or portal_pol.get("defaultPort") or 8088)
    BROWSER_URL = os.environ.get("BROWSER_URL") or str(
        brand_cfg.get("archiveBrowserUrl") or "/pun/sys/dashboard/files/fs/pool/archive"
    )
    DEFAULT_SIF = os.environ.get("DEFAULT_SIF_PATH") or str(
        paths_cfg.get("defaultContainerImage") or "/pool/pool1p/shared/containers/alpine_3.20.sif"
    )
    _BUNDLE_CACHE_MAX = int(portal_pol.get("bundleCacheMax") or 96)
    _POOL_SEARCH_ALIASES = pool_aliases if pool_aliases else dict(_DEFAULT_POOL_SEARCH_ALIASES)
    _COLD_QUERY_ALIASES = cold_aliases if cold_aliases else dict(_DEFAULT_COLD_QUERY_ALIASES)

    raw_warm = portal_pol.get("warmActiveMemberPools")
    if isinstance(raw_warm, list) and raw_warm:
        _WARM_ACTIVE_MEMBER_POOLS = tuple(str(p) for p in raw_warm if str(p).strip())
    else:
        _WARM_ACTIVE_MEMBER_POOLS = ("pool1p", "pool2p")

    raw_cold = portal_pol.get("coldArchiveMemberPools")
    if isinstance(raw_cold, list) and raw_cold:
        _COLD_ARCHIVE_MEMBER_POOLS = tuple(str(p) for p in raw_cold if str(p).strip())
    else:
        _COLD_ARCHIVE_MEMBER_POOLS = ("archive-z02", "archive-only")

    raw_leg = portal_pol.get("legacyExcludedStatuses")
    if isinstance(raw_leg, list) and raw_leg:
        _LEGACY_EXCLUDED_STATUSES = tuple(str(s).strip() for s in raw_leg if str(s).strip())
    else:
        _LEGACY_EXCLUDED_STATUSES = ("active-reclaimed", "retired-admin", "legacy-host", "legacy-dfs")

    if _RAW_INDEX_HTML_TEMPLATE:
        INDEX_HTML_TEMPLATE = _render_index_html(cluster_cfg, arch_pol)
    with _BUNDLE_LOCK:
        _BUNDLE_CACHE.clear()


reload_runtime_config()


def _stat_sig(path):
    try:
        st = os.stat(path)
        return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)
    except OSError:
        return (-1, -1, -1, -1)


def _source_signature():
    return (_stat_sig(DB_PATH), _stat_sig(CATALOG_JSON_PATH))


def _accepts_gzip(raw_header):
    if not raw_header:
        return False
    for part in raw_header.split(","):
        tokens = [t.strip() for t in part.split(";") if t.strip()]
        if not tokens:
            continue
        if tokens[0].lower() not in ("gzip", "x-gzip"):
            continue
        ok = True
        for param in tokens[1:]:
            if param.lower().startswith("q="):
                try:
                    if float(param[2:].strip()) <= 0.0:
                        ok = False
                except ValueError:
                    pass
        if ok:
            return True
    return False


def _etag_matches(if_none_match, etag):
    if not if_none_match or not etag:
        return False
    raw = if_none_match.strip()
    if raw == "*":
        return True
    target = etag[2:].strip() if etag.startswith("W/") else etag.strip()
    for item in raw.split(","):
        cand = item.strip()
        if cand.startswith("W/"):
            cand = cand[2:].strip()
        if cand == target:
            return True
    return False


def _get_or_build_bundle(cache_key, builder_fn):
    global _BUNDLE_SIG
    sig = _source_signature()
    with _BUNDLE_LOCK:
        if _BUNDLE_SIG != sig:
            _BUNDLE_CACHE.clear()
            _BUNDLE_SIG = sig
        cached = _BUNDLE_CACHE.get(cache_key)
        if cached is not None:
            _BUNDLE_CACHE.move_to_end(cache_key)
            return cached

    raw_bytes = builder_fn()
    digest = hashlib.sha256(raw_bytes).hexdigest()[:20]
    etag = f'"{digest}"'
    gz_bytes = gzip.compress(raw_bytes, compresslevel=1) if len(raw_bytes) >= 384 else None
    bundle = {"etag": etag, "raw_bytes": raw_bytes, "gzip_bytes": gz_bytes}
    with _BUNDLE_LOCK:
        if _BUNDLE_SIG == sig:
            _BUNDLE_CACHE[cache_key] = bundle
            _BUNDLE_CACHE.move_to_end(cache_key)
            while len(_BUNDLE_CACHE) > _BUNDLE_CACHE_MAX:
                _BUNDLE_CACHE.popitem(last=False)
    return bundle


def _normalize_cold_search_query(raw_q):
    s = (raw_q or "").strip()
    if not s:
        return ""
    low = re.sub(r"\s+", "", s.lower())
    return _COLD_QUERY_ALIASES.get(low, s)


def _configure_ro_conn(conn):
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA mmap_size=268435456")
        conn.execute("PRAGMA cache_size=-65536")
        conn.execute("PRAGMA temp_store=MEMORY")
    except sqlite3.DatabaseError:
        pass
    return conn


def open_ro_db():
    uri = "file:{}?mode=ro&immutable=1".format(DB_PATH)
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    return _configure_ro_conn(conn)


def _get_ro_db():
    sig = (DB_PATH, _stat_sig(DB_PATH))
    cached_sig = getattr(_RO_TLS, "sig", None)
    cached_conn = getattr(_RO_TLS, "conn", None)
    if cached_conn is not None and cached_sig == sig:
        return cached_conn
    if cached_conn is not None:
        try:
            cached_conn.close()
        except Exception:
            pass
    conn = open_ro_db()
    _RO_TLS.sig = sig
    _RO_TLS.conn = conn
    return conn


def _reset_ro_db():
    cached_conn = getattr(_RO_TLS, "conn", None)
    _RO_TLS.sig = None
    _RO_TLS.conn = None
    if cached_conn is not None:
        try:
            cached_conn.close()
        except Exception:
            pass


def build_fts_query(raw_q):
    tokens = [t for t in re.split(r"\s+", raw_q.strip()) if t]
    if not tokens:
        return ""
    safe_terms = ['"{}"'.format(t.replace('"', '""')) for t in tokens]
    return " AND ".join(safe_terms)


def _table_exists(conn, name):
    r = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone()
    return r is not None


def query_stats():
    if not os.path.isfile(DB_PATH):
        return {"ready": False, "error": "index database not yet built"}
    conn = _get_ro_db()
    meta = dict(conn.execute("SELECT k, v FROM index_meta").fetchall())
    cats = [
        dict(r)
        for r in conn.execute(
            "SELECT category, COUNT(*) AS cnt, ROUND(SUM(CAST(size_gib AS REAL)), 1) AS total_gib "
            "FROM archives GROUP BY category ORDER BY cnt DESC"
        ).fetchall()
    ]
    total_dossier = int(meta.get("total_dossier", 0) or 0)
    argo_flagship_count = int(meta.get("argo_flagship_count", 0) or 0)
    argo_side_count = int(meta.get("argo_side_count", 0) or 0)
    argo_hold_count = int(meta.get("argo_hold_count", argo_flagship_count) or argo_flagship_count)
    if _table_exists(conn, "dossier"):
        if total_dossier == 0:
            total_dossier = conn.execute("SELECT COUNT(*) FROM dossier").fetchone()[0]
        if argo_flagship_count == 0 and argo_side_count == 0:
            argo_flagship_count = conn.execute("SELECT COUNT(*) FROM dossier WHERE argo_flag = 'ARGO-FLAGSHIP'").fetchone()[0]
            argo_side_count = conn.execute("SELECT COUNT(*) FROM dossier WHERE argo_flag = 'ARGO-SIDE-PROJECT'").fetchone()[0]
            argo_hold_count = argo_flagship_count
    return {
        "ready": True,
        "last_built_at": meta.get("last_built_at", ""),
        "total_archives": int(meta.get("total_archives", 0) or 0),
        "total_dossier": total_dossier,
        "argo_flagship_count": argo_flagship_count,
        "argo_side_count": argo_side_count,
        "argo_hold_count": argo_hold_count,
        "total_indexed_files": int(meta.get("total_indexed_files", 0) or 0),
        "categories": cats,
    }


def _query_dossier_rows(conn, q="", argo="", cat="", aclass="", limit=150):
    if not _table_exists(conn, "dossier"):
        return []
    limit = max(1, min(500, int(limit)))
    sql = (
        "SELECT dossier_id, archive_class, user_name, uid, account_state, "
        "source_host, source_path, archive_host, archive_path, argo_flag, "
        "research_topic, data_types, size_gib, files_count, format_state, "
        "source_purged, notes, is_restricted "
        "FROM dossier WHERE 1=1 "
    )
    params = []
    if argo:
        argo_s = argo.strip()
        if argo_s == "ARGO":
            sql += "AND argo_flag LIKE 'ARGO%' "
        else:
            sql += "AND argo_flag = ? "
            params.append(argo_s)
    if aclass:
        sql += "AND archive_class = ? "
        params.append(aclass.strip())
    if cat == "former-users":
        _fu_states = ("dormant", "former", "former-typo", "former-ext") + tuple(_LEGACY_EXCLUDED_STATUSES)
        _placeholders = ",".join("?" for _ in _fu_states)
        sql += f"AND account_state IN ({_placeholders}) "
        params.extend(_fu_states)
    elif cat == "abuse-reclaimed":
        sql += "AND archive_class = 'B-ABUSE' "
    elif cat == "pre-reinstall":
        sql += "AND archive_class = 'B-PRE-REINSTALL' "
    elif cat == "historical-resource":
        sql += "AND account_state = 'historical-resource' "
    elif cat == "raw":
        sql += "AND archive_class IN ('A-FLAGSHIP','A-ARGO-HOLD','A-REF') "
    elif cat in ("software-vault", "docker-images"):
        return []
    q_s = _normalize_cold_search_query(q)
    if q_s:
        lp = "%{}%".format(q_s)
        sql += (
            "AND (dossier_id LIKE ? OR user_name LIKE ? OR uid LIKE ? "
            "OR source_host LIKE ? OR source_path LIKE ? OR archive_host LIKE ? OR archive_path LIKE ? "
            "OR research_topic LIKE ? OR data_types LIKE ? OR notes LIKE ?) "
        )
        params.extend([lp] * 10)
    sql += "ORDER BY CASE argo_flag WHEN 'ARGO-FLAGSHIP' THEN 0 WHEN 'ARGO-SIDE-PROJECT' THEN 1 WHEN 'PRIVACY-RESTRICTED' THEN 2 ELSE 3 END, dossier_id ASC LIMIT ?"
    params.append(limit)
    return [dict(r) for r in conn.execute(sql, params).fetchall()]


def query_dossier(q="", argo="", aclass="", limit=150):
    if not os.path.isfile(DB_PATH):
        return {"items": [], "error": "index database not yet built"}
    conn = _get_ro_db()
    return {"items": _query_dossier_rows(conn, q=q, argo=argo, aclass=aclass, limit=limit)}


def query_search(q, cat="", argo="", limit=50):
    if not os.path.isfile(DB_PATH):
        return {"archives": [], "dossier": [], "files": [], "error": "index not built"}
    limit = max(1, min(200, int(limit)))
    q_norm = _normalize_cold_search_query(q)
    conn = _get_ro_db()
    like_pat = "%{}%".format(q_norm)
    sql_arch = (
        "SELECT archive_id, sealed_date, category, project, source_host, source_path, "
        "archive_host, archive_path, files_count, size_gib, verify_method, readonly_state, status, notes, is_restricted "
        "FROM archives WHERE 1=1 "
    )
    params = []
    if cat:
        sql_arch += "AND category = ? "
        params.append(cat)
    if q_norm:
        sql_arch += "AND (archive_id LIKE ? OR project LIKE ? OR source_host LIKE ? OR source_path LIKE ? OR archive_host LIKE ? OR archive_path LIKE ? OR notes LIKE ?) "
        params.extend([like_pat] * 7)
    if argo in ("ARGO", "ARGO-FLAGSHIP", "ARGO-SIDE-PROJECT"):
        sql_arch += "AND (project LIKE '%argo%' OR notes LIKE '%ARGO%' OR source_path LIKE '%ARGO%') "
    sql_arch += "ORDER BY sealed_date DESC, archive_id DESC LIMIT ?"
    params.append(limit)
    archives = [dict(r) for r in conn.execute(sql_arch, params).fetchall()]

    dossier_rows = _query_dossier_rows(conn, q=q_norm, argo=argo, cat=cat, limit=max(limit, 120))

    files = []
    fts_q = build_fts_query(q)
    if fts_q:
        try:
            rows = conn.execute(
                "SELECT archive_rel, shard_name, mtype, size_bytes, mtime_iso, rel_path "
                "FROM files_fts WHERE files_fts MATCH ? LIMIT ?",
                (fts_q, limit),
            ).fetchall()
        except sqlite3.OperationalError:
            rows = conn.execute(
                "SELECT archive_rel, shard_name, mtype, size_bytes, mtime_iso, rel_path "
                "FROM files_fts WHERE rel_path LIKE ? LIMIT ?",
                (like_pat, limit),
            ).fetchall()
        for r in rows:
            item = dict(r)
            sqsh_path = os.path.join(item["archive_rel"], item["shard_name"])
            rel_p = item["rel_path"]
            item["sqsh_path"] = sqsh_path
            item["apptainer_cmd"] = 'apptainer exec --overlay "{}":ro {} ls -la "/{}"'.format(
                sqsh_path, DEFAULT_SIF, rel_p.lstrip("/")
            )
            item["unsquashfs_cmd"] = 'unsquashfs -d ./restored "{}" "{}"'.format(sqsh_path, rel_p)
            item["sha256_cmd"] = 'sha256sum -c "{}.sha256"'.format(sqsh_path)
            files.append(item)

    return {"archives": archives, "dossier": dossier_rows, "files": files}


def _empty_catalog():
    return {
        "ready": False,
        "generated_date": "",
        "summary": {},
        "datasets": [],
        "members": [],
        "pool_assets": [],
        "mpi_summary": {},
        "mpi_overlaps": [],
        "cohort_matrix": [],
        "integrity_gaps": [],
    }


def load_data_catalog():
    """Load data-catalog.json with mtime_ns + size cache; fail-open if absent or invalid."""
    if not os.path.isfile(CATALOG_JSON_PATH):
        return _empty_catalog()
    try:
        st = os.stat(CATALOG_JSON_PATH)
    except OSError:
        return _empty_catalog()

    with _CATALOG_LOCK:
        cached = _CATALOG_CACHE.get("data")
        if (
            cached is not None
            and _CATALOG_CACHE.get("mtime_ns") == st.st_mtime_ns
            and _CATALOG_CACHE.get("size") == st.st_size
        ):
            return cached
        try:
            with open(CATALOG_JSON_PATH, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
            payload = {
                "ready": True,
                "generated_date": str(raw.get("generated_date", "")),
                "summary": raw.get("summary") or {},
                "datasets": list(raw.get("datasets") or []),
                "members": list(raw.get("members") or []),
                "pool_assets": list(raw.get("pool_assets") or []),
                "mpi_summary": dict(raw.get("mpi_summary") or {}),
                "mpi_overlaps": list(raw.get("mpi_overlaps") or []),
                "cohort_matrix": list(raw.get("cohort_matrix") or []),
                "integrity_gaps": list(raw.get("integrity_gaps") or []),
                "crc_quadrant_summary": list(raw.get("crc_quadrant_summary") or []),
            }
        except (OSError, ValueError, TypeError):
            return _empty_catalog()
        _CATALOG_CACHE["mtime_ns"] = st.st_mtime_ns
        _CATALOG_CACHE["size"] = st.st_size
        _CATALOG_CACHE["data"] = payload
        return payload


def query_catalog(q="", modality="", pool="", disease="", data_type="", limit=100):
    """Filter datasets and member storage summaries from loaded data catalog."""
    cat = load_data_catalog()
    if not cat.get("ready"):
        return {
            "ready": False,
            "generated_date": "",
            "summary": {},
            "datasets": [],
            "members": [],
            "mpi_summary": {},
            "mpi_overlaps": [],
            "cohort_matrix": [],
            "integrity_gaps": [],
        }

    limit = max(1, min(300, int(limit)))
    tokens = [t.lower() for t in re.split(r"\s+", (q or "").strip()) if t]
    modality = (modality or "").strip()
    pool = (pool or "").strip()
    disease = (disease or "").strip()
    data_type = (data_type or "").strip()

    matched_ds = []
    for ds in cat["datasets"]:
        ds_pool = str(ds.get("pool", ""))
        if modality and ds.get("modality") != modality:
            continue
        if pool and ds_pool != pool:
            continue
        if disease and str(ds.get("disease", "")) != disease:
            continue
        if data_type and str(ds.get("data_type", "")) != data_type:
            continue
        if tokens:
            hay = " ".join(
                [
                    str(ds.get("id", "")),
                    str(ds.get("title", "")),
                    str(ds.get("modality", "")),
                    str(ds.get("modality_label", "")),
                    str(ds.get("disease", "")),
                    str(ds.get("disease_label", "")),
                    str(ds.get("data_type", "")),
                    str(ds.get("data_type_label", "")),
                    ds_pool,
                    _POOL_SEARCH_ALIASES.get(ds_pool, ""),
                    " ".join(str(p) for p in (ds.get("paths") or [])),
                    " ".join(str(t) for t in (ds.get("tags") or [])),
                    str(ds.get("owner", "")),
                    str(ds.get("custodian", "")),
                    str(ds.get("access_tier", "")),
                    str(ds.get("phi_status", "")),
                    str(ds.get("source", "")),
                    str(ds.get("summary", "")),
                ]
            ).lower()
            if not all(tok in hay for tok in tokens):
                continue
        matched_ds.append(ds)

    status_rank = {"active": 0, "frozen-raw": 1, "staged-to-archive": 2, "archived-cold": 3}
    matched_ds.sort(key=lambda item: status_rank.get(str(item.get("status", "")), 2))
    matched_ds = matched_ds[:limit]

    matched_members = []
    for m in cat["members"]:
        m_pool = str(m.get("primary_pool", ""))
        if pool in _WARM_ACTIVE_MEMBER_POOLS:
            active_val = float(m.get(f"{pool}_active_gib") or 0)
            if m_pool != pool and active_val <= 0:
                continue
        elif pool in _COLD_ARCHIVE_MEMBER_POOLS:
            if float(m.get("cold_archive_gib") or 0) <= 0 and m_pool != "archive-only":
                continue
        if tokens:
            hay_m = " ".join(
                [
                    str(m.get("user", "")),
                    str(m.get("role", "")),
                    str(m.get("status", "")),
                    m_pool,
                    _POOL_SEARCH_ALIASES.get(m_pool, ""),
                ]
            ).lower()
            if not all(tok in hay_m for tok in tokens):
                continue
        matched_members.append(m)
        if len(matched_members) >= limit:
            break

    return {
        "ready": True,
        "generated_date": cat["generated_date"],
        "summary": cat["summary"],
        "datasets": matched_ds,
        "members": matched_members,
        "mpi_summary": cat.get("mpi_summary") or {},
        "mpi_overlaps": cat.get("mpi_overlaps") or [],
        "cohort_matrix": cat.get("cohort_matrix") or [],
        "integrity_gaps": cat.get("integrity_gaps") or [],
        "crc_quadrant_summary": cat.get("crc_quadrant_summary") or [],
    }


_RAW_INDEX_HTML_TEMPLATE = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>OPL Cluster · 数据资产与冷归档检索</title>
<link rel="icon" href="/favicon.ico" sizes="48x48">
<link rel="icon" href="/public/opl-cluster-logo.svg" type="image/svg+xml">
<link rel="icon" href="/public/favicon-32x32.png" sizes="32x32" type="image/png">
<link rel="apple-touch-icon" href="/public/apple-touch-icon.png">
<script>
(function () {
  try {
    var qs = new URLSearchParams(window.location.search);
    var isEmb = qs.get('embed') === '1';
    try { if (window.self !== window.top) isEmb = true; } catch (_e) { isEmb = true; }
    if (isEmb) {
      document.documentElement.dataset.embed = '1';
    }
    var qt = qs.get('theme');
    var lt = null;
    try { lt = localStorage.getItem('opl-theme') || localStorage.getItem('opl_theme'); } catch (_e) {}
    var t = (qt === 'light' || qt === 'dark') ? qt : (lt === 'light' || lt === 'dark' ? lt : '');
    if (qt === 'light' || qt === 'dark') {
      try {
        localStorage.setItem('opl-theme', qt);
        localStorage.setItem('opl_theme', qt);
      } catch (_e) {}
    }
    if (t) {
      document.documentElement.dataset.theme = t;
      document.documentElement.style.colorScheme = t;
    }
  } catch (_e) {}
})();
</script>
__SSR_BOOT_SCRIPT__
<style>
:root {
  color-scheme: light dark;

  --opl-bg-canvas-light: #ffffff;
  --opl-bg-app-light: #fafafa;
  --opl-bg-subtle-light: #f5f5f7;
  --opl-bg-surface-light: #ffffff;
  --opl-bg-inset-light: #f1f2f5;
  --opl-bg-topbar-light: rgba(255, 255, 255, .86);
  --opl-ink-primary-light: #171717;
  --opl-ink-secondary-light: #404040;
  --opl-ink-muted-light: #6b7280;
  --opl-border-subtle-light: rgba(23, 23, 23, .06);
  --opl-border-light: #e5e5e5;
  --opl-border-strong-light: #d1d5db;
  --opl-accent-light: #0369a1;
  --opl-accent-hover-light: #075985;
  --opl-accent-soft-light: #f0f9ff;
  --opl-accent-border-light: #bae6fd;
  --opl-cta-bg-light: #171717;
  --opl-cta-fg-light: #ffffff;
  --opl-cta-hover-light: #2b2b30;
  --opl-ok-light: #15803d;
  --opl-ok-ink-light: #065f46;
  --opl-ok-soft-light: #f0fdf4;
  --opl-ok-border-light: #bbf7d0;
  --opl-warn-light: #b45309;
  --opl-warn-ink-light: #92400e;
  --opl-warn-soft-light: #fffbeb;
  --opl-warn-border-light: #fde68a;
  --opl-danger-light: #b91c1c;
  --opl-danger-ink-light: #991b1b;
  --opl-danger-soft-light: #fef2f2;
  --opl-danger-border-light: #fecaca;
  --opl-shadow-card-light: 0 1px 2px rgba(17, 17, 17, .04), 0 8px 24px -8px rgba(17, 17, 17, .06);
  --opl-shadow-popover-light: 0 0 0 1px rgba(17, 17, 17, .08), 0 18px 42px -8px rgba(17, 17, 17, .16), 0 4px 12px -2px rgba(17, 17, 17, .06);

  --opl-bg-canvas-dark: #0c0d10;
  --opl-bg-app-dark: #0c0d10;
  --opl-bg-subtle-dark: #13151b;
  --opl-bg-surface-dark: #161921;
  --opl-bg-inset-dark: #1e222d;
  --opl-bg-topbar-dark: rgba(12, 13, 16, .84);
  --opl-ink-primary-dark: #f3f4f6;
  --opl-ink-secondary-dark: #c4c9d4;
  --opl-ink-muted-dark: #9ca3af;
  --opl-border-subtle-dark: rgba(255, 255, 255, .07);
  --opl-border-dark: rgba(255, 255, 255, .13);
  --opl-border-strong-dark: rgba(255, 255, 255, .22);
  --opl-accent-dark: #38bdf8;
  --opl-accent-hover-dark: #0369a1;
  --opl-accent-soft-dark: rgba(56, 189, 248, .13);
  --opl-accent-border-dark: rgba(56, 189, 248, .34);
  --opl-cta-bg-dark: #f4f4f6;
  --opl-cta-fg-dark: #0c0d10;
  --opl-cta-hover-dark: #e2e5ec;
  --opl-ok-dark: #22c55e;
  --opl-ok-ink-dark: #6ee7b7;
  --opl-ok-soft-dark: rgba(34, 197, 94, .14);
  --opl-ok-border-dark: rgba(34, 197, 94, .32);
  --opl-warn-dark: #f59e0b;
  --opl-warn-ink-dark: #fcd34d;
  --opl-warn-soft-dark: rgba(245, 158, 11, .15);
  --opl-warn-border-dark: rgba(245, 158, 11, .34);
  --opl-danger-dark: #f87171;
  --opl-danger-ink-dark: #fca5a5;
  --opl-danger-soft-dark: rgba(248, 113, 113, .15);
  --opl-danger-border-dark: rgba(248, 113, 113, .34);
  --opl-shadow-card-dark: inset 0 1px 0 rgba(255, 255, 255, .04), 0 10px 28px -8px rgba(0, 0, 0, .45);
  --opl-shadow-popover-dark: inset 0 1px 0 rgba(255, 255, 255, .07), 0 0 0 1px rgba(255, 255, 255, .12), 0 22px 48px -8px rgba(0, 0, 0, .68);

  --opl-bg-canvas: var(--opl-bg-canvas-light);
  --opl-bg-app: var(--opl-bg-app-light);
  --opl-bg-subtle: var(--opl-bg-subtle-light);
  --opl-bg-surface: var(--opl-bg-surface-light);
  --opl-bg-inset: var(--opl-bg-inset-light);
  --opl-bg-topbar: var(--opl-bg-topbar-light);
  --opl-ink-primary: var(--opl-ink-primary-light);
  --opl-ink-secondary: var(--opl-ink-secondary-light);
  --opl-ink-muted: var(--opl-ink-muted-light);
  --opl-border-subtle: var(--opl-border-subtle-light);
  --opl-border: var(--opl-border-light);
  --opl-border-strong: var(--opl-border-strong-light);
  --opl-accent: var(--opl-accent-light);
  --opl-accent-hover: var(--opl-accent-hover-light);
  --opl-accent-soft: var(--opl-accent-soft-light);
  --opl-accent-border: var(--opl-accent-border-light);
  --opl-cta-bg: var(--opl-cta-bg-light);
  --opl-cta-fg: var(--opl-cta-fg-light);
  --opl-cta-hover: var(--opl-cta-hover-light);
  --opl-ok: var(--opl-ok-light);
  --opl-ok-ink: var(--opl-ok-ink-light);
  --opl-ok-soft: var(--opl-ok-soft-light);
  --opl-ok-border: var(--opl-ok-border-light);
  --opl-warn: var(--opl-warn-light);
  --opl-warn-ink: var(--opl-warn-ink-light);
  --opl-warn-soft: var(--opl-warn-soft-light);
  --opl-warn-border: var(--opl-warn-border-light);
  --opl-danger: var(--opl-danger-light);
  --opl-danger-ink: var(--opl-danger-ink-light);
  --opl-danger-soft: var(--opl-danger-soft-light);
  --opl-danger-border: var(--opl-danger-border-light);
  --opl-shadow-card: var(--opl-shadow-card-light);
  --opl-shadow-popover: var(--opl-shadow-popover-light);

  --opl-font-sans: -apple-system, BlinkMacSystemFont, "Inter Variable", Inter, "SF Pro Text", "PingFang SC", "Hiragino Sans GB", "Noto Sans CJK SC", "Microsoft YaHei", sans-serif;
  --opl-font-mono: ui-monospace, "SFMono-Regular", "SF Mono", Menlo, Consolas, monospace;
  --opl-r-sm: 8px;
  --opl-r-md: 12px;
  --opl-r-card: 14px;
  --opl-r-pill: 9999px;
  --opl-ease: cubic-bezier(.22, 1, .36, 1);

  accent-color: var(--opl-accent);
}

@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --opl-bg-canvas: var(--opl-bg-canvas-dark);
    --opl-bg-app: var(--opl-bg-app-dark);
    --opl-bg-subtle: var(--opl-bg-subtle-dark);
    --opl-bg-surface: var(--opl-bg-surface-dark);
    --opl-bg-inset: var(--opl-bg-inset-dark);
    --opl-bg-topbar: var(--opl-bg-topbar-dark);
    --opl-ink-primary: var(--opl-ink-primary-dark);
    --opl-ink-secondary: var(--opl-ink-secondary-dark);
    --opl-ink-muted: var(--opl-ink-muted-dark);
    --opl-border-subtle: var(--opl-border-subtle-dark);
    --opl-border: var(--opl-border-dark);
    --opl-border-strong: var(--opl-border-strong-dark);
    --opl-accent: var(--opl-accent-dark);
    --opl-accent-hover: var(--opl-accent-hover-dark);
    --opl-accent-soft: var(--opl-accent-soft-dark);
    --opl-accent-border: var(--opl-accent-border-dark);
    --opl-cta-bg: var(--opl-cta-bg-dark);
    --opl-cta-fg: var(--opl-cta-fg-dark);
    --opl-cta-hover: var(--opl-cta-hover-dark);
    --opl-ok: var(--opl-ok-dark);
    --opl-ok-ink: var(--opl-ok-ink-dark);
    --opl-ok-soft: var(--opl-ok-soft-dark);
    --opl-ok-border: var(--opl-ok-border-dark);
    --opl-warn: var(--opl-warn-dark);
    --opl-warn-ink: var(--opl-warn-ink-dark);
    --opl-warn-soft: var(--opl-warn-soft-dark);
    --opl-warn-border: var(--opl-warn-border-dark);
    --opl-danger: var(--opl-danger-dark);
    --opl-danger-ink: var(--opl-danger-ink-dark);
    --opl-danger-soft: var(--opl-danger-soft-dark);
    --opl-danger-border: var(--opl-danger-border-dark);
    --opl-shadow-card: var(--opl-shadow-card-dark);
    --opl-shadow-popover: var(--opl-shadow-popover-dark);
  }
}

html[data-theme="dark"] {
  color-scheme: dark;
  --opl-bg-canvas: var(--opl-bg-canvas-dark);
  --opl-bg-app: var(--opl-bg-app-dark);
  --opl-bg-subtle: var(--opl-bg-subtle-dark);
  --opl-bg-surface: var(--opl-bg-surface-dark);
  --opl-bg-inset: var(--opl-bg-inset-dark);
  --opl-bg-topbar: var(--opl-bg-topbar-dark);
  --opl-ink-primary: var(--opl-ink-primary-dark);
  --opl-ink-secondary: var(--opl-ink-secondary-dark);
  --opl-ink-muted: var(--opl-ink-muted-dark);
  --opl-border-subtle: var(--opl-border-subtle-dark);
  --opl-border: var(--opl-border-dark);
  --opl-border-strong: var(--opl-border-strong-dark);
  --opl-accent: var(--opl-accent-dark);
  --opl-accent-hover: var(--opl-accent-hover-dark);
  --opl-accent-soft: var(--opl-accent-soft-dark);
  --opl-accent-border: var(--opl-accent-border-dark);
  --opl-cta-bg: var(--opl-cta-bg-dark);
  --opl-cta-fg: var(--opl-cta-fg-dark);
  --opl-cta-hover: var(--opl-cta-hover-dark);
  --opl-ok: var(--opl-ok-dark);
  --opl-ok-ink: var(--opl-ok-ink-dark);
  --opl-ok-soft: var(--opl-ok-soft-dark);
  --opl-ok-border: var(--opl-ok-border-dark);
  --opl-warn: var(--opl-warn-dark);
  --opl-warn-ink: var(--opl-warn-ink-dark);
  --opl-warn-soft: var(--opl-warn-soft-dark);
  --opl-warn-border: var(--opl-warn-border-dark);
  --opl-danger: var(--opl-danger-dark);
  --opl-danger-ink: var(--opl-danger-ink-dark);
  --opl-danger-soft: var(--opl-danger-soft-dark);
  --opl-danger-border: var(--opl-danger-border-dark);
  --opl-shadow-card: var(--opl-shadow-card-dark);
  --opl-shadow-popover: var(--opl-shadow-popover-dark);
}

html[data-theme="light"] {
  color-scheme: light;
}

* { box-sizing: border-box; }
[hidden] { display: none !important; }

body {
  margin: 0;
  min-height: 100dvh;
  background:
    radial-gradient(960px 380px at 50% -40px, var(--opl-accent-soft), transparent 72%),
    var(--opl-bg-app);
  color: var(--opl-ink-primary);
  font-family: var(--opl-font-sans);
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}

.topbar-wrap {
  position: sticky;
  top: 0;
  z-index: 40;
  border-block-end: 1px solid var(--opl-border-subtle);
  background: var(--opl-bg-topbar);
  backdrop-filter: saturate(180%) blur(16px);
  -webkit-backdrop-filter: saturate(180%) blur(16px);
}
html[data-embed="1"] .topbar-wrap { display: none; }

.topbar {
  inline-size: 100%;
  max-inline-size: 1760px;
  min-block-size: 56px;
  margin-inline: auto;
  padding: 8px clamp(12px, 2vw, 28px);
  display: flex;
  align-items: center;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 10px 16px;
}

.opl-brand-anchor {
  display: inline-flex;
  align-items: center;
  gap: 6px;
}

.opl-switcher { position: relative; display: inline-flex; }
.opl-switcher__btn {
  inline-size: 30px;
  block-size: 30px;
  padding: 0;
  border: 1px solid transparent;
  border-radius: var(--opl-r-sm);
  background: transparent;
  color: var(--opl-ink-secondary);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
}
.opl-switcher__btn:hover,
.opl-switcher__btn[aria-expanded="true"] {
  background: var(--opl-bg-subtle);
  border-color: var(--opl-border);
  color: var(--opl-ink-primary);
}
.opl-switcher__panel {
  position: absolute;
  inset-block-start: calc(100% + 8px);
  inset-inline-start: 0;
  z-index: 120;
  inline-size: min(400px, calc(100vw - 36px));
  max-inline-size: calc(100dvw - 36px);
  border-radius: 16px;
  background: var(--opl-bg-surface);
  border: 1px solid var(--opl-border);
  box-shadow: var(--opl-shadow-popover);
  padding: 10px;
  display: grid;
  gap: 8px;
}
.opl-switcher__caption {
  padding: 2px 6px 0;
  font-size: 0.72rem;
  font-weight: 620;
  color: var(--opl-ink-muted);
}
.opl-switcher__grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 5px;
}
.opl-switcher__item {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 10px;
  border: 1px solid transparent;
  border-radius: 10px;
  color: var(--opl-ink-primary);
  text-decoration: none;
  min-inline-size: 0;
}
.opl-switcher__item:hover { background: var(--opl-bg-subtle); }
.opl-switcher__item.is-current {
  background: var(--opl-bg-subtle);
  border-color: var(--opl-border-strong);
}
.opl-switcher__glyph {
  inline-size: 28px;
  block-size: 28px;
  border-radius: 8px;
  border: 1px solid var(--opl-border);
  background: var(--opl-bg-subtle);
  color: var(--opl-ink-secondary);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.opl-switcher__item.is-current .opl-switcher__glyph {
  background: var(--opl-bg-surface);
  border-color: var(--opl-border-strong);
  color: var(--opl-accent);
}
.opl-switcher__copy { display: grid; min-inline-size: 0; gap: 1px; }
.opl-switcher__name { font-size: 0.81rem; font-weight: 640; color: var(--opl-ink-primary); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.opl-switcher__desc { font-size: 0.71rem; color: var(--opl-ink-muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.opl-switcher__foot {
  display: flex;
  align-items: center;
  justify-content: space-between;
  border-block-start: 1px solid var(--opl-border-subtle);
  padding: 7px 6px 2px;
  font-size: 0.73rem;
  color: var(--opl-ink-muted);
}
.opl-switcher__foot a { color: var(--opl-accent); text-decoration: none; }
.opl-switcher__foot a:hover { text-decoration: underline; }

.opl-brand-lockup {
  display: inline-flex;
  align-items: center;
  gap: 9px;
  padding: 4px 7px 4px 4px;
  border-radius: var(--opl-r-sm);
  color: var(--opl-ink-primary);
  text-decoration: none;
  min-inline-size: 0;
}
.opl-brand-lockup:hover { background: var(--opl-bg-subtle); }
.opl-brand-mark {
  inline-size: 24px;
  block-size: 24px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}
.opl-brand-mark img {
  display: block;
  inline-size: 22px;
  block-size: 22px;
}
.opl-brand-wordmark {
  display: inline-flex;
  align-items: baseline;
  gap: 6px;
  white-space: nowrap;
}
.opl-brand-parent {
  font-size: 0.9375rem;
  font-weight: 700;
  letter-spacing: -.018em;
}
.opl-brand-sep {
  font-size: 0.875rem;
  color: var(--opl-ink-muted);
  opacity: .65;
}
.opl-brand-product {
  font-size: 0.90625rem;
  font-weight: 580;
  letter-spacing: -.012em;
  color: var(--opl-ink-secondary);
}

.topbar-controls {
  display: flex;
  align-items: center;
  gap: 8px;
  flex-wrap: wrap;
}

.btn {
  appearance: none;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 6px;
  height: 31px;
  padding: 0 12px;
  border-radius: var(--opl-r-sm);
  border: 1px solid var(--opl-border);
  background: var(--opl-bg-surface);
  color: var(--opl-ink-primary);
  font: inherit;
  font-size: 0.8125rem;
  font-weight: 560;
  text-decoration: none;
  cursor: pointer;
  white-space: nowrap;
  transition: background-color .14s var(--opl-ease), border-color .14s var(--opl-ease);
}
.btn:hover {
  background: var(--opl-bg-subtle);
  border-color: var(--opl-border-strong);
}
.btn-primary {
  background: var(--opl-cta-bg);
  color: var(--opl-cta-fg);
  border-color: var(--opl-cta-bg);
}
.btn-primary:hover {
  background: var(--opl-cta-hover);
  border-color: var(--opl-cta-hover);
}

.opl-theme-btn {
  inline-size: 31px;
  block-size: 31px;
  padding: 0;
  border: 1px solid var(--opl-border);
  border-radius: var(--opl-r-sm);
  background: var(--opl-bg-surface);
  color: var(--opl-ink-secondary);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  cursor: pointer;
  transition: background-color .14s var(--opl-ease), border-color .14s var(--opl-ease), color .14s var(--opl-ease);
}
.opl-theme-btn:hover {
  background: var(--opl-bg-subtle);
  color: var(--opl-ink-primary);
  border-color: var(--opl-border-strong);
}
.opl-theme-icon-moon { display: none; }
@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) .opl-theme-icon-sun { display: none; }
  :root:not([data-theme="light"]) .opl-theme-icon-moon { display: block; }
}
html[data-theme="dark"] .opl-theme-icon-sun { display: none; }
html[data-theme="dark"] .opl-theme-icon-moon { display: block; }
html[data-theme="light"] .opl-theme-icon-sun { display: block; }
html[data-theme="light"] .opl-theme-icon-moon { display: none; }

main {
  inline-size: 100%;
  max-inline-size: 1760px;
  margin: 20px auto 32px;
  padding: 0 clamp(12px, 2vw, 28px);
  display: grid;
  gap: 16px;
  min-inline-size: 0;
}
html[data-embed="1"] main {
  margin-top: 14px;
}

.banner {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding: 15px 18px;
  border-radius: var(--opl-r-card);
  border: 1px solid var(--opl-border);
  background: var(--opl-bg-surface);
  box-shadow: var(--opl-shadow-card);
}
.banner h1 {
  margin: 0;
  font-size: 1.08rem;
  font-weight: 680;
  letter-spacing: -.018em;
}
.banner-sub {
  margin: 3px 0 0;
  font-size: 0.8rem;
  color: var(--opl-ink-muted);
}

.stats {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: clamp(8px, 1vw, 12px);
  min-inline-size: 0;
}
@media (min-width: 421px) and (max-width: 639.98px) {
  #statsCold .stat-card:last-child {
    grid-column: 1 / -1;
  }
}
@media (max-width: 420px) {
  .stats {
    grid-template-columns: minmax(0, 1fr);
  }
}
.stat-card {
  background: var(--opl-bg-surface);
  border: 1px solid var(--opl-border);
  border-radius: var(--opl-r-card);
  padding: 12px 14px;
  box-shadow: inset 0 1px 0 rgba(255, 255, 255, .06), var(--opl-shadow-card);
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 4px;
  min-inline-size: 0;
}
@media (min-width: 640px) {
  #statsHot {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }
  #statsCold {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }
  .stat-card {
    grid-row: span 2;
    grid-template-columns: minmax(0, 1fr);
    grid-template-rows: subgrid;
    row-gap: 4px;
  }
}
@media (min-width: 1100px) {
  #statsHot {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }
  #statsCold {
    grid-template-columns: repeat(5, minmax(0, 1fr));
  }
}
.stat-label {
  color: var(--opl-ink-muted);
  font-size: 0.74rem;
  font-weight: 500;
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  align-self: start;
}
.stat-val {
  font-size: clamp(1.08rem, 2.2vw, 1.32rem);
  font-weight: 680;
  letter-spacing: -.02em;
  font-variant-numeric: tabular-nums;
  color: var(--opl-ink-primary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  min-block-size: 1.75rem;
  display: flex;
  align-items: center;
  align-self: start;
}
.stat-val--warn { color: var(--opl-warn-ink); }
.stat-val--accent { color: var(--opl-accent); }
.stat-val--time { font-size: 0.96rem; font-weight: 620; }

.search-bar {
  background: var(--opl-bg-surface);
  border: 1px solid var(--opl-border);
  border-radius: var(--opl-r-card);
  padding: 12px;
  display: flex;
  gap: 10px;
  flex-wrap: wrap;
  min-inline-size: 0;
  box-shadow: var(--opl-shadow-card);
}
.search-bar input,
.search-bar select {
  padding: 8px 12px;
  border: 1px solid var(--opl-border);
  border-radius: var(--opl-r-sm);
  font: inherit;
  font-size: 0.85rem;
  background: var(--opl-bg-subtle);
  color: var(--opl-ink-primary);
  min-inline-size: 0;
  max-inline-size: 100%;
}
.search-bar input {
  flex: 1 1 240px;
  background: var(--opl-bg-canvas);
}
.search-bar select {
  flex: 1 1 190px;
}
.search-bar input:focus-visible,
.search-bar select:focus-visible,
.search-bar button[type="submit"]:focus-visible,
.opl-switcher__btn:focus-visible {
  outline: 2px solid var(--opl-accent);
  outline-offset: 2px;
  border-color: var(--opl-accent);
}
.search-bar button[type="submit"] {
  height: 36px;
  padding: 0 16px;
  border-radius: var(--opl-r-sm);
  border: 1px solid var(--opl-cta-bg);
  background: var(--opl-cta-bg);
  color: var(--opl-cta-fg);
  font: inherit;
  font-size: 0.85rem;
  font-weight: 600;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 6px;
}
.search-bar button[type="submit"]:hover {
  background: var(--opl-cta-hover);
  border-color: var(--opl-cta-hover);
}

.section {
  background: var(--opl-bg-surface);
  border: 1px solid var(--opl-border);
  border-radius: var(--opl-r-card);
  padding: 16px 18px;
  box-shadow: var(--opl-shadow-card);
  min-inline-size: 0;
}
.table-wrap {
  width: 100%;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
}
.data-table {
  table-layout: fixed;
  width: 100%;
  min-inline-size: 1020px;
}
.data-table th,
.data-table td {
  overflow-wrap: anywhere;
  word-break: break-word;
}
.data-table th {
  white-space: normal;
}
@media (min-width: 640px) {
  .data-table--sticky-actions th.col-sticky-action,
  .data-table--sticky-actions td.col-sticky-action {
    position: sticky;
    inset-inline-end: 0;
    z-index: 2;
    border-inline-start: 1px solid var(--opl-border-subtle);
    box-shadow: -8px 0 14px -10px rgba(0, 0, 0, .18);
  }
  .data-table--sticky-actions th.col-sticky-action {
    z-index: 3;
    background: var(--opl-bg-subtle);
  }
  .data-table--sticky-actions td.col-sticky-action {
    background: var(--opl-bg-surface);
  }
  .data-table--sticky-actions tbody tr:hover td.col-sticky-action {
    background: color-mix(in srgb, var(--opl-bg-subtle) 65%, var(--opl-bg-surface));
  }
}
.action-stack {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 5px;
}
.path-code {
  display: inline-block;
  max-inline-size: 100%;
  overflow-wrap: anywhere;
  word-break: break-word;
}
.sub-meta {
  color: var(--opl-ink-muted);
  font-size: 0.75rem;
  margin-top: 3px;
  line-height: 1.4;
}
.section-head {
  display: flex;
  align-items: baseline;
  justify-content: space-between;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 6px;
}
.section h2 {
  margin: 0;
  font-size: 0.95rem;
  font-weight: 650;
  letter-spacing: -.012em;
}
.section-count {
  font-variant-numeric: tabular-nums;
  color: var(--opl-accent);
}
.hint {
  color: var(--opl-ink-muted);
  font-size: 0.77rem;
  margin-bottom: 10px;
}

table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.8125rem;
}
th, td {
  text-align: left;
  padding: 9px 10px;
  border-bottom: 1px solid var(--opl-border-subtle);
  vertical-align: top;
}
th {
  background: var(--opl-bg-subtle);
  color: var(--opl-ink-muted);
  font-weight: 600;
  font-size: 0.76rem;
  white-space: nowrap;
  border-bottom: 1px solid var(--opl-border);
}
tbody tr:hover td {
  background: color-mix(in srgb, var(--opl-bg-subtle) 55%, transparent);
}
code {
  font-family: var(--opl-font-mono);
  background: var(--opl-bg-inset);
  color: var(--opl-ink-primary);
  padding: 2px 6px;
  border-radius: 5px;
  font-size: 0.75rem;
  overflow-wrap: anywhere;
}

.chip {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  background: var(--opl-bg-subtle);
  color: var(--opl-ink-secondary);
  border: 1px solid var(--opl-border);
  padding: 2px 8px;
  border-radius: var(--opl-r-pill);
  font-size: 0.72rem;
  font-weight: 560;
  white-space: nowrap;
}
.chip.priv {
  background: var(--opl-danger-soft);
  color: var(--opl-danger-ink);
  border-color: var(--opl-danger-border);
}
.chip.argo {
  background: var(--opl-warn-soft);
  color: var(--opl-warn-ink);
  border-color: var(--opl-warn-border);
}
.chip.side {
  background: var(--opl-accent-soft);
  color: var(--opl-accent);
  border-color: var(--opl-accent-border);
}
.chip.ok {
  background: var(--opl-ok-soft);
  color: var(--opl-ok-ink);
  border-color: var(--opl-ok-border);
}

.pill-row {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  align-items: center;
}
.pill-btn {
  appearance: none;
  border: 1px solid var(--opl-border);
  background: var(--opl-bg-subtle);
  color: var(--opl-ink-secondary);
  border-radius: var(--opl-r-pill);
  padding: 4px 11px;
  font: inherit;
  font-size: 0.76rem;
  font-weight: 560;
  cursor: pointer;
  transition: background-color .14s var(--opl-ease), border-color .14s var(--opl-ease), color .14s var(--opl-ease);
}
.pill-btn:hover {
  border-color: var(--opl-border-strong);
  color: var(--opl-ink-primary);
}
.pill-btn.is-active {
  background: var(--opl-accent-soft);
  color: var(--opl-accent);
  border-color: var(--opl-accent-border);
}
.path-stack {
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.path-item {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: nowrap;
  min-inline-size: 0;
}
.path-item code {
  flex: 0 1 auto;
  min-inline-size: 0;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.catalog-details {
  border: 1px solid var(--opl-border);
  border-radius: var(--opl-r-md);
  background: var(--opl-bg-subtle);
  padding: 8px 12px;
}
.catalog-details summary {
  cursor: pointer;
  font-size: 0.8125rem;
  font-weight: 600;
  color: var(--opl-ink-primary);
  user-select: none;
}
.catalog-details[open] summary {
  margin-bottom: 10px;
}
.num-cell {
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}

.btn-copy-row {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-top: 6px;
}
.btn-copy {
  appearance: none;
  display: inline-flex;
  align-items: center;
  gap: 4px;
  padding: 3px 8px;
  font: inherit;
  font-size: 0.74rem;
  font-weight: 540;
  border: 1px solid var(--opl-border);
  background: var(--opl-bg-subtle);
  color: var(--opl-ink-primary);
  border-radius: 6px;
  cursor: pointer;
  flex-shrink: 0;
  white-space: nowrap;
  text-decoration: none;
}
.btn-copy:hover {
  border-color: var(--opl-accent-border);
  background: var(--opl-accent-soft);
  color: var(--opl-accent);
}
.btn-copy:focus-visible,
.btn:focus-visible,
.opl-theme-btn:focus-visible,
.view-tab:focus-visible {
  outline: 2px solid var(--opl-accent);
  outline-offset: 2px;
}

.view-tabs {
  display: inline-flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 4px;
  padding: 4px;
  border-radius: 11px;
  border: 1px solid var(--opl-border);
  background: var(--opl-bg-subtle);
}
.view-tab {
  appearance: none;
  display: inline-flex;
  align-items: center;
  gap: 7px;
  height: 32px;
  padding: 0 13px;
  border: 1px solid transparent;
  border-radius: 8px;
  background: transparent;
  color: var(--opl-ink-secondary);
  font: inherit;
  font-size: 0.8125rem;
  font-weight: 600;
  cursor: pointer;
  white-space: nowrap;
  transition: background-color .14s var(--opl-ease), border-color .14s var(--opl-ease), color .14s var(--opl-ease);
}
.view-tab:hover {
  color: var(--opl-ink-primary);
}
.view-tab.is-active {
  background: var(--opl-bg-surface);
  border-color: var(--opl-border-strong);
  color: var(--opl-ink-primary);
  box-shadow: 0 1px 2px rgba(17, 17, 17, .06);
}
.view-tab__badge {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-inline-size: 22px;
  padding: 1px 7px;
  border-radius: var(--opl-r-pill);
  border: 1px solid var(--opl-border);
  background: var(--opl-bg-inset);
  color: var(--opl-ink-muted);
  font-size: 0.72rem;
  font-weight: 640;
  font-variant-numeric: tabular-nums;
}
.view-tab.is-active .view-tab__badge {
  background: var(--opl-accent-soft);
  border-color: var(--opl-accent-border);
  color: var(--opl-accent);
}

.view-panel {
  display: grid;
  gap: 16px;
  min-inline-size: 0;
}

.cross-view-hint {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 10px 16px;
  padding: 12px 16px;
  border-radius: var(--opl-r-card);
  border: 1px solid var(--opl-accent-border);
  background: var(--opl-accent-soft);
  color: var(--opl-ink-primary);
  font-size: 0.825rem;
}
.cross-view-hint strong {
  color: var(--opl-accent);
}

@media (max-width: 640px) {
  .opl-brand-product, .opl-brand-sep { display: none; }
  .view-tabs { width: 100%; }
  .view-tab { flex: 1 1 auto; justify-content: center; }
}
@media (max-width: 440px) {
  .opl-switcher__panel { inline-size: calc(100vw - 26px); max-inline-size: calc(100dvw - 26px); }
  .opl-switcher__grid { grid-template-columns: minmax(0, 1fr); }
  .opl-switcher__foot { flex-wrap: wrap; gap: 6px; }
}
@media (prefers-reduced-motion: reduce) {
  * { transition: none !important; animation: none !important; }
}
</style>
</head>
<body>
<header class="topbar-wrap">
  <div class="topbar">
    <div class="opl-brand-anchor">
      <div id="opl-switcher-root" class="opl-switcher">
        <button type="button" id="opl-switcher-btn" class="opl-switcher__btn" aria-expanded="false" aria-haspopup="true" aria-controls="opl-switcher-panel" aria-label="切换 OPL Cluster 服务矩阵" title="OPL Cluster 服务矩阵">
          <svg width="16" height="16" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
            <rect x="2" y="2" width="3" height="3" rx="0.8" />
            <rect x="6.5" y="2" width="3" height="3" rx="0.8" />
            <rect x="11" y="2" width="3" height="3" rx="0.8" />
            <rect x="2" y="6.5" width="3" height="3" rx="0.8" />
            <rect x="6.5" y="6.5" width="3" height="3" rx="0.8" />
            <rect x="11" y="6.5" width="3" height="3" rx="0.8" />
            <rect x="2" y="11" width="3" height="3" rx="0.8" />
            <rect x="6.5" y="11" width="3" height="3" rx="0.8" />
            <rect x="11" y="11" width="3" height="3" rx="0.8" />
          </svg>
        </button>
        <div id="opl-switcher-panel" class="opl-switcher__panel" role="dialog" aria-label="OPL Cluster 服务矩阵" hidden>
          <div class="opl-switcher__caption">OPL Cluster · 科研计算服务矩阵</div>
          <div class="opl-switcher__grid">
            <a class="opl-switcher__item" href="/">
              <span class="opl-switcher__glyph" aria-hidden="true">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="m3 9 9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/></svg>
              </span>
              <span class="opl-switcher__copy"><span class="opl-switcher__name">科研计算门户</span><span class="opl-switcher__desc">全局总览与双通道登录</span></span>
            </a>
            <a class="opl-switcher__item" href="/pun/sys/dashboard">
              <span class="opl-switcher__glyph" aria-hidden="true">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/></svg>
              </span>
              <span class="opl-switcher__copy"><span class="opl-switcher__name">计算工作台</span><span class="opl-switcher__desc">RStudio / Jupyter / VS Code</span></span>
            </a>
            <a class="opl-switcher__item" href="/ops-portal/#compute">
              <span class="opl-switcher__glyph" aria-hidden="true">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3"/></svg>
              </span>
              <span class="opl-switcher__copy"><span class="opl-switcher__name">实时算力与资源</span><span class="opl-switcher__desc">14 机单卡空闲与一键启动</span></span>
            </a>
            <a class="opl-switcher__item is-current" href="/archive-search/">
              <span class="opl-switcher__glyph" aria-hidden="true">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/><path d="M3 12c0 1.66 4 3 9 3s9-1.34 9-3"/></svg>
              </span>
              <span class="opl-switcher__copy"><span class="opl-switcher__name">数据与归档目录</span><span class="opl-switcher__desc">当前站 · 在研共享与冷归档</span></span>
            </a>
            <a class="opl-switcher__item" href="/docs/">
              <span class="opl-switcher__glyph" aria-hidden="true">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="M2 3h6a4 4 0 0 1 4 4v14a3 3 0 0 0-3-3H2z"/><path d="M22 3h-6a4 4 0 0 0-4 4v14a3 3 0 0 1 3-3h7z"/></svg>
              </span>
              <span class="opl-switcher__copy"><span class="opl-switcher__name">教程与速查手册</span><span class="opl-switcher__desc">10 篇实战教程与 ⌘K 搜报错</span></span>
            </a>
            <a class="opl-switcher__item" href="/cost/">
              <span class="opl-switcher__glyph" aria-hidden="true">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h5"/></svg>
              </span>
              <span class="opl-switcher__copy"><span class="opl-switcher__name">资源与成本账单</span><span class="opl-switcher__desc">全员云计算成本与占盘排行</span></span>
            </a>
            <a class="opl-switcher__item" href="/ops-portal/#overview">
              <span class="opl-switcher__glyph" aria-hidden="true">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="5" rx="1.4"/><rect x="3" y="10" width="18" height="5" rx="1.4"/><rect x="3" y="17" width="18" height="4" rx="1.4"/><circle cx="7" cy="5.5" r="0.8" fill="currentColor"/><circle cx="7" cy="12.5" r="0.8" fill="currentColor"/></svg>
              </span>
              <span class="opl-switcher__copy"><span class="opl-switcher__name">机房监控与拓扑</span><span class="opl-switcher__desc">42U 物理立面与存储吞吐</span></span>
            </a>
            <a class="opl-switcher__item" href="/ipa/ui/" target="_blank" rel="noopener noreferrer">
              <span class="opl-switcher__glyph" aria-hidden="true">
                <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round"><path d="m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4"/><path d="m21 2-9.6 9.6"/><circle cx="7.5" cy="15.5" r="5.5"/></svg>
              </span>
              <span class="opl-switcher__copy"><span class="opl-switcher__name">账号改密与密钥</span><span class="opl-switcher__desc">FreeIPA 改密与 SSH 公钥</span></span>
            </a>
          </div>
          <div class="opl-switcher__foot">
            <a href="/cost/">全员资源与成本账单 →</a>
            <span>hpc.example.test</span>
          </div>
        </div>
      </div>

      <a class="opl-brand-lockup" href="/archive-search/">
        <span class="opl-brand-mark" aria-hidden="true">
          <img src="/public/opl-cluster-logo.svg" width="22" height="22" alt="" aria-hidden="true">
        </span>
        <span class="opl-brand-wordmark">
          <span class="opl-brand-parent">OPL Cluster</span>
          <span class="opl-brand-sep" aria-hidden="true">/</span>
          <span class="opl-brand-product">数据与归档目录</span>
        </span>
      </a>
    </div>

    <div class="topbar-controls">
      <a class="btn" href="/docs/08-历史冷归档检索与结题数据入库教程.html" target="_blank" rel="noopener noreferrer">
        <span>找数据与入库须知</span>
      </a>
      <a id="browser-link" class="btn" href="__BROWSER_URL__" target="_blank" rel="noopener noreferrer">
        <span>浏览 /pool/archive</span>
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M7 17 17 7M9 7h8v8" />
        </svg>
      </a>
      <button type="button" id="theme-toggle" class="opl-theme-btn" aria-label="切换浅色 / 深色主题" title="切换浅色 / 深色主题">
        <svg class="opl-theme-icon-sun" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <circle cx="12" cy="12" r="4" />
          <path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41" />
        </svg>
        <svg class="opl-theme-icon-moon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
        </svg>
      </button>
      <a class="btn btn-primary" href="/pun/sys/dashboard">进入计算工作台</a>
    </div>
  </div>
</header>

<main>
  <div class="banner">
    <div>
      <h1>课题组共享数据目录与历史冷归档平台</h1>
      <p id="bannerSub" class="banner-sub">在研共享视图：按研究模态或统一分层存储分区（<code>Pool #1 AI区</code> · <code>Pool #2 基因区</code>）浏览数据集，一键复制 <code>/pool/...</code> 物理路径或网页打开</p>
    </div>
    <div class="view-tabs" role="tablist" aria-label="在研热数据与历史冷归档视图切换">
      <button type="button" id="tab-btn-hot" class="view-tab is-active" role="tab" aria-selected="true" aria-controls="viewHot" data-view="hot" onclick="setArchiveView('hot', true)">
        <span>在研共享数据集</span>
        <span id="tabHotCount" class="view-tab__badge">-</span>
      </button>
      <button type="button" id="tab-btn-cold" class="view-tab" role="tab" aria-selected="false" aria-controls="viewCold" data-view="cold" onclick="setArchiveView('cold', true)">
        <span>历史冷归档与 .sqsh 检索</span>
        <span id="tabColdCount" class="view-tab__badge">-</span>
      </button>
    </div>
  </div>

  <div class="stats" id="statsHot"></div>
  <div class="stats" id="statsCold" hidden></div>

  <form class="search-bar" onsubmit="doSearch();return false;">
    <input id="q" type="text" placeholder="搜索在研数据集（病理/WGS/CT/内镜/模型）、Pool #1/#2 分区、负责人短账号或 /pool 路径…">
    <select id="poolFilter" onchange="doSearch()" aria-label="按存储分区筛选">
      <option value="">全部存储分区</option>
      <option value="pool1p">Pool #1 AI区 (/pool/pool1p)</option>
      <option value="pool2p">Pool #2 基因区 (/pool/pool2p)</option>
      <option value="archive-z02">ZFS #2 冷归档区 (/pool/archive-z02)</option>
      <option value="multi-pool">跨池多副本资产</option>
    </select>
    <select id="dataTypeFilter" onchange="doSearch()" aria-label="按数据类型筛选">
      <option value="">全部类型 (Raw+Quant)</option>
      <option value="raw">原始数据 (Raw)</option>
      <option value="quantified">已定量/衍生 (Quantified)</option>
      <option value="mixed">混合/多态</option>
      <option value="workspace">在研工作区</option>
      <option value="model-or-infra">模型/容器/参考库</option>
    </select>
    <select id="cat" onchange="doSearch()" aria-label="按冷归档分类筛选" hidden>
      <option value="">全部分类</option>
      <option value="raw">原始测序与影像归档</option>
      <option value="former-users">离组与休眠成员归档</option>
      <option value="abuse-reclaimed">超额清退回收归档</option>
      <option value="pre-reinstall">节点重装前冷备</option>
      <option value="historical-resource">历史公共参考资源</option>
      <option value="software-vault">科研软件历史版本库</option>
      <option value="docker-images">容器基础镜像归档</option>
    </select>
    <select id="argo" onchange="doSearch()" aria-label="按 ARGO 课题归属筛选" hidden>
      <option value="">全部 ARGO 归属</option>
      <option value="ARGO-FLAGSHIP">ARGO 核心主课题 (A 类)</option>
      <option value="ARGO-SIDE-PROJECT">ARGO 支线子课题 (B 类)</option>
      <option value="NON-ARGO">常规非 ARGO 课题 (SquashFS)</option>
      <option value="PRIVACY-RESTRICTED">隐私受限隔离卷 (0700)</option>
    </select>
    <button type="submit">
      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <circle cx="11" cy="11" r="7" />
        <path d="m20 20-3.5-3.5" />
      </svg>
      <span id="searchBtnLabel">检索在研数据集</span>
    </button>
  </form>

  <div id="viewHot" class="view-panel" role="tabpanel" aria-labelledby="tab-btn-hot">
    <div id="hotToColdHint" class="cross-view-hint" role="status" hidden></div>

    <section class="section" id="catalogSection">
      <div class="section-head">
        <h2>在研多模态共享数据集目录 (<span id="catCount" class="section-count">0</span>)</h2>
        <span id="catMeta" class="hint"></span>
      </div>
      <div class="pill-row" id="diseasePills" style="margin-bottom:6px">
        <button type="button" class="pill-btn is-active" data-dis="" onclick="setCatalogDisease('')">全部领域</button>
        <button type="button" class="pill-btn" data-dis="omics" onclick="setCatalogDisease('omics')">多组学研究</button>
        <button type="button" class="pill-btn" data-dis="imaging" onclick="setCatalogDisease('imaging')">科学影像</button>
        <button type="button" class="pill-btn" data-dis="public-benchmark" onclick="setCatalogDisease('public-benchmark')">公共基准集</button>
        <button type="button" class="pill-btn" data-dis="shared-infra" onclick="setCatalogDisease('shared-infra')">模型与底座</button>
      </div>
      <div class="pill-row" id="catPills">
        <button type="button" class="pill-btn is-active" data-mod="" onclick="setCatalogModality('')">全部模态</button>
        <button type="button" class="pill-btn" data-mod="genomics" onclick="setCatalogModality('genomics')">基因组与多组学</button>
        <button type="button" class="pill-btn" data-mod="imaging" onclick="setCatalogModality('imaging')">高分辨显微与影像</button>
        <button type="button" class="pill-btn" data-mod="tabular" onclick="setCatalogModality('tabular')">结构化表格与评测</button>
        <button type="button" class="pill-btn" data-mod="models-and-containers" onclick="setCatalogModality('models-and-containers')">基础模型与容器</button>
      </div>
      <div id="mpiSummaryBox" hidden style="margin-top:10px;padding:12px 14px;border:1px solid var(--opl-border);border-radius:10px;background:var(--opl-bg-subtle)"></div>
      <div class="table-wrap" style="margin-top:10px">
        <table class="data-table data-table--sticky-actions">
          <colgroup>
            <col style="width:26%">
            <col style="width:32%">
            <col style="width:13%">
            <col style="width:16%">
            <col style="width:13%">
          </colgroup>
          <thead><tr><th>资产名称 / 模态与权限</th><th>物理路径 (/pool/...)</th><th>规模 / 文件数</th><th>状态 / 脱敏 / 负责人</th><th class="col-sticky-action">快捷操作</th></tr></thead>
          <tbody id="catBody"></tbody>
        </table>
      </div>
      <details class="catalog-details" style="margin-top:12px">
        <summary>查看成员活跃 / 待归档 / 冷归档容量汇总（匹配 <span id="memCount">0</span> 人）</summary>
        <div class="table-wrap">
          <table class="data-table">
            <thead><tr><th>成员 / 主存储区</th><th>类别 / 状态</th><th>Pool #1 AI区 (GiB)</th><th>Pool #2 基因区 (GiB)</th><th>非本组隔离 (GiB)</th><th>遗留待归档 (GiB)</th><th>冷归档 (GiB)</th><th>总计 (GiB)</th></tr></thead>
            <tbody id="memBody"></tbody>
          </table>
        </div>
      </details>
    </section>
  </div>

  <div id="viewCold" class="view-panel" role="tabpanel" aria-labelledby="tab-btn-cold" hidden>
    <div id="coldToHotHint" class="cross-view-hint" role="status" hidden></div>

    <section class="section">
      <div class="section-head">
        <h2>① 课题与成员归档明细台账 (<span id="dosCount" class="section-count">0</span>)</h2>
      </div>
      <div class="hint">已剔除全部现役复原成员；明确区分 A 类（ARGO 核心主课题）与 B 类（ARGO 支线子课题及常规冷归档），存储分区统一对齐集群标准命名。</div>
      <div class="table-wrap">
        <table class="data-table">
          <colgroup>
            <col style="width:17%">
            <col style="width:15%">
            <col style="width:24%">
            <col style="width:17%">
            <col style="width:27%">
          </colgroup>
          <thead><tr><th>编号 / ARGO 判定</th><th>用户 (UID / 状态)</th><th>研究课题与数据类型</th><th>规模 / 形态</th><th>来源分区 → 归档路径 / 备注</th></tr></thead>
          <tbody id="dosBody"></tbody>
        </table>
      </div>
    </section>

    <section class="section">
      <div class="section-head">
        <h2>② 归档封存批次台账 (<span id="archCount" class="section-count">0</span>)</h2>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <colgroup>
            <col style="width:16%">
            <col style="width:16%">
            <col style="width:31%">
            <col style="width:13%">
            <col style="width:24%">
          </colgroup>
          <thead><tr><th>编号</th><th>分类 / 项目</th><th>来源分区 → 归档路径</th><th>规模</th><th>状态与备注</th></tr></thead>
          <tbody id="archBody"></tbody>
        </table>
      </div>
    </section>

    <section class="section">
      <div class="section-head">
        <h2>③ 归档包内部文件明细检索与直读命令 (FTS5, <span id="fileCount" class="section-count">0</span>)</h2>
      </div>
      <div class="hint">注：输入具体文件名或后缀（如 .bam / .rds / .svs）即可直接生成零解压只读挂载命令；受限隐私归档（0700 root）不入文件明细索引。</div>
      <div class="table-wrap">
        <table class="data-table data-table--sticky-actions">
          <colgroup>
            <col style="width:34%">
            <col style="width:13%">
            <col style="width:36%">
            <col style="width:17%">
          </colgroup>
          <thead><tr><th>镜像与内部路径</th><th>大小 / 时间</th><th>零解压挂载命令预览</th><th class="col-sticky-action">快捷复制</th></tr></thead>
          <tbody id="fileBody"></tbody>
        </table>
      </div>
    </section>
  </div>
</main>

<script>
(function () {
  var browserLink = document.getElementById('browser-link');
  if (browserLink) {
    if (window.location.hostname === '127.0.0.1' || window.location.hostname === 'localhost') {
      browserLink.href = window.location.protocol + '//' + window.location.hostname + ':8089/';
    } else {
      browserLink.href = '/pun/sys/dashboard/files/fs/pool/archive';
    }
  }

  var mqDark = window.matchMedia('(prefers-color-scheme: dark)');
  function applyTheme(t, persist) {
    if (t !== 'light' && t !== 'dark') return;
    document.documentElement.dataset.theme = t;
    document.documentElement.style.colorScheme = t;
    if (persist) {
      try {
        localStorage.setItem('opl-theme', t);
        localStorage.setItem('opl_theme', t);
      } catch (_e) {}
    }
  }

  var toggleBtn = document.getElementById('theme-toggle');
  if (toggleBtn) {
    toggleBtn.addEventListener('click', function () {
      var cur = document.documentElement.dataset.theme || (mqDark.matches ? 'dark' : 'light');
      applyTheme(cur === 'dark' ? 'light' : 'dark', true);
    });
  }

  var swRoot = document.getElementById('opl-switcher-root');
  var swBtn = document.getElementById('opl-switcher-btn');
  var swPanel = document.getElementById('opl-switcher-panel');
  if (swRoot && swBtn && swPanel) {
    function setSw(open) {
      swBtn.setAttribute('aria-expanded', String(open));
      swPanel.hidden = !open;
    }
    swBtn.addEventListener('click', function (ev) {
      ev.preventDefault();
      ev.stopPropagation();
      setSw(swPanel.hidden);
    });
    document.addEventListener('click', function (ev) {
      if (!swPanel.hidden && !swRoot.contains(ev.target)) setSw(false);
    });
    document.addEventListener('keydown', function (ev) {
      if (ev.key === 'Escape' && !swPanel.hidden) {
        setSw(false);
        swBtn.focus();
      }
    });
  }

  if (window === window.top) {
    var qEl = document.getElementById('q');
    if (qEl) {
      qEl.focus();
      var debTimer = null;
      qEl.addEventListener('input', function () {
        if (debTimer) clearTimeout(debTimer);
        debTimer = setTimeout(function () { doSearch(); }, 200);
      });
    }
  }

  window.addEventListener('message', function (ev) {
    if (!ev.data || ev.data.type !== 'opl-theme') return;
    var orig = String(ev.origin || '');
    var isLocalOrig = orig.indexOf('//127.0.0.1') !== -1 || orig.indexOf('//localhost') !== -1;
    if (orig && orig !== window.location.origin && !isLocalOrig) return;
    applyTheme(ev.data.theme, false);
  });
})();

function fmtBuiltAt(raw) {
  if (!raw) return 'N/A';
  var m = String(raw).match(/^(\d{4})-(\d{2}-\d{2})[T ](\d{2}:\d{2})/);
  return m ? (m[2] + ' ' + m[3]) : String(raw);
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, function (c) {
    return ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c];
  });
}

function copyCmd(btn, text) {
  navigator.clipboard.writeText(text).then(function () {
    var orig = btn.innerHTML;
    btn.textContent = '已复制';
    setTimeout(function () { btn.innerHTML = orig; }, 1200);
  });
}

function toWebFilesUrl(rawPath, isRestricted) {
  if (isRestricted) return '';
  var s = String(rawPath || '').trim();
  if (!s.startsWith('/pool/')) return '';
  s = s.replace(/\/\*[^/]*$/, '').replace(/\*.*$/, '');
  if (/\.(sqsh|tar|gz|zst|zip|sha256|md|json|csv|tsv)$/i.test(s)) {
    var slashIdx = s.lastIndexOf('/');
    if (slashIdx > '/pool'.length) s = s.slice(0, slashIdx);
  }
  s = s.replace(/\/+$/, '');
  return s.length > '/pool'.length ? ('/pun/sys/dashboard/files/fs' + encodeURI(s)) : '';
}

const API_BASE = window.location.pathname.replace(/\/index\.html$/, '').replace(/\/+$/, '');
const POST_LOGIN_HASH_KEY = 'opl_post_login_hash';
let activeModality = '';
let activeDisease = '';
let activeView = 'hot';
let totalColdBatchesStat = 0;
let activeSearchAbort = null;
let hasLoadedColdOnce = false;
let latestCatalogData = null;
let latestColdData = null;
const _etagStore = new Map();

async function fetchJsonConditional(url, signal) {
  const cached = _etagStore.get(url);
  const headers = {};
  if (cached && cached.etag) {
    headers['If-None-Match'] = cached.etag;
  }
  const resp = await fetch(url, { headers: headers, signal: signal });
  if (resp.status === 304 && cached) {
    return cached.data;
  }
  if (!resp.ok) {
    throw new Error('HTTP ' + resp.status);
  }
  const data = await resp.json();
  const etag = resp.headers.get('ETag');
  if (etag) {
    if (_etagStore.size >= 64) _etagStore.clear();
    _etagStore.set(url, { etag: etag, data: data });
  }
  return data;
}

function consumePostLoginHash() {
  try {
    const raw = sessionStorage.getItem(POST_LOGIN_HASH_KEY);
    if (!raw) return '';
    const rec = JSON.parse(raw);
    const ageMs = Date.now() - (Number(rec && rec.ts) || 0);
    if (!rec || ageMs > 15 * 60 * 1000) {
      sessionStorage.removeItem(POST_LOGIN_HASH_KEY);
      return '';
    }
    const normPath = function (p) { return String(p || '/').replace(/\/+$/, '') || '/'; };
    if (rec.path && normPath(rec.path) !== normPath(window.location.pathname)) {
      return '';
    }
    sessionStorage.removeItem(POST_LOGIN_HASH_KEY);
    return String(rec.hash || '').replace(/^#/, '').trim().toLowerCase();
  } catch (_e) {
    return '';
  }
}

function detectInitialView() {
  try {
    var h = (window.location.hash || '').replace(/^#/, '').trim().toLowerCase();
    if (!h) {
      h = consumePostLoginHash();
      if (h === 'cold' || h === 'hot') {
        try { history.replaceState(null, '', '#' + h); } catch (_e2) {}
      }
    }
    if (h === 'cold' || h === 'archive' || h === 'sqsh') return 'cold';
    if (h === 'hot' || h === 'catalog') return 'hot';
    var v = (new URLSearchParams(window.location.search).get('view') || '').trim().toLowerCase();
    if (v === 'cold' || v === 'archive') return 'cold';
  } catch (_e) {}
  return 'hot';
}

function setArchiveView(mode, updateHash) {
  activeView = (mode === 'cold') ? 'cold' : 'hot';
  const isCold = activeView === 'cold';
  const btnHot = document.getElementById('tab-btn-hot');
  const btnCold = document.getElementById('tab-btn-cold');
  if (btnHot) {
    btnHot.classList.toggle('is-active', !isCold);
    btnHot.setAttribute('aria-selected', String(!isCold));
  }
  if (btnCold) {
    btnCold.classList.toggle('is-active', isCold);
    btnCold.setAttribute('aria-selected', String(isCold));
  }
  const viewHot = document.getElementById('viewHot');
  const viewCold = document.getElementById('viewCold');
  if (viewHot) viewHot.hidden = isCold;
  if (viewCold) viewCold.hidden = !isCold;

  const statsHot = document.getElementById('statsHot');
  const statsCold = document.getElementById('statsCold');
  if (statsHot) statsHot.hidden = isCold;
  if (statsCold) statsCold.hidden = !isCold;

  const poolSel = document.getElementById('poolFilter');
  const dtSel = document.getElementById('dataTypeFilter');
  const catSel = document.getElementById('cat');
  const argoSel = document.getElementById('argo');
  if (poolSel) poolSel.hidden = isCold;
  if (dtSel) dtSel.hidden = isCold;
  if (catSel) catSel.hidden = !isCold;
  if (argoSel) argoSel.hidden = !isCold;

  const qInput = document.getElementById('q');
  if (qInput) {
    qInput.placeholder = isCold
      ? '搜索离组成员、历史课题、ZFS #1/#2 分区、批次编号或 .sqsh 内部文件名（如 ARGO / .bam / .rds）…'
      : '搜索在研数据集（病理/WGS/CT/内镜/模型）、Pool #1/#2 分区、负责人短账号或 /pool 路径…';
  }
  const btnLabel = document.getElementById('searchBtnLabel');
  if (btnLabel) {
    btnLabel.textContent = isCold ? '检索历史冷归档' : '检索在研数据集';
  }
  const bannerSub = document.getElementById('bannerSub');
  if (bannerSub) {
    bannerSub.innerHTML = isCold
      ? '历史冷归档视图（<code>ZFS #1/#2 冷归档区</code> · <code>RAID6 历史归档组</code>）：① 查归档台账 → ② 核对封存批次 → ③ 搜包内文件名生成 Apptainer <code>--overlay</code> 直读命令'
      : '在研共享视图：按研究模态或统一分层存储分区（<code>Pool #1 AI区</code> · <code>Pool #2 基因区</code>）浏览数据集，一键复制 <code>/pool/...</code> 物理路径或网页打开';
  }
  if (updateHash) {
    try {
      const targetHash = '#' + activeView;
      if (window.location.hash !== targetHash) {
        history.replaceState(null, '', targetHash);
      }
    } catch (_e) {}
  }
  if (isCold && !hasLoadedColdOnce) {
    doSearch();
  }
}

window.addEventListener('hashchange', function () {
  var next = detectInitialView();
  if (next !== activeView) setArchiveView(next, false);
});

const ACCESS_TIER_LABELS = {
  'team-ro': '全组只读共享',
  'argo-team-rw': 'ARGO 课题组读写',
  'team-rw': '项目组读写',
  'restricted-pi': 'PI 审批受限',
  'sealed-cold-archive': '冷归档只读封存',
  'to-archive-staged': '待归档暂存区'
};

const DATASET_STATUS_LABELS = {
  'active': '在研活跃',
  'frozen-raw': '原始冻结只读',
  'archived-cold': '冷归档已封存',
  'staged-to-archive': '待归档暂存'
};

const PHI_STATUS_LABELS = {
  'deidentified': '已脱敏去标识',
  'legacy-mixed': '历史混合待核',
  'non-human-or-model': '非临床 / 模型权重',
  'public-open': '公开公共数据集',
  'restricted-clinical': '临床隐私受限'
};

const POOL_LABELS = {
  'pool1p': 'Pool #1 AI区',
  'pool2p': 'Pool #2 基因区',
  'multi-pool': '跨池多副本',
  'archive-z01': 'ZFS #1 冷归档区',
  'archive-z02': 'ZFS #2 冷归档区',
  'archive': 'RAID6 历史归档组',
  'archive-only': '仅冷归档留存',
  'unassigned': '未分配主池'
};

const OWNER_LABELS = {
  'argo-team': 'ARGO 课题组'
};

const MEMBER_ROLE_LABELS = {
  'admin': '管理员',
  'internal': '组内正式成员',
  'internal/collab-active': '组内联合在研',
  'collab_trusted': '联合课题合作者',
  'collab_ext': '非本组课题成员',
  'dormant': '休眠成员',
  'retired': '已离组/退役',
  'unknown': '历史待确权'
};

const MEMBER_STATUS_LABELS = {
  'active': '在组活跃',
  'archived': '已归档',
  'dormant': '休眠',
  'retired': '已离组',
  'unknown': '待核验'
};

function fmtStorageHost(rawHost) {
  var s = String(rawHost ?? '').trim();
  if (!s) return '';
  s = s.replace(/\bstor-zfs-02\+z01\b/gi, 'ZFS #2+#1 冷归档区');
  s = s.replace(/\bstor-zfs-01\+z02\b/gi, 'ZFS #1+#2 冷归档区');
  s = s.replace(/\bstor-zfs-01\b/gi, 'ZFS #1 冷归档区');
  s = s.replace(/\bstor-zfs-02\b/gi, 'ZFS #2 冷归档区');
  s = s.replace(/\bstor-raid-0([1-6])(?:\/d0([1-6]))?\b/gi, function (_m, a, b) {
    return b ? ('RAID6 归档组 d0' + a + '/d0' + b) : ('RAID6 归档组 d0' + a);
  });
  s = s.replace(/\bstor-pool1p(?:-0[1-3])?\b/gi, 'Pool #1 AI区');
  s = s.replace(/\bstor-pool2p(?:-0[1-3])?\b/gi, 'Pool #2 基因区');
  s = s.replace(/\bpool1p\b/gi, 'Pool #1 AI区');
  s = s.replace(/\bpool2p\b/gi, 'Pool #2 基因区');
  s = s.replace(/\b([+;/])\s*d0([1-6])\b/gi, '$1 RAID6 d0$2');
  return s;
}

function setCatalogModality(mod) {
  activeModality = mod || '';
  document.querySelectorAll('#catPills .pill-btn').forEach(function (btn) {
    btn.classList.toggle('is-active', (btn.dataset.mod || '') === activeModality);
  });
  doSearch();
}

function setCatalogDisease(dis) {
  activeDisease = dis || '';
  document.querySelectorAll('#diseasePills .pill-btn').forEach(function (btn) {
    btn.classList.toggle('is-active', (btn.dataset.dis || '') === activeDisease);
  });
  doSearch();
}

const DATA_TYPE_SHORT = {
  'raw': '原始 Raw',
  'quantified': '已定量 Quant',
  'mixed': '混合',
  'workspace': '工作区',
  'model-or-infra': '底座/模型'
};

function fmtCatalogSize(gibVal) {
  const raw = String(gibVal ?? '').trim();
  const suffix = raw.endsWith('+') ? '+' : '';
  const g = Number(raw.replace(/\+$/, '') || 0);
  if (!Number.isFinite(g)) return raw || '0 GiB';
  if (g >= 1024) return (g / 1024).toFixed(2) + suffix + ' TiB';
  return g.toFixed(g >= 100 ? 1 : 2) + suffix + ' GiB';
}

function fmtBytesHuman(bytesVal) {
  const b = Number(bytesVal || 0);
  if (!Number.isFinite(b) || b <= 0) return '0 B';
  if (b >= 1099511627776) return (b / 1099511627776).toFixed(2) + ' TiB';
  if (b >= 1073741824) return (b / 1073741824).toFixed(2) + ' GiB';
  if (b >= 1048576) return (b / 1048576).toFixed(1) + ' MiB';
  if (b >= 1024) return (b / 1024).toFixed(1) + ' KiB';
  return b.toLocaleString() + ' B';
}

function renderStatsBoxes(d, cat) {
  const boxHot = document.getElementById('statsHot');
  const boxCold = document.getElementById('statsCold');
  const cardCnt = (cat && cat.ready) ? ((cat.summary && cat.summary.cards_count) || (cat.datasets && cat.datasets.length) || 0) : '-';
  const hotBadge = document.getElementById('tabHotCount');
  if (hotBadge && hotBadge.textContent === '-') hotBadge.textContent = String(cardCnt);

  if (boxHot) {
    boxHot.innerHTML = `
      <div class="stat-card"><div class="stat-label">在研共享数据集卡片</div><div class="stat-val stat-val--accent">${esc(cardCnt)}</div></div>
      <div class="stat-card"><div class="stat-label">覆盖医学与组学模态</div><div class="stat-val">6 大模态</div></div>
      <div class="stat-card" title="Pool #1 AI区 (/pool/pool1p) · Pool #2 基因区 (/pool/pool2p)"><div class="stat-label">活跃共享存储分区</div><div class="stat-val stat-val--accent">Pool #1 · Pool #2</div></div>
      <div class="stat-card"><div class="stat-label">目录台账基准日</div><div class="stat-val stat-val--time">${esc((cat && cat.generated_date) || 'N/A')}</div></div>
    `;
  }

  if (!d || !d.ready) {
    if (boxCold) {
      boxCold.innerHTML = '<div class="stat-card"><div class="stat-label">冷归档状态</div><div class="stat-val stat-val--time">索引尚未初始化</div></div>';
    }
    return;
  }
  totalColdBatchesStat = Number(d.total_archives || 0);
  const coldBadge = document.getElementById('tabColdCount');
  if (coldBadge && coldBadge.textContent === '-') coldBadge.textContent = String(totalColdBatchesStat);

  if (boxCold) {
    boxCold.innerHTML = `
      <div class="stat-card"><div class="stat-label">已登记归档批次</div><div class="stat-val stat-val--accent">${d.total_archives}</div></div>
      <div class="stat-card"><div class="stat-label">课题与成员归档台账</div><div class="stat-val">${d.total_dossier || 0}</div></div>
      <div class="stat-card"><div class="stat-label">ARGO 核心 / 支线课题</div><div class="stat-val stat-val--warn">${d.argo_flagship_count || 0} 核心 · ${d.argo_side_count || 0} 支线</div></div>
      <div class="stat-card"><div class="stat-label">FTS5 内部文件索引条数</div><div class="stat-val">${Number(d.total_indexed_files).toLocaleString()}</div></div>
      <div class="stat-card" title="${esc(d.last_built_at || 'N/A')}"><div class="stat-label">最近索引刷新</div><div class="stat-val stat-val--time">${esc(fmtBuiltAt(d.last_built_at))}</div></div>
    `;
  }
}

function argoChip(flag) {
  if (flag === 'ARGO-FLAGSHIP' || flag === 'ARGO') return '<span class="chip argo">ARGO 核心 (A 类)</span>';
  if (flag === 'ARGO-SIDE-PROJECT') return '<span class="chip side">ARGO 支线 (B 类)</span>';
  if (flag === 'PRIVACY-RESTRICTED') return '<span class="chip priv">0700 隐私隔离</span>';
  if (flag === 'NON-ARGO') return '<span class="chip">常规归档</span>';
  return '<span class="chip">' + esc(flag) + '</span>';
}

const ARCHIVE_CLASS_LABELS = {
  'A-FLAGSHIP': 'A 类 · 核心原位保留',
  'A-ARGO-HOLD': 'A 类 · ARGO 核心保留',
  'A-REF': 'A 类 · 公共参考库',
  'ACTIVE-EXT': '非本组课题在研',
  'ACTIVE-INTERNAL': '组内在研活跃',
  'B': 'B 类 · 常规封存',
  'B-ABUSE': 'B 类 · 超额清退',
  'B-ARGO-SIDE': 'B 类 · ARGO 支线封存',
  'B-LEGACY': 'B 类 · 历史遗留封存',
  'B-MIXED-SHELL': 'B 类 · 共用账号封存',
  'B-PRE-REINSTALL': 'B 类 · 重装前冷备'
};

const ACCOUNT_STATE_LABELS = {
  'active-flagship': '在研核心成员',
  'active-internal': '组内在研成员',
  'active-ext': '非本组课题在研',
  'active-reattributed': '已确权在研',
  'active-reclaimed': '在组历史归档',
  'extracted-active': '已拆分在研',
  'extracted-privacy': '隐私拆分封存',
  'dormant': '休眠成员',
  'former': '已离组',
  'former-ext': '合作期满离组',
  'former-typo': '历史冗余账号',
  'deleted': '已销户归档',
  'reclaimed': '已清退回收',
  'retired': '已退役归档',
  'retired-abuse': '违规清退封存',
  'retired-admin': '历史运维账号',
  'retired-archived': '历史退役封存',
  'historical-resource': '历史公共资源',
  'legacy-host': '旧节点遗留',
  'legacy-dfs': '旧存储遗留',
  'pre-reinstall': '重装前冷备'
};

const FORMAT_STATE_LABELS = {
  '1to1-class-a-ro-symlink': '1:1 原位只读软链',
  'live-class-a-active': 'A 类原位在研直读',
  'zfs-local-live-ext': 'ZFS 本地直连',
  'squashfs-sealed': 'SquashFS 已封存',
  'squashfs-sealed+curated-pool1p': 'SquashFS 封存 + Pool #1 精选',
  'squashfs-sealed+curated-purged': 'SquashFS 封存 · 源端已清',
  'squashfs-part-sealed-no-purge': '分片封存中 · 源端保留',
  'squashfs-sealed-part-no-purge': '分片封存中 · 源端保留',
  'privacy-0700+squashfs-sealed': '0700 隐私隔离封存',
  'privacy-0700+sqsh': '0700 隐私隔离封存',
  'privacy-0500+squashfs-sealed': '0500 受限只读封存',
  'loose-ro-queued-sqsh': '只读就绪 · 待压包',
  'sqsh-queued-no-purge': '待压包 · 源端保留',
  'sqsh-consolidating': 'SquashFS 合并压包中',
  'sqsh-v2-running': 'SquashFS 压包进行中',
  'sqsh-v2-running-no-purge': 'SquashFS 压包中 · 源端保留'
};

const CATEGORY_LABELS = {
  'raw': '原始测序与影像',
  'former-users': '离组与休眠成员',
  'abuse-reclaimed': '超额清退回收',
  'pre-reinstall': '重装前冷备',
  'historical-resource': '公共参考资源',
  'software-vault': '历史软件库',
  'docker-images': '容器镜像归档',
  'retired-infra-and-ancient-users': '退役设施与早期归档'
};

function fmtFilesCount(val) {
  const s = String(val ?? '').trim();
  if (!s || s.toLowerCase() === 'pending' || s === '-') return '文件数统计中';
  const m = s.match(/^(\d+)(\+?)$/);
  if (m) return Number(m[1]).toLocaleString() + m[2] + ' 个文件';
  return s + ' 个文件';
}

function fmtTopic(val) {
  return String(val ?? '').replace(/\bARGO Flagship\b/gi, 'ARGO 核心课题').replace(/\bClass A\b/g, 'A 类').replace(/\bClass B\b/g, 'B 类');
}

function fmtArchStatus(st, ro) {
  const s = String(st ?? '');
  const r = String(ro ?? '');
  let sLabel = s;
  if (/privacy-0700|0700/.test(s)) sLabel = '0700 隐私封存';
  else if (/running|packing|copying|consolidating/.test(s)) sLabel = '后台归档封存中';
  else if (/queued/.test(s)) sLabel = '已入队待压包';
  else if (/ro-symlink/.test(s)) sLabel = '原位只读软链已核验';
  else if (/sealed|done|purged/.test(s)) sLabel = '已封存校验';
  else if (s === 'soak-link') sLabel = '静置观察期软链';

  let rLabel = r;
  if (/0700/.test(r)) rLabel = '0700 仅管理员可读';
  else if (/0500/.test(r)) rLabel = '0500 受限只读';
  else if (/pending-ro/.test(r)) rLabel = '待切换只读';
  else if (/writable/.test(r)) rLabel = '在研读写池';
  else if (/ro|a-w|555/.test(r)) rLabel = '全网只读锁定';
  return esc(sLabel) + (rLabel ? ' · ' + esc(rLabel) : '');
}

function renderSearchResults(q, cat, argo, d, catData) {
  if (catData) latestCatalogData = catData;
  if (d) latestColdData = d;
  const dsList = (catData && catData.datasets) || [];
  const memList = (catData && catData.members) || [];
  const hasColdPayload = Boolean(d && (Array.isArray(d.dossier) || Array.isArray(d.archives) || Array.isArray(d.files)));
  const dos = hasColdPayload ? (d.dossier || []) : [];
  const archList = hasColdPayload ? (d.archives || []) : [];
  const fileList = hasColdPayload ? (d.files || []) : [];

  document.getElementById('catCount').textContent = dsList.length;
  document.getElementById('memCount').textContent = memList.length;
  document.getElementById('catMeta').textContent = (catData && catData.ready)
    ? ('台账基准日 ' + (catData.generated_date || 'N/A') + ' · Pool #1 AI区 (/pool/pool1p/shared/CATALOG/)')
    : 'data-catalog.json 未挂载（仅展示冷归档索引）';

  const hotBadge = document.getElementById('tabHotCount');
  if (hotBadge) hotBadge.textContent = String(dsList.length);
  const coldTotalHits = dos.length + archList.length + fileList.length;
  const coldBadge = document.getElementById('tabColdCount');
  if (coldBadge) {
    coldBadge.textContent = (hasColdPayload && (q || cat || argo))
      ? String(coldTotalHits)
      : String(totalColdBatchesStat || archList.length);
  }

  const hotToColdEl = document.getElementById('hotToColdHint');
  if (hotToColdEl) {
    if (q && dsList.length === 0 && hasColdPayload && coldTotalHits > 0) {
      hotToColdEl.innerHTML = `<span>在研共享目录未找到 <strong>“${esc(q)}”</strong>，但在历史冷归档与 .sqsh 索引中命中 <strong>${coldTotalHits}</strong> 条记录（课题台账 ${dos.length} · 批次 ${archList.length} · 包内文件 ${fileList.length}）</span><button type="button" class="btn btn-primary" onclick="setArchiveView('cold', true)">切换至历史冷归档查看 →</button>`;
      hotToColdEl.hidden = false;
    } else {
      hotToColdEl.hidden = true;
      hotToColdEl.innerHTML = '';
    }
  }

  const coldToHotEl = document.getElementById('coldToHotHint');
  if (coldToHotEl) {
    if (q && hasColdPayload && coldTotalHits === 0 && dsList.length > 0) {
      coldToHotEl.innerHTML = `<span>历史冷归档未命中 <strong>“${esc(q)}”</strong>，但在研共享数据集中有 <strong>${dsList.length}</strong> 项匹配资产可直接引用</span><button type="button" class="btn btn-primary" onclick="setArchiveView('hot', true)">切换至在研共享数据集 →</button>`;
      coldToHotEl.hidden = false;
    } else {
      coldToHotEl.hidden = true;
      coldToHotEl.innerHTML = '';
    }
  }

  const mpiBox = document.getElementById('mpiSummaryBox');
  if (mpiBox) {
    const ms = (catData && catData.mpi_summary) || {};
    const ovs = (catData && catData.mpi_overlaps) || [];
    const cms = (catData && catData.cohort_matrix) || [];
    const gaps = (catData && catData.integrity_gaps) || [];
    const quads = (catData && catData.crc_quadrant_summary) || [];
    if (ms && Number(ms.argo_unique_patients) > 0) {
      const idxPath = ms.index_path || '/pool/pool1p/shared/CATALOG/inventory/mpi-argo-index.csv';
      const gapsPath = ms.gaps_path || '/pool/pool1p/shared/CATALOG/inventory/data-integrity-and-gaps.csv';
      const cwPath = ms.crosswalk_path || '/pool/pool1p/clinical_meta/mpi/mpi_crosswalk.tsv';
      const quadRows = quads.map(function (qr) {
        const dxCls = qr.dx_status === 'confirmed_crc' ? 'ok' : (qr.dx_status === 'non_crc_or_unmatched' ? 'priv' : 'argo');
        return `<tr><td><code>${esc(qr.modality)}</code></td><td><span class="chip ${dxCls}">${esc(qr.dx_status)}</span></td><td><code>${esc(qr.clinical_status)}</code></td><td class="num-cell"><strong>${Number(qr.unique_patients || 0) > 0 ? Number(qr.unique_patients).toLocaleString() : '-'}</strong></td><td class="num-cell">${Number(qr.files_or_slides || 0).toLocaleString()}</td><td><code>${esc(qr.physical_pool)}</code></td><td>${esc(qr.notes || '')}</td></tr>`;
      }).join('');
      const comboChips = ovs.filter(function (o) {
        return ['RAW-WGS', 'QUANT-WGS', 'RAW-WGBS', 'QUANT-WGBS', 'RAW-RNA', 'QUANT-RNA', 'RAW-PRO', 'QUANT-PRO', 'WSI', 'CT', 'WGS+RNA+WGBS', 'WGS+RNA+WGBS+PRO', 'WGS+RNA+WGBS+WSI+CT', 'ALL-6', 'WGS', 'WGBS', 'RNA', 'PRO'].indexOf(o.combo_id) >= 0;
      }).map(function (o) {
        const tnTxt = o.paired_tn_patients ? (' (T/N ' + Number(o.paired_tn_patients).toLocaleString() + ')') : '';
        const cls = (o.group === 'combo') ? 'argo' : (o.data_type === 'quantified' ? 'ok' : 'side');
        return `<span class="chip ${cls}">${esc(o.combo_id)}: ${Number(o.unique_patients || 0).toLocaleString()} 例${esc(tnTxt)}</span>`;
      }).join(' ');
      const cmRows = cms.map(function (cm) {
        const up = Number(cm.unique_patients || 0);
        const us = Number(cm.unique_samples_or_slides || 0);
        const tn = Number(cm.paired_tn_patients || 0);
        return `<tr><td><code>${esc(cm.disease || '')}</code></td><td><span class="chip ${cm.data_type === 'quantified' ? 'ok' : 'side'}">${esc(DATA_TYPE_SHORT[cm.data_type] || cm.data_type || 'raw')}</span></td><td><strong>${esc(cm.cohort_name)}</strong></td><td><code>${esc(cm.modality)}</code></td><td class="num-cell">${up > 0 ? up.toLocaleString() : '-'}</td><td class="num-cell">${us > 0 ? us.toLocaleString() : '-'}</td><td class="num-cell">${tn > 0 ? tn.toLocaleString() : '-'}</td><td>${esc(cm.storage_optimization || '')}</td></tr>`;
      }).join('');
      const gapRows = gaps.map(function (g) {
        const stCls = (g.status === 'repaired' || g.status === 'verified-complete' || g.status === 'cleaned' || g.status === 'verified-resequenced') ? 'ok' : (g.severity === 'high' ? 'priv' : 'argo');
        return `<tr><td><code>${esc(g.gap_id)}</code></td><td><code>${esc(g.disease)}</code></td><td><code>${esc(g.modality)}</code></td><td><span class="chip ${stCls}">${esc(g.status)}</span></td><td class="num-cell">${Number(g.affected_patients || 0).toLocaleString()}</td><td>${esc(g.root_cause || '')}</td><td>${esc(g.action_recommendation || '')}</td></tr>`;
      }).join('');
      mpiBox.innerHTML = `<div style="display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px">
        <div><strong>CRC 多模态病人主索引（MPI v2 · 原始 vs 定量）</strong> <span class="hint">· ARGO 总池 ${Number(ms.argo_unique_patients).toLocaleString()} 例 · 队列矩阵 ${Number(ms.raw_cohorts_count || cms.length)} 项 · 核查项 ${gaps.length} 条</span></div>
        <div style="display:flex;flex-wrap:wrap;gap:6px">
          <button type="button" class="btn-copy" onclick='copyCmd(this, ${JSON.stringify(idxPath)})'>复制 MPI CSV</button>
          <button type="button" class="btn-copy" onclick='copyCmd(this, ${JSON.stringify(gapsPath)})'>缺失核查台账</button>
          <button type="button" class="btn-copy" onclick='copyCmd(this, ${JSON.stringify(cwPath)})'>受限桥接表 (0640)</button>
        </div>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:6px">${comboChips}</div>
      ${quadRows ? `<details class="catalog-details" open style="margin-top:8px"><summary>肠癌各模态患者级四象限总账（不要求配对 · 已去重 · ${quads.length} 项）</summary><div class="table-wrap"><table class="data-table"><thead><tr><th>模态</th><th>病种确认度</th><th>临床表状态</th><th>唯一病人数</th><th>文件/切片数</th><th>池</th><th>说明</th></tr></thead><tbody>${quadRows}</tbody></table></div></details>` : ''}
      ${cmRows ? `<details class="catalog-details" style="margin-top:8px"><summary>展开「病种 × 原始/定量 × 模态」队列规模与配对矩阵（${cms.length} 项）</summary><div class="table-wrap"><table class="data-table"><thead><tr><th>病种</th><th>类型</th><th>队列</th><th>模态</th><th>唯一病人数</th><th>样本/切片数</th><th>T/N 配对</th><th>存储与优化</th></tr></thead><tbody>${cmRows}</tbody></table></div></details>` : ''}
      ${gapRows ? `<details class="catalog-details" style="margin-top:8px"><summary>展开数据缺失、损坏与补修核查台账（${gaps.length} 项 · 含已修复 2 例 RNA、91 例待补 WGBS、2 例空 MRI）</summary><div class="table-wrap"><table class="data-table"><thead><tr><th>编号</th><th>病种</th><th>模态</th><th>状态</th><th>影响例数</th><th>根因</th><th>补修与建议</th></tr></thead><tbody>${gapRows}</tbody></table></div></details>` : ''}`;
      mpiBox.hidden = false;
    } else {
      mpiBox.hidden = true;
    }
  }

  document.getElementById('catBody').innerHTML = dsList.map(ds => {
    const paths = ds.paths || [];
    const shown = paths.slice(0, 2);
    const primaryPath = shown[0] || '';
    const moreCnt = Math.max(0, paths.length - shown.length);
    const tierCls = ds.access_tier === 'restricted-pi' ? 'priv' : (ds.access_tier === 'team-ro' ? 'ok' : 'side');
    const stCls = (ds.status === 'active' || ds.status === 'frozen-raw') ? 'ok' : (ds.status === 'staged-to-archive' ? 'argo' : '');
    const poolLabel = POOL_LABELS[ds.pool] || ds.pool;
    const statusLabel = DATASET_STATUS_LABELS[ds.status] || ds.status;
    const phiLabel = PHI_STATUS_LABELS[ds.phi_status] || ds.phi_status;
    const ownerLabel = OWNER_LABELS[ds.owner] || ds.owner;
    const isRestrDs = ds.access_tier === 'restricted-pi';
    const pathHtml = shown.map((p, idx) => {
      const extraCopy = idx > 0 ? `<button type="button" class="btn-copy" onclick='copyCmd(this, ${JSON.stringify(p)})'>复制路径 2</button>` : '';
      return `
      <div class="path-item">
        <code title="${esc(p)}">${esc(p)}</code>
        ${extraCopy}
      </div>`;
    }).join('') + (moreCnt > 0 ? `<div class="sub-meta">另有 ${moreCnt} 个同类目录（全量见 CATALOG/${esc(ds.doc_path)}）</div>` : '');
    const primaryBrowseUrl = primaryPath ? toWebFilesUrl(primaryPath, isRestrDs) : '';
    const actionHtml = primaryPath
      ? `<div class="action-stack">
           <button type="button" class="btn-copy" onclick='copyCmd(this, ${JSON.stringify(primaryPath)})'>复制主路径</button>
           ${primaryBrowseUrl ? `<a class="btn-copy" href="${esc(primaryBrowseUrl)}" target="_blank" rel="noopener">网页浏览 ↗</a>` : ''}
         </div>`
      : '<span class="hint">-</span>';
    return `
      <tr>
        <td>
          <strong>${esc(ds.title)}</strong>
          <div style="margin-top:5px;display:flex;flex-wrap:wrap;gap:4px">
            ${ds.disease_label ? `<span class="chip ${ds.disease === 'crc' ? 'argo' : ''}">${esc(ds.disease_label)}</span>` : ''}
            ${ds.data_type ? `<span class="chip ${ds.data_type === 'quantified' ? 'ok' : ''}">${esc(DATA_TYPE_SHORT[ds.data_type] || ds.data_type)}</span>` : ''}
            <span class="chip side">${esc(ds.modality_label || ds.modality)}</span>
            <span class="chip ${tierCls}">${esc(ACCESS_TIER_LABELS[ds.access_tier] || ds.access_tier)}</span>
          </div>
          <div class="sub-meta">${esc(ds.summary || ds.source || '')}</div>
        </td>
        <td><div class="path-stack">${pathHtml}</div><div class="sub-meta">存储分区：<span class="chip">${esc(poolLabel)}</span> · 编号：<code>${esc(ds.id)}</code></div></td>
        <td class="num-cell">${(ds.cohort_size_n && /^\d+$/.test(String(ds.cohort_size_n)) && Number(ds.cohort_size_n) > 0) ? `<div style="margin-bottom:2px"><span class="chip ok">${Number(ds.cohort_size_n).toLocaleString()} 例</span></div>` : ''}<strong>${esc(fmtCatalogSize(ds.size_gib))}</strong><div class="sub-meta">${esc(fmtFilesCount(ds.files_count))}</div></td>
        <td><span class="chip ${stCls}">${esc(statusLabel)}</span><div class="sub-meta">脱敏：${esc(phiLabel)}<br>维护：${esc(ds.custodian)}（归属：${esc(ownerLabel)}）</div></td>
        <td class="col-sticky-action">${actionHtml}</td>
      </tr>`;
  }).join('') || '<tr><td colspan="5" class="hint">' + ((catData && catData.ready) ? '无匹配的数据资产卡片' : '数据资产目录文件尚未就绪') + '</td></tr>';

  document.getElementById('memBody').innerHTML = memList.map(m => {
    const pPool = POOL_LABELS[m.primary_pool] || m.primary_pool;
    return `
    <tr>
      <td><strong>${esc(m.user)}</strong> <span class="chip" style="margin-inline-start:4px">${esc(pPool)}</span></td>
      <td>${esc(MEMBER_ROLE_LABELS[m.role] || m.role)} <span class="hint">· ${esc(MEMBER_STATUS_LABELS[m.status] || m.status)}</span></td>
      <td class="num-cell">${esc(m.pool1p_active_gib)}</td>
      <td class="num-cell">${esc(m.pool2p_active_gib)}</td>
      <td class="num-cell">${esc(m.pool2p_ext_gib)}</td>
      <td class="num-cell">${esc(m.legacy_to_archive_gib)}</td>
      <td class="num-cell">${esc(m.cold_archive_gib)}</td>
      <td class="num-cell"><strong>${esc(m.total_all_gib)}</strong></td>
    </tr>`;
  }).join('') || '<tr><td colspan="8" class="hint">无匹配成员账单记录</td></tr>';

  if (!hasColdPayload) {
    document.getElementById('dosCount').textContent = '-';
    document.getElementById('archCount').textContent = '-';
    document.getElementById('fileCount').textContent = '0';
    document.getElementById('dosBody').innerHTML = '<tr><td colspan="5" class="hint">切换至历史冷归档视图时自动按需加载台账明细…</td></tr>';
    document.getElementById('archBody').innerHTML = '<tr><td colspan="5" class="hint">切换至历史冷归档视图时自动按需加载归档批次…</td></tr>';
    document.getElementById('fileBody').innerHTML = '<tr><td colspan="4" class="hint">请输入关键字搜索具体归档包内部文件（如 .bam / .rds / .fastq.gz）</td></tr>';
    return;
  }

  document.getElementById('dosCount').textContent = dos.length;
  document.getElementById('dosBody').innerHTML = dos.map(x => {
    const srcHostDisp = fmtStorageHost(x.source_host);
    const dstHostDisp = fmtStorageHost(x.archive_host);
    return `
    <tr>
      <td><code>${esc(x.dossier_id)}</code><div style="margin-top:5px">${argoChip(x.argo_flag)}</div><div class="sub-meta">${esc(ARCHIVE_CLASS_LABELS[x.archive_class] || x.archive_class)}</div></td>
      <td><strong>${esc(x.user_name)}</strong><div class="sub-meta">UID ${esc(x.uid)} · ${esc(ACCOUNT_STATE_LABELS[x.account_state] || x.account_state)}</div></td>
      <td><strong>${esc(fmtTopic(x.research_topic))}</strong><div class="sub-meta">${esc(fmtTopic(x.data_types))}</div></td>
      <td style="font-variant-numeric:tabular-nums"><strong>${esc(fmtCatalogSize(x.size_gib))}</strong><div class="sub-meta">${esc(fmtFilesCount(x.files_count))}</div><div style="margin-top:4px"><span class="chip" title="${esc(x.format_state)}">${esc(FORMAT_STATE_LABELS[x.format_state] || x.format_state)}</span></div></td>
      <td><div class="sub-meta" style="margin-top:0" title="${esc(x.source_host + ':' + x.source_path)}">${esc(srcHostDisp)} · ${esc(x.source_path)}</div><div style="margin-top:3px"><span class="chip side" title="${esc(x.archive_host)}">${esc(dstHostDisp)}</span> <code class="path-code">${esc(x.archive_path)}</code></div><div class="sub-meta">${esc(fmtTopic(x.notes))}</div></td>
    </tr>`;
  }).join('') || '<tr><td colspan="5" class="hint">无匹配课题明细</td></tr>';

  document.getElementById('archCount').textContent = archList.length;
  document.getElementById('fileCount').textContent = fileList.length;
  document.getElementById('archBody').innerHTML = archList.map(a => {
    const srcHostDisp = fmtStorageHost(a.source_host);
    const dstHostDisp = fmtStorageHost(a.archive_host);
    return `
    <tr>
      <td><code>${esc(a.archive_id)}</code><br><span class="hint">${esc(a.sealed_date)}</span></td>
      <td><span class="chip ${a.is_restricted ? 'priv' : ''}">${esc(CATEGORY_LABELS[a.category] || a.category)}</span><br><strong>${esc(a.project)}</strong></td>
      <td><span class="hint" title="${esc(a.source_host + ':' + a.source_path)}">${esc(srcHostDisp)} · ${esc(a.source_path)}</span><br><span class="chip side" title="${esc(a.archive_host)}">${esc(dstHostDisp)}</span> <code>${esc(a.archive_path)}</code></td>
      <td style="font-variant-numeric:tabular-nums"><strong>${esc(fmtCatalogSize(a.size_gib))}</strong><br><span class="hint">${esc(fmtFilesCount(a.files_count))}</span></td>
      <td><span class="chip" title="${esc(a.status)} / ${esc(a.readonly_state)}">${fmtArchStatus(a.status, a.readonly_state)}</span><div class="hint">${esc(fmtTopic(a.notes))}</div></td>
    </tr>`;
  }).join('') || '<tr><td colspan="5" class="hint">无匹配批次</td></tr>';

  document.getElementById('fileBody').innerHTML = fileList.map(f => `
    <tr>
      <td><code>${esc(f.rel_path)}</code><br><span class="hint">镜像: ${esc(f.sqsh_path)}</span></td>
      <td style="font-variant-numeric:tabular-nums" title="${Number(f.size_bytes || 0).toLocaleString()} Bytes"><strong>${esc(fmtBytesHuman(f.size_bytes))}</strong><br><span class="hint">${esc(f.mtime_iso)}</span></td>
      <td><code>${esc(f.apptainer_cmd)}</code></td>
      <td class="col-sticky-action">
        <div class="action-stack">
          <button type="button" class="btn-copy" onclick='copyCmd(this, ${JSON.stringify(f.apptainer_cmd)})'>复制只读挂载</button>
          <button type="button" class="btn-copy" onclick='copyCmd(this, ${JSON.stringify(f.unsquashfs_cmd)})'>复制单文件提取</button>
        </div>
      </td>
    </tr>`).join('') || '<tr><td colspan="4" class="hint">请输入关键字搜索具体归档包内部文件（如 .bam / .rds / .fastq.gz）</td></tr>';
}

async function doSearch() {
  const q = document.getElementById('q').value.trim();
  const poolEl = document.getElementById('poolFilter');
  const pool = poolEl ? poolEl.value : '';
  const dtEl = document.getElementById('dataTypeFilter');
  const dataType = dtEl ? dtEl.value : '';
  const cat = document.getElementById('cat').value;
  const argo = document.getElementById('argo').value;

  if (activeSearchAbort) {
    try { activeSearchAbort.abort(); } catch (_e) {}
  }
  const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
  activeSearchAbort = ctrl;
  const sig = ctrl ? ctrl.signal : undefined;

  const needCold = activeView === 'cold' || Boolean(q) || Boolean(cat) || Boolean(argo);
  const needHot = activeView === 'hot' || Boolean(q) || !latestCatalogData;

  const archUrl = API_BASE + '/api/search?q=' + encodeURIComponent(q) + '&cat=' + encodeURIComponent(cat) + '&argo=' + encodeURIComponent(argo);
  const catUrl = API_BASE + '/api/catalog?q=' + encodeURIComponent(q) + '&modality=' + encodeURIComponent(activeModality) + '&pool=' + encodeURIComponent(pool) + '&disease=' + encodeURIComponent(activeDisease) + '&data_type=' + encodeURIComponent(dataType) + '&limit=100';

  let d = latestColdData;
  let catData = latestCatalogData;
  try {
    const [coldRes, hotRes] = await Promise.all([
      needCold ? fetchJsonConditional(archUrl, sig) : Promise.resolve(latestColdData),
      needHot
        ? fetchJsonConditional(catUrl, sig).catch(function () { return { ready: false, datasets: [], members: [], generated_date: '' }; })
        : Promise.resolve(latestCatalogData)
    ]);
    if (needCold && coldRes) {
      d = coldRes;
      hasLoadedColdOnce = true;
    }
    if (needHot && hotRes) {
      catData = hotRes;
    }
  } catch (err) {
    if (err && err.name === 'AbortError') return;
    return;
  }
  renderSearchResults(q, cat, argo, d, catData);
}

(function bootArchivePortal() {
  const initialMode = detectInitialView();
  const boot = window.__OPL_ARCHIVE_INITIAL__;
  if (boot && typeof boot === 'object') {
    const defaultCatUrl = API_BASE + '/api/catalog?q=&modality=&pool=&limit=100';
    if (boot.catalogEtag && boot.catalog) {
      _etagStore.set(defaultCatUrl, { etag: boot.catalogEtag, data: boot.catalog });
    }
    if (boot.searchEtag && boot.cold) {
      const defaultArchUrl = API_BASE + '/api/search?q=&cat=&argo=';
      _etagStore.set(defaultArchUrl, { etag: boot.searchEtag, data: boot.cold });
      hasLoadedColdOnce = true;
    }
    renderStatsBoxes(boot.stats || { ready: false }, boot.catalog || { ready: false });
    renderSearchResults('', '', '', boot.cold || null, boot.catalog || { ready: false });
    setArchiveView(initialMode, false);
    return;
  }
  setArchiveView(initialMode, false);
  Promise.all([
    fetchJsonConditional(API_BASE + '/api/stats').catch(function () { return { ready: false }; }),
    fetchJsonConditional(API_BASE + '/api/catalog?q=&modality=&pool=&limit=100').catch(function () { return { ready: false }; }),
    initialMode === 'cold' ? fetchJsonConditional(API_BASE + '/api/search?q=&cat=&argo=').catch(function () { return null; }) : Promise.resolve(null)
  ]).then(function (res) {
    if (res[2]) hasLoadedColdOnce = true;
    renderStatsBoxes(res[0], res[1]);
    renderSearchResults('', '', '', res[2], res[1]);
  });
})();
</script>
</body>
</html>
"""
INDEX_HTML_TEMPLATE = _RAW_INDEX_HTML_TEMPLATE.replace("__BROWSER_URL__", html.escape(BROWSER_URL, quote=True))


def _encode_json_bytes(payload):
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _get_stats_bundle():
    return _get_or_build_bundle("api:stats", lambda: _encode_json_bytes(query_stats()))


def _get_catalog_bundle(q="", modality="", pool="", disease="", data_type="", limit=100):
    key = ("api:catalog", (q or "").strip(), (modality or "").strip(), (pool or "").strip(), (disease or "").strip(), (data_type or "").strip(), int(limit))
    return _get_or_build_bundle(
        key,
        lambda: _encode_json_bytes(query_catalog(q=q, modality=modality, pool=pool, disease=disease, data_type=data_type, limit=limit)),
    )


def _get_search_bundle(q="", cat="", argo="", limit=50):
    key = ("api:search", (q or "").strip(), (cat or "").strip(), (argo or "").strip(), int(limit))
    return _get_or_build_bundle(
        key,
        lambda: _encode_json_bytes(query_search(q, cat=cat, argo=argo, limit=limit)),
    )


def _get_dossier_bundle(q="", argo="", aclass="", limit=150):
    key = ("api:dossier", (q or "").strip(), (argo or "").strip(), (aclass or "").strip(), int(limit))
    return _get_or_build_bundle(
        key,
        lambda: _encode_json_bytes(query_dossier(q=q, argo=argo, aclass=aclass, limit=limit)),
    )


def _build_index_html_bytes():
    stats_b = _get_stats_bundle()
    cat_b = _get_catalog_bundle(q="", modality="", pool="", limit=100)
    boot_payload = {
        "stats": json.loads(stats_b["raw_bytes"].decode("utf-8")),
        "catalog": json.loads(cat_b["raw_bytes"].decode("utf-8")),
        "catalogEtag": cat_b["etag"],
    }
    safe_json = json.dumps(boot_payload, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
    boot_script = f"<script>window.__OPL_ARCHIVE_INITIAL__={safe_json};</script>"
    rendered = INDEX_HTML_TEMPLATE.replace("__SSR_BOOT_SCRIPT__", boot_script, 1)
    return rendered.encode("utf-8")


def _get_index_bundle():
    return _get_or_build_bundle("html:index", _build_index_html_bytes)


class ReusableHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class ArchiveHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60

    def finish(self):
        try:
            _reset_ro_db()
        finally:
            super().finish()

    def log_message(self, format, *args):
        return

    def _send_bundle(self, bundle, content_type, send_body=True, cache_control="no-cache"):
        etag = bundle["etag"]
        gz_bytes = bundle["gzip_bytes"]
        vary_gzip = gz_bytes is not None

        if _etag_matches(self.headers.get("If-None-Match"), etag):
            self.send_response(304)
            self.send_header("ETag", etag)
            self.send_header("Cache-Control", cache_control)
            if vary_gzip:
                self.send_header("Vary", "Accept-Encoding")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            return

        use_gzip = vary_gzip and _accepts_gzip(self.headers.get("Accept-Encoding"))
        out = gz_bytes if use_gzip else bundle["raw_bytes"]
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        if use_gzip:
            self.send_header("Content-Encoding", "gzip")
        if vary_gzip:
            self.send_header("Vary", "Accept-Encoding")
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", cache_control)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        if send_body:
            self.wfile.write(out)

    def _send_json(self, code, payload, send_body=True):
        body = _encode_json_bytes(payload)
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if send_body:
            self.wfile.write(body)

    def _dispatch(self, send_body=True):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/healthz":
            try:
                stats = query_stats()
                self._send_json(200, {"ok": True, "stats": stats}, send_body=send_body)
            except Exception as exc:
                self._send_json(500, {"ok": False, "error": str(exc)}, send_body=send_body)
            return
        if parsed.path == "/api/stats":
            self._send_bundle(_get_stats_bundle(), "application/json; charset=utf-8", send_body=send_body)
            return
        if parsed.path == "/api/catalog":
            qs = urllib.parse.parse_qs(parsed.query)
            q = (qs.get("q") or [""])[0]
            modality = (qs.get("modality") or [""])[0]
            pool = (qs.get("pool") or [""])[0]
            disease = (qs.get("disease") or [""])[0]
            data_type = (qs.get("data_type") or [""])[0]
            try:
                limit = int((qs.get("limit") or ["100"])[0] or "100")
            except ValueError:
                limit = 100
            self._send_bundle(
                _get_catalog_bundle(q=q, modality=modality, pool=pool, disease=disease, data_type=data_type, limit=limit),
                "application/json; charset=utf-8",
                send_body=send_body,
            )
            return
        if parsed.path == "/api/search":
            qs = urllib.parse.parse_qs(parsed.query)
            q = (qs.get("q") or [""])[0]
            cat = (qs.get("cat") or [""])[0]
            argo = (qs.get("argo") or [""])[0]
            try:
                limit = int((qs.get("limit") or ["50"])[0] or "50")
            except ValueError:
                limit = 50
            self._send_bundle(
                _get_search_bundle(q=q, cat=cat, argo=argo, limit=limit),
                "application/json; charset=utf-8",
                send_body=send_body,
            )
            return
        if parsed.path == "/api/dossier":
            qs = urllib.parse.parse_qs(parsed.query)
            q = (qs.get("q") or [""])[0]
            argo = (qs.get("argo") or [""])[0]
            aclass = (qs.get("class") or qs.get("archive_class") or [""])[0]
            try:
                limit = int((qs.get("limit") or ["150"])[0] or "150")
            except ValueError:
                limit = 150
            self._send_bundle(
                _get_dossier_bundle(q=q, argo=argo, aclass=aclass, limit=limit),
                "application/json; charset=utf-8",
                send_body=send_body,
            )
            return
        if parsed.path in ("/", "/index.html"):
            self._send_bundle(_get_index_bundle(), "text/html; charset=utf-8", send_body=send_body)
            return
        self._send_json(404, {"error": "not found"}, send_body=send_body)

    def do_HEAD(self):
        self._dispatch(send_body=False)

    def do_GET(self):
        self._dispatch(send_body=True)


def run_self_test():
    global DB_PATH, CATALOG_JSON_PATH
    orig_db, orig_cat = DB_PATH, CATALOG_JSON_PATH
    with tempfile.TemporaryDirectory(prefix="opl_arch_portal_test_") as td:
        db_p = os.path.join(td, "archive_index.db")
        cat_p = os.path.join(td, "data-catalog.json")
        conn = sqlite3.connect(db_p)
        conn.executescript(
            """
            CREATE TABLE index_meta (k TEXT PRIMARY KEY, v TEXT);
            INSERT INTO index_meta VALUES ('last_built_at', '2026-12-21T06:00:00Z');
            INSERT INTO index_meta VALUES ('total_archives', '2');
            INSERT INTO index_meta VALUES ('total_dossier', '1');
            INSERT INTO index_meta VALUES ('argo_flagship_count', '1');
            INSERT INTO index_meta VALUES ('argo_side_count', '0');
            INSERT INTO index_meta VALUES ('total_indexed_files', '10');
            CREATE TABLE archives (
                archive_id TEXT, sealed_date TEXT, category TEXT, project TEXT,
                source_host TEXT, source_path TEXT, archive_host TEXT, archive_path TEXT,
                files_count TEXT, size_gib TEXT, verify_method TEXT, readonly_state TEXT,
                status TEXT, notes TEXT, is_restricted INTEGER
            );
            INSERT INTO archives VALUES (
                'ARCH-001', '2026-12-18', 'raw', 'argo-wgs', 'stor-pool2p', '/pool/pool2p/raw',
                'stor-01', '/pool/archive-z01/dg1/argo.sqsh', '128', '1024.0',
                'sha256', 'ro', 'sealed', 'test', 0
            );
            CREATE TABLE dossier (
                dossier_id TEXT, archive_class TEXT, user_name TEXT, uid TEXT, account_state TEXT,
                source_host TEXT, source_path TEXT, archive_host TEXT, archive_path TEXT, argo_flag TEXT,
                research_topic TEXT, data_types TEXT, size_gib TEXT, files_count TEXT, format_state TEXT,
                source_purged TEXT, notes TEXT, is_restricted INTEGER
            );
            INSERT INTO dossier VALUES (
                'DOS-001', 'A-FLAGSHIP', 'alice', '2001', 'former', 'stor-pool1p', '/pool/pool1p/projects/alice',
                'stor-01', '/pool/archive-z01/dg2/alice.sqsh', 'ARGO-FLAGSHIP',
                'CRC Cohort', 'WSI SVS', '512.0', '100', 'squashfs-sealed+curated-pool1p', 'yes', 'ok', 0
            );
            CREATE VIRTUAL TABLE files_fts USING fts5(
                archive_rel, shard_name, mtype, size_bytes, mtime_iso, rel_path
            );
            INSERT INTO files_fts VALUES (
                '/pool/archive-z01/dg1', 'argo.sqsh', 'file', '2147483648', '2026-12-18', 'cohort/sample01.bam'
            );
            """
        )
        conn.commit()
        conn.close()

        with open(cat_p, "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "generated_date": "2026-12-21",
                    "summary": {"cards_count": 3},
                    "datasets": [
                        {
                            "id": "DS-001",
                            "title": "CRC Multimodal Pathology",
                            "modality": "pathology",
                            "modality_label": "数字病理",
                            "pool": "pool1p",
                            "paths": ["/pool/pool1p/shared/datasets/pathology/crc"],
                            "size_gib": 1536.0,
                            "files_count": 4200,
                            "access_tier": "team-ro",
                            "status": "active",
                            "phi_status": "deidentified",
                            "custodian": "opsadmin",
                            "owner": "argo-team",
                        },
                        {
                            "id": "DS-002",
                            "title": "ARGO WGS Cohort",
                            "modality": "genomics",
                            "modality_label": "基因组",
                            "pool": "pool2p",
                            "paths": ["/pool/pool2p/rawdata/argo"],
                            "size_gib": 20480.0,
                            "files_count": 12000,
                            "access_tier": "team-ro",
                            "status": "frozen-raw",
                            "phi_status": "deidentified",
                            "custodian": "coadminfull",
                            "owner": "argo-team",
                        },
                        {
                            "id": "DS-003",
                            "title": "Public CRC Clinical EHR Cohorts",
                            "modality": "tabular",
                            "modality_label": "临床 EHR 与医疗评测基准",
                            "pool": "pool1p",
                            "paths": ["/pool/pool1p/shared/datasets/clinical-ehr/crc-public-cohorts"],
                            "size_gib": 0.38,
                            "files_count": 828,
                            "access_tier": "team-ro",
                            "status": "frozen-raw",
                            "phi_status": "public-open",
                            "custodian": "coadminfull",
                            "owner": "coadminfull",
                        },
                    ],
                    "mpi_summary": {"argo_unique_patients": 10, "all6_patients": 2, "raw_cohorts_count": 1},
                    "mpi_overlaps": [{"group": "single", "combo_id": "WGS", "label": "WGS", "unique_patients": "10", "paired_tn_patients": "8"}],
                    "cohort_matrix": [{"cohort_name": "Test Cohort", "modality": "genomics", "unique_patients": "10", "unique_samples_or_slides": "20", "paired_tn_patients": "8", "storage_optimization": "CRAM"}],
                    "members": [
                        {
                            "user": "alice",
                            "role": "internal",
                            "status": "active",
                            "primary_pool": "pool1p",
                            "pool1p_active_gib": "120.00",
                            "pool2p_active_gib": "0.00",
                            "pool2p_ext_gib": "0.00",
                            "legacy_to_archive_gib": "0.00",
                            "cold_archive_gib": "512.00",
                            "total_all_gib": "632.00",
                        }
                    ],
                },
                fh,
                ensure_ascii=False,
            )

        DB_PATH, CATALOG_JSON_PATH = db_p, cat_p
        srv = ReusableHTTPServer(("127.0.0.1", 0), ArchiveHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request("GET", "/", headers={"Accept-Encoding": "gzip"})
            r = c.getresponse()
            raw_wire = r.read()
            assert r.status == 200
            assert r.getheader("Content-Encoding") == "gzip"
            etag_html = r.getheader("ETag")
            assert etag_html
            html_str = gzip.decompress(raw_wire).decode("utf-8")
            assert "__OPL_ARCHIVE_INITIAL__" in html_str
            boot_match = re.search(r"window\.__OPL_ARCHIVE_INITIAL__=(\{.*?\});</script>", html_str)
            assert boot_match, "Missing SSR boot JSON script"
            boot_obj = json.loads(boot_match.group(1).replace("<\\/", "</"))
            assert "stats" in boot_obj and "catalog" in boot_obj and "cold" not in boot_obj
            assert "data-table--sticky-actions" in html_str and "grid-template-rows: subgrid" in html_str
            assert "Pool #1 AI区 (/pool/pool1p)" in html_str
            assert "Pool #2 基因区 (/pool/pool2p)" in html_str
            assert 'data-mod="tabular"' in html_str

            c.request("GET", "/", headers={"If-None-Match": etag_html, "Accept-Encoding": "gzip"})
            r304 = c.getresponse()
            assert r304.status == 304 and len(r304.read()) == 0

            c.request("GET", "/api/catalog?q=Pool+%231&limit=10", headers={"Accept-Encoding": "gzip"})
            rc = c.getresponse()
            rc_wire = rc.read()
            cat_body = gzip.decompress(rc_wire) if rc.getheader("Content-Encoding") == "gzip" else rc_wire
            cat_obj = json.loads(cat_body.decode("utf-8"))
            assert {d["id"] for d in cat_obj["datasets"]} == {"DS-001", "DS-003"}
            assert cat_obj["mpi_summary"]["argo_unique_patients"] == 10
            assert cat_obj["mpi_summary"]["all6_patients"] == 2
            cat_etag = rc.getheader("ETag")
            assert cat_etag

            c.request("GET", "/api/catalog?modality=tabular&limit=10", headers={"Accept-Encoding": "gzip"})
            rmod = c.getresponse()
            rmod_wire = rmod.read()
            rmod_body = gzip.decompress(rmod_wire) if rmod.getheader("Content-Encoding") == "gzip" else rmod_wire
            rmod_obj = json.loads(rmod_body.decode("utf-8"))
            assert len(rmod_obj["datasets"]) == 1 and rmod_obj["datasets"][0]["id"] == "DS-003"

            c.request("GET", "/api/catalog?q=Pool+%231&limit=10", headers={"If-None-Match": cat_etag})
            rc304 = c.getresponse()
            assert rc304.status == 304 and len(rc304.read()) == 0

            c.request("GET", "/api/search?q=ZFS%231", headers={"Accept-Encoding": "gzip"})
            rs = c.getresponse()
            s_raw = rs.read()
            s_body = gzip.decompress(s_raw) if rs.getheader("Content-Encoding") == "gzip" else s_raw
            s_obj = json.loads(s_body.decode("utf-8"))
            assert len(s_obj["archives"]) == 1 and s_obj["archives"][0]["archive_id"] == "ARCH-001"
            c.close()
        finally:
            srv.shutdown()
            srv.server_close()
            DB_PATH, CATALOG_JSON_PATH = orig_db, orig_cat

        # 验证从外部 cluster.json:storagePools 动态生成检索别名与默认 .sif 容器路径
        custom_cfg_p = os.path.join(td, "cluster.json")
        _atomic_write_json(
            custom_cfg_p,
            {
                "schemaVersion": 1,
                "clusterId": "acme-hpc",
                "brand": {"archiveBrowserUrl": "/files/fs/pool/cold"},
                "paths": {"defaultContainerImage": "/pool/shared/containers/base.sif"},
                "storagePools": {
                    "work1": {
                        "mount": "/pool/work1",
                        "shortTitle": "Work Pool #1",
                        "searchAliases": ["work pool #1", "/pool/work1", "stor-work1"],
                        "coldQueryAliases": ["work#1"],
                        "coldQueryTarget": "stor-work1",
                    }
                },
            },
        )
        if _opl_cfg is not None:
            _opl_cfg.clear_config_cache()
        reload_runtime_config(custom_cfg_p)
        assert DEFAULT_SIF == "/pool/shared/containers/base.sif"
        assert BROWSER_URL == "/files/fs/pool/cold"
        assert "/files/fs/pool/cold" in INDEX_HTML_TEMPLATE
        assert _POOL_SEARCH_ALIASES == {"work1": "work pool #1 /pool/work1 stor-work1"}
        assert _normalize_cold_search_query("Work #1") == "stor-work1"
        if _opl_cfg is not None:
            _opl_cfg.clear_config_cache()
        reload_runtime_config()
        DB_PATH, CATALOG_JSON_PATH = orig_db, orig_cat

        # Verify _stat_sig detects same-mtime, same-size inode replacement (e.g. cp -pf).
        inode_p = os.path.join(td, "inode_probe.db")
        inode_tmp = os.path.join(td, "inode_probe.db.tmp")
        with open(inode_p, "wb") as fh:
            fh.write(b"same-size-data")
        st_orig = os.stat(inode_p)
        sig_before = _stat_sig(inode_p)
        with open(inode_tmp, "wb") as fh:
            fh.write(b"same-size-data")
        os.utime(inode_tmp, ns=(st_orig.st_atime_ns, st_orig.st_mtime_ns))
        os.replace(inode_tmp, inode_p)
        sig_after = _stat_sig(inode_p)
        assert sig_before != sig_after, f"_stat_sig missed inode replacement: {sig_before}"

        # Verify keep-alive idle timeout and thread-local SQLite FD cleanup.
        assert ArchiveHandler.timeout == 60
        DB_PATH = db_p
        try:
            _conn_probe = _get_ro_db()
            assert getattr(_RO_TLS, "conn", None) is _conn_probe
            _reset_ro_db()
            assert getattr(_RO_TLS, "conn", None) is None and getattr(_RO_TLS, "sig", None) is None
        finally:
            DB_PATH = orig_db

    print("PASS archive-portal server.py --self-test")
    return 0


def main():
    reload_runtime_config()
    global DB_PATH, CATALOG_JSON_PATH, PORT
    parser = argparse.ArgumentParser(description="OPL Data Catalog & Cold Archive Search Portal")
    parser.add_argument("--self-test", action="store_true", help="Run offline self-test and exit")
    parser.add_argument("--host", default=os.environ.get("ARCHIVE_PORTAL_HOST", "0.0.0.0"), help="Bind host")
    parser.add_argument("--port", type=int, default=PORT, help="Bind TCP port")
    parser.add_argument("--db", default="", help="Override SQLite FTS5 index DB path")
    parser.add_argument("--catalog", default="", help="Override data-catalog.json path")
    args = parser.parse_args()
    if args.db:
        DB_PATH = args.db
    if args.catalog:
        CATALOG_JSON_PATH = args.catalog
    PORT = int(args.port)
    if args.self_test:
        return run_self_test()
    srv = ReusableHTTPServer((args.host, PORT), ArchiveHandler)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())
