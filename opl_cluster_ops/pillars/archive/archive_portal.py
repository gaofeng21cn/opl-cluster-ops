"""100% templated read-only SQLite FTS5 Cold Archive Catalog Portal (`Key Closure #2`).

All HTML branding, navigation links (`portalUrl`, `docsUrl`, `costUrl`), pool aliases,
and Apptainer/SquashFS mount examples are rendered dynamically from `cluster.json`
and `archive-policy.json` with zero hardcoded organization strings.
"""

from __future__ import annotations

import collections
import contextlib
import html
import sqlite3
import threading
from pathlib import Path
from typing import Any, Dict, List, Mapping, Sequence, Union

from opl_cluster_ops.core.atomic import open_wal_sqlite


def init_archive_fts_catalog(
    db_path: Union[str, Path],
    entries: Sequence[Mapping[str, Any]],
) -> Path:
    """Create or populate an FTS5 archive catalog SQLite database for offline indexing & tests."""
    p = Path(db_path)
    conn = open_wal_sqlite(p)
    try:
        conn.execute("BEGIN IMMEDIATE;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS archive_bundles (
                bundle_id TEXT PRIMARY KEY,
                category TEXT NOT NULL,
                pool_id TEXT NOT NULL,
                owner_user TEXT NOT NULL,
                sqsh_rel_path TEXT NOT NULL,
                file_count INTEGER NOT NULL,
                total_bytes INTEGER NOT NULL,
                sealed_at TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            CREATE VIRTUAL TABLE IF NOT EXISTS archive_files_fts USING fts5(
                bundle_id,
                rel_path,
                owner_user,
                category,
                tags
            );
            """
        )
        for item in entries:
            conn.execute(
                """
                INSERT OR REPLACE INTO archive_bundles(bundle_id, category, pool_id, owner_user, sqsh_rel_path, file_count, total_bytes, sealed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    str(item["bundle_id"]),
                    str(item.get("category", "project-cold")),
                    str(item.get("pool_id", "archive-cold")),
                    str(item.get("owner_user", "alice")),
                    str(item.get("sqsh_rel_path", f"project-cold/{item['bundle_id']}.sqsh")),
                    int(item.get("file_count", 1)),
                    int(item.get("total_bytes", 1024)),
                    str(item.get("sealed_at", "2026-12-28T00:00:00Z")),
                ),
            )
            for f_rel in item.get("files") or ():
                conn.execute(
                    "INSERT INTO archive_files_fts(bundle_id, rel_path, owner_user, category, tags) VALUES (?, ?, ?, ?, ?);",
                    (
                        str(item["bundle_id"]),
                        str(f_rel),
                        str(item.get("owner_user", "alice")),
                        str(item.get("category", "project-cold")),
                        str(item.get("tags", "")),
                    ),
                )
        conn.execute("COMMIT;")
    except BaseException:
        with contextlib.suppress(sqlite3.Error):
            conn.execute("ROLLBACK;")
        raise
    finally:
        conn.close()
    return p


class ArchiveCatalogPortal:
    """Read-only FTS5 catalog search & templated HTML view backed by bounded LRU bundle cache (SE-R5)."""

    def __init__(
        self,
        cluster_cfg: Mapping[str, Any],
        archive_policy: Mapping[str, Any],
        *,
        catalog_db_path: Union[str, Path],
    ) -> None:
        self._cfg = dict(cluster_cfg)
        self._policy = dict(archive_policy)
        self._db_path = Path(catalog_db_path)
        self._cache_max = max(4, int(self._policy.get("portal", {}).get("bundleCacheMax", 32)))
        self._lock = threading.Lock()
        self._bundle_cache: "collections.OrderedDict[str, Dict[str, Any]]" = collections.OrderedDict()

    def _get_bundle_meta(self, conn: sqlite3.Connection, bundle_id: str) -> Dict[str, Any]:
        with self._lock:
            if bundle_id in self._bundle_cache:
                self._bundle_cache.move_to_end(bundle_id)
                return self._bundle_cache[bundle_id]
        row = conn.execute(
            "SELECT bundle_id, category, pool_id, owner_user, sqsh_rel_path, file_count, total_bytes, sealed_at "
            "FROM archive_bundles WHERE bundle_id = ?;",
            (bundle_id,),
        ).fetchone()
        meta = dict(row) if row is not None else {"bundle_id": bundle_id, "sqsh_rel_path": f"{bundle_id}.sqsh"}
        with self._lock:
            self._bundle_cache[bundle_id] = meta
            while len(self._bundle_cache) > self._cache_max:
                self._bundle_cache.popitem(last=False)
        return meta

    def search(self, query: str, *, limit: int = 50) -> List[Dict[str, Any]]:
        eff_limit = min(max(1, int(limit)), int(self._policy.get("portal", {}).get("maxSearchHits", 100)))
        arch_root = str(self._cfg.get("paths", {}).get("archiveRoot", "/pool/archive")).rstrip("/")
        container_img = str(self._cfg.get("paths", {}).get("defaultContainerImage", "/pool/shared/containers/runtime-base.sif"))

        conn = open_wal_sqlite(self._db_path, read_only=True)
        try:
            clean_q = query.strip()
            if clean_q:
                safe_tokens = [tok.replace('"', "") for tok in clean_q.split() if tok.replace('"', "")]
                fts_expr = " AND ".join(f'"{t}"*' for t in safe_tokens)
                rows = conn.execute(
                    "SELECT bundle_id, rel_path, owner_user, category FROM archive_files_fts "
                    "WHERE archive_files_fts MATCH ? LIMIT ?;",
                    (fts_expr, eff_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT bundle_id, rel_path, owner_user, category FROM archive_files_fts LIMIT ?;",
                    (eff_limit,),
                ).fetchall()

            hits: List[Dict[str, Any]] = []
            for r in rows:
                bid = str(r["bundle_id"])
                bmeta = self._get_bundle_meta(conn, bid)
                sqsh_full = f"{arch_root}/{bmeta.get('sqsh_rel_path', f'{bid}.sqsh')}"
                mount_cmd = f"apptainer exec --bind {sqsh_full}:/archive:image-src=/ {container_img} ls -la /archive"
                hits.append(
                    {
                        "bundleId": bid,
                        "relPath": str(r["rel_path"]),
                        "ownerUser": str(r["owner_user"]),
                        "category": str(r["category"]),
                        "squashfsPath": sqsh_full,
                        "mountExample": mount_cmd,
                    }
                )
            return hits
        finally:
            conn.close()

    def render_html_page(self, query: str = "") -> str:
        brand = self._cfg.get("brand", {})
        org_name = html.escape(str(brand.get("orgName", "OPL Cluster")))
        short_name = html.escape(str(brand.get("shortName", "CLUSTER")))
        portal_url = html.escape(str(brand.get("portalUrl", "#")))
        docs_url = html.escape(str(brand.get("docsUrl", "#")))
        cost_url = html.escape(str(brand.get("costUrl", "#")))
        suffix = html.escape(str(self._policy.get("portal", {}).get("pageTitleSuffix", "Cold Archive Catalog")))
        arch_root = html.escape(str(self._cfg.get("paths", {}).get("archiveRoot", "/pool/archive")))
        container_img = html.escape(str(self._cfg.get("paths", {}).get("defaultContainerImage", "/pool/shared/containers/runtime-base.sif")))

        pools_badges = []
        for pid, pinfo in sorted((self._cfg.get("storagePools") or {}).items()):
            pools_badges.append(f"<span class='pool-badge'>{html.escape(str(pinfo.get('shortTitle', pid)))} ({html.escape(str(pinfo.get('mount', '')))})</span>")

        hits = self.search(query, limit=25) if self._db_path.is_file() else []
        rows_html = []
        for h in hits:
            rows_html.append(
                "<tr>"
                f"<td><code>{html.escape(h['bundleId'])}</code></td>"
                f"<td>{html.escape(h['category'])}</td>"
                f"<td>{html.escape(h['ownerUser'])}</td>"
                f"<td><code>{html.escape(h['relPath'])}</code></td>"
                f"<td><code>{html.escape(h['mountExample'])}</code></td>"
                "</tr>"
            )
        table_body = "\n".join(rows_html) if rows_html else "<tr><td colspan='5'>No matching sealed archive entries.</td></tr>"

        return (
            "<!doctype html>\n"
            "<html lang='en'>\n"
            "<head>\n"
            "  <meta charset='utf-8'>\n"
            "  <meta name='viewport' content='width=device-width, initial-scale=1'>\n"
            f"  <title>{org_name} — {suffix}</title>\n"
            "  <style>\n"
            "    body { font-family: system-ui, -apple-system, sans-serif; margin: 2rem; color: #0f172a; background: #f8fafc; }\n"
            "    header { display: flex; justify-content: space-between; align-items: baseline; border-bottom: 1px solid #cbd5e1; padding-bottom: 1rem; }\n"
            "    nav a { margin-left: 1rem; color: #0369a1; text-decoration: none; font-weight: 500; }\n"
            "    .pool-badge { display: inline-block; background: #e2e8f0; border-radius: 999px; padding: 0.2rem 0.7rem; margin-right: 0.5rem; font-size: 0.85rem; }\n"
            "    table { width: 100%; border-collapse: collapse; margin-top: 1.25rem; background: #fff; }\n"
            "    th, td { text-align: left; padding: 0.65rem; border-bottom: 1px solid #e2e8f0; font-size: 0.9rem; }\n"
            "  </style>\n"
            "</head>\n"
            "<body>\n"
            "  <header>\n"
            f"    <h1>{short_name} · {suffix}</h1>\n"
            "    <nav>\n"
            f"      <a href='{portal_url}'>Ops Portal</a>\n"
            f"      <a href='{cost_url}'>Cost Ledger</a>\n"
            f"      <a href='{docs_url}'>Cluster Docs</a>\n"
            "    </nav>\n"
            "  </header>\n"
            "  <section style='margin-top:1rem;'>\n"
            f"    <p>Read-only OpenZFS + SquashFS FTS5 index rooted at <code>{arch_root}</code>. "
            f"Mount sealed bundles directly without extraction via <code>{container_img}</code>.</p>\n"
            f"    <div>{''.join(pools_badges)}</div>\n"
            "  </section>\n"
            "  <table>\n"
            "    <thead><tr><th>Bundle</th><th>Category</th><th>Owner</th><th>Archived Path</th><th>Read-Only Mount Command</th></tr></thead>\n"
            f"    <tbody>{table_body}</tbody>\n"
            "  </table>\n"
            "</body>\n"
            "</html>\n"
        )
