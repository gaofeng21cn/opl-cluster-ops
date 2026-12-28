#!/usr/bin/env python3
"""OplCluster 存量小文件批量容器化引擎（Mode A 透明挂载 / Mode B 用户态 .sqsh）。

特性：
- 显式状态机 + SQLite WAL 账本（支持断点续跑，锁外执行所有慢 I/O）
- 4 重安全门禁：Pre-Check（活跃护栏）→ Gate 1（全量文件数/软链/字节零误差）
  → Gate 2（分层 16 文件 SHA-256 闭环）→ Gate 3（原子三件套落盘）→ Post-Check（复核未变更再原子移入隔离区）
- 全路径 bytes / surrogateescape 安全处理（兼容中文、空格、方括号与非 UTF-8 文件名）
- SE-R1 子进程进程组死线回收，finally 强制清理 /scratch 暂存目录
"""

from __future__ import annotations

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import concurrent.futures
import datetime
import fcntl
import gzip
import hashlib
import json
import os
import random
import re
import shlex
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from opl_cluster_config import atomic_write_json, clear_config_cache, load_cluster_config, load_policy

LLN_RE = re.compile(
    rb"^([bcdlps\-][rwxstST\-]{9})\s+(\S+)\s+(\d+)\s+(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2})\s+(.+)$"
)
GLOB_BAD_BYTES = set(b"*?[]\\\r\n")

TERMINAL_OK = {"DONE", "COMMITTED_PENDING_MOUNT", "SKIPPED_ACTIVE", "SKIPPED_CHANGED", "SKIPPED_MISSING"}

BRAND_PARENT_NAME = "OPL Cluster"
README_TITLE_SUFFIX = "SquashFS 只读数据容器使用说明"
MODE_A_DEFAULT_GID = 60020
DEFAULT_MAX_RECENT_DAYS = 2.0
DEFAULT_TIMEOUT_SEC = 14400
POOL_MOUNT_ROOT = "/pool"
PURGE_DIR_NAME = ".opl_smallfile_purging_20261221"
DEFAULT_WORKERS = 2
DEFAULT_PROCS = 16
DEFAULT_SCRATCH_DIR = "/scratch/opl-sf-work"
DEFAULT_STATE_DB = "/var/lib/opl-sf/state.db"
DEFAULT_LOG_JSONL = "/var/log/opl-sf-remediate.jsonl"


def reload_runtime_config(config_path: Optional[str | Path] = None) -> Dict[str, Any]:
    """从 cluster.json 与 archive-policy.json 加载小文件治理默认参数与品牌头。"""
    global BRAND_PARENT_NAME, README_TITLE_SUFFIX, MODE_A_DEFAULT_GID
    global DEFAULT_MAX_RECENT_DAYS, DEFAULT_TIMEOUT_SEC, POOL_MOUNT_ROOT, PURGE_DIR_NAME
    global DEFAULT_WORKERS, DEFAULT_PROCS, DEFAULT_SCRATCH_DIR, DEFAULT_STATE_DB, DEFAULT_LOG_JSONL

    cfg = load_cluster_config(config_path)
    arch_pol = load_policy("archive", cfg)
    sf_pol = arch_pol.get("smallfileRemediation") or {}
    brand_cfg = cfg.get("brand") or {}

    BRAND_PARENT_NAME = str(brand_cfg.get("parentName") or brand_cfg.get("orgName") or "OPL Cluster")
    README_TITLE_SUFFIX = str(sf_pol.get("readmeTitleSuffix") or "SquashFS 只读数据容器使用说明")
    MODE_A_DEFAULT_GID = int(sf_pol.get("modeADefaultGid") or 60020)
    DEFAULT_MAX_RECENT_DAYS = float(sf_pol.get("maxRecentDays") if sf_pol.get("maxRecentDays") is not None else 2.0)
    DEFAULT_TIMEOUT_SEC = int(sf_pol.get("timeoutSec") or 14400)
    POOL_MOUNT_ROOT = str(sf_pol.get("poolMountRoot") or "/pool").rstrip("/") or "/pool"
    PURGE_DIR_NAME = str(sf_pol.get("purgeDirName") or ".opl_smallfile_purging_20261221")
    DEFAULT_WORKERS = int(sf_pol.get("defaultWorkers") or 2)
    DEFAULT_PROCS = int(sf_pol.get("defaultProcs") or 16)
    DEFAULT_SCRATCH_DIR = str(sf_pol.get("defaultScratchDir") or "/scratch/opl-sf-work")
    DEFAULT_STATE_DB = str(sf_pol.get("defaultStateDb") or "/var/lib/opl-sf/state.db")
    DEFAULT_LOG_JSONL = str(sf_pol.get("defaultLogJsonl") or "/var/log/opl-sf-remediate.jsonl")
    return cfg


reload_runtime_config()


def now_iso() -> str:
    return datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")


def fmt_bytes(n: int) -> str:
    v = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if v < 1024.0:
            return f"{v:.2f}{unit}"
        v /= 1024.0
    return f"{v:.2f}PiB"


def sha256_file(path: str | bytes) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            buf = fh.read(4 * 1024 * 1024)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def run_proc_with_deadline(
    cmd: List[str],
    timeout_sec: int,
    stdout_path: Optional[str] = None,
    cwd: Optional[str] = None,
) -> Tuple[int, str]:
    """Run subprocess in its own process group with deadline & SIGTERM->SIGKILL cleanup."""
    out_fh = None
    try:
        if stdout_path:
            out_fh = open(stdout_path, "ab")
            stdout_dest: Any = out_fh
            stderr_dest: Any = subprocess.STDOUT
        else:
            stdout_dest = subprocess.PIPE
            stderr_dest = subprocess.STDOUT
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=stdout_dest,
            stderr=stderr_dest,
            cwd=cwd,
            start_new_session=True,
        )
        try:
            out, _ = proc.communicate(timeout=timeout_sec)
            rc = proc.returncode
            tail = ""
            if stdout_path:
                out_fh.flush()
                with open(stdout_path, "rb") as rf:
                    rf.seek(0, os.SEEK_END)
                    sz = rf.tell()
                    rf.seek(max(0, sz - 2048), os.SEEK_SET)
                    tail = rf.read().decode("utf-8", "replace")
            elif out:
                tail = out[-2048:].decode("utf-8", "replace")
            return rc, tail
        except subprocess.TimeoutExpired:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            except OSError:
                pass
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except OSError:
                    pass
                proc.wait(timeout=10)
            return 124, f"TIMEOUT after {timeout_sec}s"
    finally:
        if out_fh is not None:
            out_fh.close()


class StateStore:
    """SQLite WAL state ledger (thread-safe via dedicated lock, no slow I/O inside tx)."""

    def __init__(self, db_path: str) -> None:
        self.db_path = os.path.abspath(db_path)
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.db_path, timeout=30.0, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("PRAGMA busy_timeout=10000;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS tasks (
                id TEXT PRIMARY KEY,
                mode TEXT NOT NULL,
                pool TEXT NOT NULL,
                src TEXT NOT NULL,
                out_path TEXT NOT NULL,
                status TEXT NOT NULL,
                src_reg INTEGER DEFAULT 0,
                src_sym INTEGER DEFAULT 0,
                src_bytes INTEGER DEFAULT 0,
                got_reg INTEGER DEFAULT 0,
                got_sym INTEGER DEFAULT 0,
                got_bytes INTEGER DEFAULT 0,
                sqsh_bytes INTEGER DEFAULT 0,
                sqsh_sha256 TEXT DEFAULT '',
                samples_checked INTEGER DEFAULT 0,
                duration_sec REAL DEFAULT 0.0,
                purge_dst TEXT DEFAULT '',
                detail TEXT DEFAULT '',
                updated_at TEXT NOT NULL
            )
            """
        )
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_tasks_status ON tasks(status);")
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get_status(self, task_id: str) -> Optional[str]:
        with self._lock:
            row = self._conn.execute("SELECT status FROM tasks WHERE id=?", (task_id,)).fetchone()
            return row[0] if row else None

    def upsert(self, task_id: str, mode: str, pool: str, src: str, out_path: str, status: str, **fields: Any) -> None:
        allowed = {
            "src_reg", "src_sym", "src_bytes",
            "got_reg", "got_sym", "got_bytes",
            "sqsh_bytes", "sqsh_sha256", "samples_checked",
            "duration_sec", "purge_dst", "detail",
        }
        cols = ["id", "mode", "pool", "src", "out_path", "status", "updated_at"]
        vals: List[Any] = [task_id, mode, pool, src, out_path, status, now_iso()]
        updates = ["status=excluded.status", "updated_at=excluded.updated_at"]
        for k, v in fields.items():
            if k in allowed:
                cols.append(k)
                vals.append(v)
                updates.append(f"{k}=excluded.{k}")
        ph = ",".join("?" for _ in cols)
        sql = f"INSERT INTO tasks ({','.join(cols)}) VALUES ({ph}) ON CONFLICT(id) DO UPDATE SET {','.join(updates)}"
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(sql, vals)
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def summary(self) -> Dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id, mode, pool, src, out_path, status, src_reg, src_sym, src_bytes, "
                "sqsh_bytes, duration_sec, purge_dst, detail, updated_at FROM tasks ORDER BY id"
            ).fetchall()
        counts: Dict[str, int] = {}
        saved_files = 0
        src_bytes_done = 0
        sqsh_bytes_done = 0
        non_ok: List[Dict[str, Any]] = []
        items: List[Dict[str, Any]] = []
        for r in rows:
            st = r[5]
            counts[st] = counts.get(st, 0) + 1
            if st in ("DONE", "COMMITTED_PENDING_MOUNT"):
                saved_files += int(r[6] or 0) + int(r[7] or 0)
                src_bytes_done += int(r[8] or 0)
                sqsh_bytes_done += int(r[9] or 0)
            entry = {
                "id": r[0], "mode": r[1], "pool": r[2], "src": r[3], "out": r[4],
                "status": st, "src_reg": r[6], "src_sym": r[7], "src_bytes": r[8],
                "sqsh_bytes": r[9], "duration_sec": round(float(r[10] or 0.0), 2),
                "purge_dst": r[11], "detail": r[12], "updated_at": r[13],
            }
            items.append(entry)
            if st not in ("DONE", "COMMITTED_PENDING_MOUNT"):
                non_ok.append(entry)
        return {
            "total": len(rows),
            "counts": counts,
            "done_files_total": saved_files,
            "done_src_bytes": src_bytes_done,
            "done_sqsh_bytes": sqsh_bytes_done,
            "non_ok": non_ok,
            "items": items,
        }


class JsonlLogger:
    def __init__(self, path: Optional[str]) -> None:
        self.path = path
        self._lock = threading.Lock()
        if path:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)

    def log(self, event: Dict[str, Any]) -> None:
        rec = {"ts": now_iso(), **event}
        line = json.dumps(rec, ensure_ascii=False)
        with self._lock:
            print(line, flush=True)
            if self.path:
                with open(self.path, "a", encoding="utf-8") as fh:
                    fh.write(line + "\n")


def has_bad_glob_bytes(rel_b: bytes) -> bool:
    return any(b in GLOB_BAD_BYTES for b in rel_b)


def scan_source_tree_bytes(
    src_abs: str,
    max_recent_days: float = 2.0,
    max_sample_random: int = 12,
    max_sample_largest: int = 4,
    max_sample_file_bytes: int = 2 * 1024 ** 3,
    scan_workers: int = 16,
) -> Dict[str, Any]:
    """Scan source directory concurrently using os.scandir with bytes paths (safe for non-UTF-8)."""
    import queue
    import stat as stat_mod

    src_b = os.fsencode(src_abs.rstrip("/"))
    top_st = os.lstat(src_b)
    now_ts = time.time()
    recent_cutoff = now_ts - max_recent_days * 86400.0 if max_recent_days > 0 else -1.0

    dir_q: "queue.Queue[bytes]" = queue.Queue()
    dir_q.put(src_b)
    pending = 1
    cond = threading.Condition()
    abort_flag = threading.Event()
    recent_hit: List[Tuple[str, float]] = []
    fatal_err: List[BaseException] = []

    tot_reg = 0
    tot_sym = 0
    tot_dir = 0
    tot_other = 0
    tot_bytes = 0
    # Per-thread bounded reservoirs merged deterministically at the end (SE-R5)
    thread_results: List[Tuple[List[Tuple[bytes, int, int]], List[Tuple[int, bytes, int]]]] = []
    rng_seed_lock = threading.Lock()
    next_seed = [20261221]

    def worker() -> None:
        nonlocal pending, tot_reg, tot_sym, tot_dir, tot_other, tot_bytes
        with rng_seed_lock:
            seed = next_seed[0]
            next_seed[0] += 1
        rng = random.Random(seed)
        l_reg = l_sym = l_dir = l_other = l_bytes = 0
        l_pool: List[Tuple[bytes, int, int]] = []
        l_seen = 0
        l_largest: List[Tuple[int, bytes, int]] = []
        try:
            while not abort_flag.is_set():
                with cond:
                    while pending > 0 and dir_q.empty() and not abort_flag.is_set():
                        cond.wait(timeout=0.5)
                    if pending == 0 or abort_flag.is_set():
                        break
                    cur_b = dir_q.get_nowait()
                sub_dirs: List[bytes] = []
                try:
                    with os.scandir(cur_b) as it:
                        for entry in it:
                            if abort_flag.is_set():
                                break
                            try:
                                if entry.is_symlink():
                                    l_sym += 1
                                elif entry.is_dir(follow_symlinks=False):
                                    l_dir += 1
                                    sub_dirs.append(entry.path)
                                else:
                                    st = entry.stat(follow_symlinks=False)
                                    mode = st.st_mode
                                    if stat_mod.S_ISREG(mode):
                                        sz = int(st.st_size)
                                        l_reg += 1
                                        l_bytes += sz
                                        if recent_cutoff > 0 and st.st_mtime >= recent_cutoff:
                                            rel_s = os.fsdecode(os.path.relpath(entry.path, src_b))
                                            with cond:
                                                if not recent_hit:
                                                    recent_hit.append((rel_s, st.st_mtime))
                                                abort_flag.set()
                                                cond.notify_all()
                                            break
                                        rel_b = os.path.relpath(entry.path, src_b)
                                        if 0 < sz <= max_sample_file_bytes and not has_bad_glob_bytes(rel_b):
                                            l_seen += 1
                                            item = (rel_b, sz, int(st.st_mtime_ns))
                                            if len(l_pool) < max_sample_random:
                                                l_pool.append(item)
                                            else:
                                                j = rng.randrange(l_seen)
                                                if j < max_sample_random:
                                                    l_pool[j] = item
                                            if len(l_largest) < max_sample_largest:
                                                l_largest.append((sz, rel_b, int(st.st_mtime_ns)))
                                                l_largest.sort()
                                            elif sz > l_largest[0][0]:
                                                l_largest[0] = (sz, rel_b, int(st.st_mtime_ns))
                                                l_largest.sort()
                                    else:
                                        l_other += 1
                            except OSError:
                                # Re-raise unexpected disappearance? Skip vanished temp/unreadable only? Better raise.
                                raise
                finally:
                    with cond:
                        for sd in sub_dirs:
                            dir_q.put(sd)
                            pending += 1
                        pending -= 1
                        if pending == 0 or sub_dirs:
                            cond.notify_all()
        except BaseException as exc:
            with cond:
                fatal_err.append(exc)
                abort_flag.set()
                cond.notify_all()
        finally:
            with cond:
                tot_reg += l_reg
                tot_sym += l_sym
                tot_dir += l_dir
                tot_other += l_other
                tot_bytes += l_bytes
                thread_results.append((l_pool, l_largest))

    n_threads = max(1, min(scan_workers, 32))
    threads = [threading.Thread(target=worker, daemon=True) for _ in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    if recent_hit:
        return {
            "aborted_recent": True,
            "recent_path": recent_hit[0][0],
            "recent_mtime": recent_hit[0][1],
            "top_mtime_ns": int(top_st.st_mtime_ns),
        }
    if fatal_err:
        raise fatal_err[0]

    # Merge reservoirs deterministically
    merged_pool: Dict[bytes, Tuple[bytes, int, int]] = {}
    merged_largest: List[Tuple[int, bytes, int]] = []
    for l_pool, l_largest in thread_results:
        for item in l_pool:
            merged_pool[item[0]] = item
        merged_largest.extend(l_largest)
    merged_largest.sort(key=lambda x: (-x[0], x[1]))

    samples: List[Tuple[bytes, int, int]] = []
    seen_rels = set()
    for sz, rel_b, mt_ns in merged_largest[:max_sample_largest]:
        if rel_b not in seen_rels:
            samples.append((rel_b, sz, mt_ns))
            seen_rels.add(rel_b)
    rng_final = random.Random(20261221)
    pool_list = sorted(merged_pool.values(), key=lambda x: x[0])
    if len(pool_list) > max_sample_random:
        pool_list = rng_final.sample(pool_list, max_sample_random)
    for rel_b, sz, mt_ns in pool_list:
        if rel_b not in seen_rels:
            samples.append((rel_b, sz, mt_ns))
            seen_rels.add(rel_b)

    return {
        "aborted_recent": False,
        "reg_count": tot_reg,
        "sym_count": tot_sym,
        "dir_count": tot_dir,
        "other_count": tot_other,
        "total_bytes": tot_bytes,
        "top_mtime_ns": int(top_st.st_mtime_ns),
        "samples": samples,
    }


def build_index_and_verify_meta(sqsh_path: str, idx_path: str, timeout_sec: int = 7200) -> Tuple[int, int, int]:
    """Stream `unsquashfs -lln` as raw bytes, write gzip index, return (reg, bytes, sym)."""
    reg_paths = 0
    reg_bytes = 0
    syms = 0
    proc = subprocess.Popen(
        ["unsquashfs", "-lln", sqsh_path],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    err_buf: List[bytes] = []

    def _drain_err() -> None:
        assert proc.stderr is not None
        while True:
            chunk = proc.stderr.read(8192)
            if not chunk:
                break
            if len(err_buf) < 64:
                err_buf.append(chunk)

    t = threading.Thread(target=_drain_err, daemon=True)
    t.start()
    start_ts = time.time()
    try:
        assert proc.stdout is not None
        with gzip.open(idx_path, "wb") as gz:
            for raw_line in proc.stdout:
                if time.time() - start_ts > timeout_sec:
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    except OSError:
                        pass
                    raise RuntimeError(f"unsquashfs -lln timeout after {timeout_sec}s")
                line = raw_line.rstrip(b"\r\n")
                if not line:
                    continue
                m = LLN_RE.match(line)
                if not m:
                    continue
                mode_b, _ug, size_b, date_b, time_b, rest_b = m.groups()
                ch = mode_b[:1]
                if ch == b"l":
                    # Symlink format in unsquashfs -lln: `<path> -> <target>`
                    path_b = rest_b.split(b" -> ", 1)[0]
                else:
                    path_b = rest_b
                if path_b == b"squashfs-root":
                    continue
                if path_b.startswith(b"squashfs-root/"):
                    path_b = path_b[len(b"squashfs-root/"):]
                if ch == b"-":
                    mtype = b"f"
                    sz_i = int(size_b)
                    reg_paths += 1
                    reg_bytes += sz_i
                elif ch == b"d":
                    mtype = b"d"
                    sz_i = 0
                elif ch == b"l":
                    mtype = b"l"
                    sz_i = 0
                    syms += 1
                else:
                    mtype = b"o"
                    sz_i = int(size_b)
                mtime_iso = date_b + b"T" + time_b + b":00"
                gz.write(b"%s\t%d\t%s\t%s\n" % (mtype, sz_i, mtime_iso, path_b))
    finally:
        if proc.poll() is None:
            try:
                proc.stdout.close()
            except Exception:
                pass
        t.join(timeout=15)
        rc = proc.wait(timeout=30)
    if rc != 0:
        err_s = b"".join(err_buf).decode("utf-8", "replace")[-1000:]
        raise RuntimeError(f"unsquashfs -lln failed (rc={rc}): {err_s}")
    return reg_paths, reg_bytes, syms


def verify_sample_sha256(
    sqsh_path: str,
    src_abs: str,
    samples: List[Tuple[bytes, int, int]],
    inner_prefix_b: bytes,
    stage_dir: str,
    timeout_sec: int = 1800,
) -> int:
    """Extract sampled files using `-ef <list> <sqsh>` and verify SHA-256 round-trip."""
    if not samples:
        return 0
    extract_dir = os.path.join(stage_dir, "verify_extract")
    sample_list = os.path.join(stage_dir, "verify_paths.txt")
    os.makedirs(extract_dir, exist_ok=True)
    src_b = os.fsencode(src_abs.rstrip("/"))
    extract_b = os.fsencode(extract_dir)
    mapping: List[Tuple[bytes, bytes, int]] = []
    with open(sample_list, "wb") as fh:
        for rel_b, sz, _mt_ns in samples:
            sq_rel_b = (inner_prefix_b.strip(b"/") + b"/" + rel_b).lstrip(b"/") if inner_prefix_b else rel_b.lstrip(b"/")
            fh.write(sq_rel_b + b"\n")
            mapping.append((sq_rel_b, os.path.join(src_b, rel_b), sz))
    # `-ef <file>` MUST appear before `<sqsh_path>`
    rc, tail = run_proc_with_deadline(
        ["unsquashfs", "-f", "-d", extract_dir, "-ef", sample_list, sqsh_path],
        timeout_sec=timeout_sec,
    )
    if rc != 0:
        raise RuntimeError(f"Gate 2 unsquashfs -ef failed (rc={rc}): {tail}")
    checked = 0
    for sq_rel_b, src_f_b, exp_sz in mapping:
        ext_f_b = os.path.join(extract_b, sq_rel_b)
        if not os.path.isfile(ext_f_b):
            raise RuntimeError(f"Gate 2 extracted file missing: {os.fsdecode(sq_rel_b)}")
        if os.path.getsize(ext_f_b) != exp_sz:
            raise RuntimeError(f"Gate 2 size mismatch: {os.fsdecode(sq_rel_b)}")
        if sha256_file(ext_f_b) != sha256_file(src_f_b):
            raise RuntimeError(f"Gate 2 SHA-256 mismatch: {os.fsdecode(sq_rel_b)}")
        checked += 1
    return checked


def atomic_commit(src_tmp: str, dst_final: str, uid: int, gid: int, mode: int) -> None:
    dst_dir = os.path.dirname(os.path.abspath(dst_final))
    os.makedirs(dst_dir, exist_ok=True)
    part = f"{dst_final}.oplsf_tmp.{os.getpid()}.{threading.get_ident()}"
    try:
        with open(src_tmp, "rb") as rf, open(part, "wb") as wf:
            shutil.copyfileobj(rf, wf, length=8 * 1024 * 1024)
            wf.flush()
            os.fsync(wf.fileno())
        if os.geteuid() == 0:
            os.chown(part, uid, gid)
        os.chmod(part, mode)
        os.replace(part, dst_final)
        try:
            dfd = os.open(dst_dir, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass
    except Exception:
        if os.path.exists(part):
            try:
                os.unlink(part)
            except OSError:
                pass
        raise


def update_readme_locked(
    readme_dir: str,
    sqsh_name: str,
    sqsh_path: str,
    src_reg: int,
    src_sym: int,
    src_bytes: int,
    sqsh_bytes: int,
    uid: int,
    gid: int,
) -> None:
    """Idempotently create/append README_CONTAINER_USAGE.md under flock."""
    os.makedirs(readme_dir, exist_ok=True)
    readme_path = os.path.join(readme_dir, "README_CONTAINER_USAGE.md")
    lock_path = os.path.join(readme_dir, ".README_CONTAINER_USAGE.lock")
    ratio = 100.0 * float(sqsh_bytes) / max(float(src_bytes), 1.0)
    section_hdr = f"## `{sqsh_name}`"
    block = (
        f"\n{section_hdr} ({src_reg + src_sym:,} 个文件/软链: {fmt_bytes(src_bytes)} -> {fmt_bytes(sqsh_bytes)}, {ratio:.1f}%)\n\n"
        f"- **容器路径**：`{sqsh_path}`\n"
        f"- **免 root 浏览 / 检索**：\n"
        f"  ```bash\n"
        f"  opl-sqsh ls {shlex.quote(sqsh_path)}\n"
        f"  opl-sqsh mount {shlex.quote(sqsh_path)}\n"
        f"  ```\n"
        f"- **Apptainer 容器直挂（零解压）**：\n"
        f"  ```bash\n"
        f"  apptainer exec --overlay {shlex.quote(sqsh_path)}:ro <image.sif> ls /\n"
        f"  ```\n"
        f"- **按需提取到 `/scratch`**：\n"
        f"  ```bash\n"
        f"  unsquashfs -d /scratch/jobs/$USER/extract {shlex.quote(sqsh_path)}\n"
        f"  ```\n"
    )
    with open(lock_path, "a+", encoding="utf-8") as lfh:
        fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
        try:
            existing = ""
            if os.path.isfile(readme_path):
                with open(readme_path, "r", encoding="utf-8", errors="replace") as rf:
                    existing = rf.read()
            if section_hdr in existing:
                return
            if not existing:
                header = (
                    f"# {BRAND_PARENT_NAME} · {README_TITLE_SUFFIX}\n\n"
                    "> 本目录下的存量小文件热点已按《海量小文件存储架构标准》封装为 `.sqsh` 单文件只读容器。\n"
                    "> 索引清单位于同名 `.index.tsv.gz`，SHA-256 校验位于 `.sha256`。\n"
                    "> 网页 JupyterLab / VS Code 可在启动表单「只读 .sqsh 小文件数据集挂载」直接填入容器路径。\n"
                )
                content = header + block
            else:
                content = existing.rstrip() + "\n" + block
            tmp_p = f"{readme_path}.oplsf_tmp.{os.getpid()}"
            with open(tmp_p, "w", encoding="utf-8") as wf:
                wf.write(content)
                wf.flush()
                os.fsync(wf.fileno())
            if os.geteuid() == 0:
                os.chown(tmp_p, uid, gid)
            os.chmod(tmp_p, 0o640)
            os.replace(tmp_p, readme_path)
        finally:
            fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)
    try:
        os.unlink(lock_path)
    except OSError:
        pass


def verify_source_unchanged(src_abs: str, pre_top_mtime_ns: int, samples: List[Tuple[bytes, int, int]]) -> Optional[str]:
    src_b = os.fsencode(src_abs.rstrip("/"))
    try:
        cur_top = os.lstat(src_b)
        if int(cur_top.st_mtime_ns) != pre_top_mtime_ns:
            return f"top dir mtime changed ({pre_top_mtime_ns} -> {cur_top.st_mtime_ns})"
    except OSError as exc:
        return f"top dir stat failed: {exc}"
    for rel_b, exp_sz, exp_mt_ns in samples:
        full_b = os.path.join(src_b, rel_b)
        try:
            st = os.lstat(full_b)
            if int(st.st_size) != exp_sz or int(st.st_mtime_ns) != exp_mt_ns:
                return f"sample changed: {os.fsdecode(rel_b)}"
        except OSError as exc:
            return f"sample missing: {os.fsdecode(rel_b)} ({exc})"
    return None


def move_to_purge(task: Dict[str, Any], src_abs: str, task_id: str) -> str:
    pool = task["pool"]
    purge_root = task.get("purge_root") or f"{POOL_MOUNT_ROOT}/{pool}/{PURGE_DIR_NAME}"
    dst = os.path.join(purge_root, task_id)
    try:
        os.makedirs(purge_root, mode=0o700, exist_ok=True)
        if os.path.exists(dst):
            dst = f"{dst}.{int(time.time())}"
        os.rename(src_abs, dst)
        return dst
    except OSError as exc:
        ssh_host = task.get("purge_ssh_host")
        stor_root = task.get("purge_storage_root")
        if not (ssh_host and stor_root):
            raise RuntimeError(f"atomic rename to {dst} failed: {exc}") from exc
        pool_mount = f"{POOL_MOUNT_ROOT}/{pool}"
        if not src_abs.startswith(pool_mount + "/"):
            raise RuntimeError(f"cannot map {src_abs} onto {stor_root}: {exc}") from exc
        rel = src_abs[len(pool_mount) + 1:]
        stor_src = os.path.join(stor_root, rel)
        stor_purge_dir = os.path.join(stor_root, os.path.basename(purge_root.rstrip("/")))
        stor_dst = os.path.join(stor_purge_dir, task_id)
        remote_cmd = (
            f"sudo -n mkdir -p {shlex.quote(stor_purge_dir)} && "
            f"sudo -n mv -T {shlex.quote(stor_src)} {shlex.quote(stor_dst)}"
        )
        rc, tail = run_proc_with_deadline(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", ssh_host, remote_cmd],
            timeout_sec=120,
        )
        if rc != 0:
            raise RuntimeError(f"SSH fallback move failed (rc={rc}): {tail}")
        return stor_dst


def execute_task(
    task: Dict[str, Any],
    store: StateStore,
    logger: JsonlLogger,
    scratch_base: str,
    procs: int,
    resume: bool,
    dry_run: bool,
) -> str:
    tid = task["id"]
    mode = str(task["mode"]).upper()
    pool = task["pool"]
    src_abs = os.path.abspath(task["src"].rstrip("/"))
    out_abs = os.path.abspath(task["out"])
    if not out_abs.endswith(".sqsh"):
        out_abs += ".sqsh"
    owner_uid = int(task.get("owner_uid", 0))
    owner_gid = int(task.get("owner_gid", MODE_A_DEFAULT_GID if mode == "A" else owner_uid))
    file_mode_raw = task.get("file_mode")
    if file_mode_raw is None:
        file_mode = 0o444 if mode == "A" else 0o440
    elif isinstance(file_mode_raw, str):
        file_mode = int(file_mode_raw, 8)
    else:
        file_mode = int(file_mode_raw)
    max_recent_days = float(task.get("max_recent_days", DEFAULT_MAX_RECENT_DAYS))
    timeout_sec = int(task.get("timeout_sec", DEFAULT_TIMEOUT_SEC))
    force_uid = task.get("force_uid")
    force_gid = task.get("force_gid")

    if resume:
        prev = store.get_status(tid)
        if prev in TERMINAL_OK:
            logger.log({"event": "skip_resume", "id": tid, "prev_status": prev})
            return prev

    t0 = time.time()
    if not os.path.isdir(src_abs) or os.path.islink(src_abs):
        store.upsert(tid, mode, pool, src_abs, out_abs, "SKIPPED_MISSING", detail="source missing or symlink")
        logger.log({"event": "skipped_missing", "id": tid, "src": src_abs})
        return "SKIPPED_MISSING"
    if os.path.ismount(src_abs):
        store.upsert(tid, mode, pool, src_abs, out_abs, "SKIPPED_ACTIVE", detail="source is already a mountpoint")
        logger.log({"event": "skipped_mountpoint", "id": tid, "src": src_abs})
        return "SKIPPED_ACTIVE"

    if dry_run:
        logger.log({"event": "dry_run", "id": tid, "mode": mode, "src": src_abs, "out": out_abs})
        return "DRY_RUN"

    store.upsert(tid, mode, pool, src_abs, out_abs, "PACKING", detail="scanning source tree")
    logger.log({"event": "start", "id": tid, "mode": mode, "src": src_abs, "out": out_abs})

    os.makedirs(scratch_base, exist_ok=True)
    stage_dir = tempfile.mkdtemp(prefix=f"{tid[:28]}-", dir=scratch_base)
    tmp_sqsh = os.path.join(stage_dir, "pack.sqsh.tmp")
    tmp_idx = os.path.join(stage_dir, "pack.sqsh.index.tsv.gz.tmp")
    tmp_sha = os.path.join(stage_dir, "pack.sqsh.sha256.tmp")
    mk_log = os.path.join(stage_dir, "mksquashfs.log")

    try:
        # Step 1: Pre-check scan (bytes-safe)
        scan = scan_source_tree_bytes(src_abs, max_recent_days=max_recent_days)
        if scan["aborted_recent"]:
            dt_s = datetime.datetime.fromtimestamp(scan["recent_mtime"]).strftime("%Y-%m-%d %H:%M")
            detail = f"recent file ({dt_s}): {scan['recent_path']}"
            store.upsert(tid, mode, pool, src_abs, out_abs, "SKIPPED_ACTIVE",
                         duration_sec=time.time() - t0, detail=detail)
            logger.log({"event": "skipped_active", "id": tid, "detail": detail})
            return "SKIPPED_ACTIVE"

        src_reg = int(scan["reg_count"])
        src_sym = int(scan["sym_count"])
        src_bytes = int(scan["total_bytes"])
        if src_reg + src_sym == 0:
            store.upsert(tid, mode, pool, src_abs, out_abs, "SKIPPED_MISSING",
                         duration_sec=time.time() - t0, detail="source empty (0 files/symlinks)")
            logger.log({"event": "skipped_empty", "id": tid, "src": src_abs})
            return "SKIPPED_MISSING"

        store.upsert(tid, mode, pool, src_abs, out_abs, "PACKING",
                     src_reg=src_reg, src_sym=src_sym, src_bytes=src_bytes,
                     detail=f"packing {src_reg+src_sym:,} items ({fmt_bytes(src_bytes)})")

        # Step 2: mksquashfs (Mode A: no -keep-as-directory; Mode B: -keep-as-directory)
        mk_cmd = ["mksquashfs", src_abs, tmp_sqsh]
        if mode == "B":
            mk_cmd.append("-keep-as-directory")
        mk_cmd.extend([
            "-comp", "zstd", "-Xcompression-level", "1",
            "-b", "1M", "-no-duplicates", "-no-xattrs",
            "-processors", str(procs),
            "-noappend", "-no-progress",
        ])
        if force_uid is not None:
            mk_cmd.extend(["-force-uid", str(int(force_uid))])
        if force_gid is not None:
            mk_cmd.extend(["-force-gid", str(int(force_gid))])

        rc, tail = run_proc_with_deadline(mk_cmd, timeout_sec=timeout_sec, stdout_path=mk_log)
        if rc != 0:
            raise RuntimeError(f"mksquashfs failed (rc={rc}): {tail}")
        sqsh_bytes = os.path.getsize(tmp_sqsh)

        # Step 3: Gate 1 — full metadata parity + streaming index
        got_reg, got_bytes, got_sym = build_index_and_verify_meta(tmp_sqsh, tmp_idx, timeout_sec=max(1800, timeout_sec // 2))
        if got_reg != src_reg or got_sym != src_sym or got_bytes != src_bytes:
            raise RuntimeError(
                f"Gate 1 mismatch: got=({got_reg},{got_sym},{got_bytes}) vs src=({src_reg},{src_sym},{src_bytes})"
            )

        # Step 4: Gate 2 — stratified 16-file SHA-256 round-trip check
        base_b = os.fsencode(os.path.basename(src_abs)) if mode == "B" else b""
        checked = verify_sample_sha256(tmp_sqsh, src_abs, scan["samples"], base_b, stage_dir)

        store.upsert(tid, mode, pool, src_abs, out_abs, "VERIFIED",
                     src_reg=src_reg, src_sym=src_sym, src_bytes=src_bytes,
                     got_reg=got_reg, got_sym=got_sym, got_bytes=got_bytes,
                     sqsh_bytes=sqsh_bytes, samples_checked=checked,
                     detail="Gate 1 & Gate 2 passed")

        # Step 5: Gate 3 — SHA-256 + atomic commit of 3 files
        digest = sha256_file(tmp_sqsh)
        with open(tmp_sha, "w", encoding="utf-8") as fh:
            fh.write(f"{digest}  {os.path.basename(out_abs)}\n")

        atomic_commit(tmp_sqsh, out_abs, owner_uid, owner_gid, file_mode)
        atomic_commit(tmp_idx, out_abs + ".index.tsv.gz", owner_uid, owner_gid, file_mode)
        atomic_commit(tmp_sha, out_abs + ".sha256", owner_uid, owner_gid, file_mode)

        if mode == "B":
            readme_dir = task.get("readme_dir") or os.path.dirname(out_abs)
            update_readme_locked(
                readme_dir, os.path.basename(out_abs), out_abs,
                src_reg, src_sym, src_bytes, sqsh_bytes, owner_uid, owner_gid,
            )

        store.upsert(tid, mode, pool, src_abs, out_abs, "COMMITTED",
                     sqsh_sha256=digest, sqsh_bytes=sqsh_bytes, samples_checked=checked,
                     detail="Gate 3 atomic commit passed")

        # Step 6: Post-check & swap
        if mode == "A":
            dur = time.time() - t0
            store.upsert(tid, mode, pool, src_abs, out_abs, "COMMITTED_PENDING_MOUNT",
                         duration_sec=dur, sqsh_sha256=digest, detail="ready for 14-node transparent mount switch")
            logger.log({
                "event": "committed_pending_mount", "id": tid,
                "files": src_reg + src_sym, "src_bytes": src_bytes,
                "sqsh_bytes": sqsh_bytes, "ratio_pct": round(100.0 * sqsh_bytes / max(src_bytes, 1), 1),
                "samples": checked, "duration_sec": round(dur, 1),
            })
            return "COMMITTED_PENDING_MOUNT"

        chg = verify_source_unchanged(src_abs, scan["top_mtime_ns"], scan["samples"])
        if chg is not None:
            dur = time.time() - t0
            store.upsert(tid, mode, pool, src_abs, out_abs, "SKIPPED_CHANGED",
                         duration_sec=dur, detail=f"source modified during pack ({chg}); kept source")
            logger.log({"event": "skipped_changed", "id": tid, "detail": chg})
            return "SKIPPED_CHANGED"

        purge_dst = move_to_purge(task, src_abs, tid)
        dur = time.time() - t0
        store.upsert(tid, mode, pool, src_abs, out_abs, "DONE",
                     duration_sec=dur, purge_dst=purge_dst, detail="swapped to purge staging")
        logger.log({
            "event": "done", "id": tid,
            "files": src_reg + src_sym, "src_bytes": src_bytes,
            "sqsh_bytes": sqsh_bytes, "ratio_pct": round(100.0 * sqsh_bytes / max(src_bytes, 1), 1),
            "samples": checked, "duration_sec": round(dur, 1), "purge_dst": purge_dst,
        })
        return "DONE"
    except Exception as exc:
        dur = time.time() - t0
        msg = f"{type(exc).__name__}: {exc}"
        store.upsert(tid, mode, pool, src_abs, out_abs, "FAILED", duration_sec=dur, detail=msg[:1000])
        logger.log({"event": "failed", "id": tid, "error": msg[:1000], "duration_sec": round(dur, 1)})
        return "FAILED"
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)


def run_self_test() -> int:
    reload_runtime_config()
    # 1. Regex check including symlink arrow and Chinese/space/bracket names
    samples_re = [
        (b"-rw-r--r-- 0/0               123 2026-12-21 07:00 squashfs-root/dir name/\xe4\xb8\xad\xe6\x96\x87 [1].txt", b"-", b"123"),
        (b"lrwxrwxrwx 0/0                12 2026-12-21 07:00 squashfs-root/link -> target name", b"l", b"12"),
    ]
    for line, exp_t, exp_s in samples_re:
        m = LLN_RE.match(line)
        assert m and m.group(1)[:1] == exp_t and m.group(3) == exp_s, (line, m)
    assert has_bad_glob_bytes(b"a[1].txt") and has_bad_glob_bytes(b"x*y") and not has_bad_glob_bytes(b"ok dir/\xe4\xb8\xad.txt")

    # Config bus override test (always runs even without mksquashfs)
    with tempfile.TemporaryDirectory(prefix="opl_sf_cfg_") as td_cfg:
        c_path = Path(td_cfg) / "cluster.json"
        atomic_write_json(
            c_path,
            {
                "schemaVersion": 1,
                "clusterId": "acme-hpc",
                "brand": {"orgName": "ACME Lab", "parentName": "ACME Lab", "shortName": "ACME"},
            },
        )
        clear_config_cache()
        reload_runtime_config(c_path)
        assert BRAND_PARENT_NAME == "ACME Lab"
        update_readme_locked(td_cfg, "demo.sqsh", "/pool/work1/demo.sqsh", 10, 0, 1024, 512, 0, 0)
        rm_txt = (Path(td_cfg) / "README_CONTAINER_USAGE.md").read_text(encoding="utf-8")
        assert rm_txt.startswith("# ACME Lab · SquashFS 只读数据容器使用说明")
    clear_config_cache()
    reload_runtime_config()

    if not (shutil.which("mksquashfs") and shutil.which("unsquashfs")):
        print("PASS opl-smallfile-remediate --self-test (parser/glob/config-bus OK; mksquashfs absent locally)")
        return 0

    with tempfile.TemporaryDirectory(prefix="opl_sf_test_") as td:
        purge_root = os.path.join(td, "purge")
        scratch_dir = os.path.join(td, "scratch")
        db_path = os.path.join(td, "state.db")
        log_path = os.path.join(td, "events.jsonl")

        # Mode A tree (ARGO transparent, no -keep-as-directory)
        src_a = os.path.join(td, "argo_src")
        os.makedirs(os.path.join(src_a, "sub dir"))
        with open(os.path.join(src_a, "a.txt"), "wb") as fh:
            fh.write(b"hello argo" * 50)
        os.link(os.path.join(src_a, "a.txt"), os.path.join(src_a, "a_hard.txt"))
        with open(os.path.join(src_a, "sub dir", "中文 [1].txt"), "wb") as fh:
            fh.write(b"bracket file content")
        with open(os.path.join(src_a, "sub dir", "normal -> arrow.txt"), "wb") as fh:
            fh.write(b"arrow in name")
        os.symlink("a.txt", os.path.join(src_a, "a_link.txt"))
        old_ts = time.time() - 5 * 86400
        for root, dirs, files in os.walk(src_a):
            for n in files:
                p = os.path.join(root, n)
                if not os.path.islink(p):
                    os.utime(p, (old_ts, old_ts))
            for n in dirs:
                os.utime(os.path.join(root, n), (old_ts, old_ts))
        os.utime(src_a, (old_ts, old_ts))

        # Mode B tree (user pack, -keep-as-directory)
        src_b = os.path.join(td, "中文数据集")
        os.makedirs(os.path.join(src_b, "inner"))
        with open(os.path.join(src_b, "inner", "sample 01.bin"), "wb") as fh:
            fh.write(os.urandom(8192))
        os.symlink("sample 01.bin", os.path.join(src_b, "inner", "sym.bin"))
        os.utime(os.path.join(src_b, "inner", "sample 01.bin"), (old_ts, old_ts))
        os.utime(os.path.join(src_b, "inner"), (old_ts, old_ts))
        os.utime(src_b, (old_ts, old_ts))

        # Active tree (should be SKIPPED_ACTIVE)
        src_act = os.path.join(td, "active_dir")
        os.makedirs(src_act)
        with open(os.path.join(src_act, "fresh.txt"), "w", encoding="utf-8") as fh:
            fh.write("active now")

        out_a = os.path.join(td, "out_a.sqsh")
        out_b = os.path.join(td, "中文数据集.sqsh")
        out_act = os.path.join(td, "active_dir.sqsh")

        store = StateStore(db_path)
        logger = JsonlLogger(log_path)
        try:
            uid, gid = os.getuid(), os.getgid()
            ra = execute_task(
                {"id": "t_a", "mode": "A", "pool": "pool2p", "src": src_a, "out": out_a,
                 "owner_uid": uid, "owner_gid": gid, "max_recent_days": 2.0},
                store, logger, scratch_dir, procs=2, resume=True, dry_run=False,
            )
            assert ra == "COMMITTED_PENDING_MOUNT", ra
            assert os.path.isdir(src_a), "Mode A must keep source until mount switch"
            with gzip.open(out_a + ".index.tsv.gz", "rb") as gz:
                idx_a = gz.read()
            assert b"\ta.txt\n" in idx_a and b"\ta_hard.txt\n" in idx_a and b"\ta_link.txt\n" in idx_a

            rb = execute_task(
                {"id": "t_b", "mode": "B", "pool": "pool1p", "src": src_b, "out": out_b,
                 "owner_uid": uid, "owner_gid": gid, "purge_root": purge_root, "max_recent_days": 2.0},
                store, logger, scratch_dir, procs=2, resume=True, dry_run=False,
            )
            assert rb == "DONE", rb
            assert not os.path.exists(src_b), "Mode B must swap source into purge staging"
            assert os.path.isdir(os.path.join(purge_root, "t_b"))
            assert os.path.isfile(os.path.join(td, "README_CONTAINER_USAGE.md"))
            with gzip.open(out_b + ".index.tsv.gz", "rb") as gz:
                idx_b = gz.read()
            assert "中文数据集/inner/sample 01.bin".encode("utf-8") in idx_b

            ract = execute_task(
                {"id": "t_act", "mode": "B", "pool": "pool1p", "src": src_act, "out": out_act,
                 "owner_uid": uid, "owner_gid": gid, "purge_root": purge_root, "max_recent_days": 2.0},
                store, logger, scratch_dir, procs=2, resume=True, dry_run=False,
            )
            assert ract == "SKIPPED_ACTIVE", ract
            assert os.path.isdir(src_act)

            # Idempotent resume check
            rb2 = execute_task(
                {"id": "t_b", "mode": "B", "pool": "pool1p", "src": src_b, "out": out_b,
                 "owner_uid": uid, "owner_gid": gid, "purge_root": purge_root, "max_recent_days": 2.0},
                store, logger, scratch_dir, procs=2, resume=True, dry_run=False,
            )
            assert rb2 == "DONE", rb2
            sm = store.summary()
            assert sm["counts"]["DONE"] == 1 and sm["counts"]["COMMITTED_PENDING_MOUNT"] == 1
            assert sm["counts"]["SKIPPED_ACTIVE"] == 1
        finally:
            store.close()
    print("PASS opl-smallfile-remediate --self-test (full end-to-end Mode A/B/hardlink/symlink/zh/brackets/active/resume)")
    return 0


def cmd_run(args: argparse.Namespace) -> int:
    with open(args.manifest, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    tasks = manifest if isinstance(manifest, list) else manifest.get("tasks", [])
    if not tasks:
        print("No tasks in manifest", file=sys.stderr)
        return 1
    store = StateStore(args.state_db)
    logger = JsonlLogger(args.log_jsonl)
    failed = 0
    try:
        workers = max(1, int(args.workers))
        if workers == 1:
            for t in tasks:
                st = execute_task(t, store, logger, args.scratch_dir, args.procs, args.resume, args.dry_run)
                if st == "FAILED":
                    failed += 1
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                futs = [
                    ex.submit(execute_task, t, store, logger, args.scratch_dir, args.procs, args.resume, args.dry_run)
                    for t in tasks
                ]
                for f in concurrent.futures.as_completed(futs):
                    if f.result() == "FAILED":
                        failed += 1
        sm = store.summary()
        logger.log({
            "event": "batch_finish",
            "total": sm["total"],
            "counts": sm["counts"],
            "done_files_total": sm["done_files_total"],
            "done_src_bytes": sm["done_src_bytes"],
            "done_sqsh_bytes": sm["done_sqsh_bytes"],
        })
    finally:
        store.close()
    return 1 if failed > 0 else 0


def cmd_status(args: argparse.Namespace) -> int:
    if not os.path.isfile(args.state_db):
        print(json.dumps({"error": "state db not found", "path": args.state_db}, ensure_ascii=False))
        return 1
    store = StateStore(args.state_db)
    try:
        sm = store.summary()
    finally:
        store.close()
    if args.json:
        out = dict(sm)
        if not args.all_items:
            out.pop("items", None)
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(
            f"total={sm['total']} counts={sm['counts']} "
            f"done_files={sm['done_files_total']:,} "
            f"src={fmt_bytes(sm['done_src_bytes'])} sqsh={fmt_bytes(sm['done_sqsh_bytes'])}"
        )
        for item in sm["non_ok"][:25]:
            print(f"  [{item['status']}] {item['id']}: {item['detail'][:160]}")
    return 0


def main() -> int:
    reload_runtime_config()
    ap = argparse.ArgumentParser(description="存量小文件批量容器化引擎")
    ap.add_argument("--self-test", action="store_true")
    sub = ap.add_subparsers(dest="cmd")

    p_run = sub.add_parser("run")
    p_run.add_argument("--manifest", required=True)
    p_run.add_argument("--workers", type=int, default=DEFAULT_WORKERS)
    p_run.add_argument("--procs", type=int, default=DEFAULT_PROCS)
    p_run.add_argument("--scratch-dir", default=DEFAULT_SCRATCH_DIR)
    p_run.add_argument("--state-db", default=DEFAULT_STATE_DB)
    p_run.add_argument("--log-jsonl", default=DEFAULT_LOG_JSONL)
    p_run.add_argument("--resume", action="store_true")
    p_run.add_argument("--dry-run", action="store_true")

    p_st = sub.add_parser("status")
    p_st.add_argument("--state-db", default=DEFAULT_STATE_DB)
    p_st.add_argument("--json", action="store_true")
    p_st.add_argument("--all-items", action="store_true")

    args = ap.parse_args()
    if args.self_test:
        return run_self_test()
    if args.cmd == "run":
        return cmd_run(args)
    if args.cmd == "status":
        return cmd_status(args)
    ap.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
