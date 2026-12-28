#!/usr/bin/env python3
"""OplCluster Archive Engine v2 (SquashFS + fpsync + SQLite FTS5 Indexer).

Compatible with Python 3.6+ (CentOS 7 / Ubuntu 20-24 / ACL3), zero third-party deps.
Standard format for Class B cold archives:
  - Uncompressed SquashFS (-b 1M -noI -noD -noF -noX) stored on OpenZFS
    (compression=lz4, recordsize=1M, atime=off), giving:
      * 100% native kernel mount & Apptainer `--overlay <.sqsh>:ro` support
      * Instant metadata indexing via `unsquashfs -lln` (zero double full-read)
      * Multi-threaded BLAKE3 (`b3sum`) or SHA-256 integrity verification
      * LPT size-balanced sharding & bounded auto sub-expansion (`--max-shard-gib`)
Subcommands:
  - `pack`: local multi-threaded `mksquashfs` or 1-hop SSH `tar | mbuffer | sqfstar`
  - `consolidate`: in-place lossless conversion of loose Class B dirs into `.sqsh`
  - `repack-tar`: lossless stream conversion of legacy `.tar*` shards into `.sqsh`
  - `sync-class-a`: parallel Class A sync via `fpsync` (or multi-worker `rsync`)
  - `index-build`: incremental privacy-safe SQLite WAL + FTS5 catalog indexer
"""

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import concurrent.futures
import csv
import datetime
import fnmatch
import gzip
import hashlib
import os
import re
import shlex
import shutil
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading

SQSH_BLOCK_ARGS = ["-b", "1M", "-noI", "-noD", "-noF", "-noX", "-no-duplicates", "-mem", "4G"]
DEFAULT_PROCESSORS = 8
DEFAULT_HASH_ALGO = "auto"
DEFAULT_MAX_SHARD_GIB = 1024
MAX_AUTO_SHARDS = 64
MAX_EXPAND_DEPTH = 2
MAX_EXPANDED_ITEMS = 10000
GIB = 1024 * 1024 * 1024
DEFAULT_EXCLUDE_GLOBS = (
    "packed,packed_main,packed_small_int_jpg,"
    "CONSOLIDATED*,REPACKED*,DONE*,VERIFY*,SHA256*,PURGE*,INCIDENT_RECORD*,HOLD_*,ALLOW_ARGO_*,"
    "README_*,归档说明.md,ARCHIVE_PACK_MANIFEST.md,stats.*,*.log,RESTORE.*"
)
ARGO_EXIT_CODE = 3
ARGO_HOLD_MARKER = "HOLD_ARGO_CLASS_A.ok"
ARGO_SIDE_ALLOW_MARKER = "ALLOW_ARGO_SIDE_PROJECT.ok"
ARGO_SCAN_SKIP_DIRS = frozenset({
    ".git", ".conda", ".cache", ".local", ".npm", ".rstudio", ".vscode-server",
    ".cursor-server", "__pycache__", "node_modules", "site-packages",
    "dist-packages", "miniconda3", "anaconda3", "Software", "software", "R",
    "packed", "packed_main", "packed_small_int_jpg", ".consolidate_trash",
})
_ARGO_NAME_RE = re.compile(
    r"(?:^|[^a-z])(icgc|icgc[-_]?argo|argo(?:自监督|data|1000)?|s3_argo|needfromaws|parabricsout)(?:$|[^a-z])"
)
_ARGO_COHORT_RE = re.compile(r"^1[34]ts0h\d+")
PRIVACY_KEYWORDS = (
    "cohort-study",
    "desensitized",
    "PRIVATE/retired01",
    "PRIVATE\\retired01",
    "总病人",
    "总假名",
    "patient_video_map",
)

_PRINT_LOCK = threading.Lock()

# Matches `unsquashfs -lln` lines:
# drwxr-xr-x 0/0                      31 2026-12-13 09:51 squashfs-root/subdir
# -rw-r--r-- 0/0                      21 2026-12-13 09:51 squashfs-root/subdir/test.txt
# lrwxrwxrwx 0/0                      15 2026-12-13 09:51 squashfs-root/sym.txt -> subdir/test.txt
# crw-rw-rw- 0/0                    1, 3 2026-12-13 09:51 squashfs-root/dev/null
_LLN_RE = re.compile(
    rb"^([bcdlps-][rwxstST-]{9})\s+(\S+/\S+)\s+(?:(\d+)|(\d+,\s*\d+))\s+"
    rb"(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2})\s+(.+)$"
)


def log(msg):
    ts = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    with _PRINT_LOCK:
        sys.stdout.write("[{}] {}\n".format(ts, msg))
        sys.stdout.flush()


def find_bin(name, extra_dirs=("/usr/local/bin", "/usr/bin", "/usr/sbin", "/sbin", "/bin")):
    for d in extra_dirs:
        p = os.path.join(d, name)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    return shutil.which(name)


def parse_ssh_opts(ssh_opts_str):
    if not ssh_opts_str:
        return []
    return shlex.split(ssh_opts_str)


def run_cmd_bytes(cmd_list, input_bytes=None, timeout=None):
    proc = subprocess.Popen(
        cmd_list,
        stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        out, err = proc.communicate(input=input_bytes, timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise RuntimeError("Command timed out: {}".format(" ".join(cmd_list)))
    return proc.returncode, out, err


def select_fast_ssh_opts(remote_host, ssh_opts_list):
    """Add hardware-accelerated cipher if user didn't specify -c and target accepts it."""
    if not remote_host or "-c" in ssh_opts_list:
        return list(ssh_opts_list)
    for cipher in ("aes128-gcm@openssh.com", "aes128-ctr"):
        test_cmd = ["ssh", "-n", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5"]
        test_cmd.extend(ssh_opts_list)
        test_cmd.extend(["-c", cipher, remote_host, "true"])
        rc, _, _ = run_cmd_bytes(test_cmd, timeout=10)
        if rc == 0:
            return list(ssh_opts_list) + ["-c", cipher]
    return list(ssh_opts_list)


def run_remote_cmd(remote_host, ssh_opts_list, cmd_str, input_bytes=None, use_stdin=False, timeout=None):
    ssh_cmd = ["ssh"]
    if not use_stdin:
        ssh_cmd.append("-n")
    ssh_cmd.extend(ssh_opts_list)
    ssh_cmd.append(remote_host)
    ssh_cmd.append(cmd_str)
    rc, out, err = run_cmd_bytes(ssh_cmd, input_bytes=input_bytes, timeout=timeout)
    if rc != 0:
        raise RuntimeError(
            "Remote command failed (rc={}): {}\nstderr: {}".format(
                rc, cmd_str, err.decode("utf-8", errors="replace")
            )
        )
    return out


def list_top_items(src_dir, remote_host=None, ssh_opts_list=None, remote_sudo=False):
    if not remote_host:
        if not os.path.isdir(src_dir):
            raise RuntimeError("Source directory does not exist: {}".format(src_dir))
        return sorted(os.listdir(src_dir))

    py_code = (
        "import os,sys; "
        "d=sys.argv[1]; "
        "assert os.path.isdir(d), 'Not a dir: '+d; "
        "items=sorted(os.listdir(d)); "
        "sys.stdout.buffer.write(b'\\0'.join(x.encode('utf-8','surrogateescape') for x in items))"
    )
    prefix = "sudo -n " if remote_sudo else ""
    cmd = "{}python3 -c {} {}".format(prefix, shlex.quote(py_code), shlex.quote(src_dir))
    raw = run_remote_cmd(remote_host, ssh_opts_list or [], cmd, timeout=120)
    if not raw:
        return []
    return [p.decode("utf-8", errors="surrogateescape") for p in raw.split(b"\0") if p]


def filter_items(items, only_items_str=None, skip_items_str=None):
    res = list(items)
    if only_items_str:
        wanted = set(x for x in only_items_str.split(",") if x != "")
        missing = sorted(list(wanted - set(res)))
        if missing:
            raise RuntimeError(
                "Requested --only-items not found in source directory: {}".format(", ".join(missing))
            )
        res = [x for x in res if x in wanted]
    if skip_items_str:
        skipped = set(x for x in skip_items_str.split(",") if x != "")
        res = [x for x in res if x not in skipped]
    return res


def scan_items_stats_local(src_dir, items):
    seen_inodes = set()
    unique_inodes = 0
    unique_bytes = 0
    total_paths = 0
    all_path_bytes = 0
    item_bytes = {}

    for item in items:
        item_path_bytes = 0
        p = os.path.join(src_dir, item)
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            item_bytes[item] = 0
            continue
        if stat.S_ISLNK(st.st_mode):
            item_bytes[item] = 0
            continue
        if stat.S_ISREG(st.st_mode):
            total_paths += 1
            all_path_bytes += st.st_size
            item_path_bytes += st.st_size
            key = (st.st_dev, st.st_ino)
            if key not in seen_inodes:
                seen_inodes.add(key)
                unique_inodes += 1
                unique_bytes += st.st_size
        elif stat.S_ISDIR(st.st_mode):
            for dp, _, fns in os.walk(p, followlinks=False):
                for fn in fns:
                    fp = os.path.join(dp, fn)
                    try:
                        fst = os.lstat(fp)
                    except FileNotFoundError:
                        continue
                    if not stat.S_ISREG(fst.st_mode):
                        continue
                    total_paths += 1
                    all_path_bytes += fst.st_size
                    item_path_bytes += fst.st_size
                    key = (fst.st_dev, fst.st_ino)
                    if key not in seen_inodes:
                        seen_inodes.add(key)
                        unique_inodes += 1
                        unique_bytes += fst.st_size
        item_bytes[item] = item_path_bytes

    return {
        "unique_inodes": unique_inodes,
        "unique_bytes": unique_bytes,
        "total_paths": total_paths,
        "all_path_bytes": all_path_bytes,
        "item_bytes": item_bytes,
    }


_REMOTE_SCAN_CODE = r"""
import os, stat, sys
src_dir = sys.argv[1]
raw = sys.stdin.buffer.read()
items = [p.decode("utf-8", "surrogateescape") for p in raw.split(b"\0") if p]
seen = set()
ui = 0; ub = 0; tp = 0; apb = 0
for item in items:
    p = os.path.join(src_dir, item)
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        continue
    if stat.S_ISLNK(st.st_mode):
        continue
    if stat.S_ISREG(st.st_mode):
        tp += 1; apb += st.st_size
        k = (st.st_dev, st.st_ino)
        if k not in seen:
            seen.add(k); ui += 1; ub += st.st_size
    elif stat.S_ISDIR(st.st_mode):
        for dp, _, fns in os.walk(p, followlinks=False):
            for fn in fns:
                fp = os.path.join(dp, fn)
                try:
                    fst = os.lstat(fp)
                except FileNotFoundError:
                    continue
                if not stat.S_ISREG(fst.st_mode):
                    continue
                tp += 1; apb += fst.st_size
                k = (fst.st_dev, fst.st_ino)
                if k not in seen:
                    seen.add(k); ui += 1; ub += fst.st_size
sys.stdout.write("{} {} {} {}\n".format(ui, ub, tp, apb))
"""


def scan_items_stats(src_dir, items, remote_host=None, ssh_opts_list=None, remote_sudo=False):
    if not remote_host:
        return scan_items_stats_local(src_dir, items)
    prefix = "sudo -n " if remote_sudo else ""
    cmd = "{}python3 -c {} {}".format(
        prefix, shlex.quote(_REMOTE_SCAN_CODE), shlex.quote(src_dir)
    )
    list_bytes = b"\0".join(x.encode("utf-8", errors="surrogateescape") for x in items)
    out = run_remote_cmd(
        remote_host, ssh_opts_list or [], cmd, input_bytes=list_bytes, use_stdin=True
    )
    parts = out.decode("utf-8").strip().split()
    if len(parts) != 4:
        raise RuntimeError("Unexpected remote scan output: {!r}".format(out))
    return {
        "unique_inodes": int(parts[0]),
        "unique_bytes": int(parts[1]),
        "total_paths": int(parts[2]),
        "all_path_bytes": int(parts[3]),
    }


_REMOTE_ENTRY_META_CODE = r"""
import os, stat, sys
src_dir = sys.argv[1]
raw = sys.stdin.buffer.read()
entries = [p.decode("utf-8", "surrogateescape") for p in raw.split(b"\0") if p]
out = []
for rel in entries:
    p = os.path.join(src_dir, rel)
    try:
        st = os.lstat(p)
    except OSError:
        continue
    is_dir = 1 if stat.S_ISDIR(st.st_mode) else 0
    sz = 0
    if stat.S_ISREG(st.st_mode):
        sz = st.st_size
    elif is_dir:
        for dp, _, fns in os.walk(p, followlinks=False):
            for fn in fns:
                try:
                    fst = os.lstat(os.path.join(dp, fn))
                    if stat.S_ISREG(fst.st_mode):
                        sz += fst.st_size
                except OSError:
                    pass
    out.append("{} {} {}".format(is_dir, sz, rel).encode("utf-8", "surrogateescape"))
sys.stdout.buffer.write(b"\0".join(out))
"""


def _measure_entries_meta(src_dir, entries, remote_host=None, ssh_opts_list=None, remote_sudo=False):
    """Return {rel_entry: (is_dir, all_path_bytes)} for sharding/LPT planning."""
    meta = {}
    if not entries:
        return meta
    if not remote_host:
        for rel in entries:
            p = os.path.join(src_dir, rel)
            try:
                st = os.lstat(p)
            except OSError:
                meta[rel] = (False, 0)
                continue
            if stat.S_ISDIR(st.st_mode):
                st_res = scan_items_stats_local(src_dir, [rel])
                meta[rel] = (True, st_res["all_path_bytes"])
            elif stat.S_ISREG(st.st_mode):
                meta[rel] = (False, st.st_size)
            else:
                meta[rel] = (False, 0)
        return meta

    prefix = "sudo -n " if remote_sudo else ""
    cmd = "{}python3 -c {} {}".format(prefix, shlex.quote(_REMOTE_ENTRY_META_CODE), shlex.quote(src_dir))
    list_bytes = b"\0".join(x.encode("utf-8", errors="surrogateescape") for x in entries)
    raw = run_remote_cmd(remote_host, ssh_opts_list or [], cmd, input_bytes=list_bytes, use_stdin=True)
    for rec in raw.split(b"\0"):
        if not rec:
            continue
        p1, p2, rel_b = rec.split(b" ", 2)
        meta[rel_b.decode("utf-8", errors="surrogateescape")] = (p1 == b"1", int(p2))
    return meta


def _list_entry_children(src_dir, rel_dir, remote_host=None, ssh_opts_list=None, remote_sudo=False):
    full = os.path.join(src_dir, rel_dir)
    if not remote_host:
        try:
            names = sorted(os.listdir(full))
        except OSError:
            return []
        return ["{}/{}".format(rel_dir, n) for n in names]

    py_code = (
        "import os,sys; d=sys.argv[1]; "
        "items=sorted(os.listdir(d)) if os.path.isdir(d) else []; "
        "sys.stdout.buffer.write(b'\\0'.join(x.encode('utf-8','surrogateescape') for x in items))"
    )
    prefix = "sudo -n " if remote_sudo else ""
    cmd = "{}python3 -c {} {}".format(prefix, shlex.quote(py_code), shlex.quote(full))
    try:
        raw = run_remote_cmd(remote_host, ssh_opts_list or [], cmd, timeout=120)
    except Exception:
        return []
    if not raw:
        return []
    return ["{}/{}".format(rel_dir, p.decode("utf-8", errors="surrogateescape")) for p in raw.split(b"\0") if p]


def resolve_shards(
    shards_arg,
    src_dir,
    items,
    remote_host,
    ssh_opts_list,
    remote_sudo,
    precomputed_stats=None,
    max_shard_gib=DEFAULT_MAX_SHARD_GIB,
):
    s = str(shards_arg).strip().lower()
    if s != "auto":
        n = int(s)
        if n < 1:
            raise ValueError("--shards must be >= 1 or 'auto'")
        return min(n, max(1, len(items))), precomputed_stats

    if len(items) <= 1 and (max_shard_gib <= 0 or (precomputed_stats and precomputed_stats["all_path_bytes"] < max_shard_gib * GIB)):
        return 1, precomputed_stats

    stats = precomputed_stats
    if stats is None:
        stats = scan_items_stats(src_dir, items, remote_host, ssh_opts_list, remote_sudo)
    est_bytes = stats.get("all_path_bytes", stats["unique_bytes"])

    target_bytes = int(max_shard_gib) * GIB if max_shard_gib and max_shard_gib > 0 else 500 * GIB
    if remote_host:
        if est_bytes < 100 * GIB:
            return 1, stats
        step_bytes = min(200 * GIB, target_bytes) if target_bytes > 0 else 200 * GIB
        n_est = max(2, int((est_bytes + step_bytes - 1) // step_bytes))
        max_cap = MAX_AUTO_SHARDS if (max_shard_gib and max_shard_gib > 0 and est_bytes > 4 * target_bytes) else 4
        return min(max_cap, max(1, len(items)), n_est), stats

    if est_bytes < min(500 * GIB, target_bytes):
        return 1, stats
    n_est = max(2, int((est_bytes + target_bytes - 1) // target_bytes))
    max_cap = MAX_AUTO_SHARDS if (max_shard_gib and max_shard_gib > 0) else 8
    return min(max_cap, max(1, len(items)), n_est), stats


def assign_shards(items, shards, prefix, item_bytes=None):
    if shards < 1:
        raise ValueError("--shards must be >= 1")
    if not items:
        return []
    if shards == 1:
        return [(prefix, list(items))]
    actual_shards = min(shards, len(items))
    buckets = [[] for _ in range(actual_shards)]
    if item_bytes is not None:
        loads = [0] * actual_shards
        ordered = sorted(items, key=lambda x: (-int(item_bytes.get(x, 0)), x))
        for item in ordered:
            idx = min(range(actual_shards), key=lambda i: (loads[i], len(buckets[i]), i))
            buckets[idx].append(item)
            loads[idx] += int(item_bytes.get(item, 0))
        for b in buckets:
            b.sort()
    else:
        for idx, item in enumerate(items):
            buckets[idx % actual_shards].append(item)
    width = max(2, len(str(actual_shards)))
    result = []
    for i, bucket in enumerate(buckets, 1):
        slug = "{}.part{}".format(prefix, str(i).zfill(width))
        result.append((slug, bucket))
    return result


def plan_balanced_shards(
    src_dir,
    items,
    shards_arg,
    prefix,
    remote_host=None,
    ssh_opts_list=None,
    remote_sudo=False,
    precomputed_stats=None,
    max_shard_gib=DEFAULT_MAX_SHARD_GIB,
):
    """Expand oversized top-level directories (<=2 levels) and balance shards via LPT."""
    s_arg = str(shards_arg).strip().lower()
    stats = precomputed_stats
    work_items = list(items)
    expanded = False

    known_bytes = dict(stats["item_bytes"]) if (stats and "item_bytes" in stats) else None

    if s_arg == "auto" and max_shard_gib and max_shard_gib > 0:
        if stats is None:
            stats = scan_items_stats(src_dir, work_items, remote_host, ssh_opts_list, remote_sudo)
        target_bytes = int(max_shard_gib) * GIB
        total_est = stats.get("all_path_bytes", stats["unique_bytes"])

        if total_est > target_bytes and work_items:
            if known_bytes is not None:
                entry_meta = {
                    it: (os.path.isdir(os.path.join(src_dir, it)) if not remote_host else True, known_bytes.get(it, 0))
                    for it in work_items
                }
            else:
                entry_meta = _measure_entries_meta(src_dir, work_items, remote_host, ssh_opts_list, remote_sudo)

            for _depth in range(MAX_EXPAND_DEPTH):
                oversized = [it for it in work_items if entry_meta.get(it, (False, 0))[0] and entry_meta.get(it, (False, 0))[1] > target_bytes]
                if not oversized:
                    break
                changed = False
                oversized_set = set(oversized)
                next_items = []
                for idx, it in enumerate(work_items):
                    if it not in oversized_set:
                        next_items.append(it)
                        continue
                    children = _list_entry_children(src_dir, it, remote_host, ssh_opts_list, remote_sudo)
                    remaining = len(work_items) - 1 - idx
                    if len(children) > 1 and (len(next_items) + len(children) + remaining) <= MAX_EXPANDED_ITEMS:
                        child_meta = _measure_entries_meta(src_dir, children, remote_host, ssh_opts_list, remote_sudo)
                        entry_meta.update(child_meta)
                        next_items.extend(children)
                        changed = True
                        expanded = True
                    else:
                        next_items.append(it)
                work_items = next_items
                if not changed:
                    break
            known_bytes = {it: entry_meta.get(it, (False, 0))[1] for it in work_items}
    elif len(work_items) > 1 and known_bytes is None:
        # Fixed --shards N: measure item sizes when items are few so LPT can balance buckets
        if len(work_items) <= 200:
            em = _measure_entries_meta(src_dir, work_items, remote_host, ssh_opts_list, remote_sudo)
            known_bytes = {it: em.get(it, (False, 0))[1] for it in work_items}

    shards_num, stats = resolve_shards(
        shards_arg, src_dir, work_items, remote_host, ssh_opts_list, remote_sudo, stats, max_shard_gib=max_shard_gib
    )
    if shards_num > 1 and known_bytes is None and len(work_items) <= 200:
        em = _measure_entries_meta(src_dir, work_items, remote_host, ssh_opts_list, remote_sudo)
        known_bytes = {it: em.get(it, (False, 0))[1] for it in work_items}

    shards_spec = assign_shards(work_items, shards_num, prefix, item_bytes=known_bytes)
    return shards_spec, work_items, expanded


def resolve_hash_algo(hash_algo=DEFAULT_HASH_ALGO):
    algo = (hash_algo or DEFAULT_HASH_ALGO).strip().lower()
    if algo == "auto":
        return "blake3" if find_bin("b3sum") else "sha256"
    if algo == "blake3":
        if not find_bin("b3sum"):
            raise RuntimeError("b3sum binary not found for --hash-algo blake3")
        return "blake3"
    if algo == "sha256":
        return "sha256"
    raise ValueError("Unsupported --hash-algo: {}".format(hash_algo))


def sha256_file(path):
    sha_bin = find_bin("sha256sum")
    if sha_bin:
        rc, out, err = run_cmd_bytes([sha_bin, path])
        if rc == 0:
            return out.decode("utf-8", errors="replace").split()[0]
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            buf = fh.read(4 * 1024 * 1024)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def compute_file_hash(path, hash_algo=DEFAULT_HASH_ALGO, processors=DEFAULT_PROCESSORS):
    algo = resolve_hash_algo(hash_algo)
    if algo == "blake3":
        b3_bin = find_bin("b3sum")
        threads = max(1, min(int(processors or DEFAULT_PROCESSORS), 16))
        rc, out, err = run_cmd_bytes([b3_bin, "--num-threads", str(threads), path])
        if rc == 0 and out.strip():
            return "blake3", out.decode("utf-8", errors="replace").split()[0]
        raise RuntimeError("b3sum failed on {} (rc={}): {}".format(path, rc, err.decode("utf-8", errors="replace")))
    return "sha256", sha256_file(path)


def parse_kv_ok(ok_path):
    data = {}
    with open(ok_path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read().strip()
    for token in text.split():
        if "=" in token:
            k, v = token.split("=", 1)
            data[k] = v
    return data


def parse_unsquashfs_lln_line(raw_line):
    """Parse one binary line from `unsquashfs -lln` without breaking on spaces or ` -> `."""
    line = raw_line.rstrip(b"\r\n")
    if not line:
        return None
    m = _LLN_RE.match(line)
    if not m:
        return None
    mode, _, size_b, _, date_b, time_b, rest = m.groups()
    if rest == b"squashfs-root":
        return None
    if rest.startswith(b"squashfs-root/"):
        rest = rest[len(b"squashfs-root/"):]

    ftype = chr(mode[0])
    if ftype == "-":
        mtype = "f"
        rel_b = rest
        size_val = int(size_b) if size_b else 0
    elif ftype == "d":
        mtype = "d"
        rel_b = rest
        size_val = 0
    elif ftype == "l":
        mtype = "l"
        rel_b = rest.split(b" -> ", 1)[0]
        size_val = int(size_b) if size_b else 0
    else:
        mtype = "o"
        rel_b = rest
        size_val = 0

    mtime_iso = "{}T{}:00".format(date_b.decode("ascii"), time_b.decode("ascii"))
    return mtype, size_val, mtime_iso, rel_b


def verify_and_index_sqsh(sqsh_path, index_gz_path):
    """Read only SquashFS metadata table via `unsquashfs -lln` and emit `.index.tsv.gz`."""
    unsquash_bin = find_bin("unsquashfs")
    if not unsquash_bin:
        raise RuntimeError("unsquashfs binary not found")

    reg_paths = 0
    reg_path_bytes = 0
    dirs = 0
    symlinks = 0
    others = 0

    tmp_index = index_gz_path + ".tmp.{}".format(os.getpid())
    proc = subprocess.Popen(
        [unsquash_bin, "-lln", sqsh_path],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    stderr_chunks = []

    def _drain():
        while True:
            b = proc.stderr.read(4096)
            if not b:
                break
            stderr_chunks.append(b)

    t_err = threading.Thread(target=_drain, daemon=True)
    t_err.start()

    try:
        with gzip.open(tmp_index, "wb") as gz:
            for raw_line in proc.stdout:
                parsed = parse_unsquashfs_lln_line(raw_line)
                if parsed is None:
                    continue
                mtype, size_val, mtime_iso, rel_b = parsed
                if mtype == "f":
                    reg_paths += 1
                    reg_path_bytes += size_val
                elif mtype == "d":
                    dirs += 1
                elif mtype == "l":
                    symlinks += 1
                else:
                    others += 1
                prefix = "{}\t{}\t{}\t".format(mtype, size_val, mtime_iso).encode("ascii")
                gz.write(prefix + rel_b + b"\n")
    finally:
        proc.stdout.close()
        rc = proc.wait()
        t_err.join(timeout=10)
        if rc != 0:
            if os.path.exists(tmp_index):
                os.remove(tmp_index)
            err_msg = b"".join(stderr_chunks).decode("utf-8", errors="replace")
            raise RuntimeError("unsquashfs -lln failed on {} (rc={}): {}".format(sqsh_path, rc, err_msg))

    os.replace(tmp_index, index_gz_path)
    return {
        "reg_paths": reg_paths,
        "reg_path_bytes": reg_path_bytes,
        "dirs": dirs,
        "symlinks": symlinks,
        "others": others,
    }


def _pack_local_sqsh(src_dir, items, part_path, processors, all_items_mode=False):
    mksq_bin = find_bin("mksquashfs")
    sqfstar_bin = find_bin("sqfstar")
    if not mksq_bin:
        raise RuntimeError("mksquashfs binary not found")

    has_nested_rel = any("/" in x for x in items)
    single_non_dir = (
        len(items) == 1 and not os.path.isdir(os.path.join(src_dir, items[0]))
    )
    use_tar_pipe = (not all_items_mode) and (has_nested_rel or single_non_dir or len(items) > 500)

    if use_tar_pipe:
        if not sqfstar_bin:
            raise RuntimeError("sqfstar binary not found")
        tmp_list = part_path + ".list.nul"
        with open(tmp_list, "wb") as lf:
            lf.write(b"\0".join(x.encode("utf-8", errors="surrogateescape") for x in items))
        try:
            tar_cmd = ["tar", "--numeric-owner", "-cf", "-", "-C", src_dir, "--null", "-T", tmp_list]
            sq_cmd = [sqfstar_bin] + SQSH_BLOCK_ARGS + ["-processors", str(processors), "-no-progress", part_path]
            tar_proc = subprocess.Popen(tar_cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            sq_proc = subprocess.Popen(sq_cmd, stdin=tar_proc.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            tar_proc.stdout.close()
            _, sq_err = sq_proc.communicate()
            tar_rc = tar_proc.wait()
            tar_err = tar_proc.stderr.read().decode("utf-8", errors="replace")
            if tar_rc != 0:
                raise RuntimeError("Local tar failed (rc={}): {}".format(tar_rc, tar_err))
            if sq_proc.returncode != 0:
                raise RuntimeError("Local sqfstar failed (rc={}): {}".format(
                    sq_proc.returncode, sq_err.decode("utf-8", errors="replace")
                ))
        finally:
            if os.path.exists(tmp_list):
                os.remove(tmp_list)
        return

    if all_items_mode:
        # Pack contents of src_dir directly so squashfs-root contains top-level items
        cmd = [mksq_bin, src_dir, part_path] + SQSH_BLOCK_ARGS + ["-processors", str(processors), "-noappend", "-no-progress"]
    elif len(items) == 1:
        cmd = [mksq_bin, os.path.join(src_dir, items[0]), part_path, "-keep-as-directory"] + SQSH_BLOCK_ARGS + ["-processors", str(processors), "-noappend", "-no-progress"]
    else:
        src_paths = [os.path.join(src_dir, x) for x in items]
        cmd = [mksq_bin] + src_paths + [part_path] + SQSH_BLOCK_ARGS + ["-processors", str(processors), "-noappend", "-no-progress"]

    rc, _, err = run_cmd_bytes(cmd)
    if rc != 0:
        raise RuntimeError("mksquashfs failed (rc={}): {}".format(rc, err.decode("utf-8", errors="replace")))


def _pack_remote_sqsh(src_dir, items, part_path, remote_host, ssh_opts_list, remote_sudo, processors, slug):
    sqfstar_bin = find_bin("sqfstar")
    if not sqfstar_bin:
        raise RuntimeError("sqfstar binary not found")
    mbuf_bin = find_bin("mbuffer")

    safe_slug = re.sub(r"[^A-Za-z0-9._-]", "_", slug)
    remote_list = "/tmp/.opl_sqsh_list_{}_{}.nul".format(os.getpid(), safe_slug)
    prefix = "sudo -n " if remote_sudo else ""

    remote_script = (
        "set -e; "
        "cat > {lp}; "
        "trap 'rm -f {lp}' EXIT; "
        "tar --numeric-owner -cf - -C {sd} --null -T {lp}"
    ).format(lp=shlex.quote(remote_list), sd=shlex.quote(src_dir))

    if remote_sudo:
        remote_cmd = "sudo -n bash -c {}".format(shlex.quote(remote_script))
    else:
        remote_cmd = "bash -c {}".format(shlex.quote(remote_script))

    ssh_cmd = ["ssh"] + ssh_opts_list + [remote_host, remote_cmd]
    list_bytes = b"\0".join(x.encode("utf-8", errors="surrogateescape") for x in items)

    ssh_proc = subprocess.Popen(ssh_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    mbuf_proc = None
    sq_stdin = ssh_proc.stdout
    if mbuf_bin:
        mbuf_env = dict(os.environ)
        mbuf_env.setdefault("HOME", "/root")
        mbuf_proc = subprocess.Popen(
            [mbuf_bin, "-q", "-s", "128k", "-m", "64M"],
            stdin=ssh_proc.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=mbuf_env,
        )
        ssh_proc.stdout.close()
        sq_stdin = mbuf_proc.stdout

    sq_cmd = [sqfstar_bin] + SQSH_BLOCK_ARGS + ["-processors", str(processors), "-no-progress", part_path]
    sq_proc = subprocess.Popen(sq_cmd, stdin=sq_stdin, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    sq_stdin.close()

    ssh_stderr = []

    def _drain_ssh_err():
        while True:
            b = ssh_proc.stderr.read(4096)
            if not b:
                break
            ssh_stderr.append(b)

    t_err = threading.Thread(target=_drain_ssh_err, daemon=True)
    t_err.start()

    try:
        ssh_proc.stdin.write(list_bytes)
        ssh_proc.stdin.close()
    except BrokenPipeError:
        pass

    _, sq_err = sq_proc.communicate()
    if mbuf_proc is not None:
        mbuf_rc = mbuf_proc.wait()
        mbuf_err = mbuf_proc.stderr.read().decode("utf-8", errors="replace")
        if mbuf_rc != 0:
            raise RuntimeError("mbuffer failed on {} (rc={}): {}".format(slug, mbuf_rc, mbuf_err))
    ssh_rc = ssh_proc.wait()
    t_err.join(timeout=10)
    ssh_err_str = b"".join(ssh_stderr).decode("utf-8", errors="replace")

    if ssh_rc != 0:
        raise RuntimeError("Remote SSH tar failed on {} (rc={}): {}".format(slug, ssh_rc, ssh_err_str))
    if sq_proc.returncode != 0:
        raise RuntimeError(
            "sqfstar failed on {} (rc={}): {}".format(slug, sq_proc.returncode, sq_err.decode("utf-8", errors="replace"))
        )


def process_one_sqsh_shard(
    slug,
    items,
    src_dir,
    dst_dir,
    remote_host=None,
    ssh_opts_list=None,
    remote_sudo=False,
    verify_source=False,
    processors=DEFAULT_PROCESSORS,
    all_items_mode=False,
    hash_algo=DEFAULT_HASH_ALGO,
):
    archive_name = "{}.sqsh".format(slug)
    final_path = os.path.join(dst_dir, archive_name)
    part_path = final_path + ".part"
    index_gz_path = final_path + ".index.tsv.gz"
    ok_path = os.path.join(dst_dir, "DONE_SHARD.{}.ok".format(slug))

    if os.path.isfile(ok_path) and os.path.isfile(final_path):
        info = parse_kv_ok(ok_path)
        files = int(info["FILES"])
        hardlinks = int(info.get("HARDLINKS", 0))
        total_paths = int(info.get("TOTAL_PATHS", files + hardlinks))
        shard_hash = info.get("BLAKE3") or info.get("SHA256") or ""
        shard_algo = info.get("HASH_ALGO") or ("blake3" if "BLAKE3" in info else "sha256")
        log("SKIP completed shard {} ({} unique files, {} paths, {} B)".format(
            slug, files, total_paths, info.get("BYTES", "?")
        ))
        return {
            "slug": slug,
            "archive_name": archive_name,
            "files": files,
            "bytes": int(info["BYTES"]),
            "hardlinks": hardlinks,
            "total_paths": total_paths,
            "all_path_bytes": int(info.get("ALL_PATH_BYTES", info["BYTES"])),
            "sha256": shard_hash if shard_algo == "sha256" else "{}:{}".format(shard_algo, shard_hash),
            "hash": shard_hash,
            "hash_algo": shard_algo,
            "archive_bytes": os.path.getsize(final_path),
            "skipped": True,
        }

    if os.path.exists(part_path):
        os.remove(part_path)

    t0 = datetime.datetime.now()
    log("START sqsh shard {} ({} items, proc={})".format(slug, len(items), processors))

    src_stats = None
    if verify_source:
        src_stats = scan_items_stats(src_dir, items, remote_host, ssh_opts_list, remote_sudo)

    if remote_host:
        _pack_remote_sqsh(
            src_dir, items, part_path, remote_host, ssh_opts_list or [], remote_sudo, processors, slug
        )
    else:
        _pack_local_sqsh(src_dir, items, part_path, processors, all_items_mode=all_items_mode)

    stats = verify_and_index_sqsh(part_path, index_gz_path)
    resolved_algo, disk_hash = compute_file_hash(part_path, hash_algo=hash_algo, processors=processors)
    hash_path = final_path + (".b3" if resolved_algo == "blake3" else ".sha256")
    archive_bytes = os.path.getsize(part_path)

    if src_stats is not None:
        if (
            stats["reg_paths"] != src_stats["total_paths"]
            or stats["reg_path_bytes"] != src_stats["all_path_bytes"]
        ):
            raise RuntimeError(
                "Source parity mismatch on {}: sqsh(paths={}, path_bytes={}) != src(paths={}, path_bytes={})".format(
                    slug,
                    stats["reg_paths"],
                    stats["reg_path_bytes"],
                    src_stats["total_paths"],
                    src_stats["all_path_bytes"],
                )
            )
        unique_files = src_stats["unique_inodes"]
        unique_bytes = src_stats["unique_bytes"]
        hardlinks = max(0, src_stats["total_paths"] - src_stats["unique_inodes"])
    else:
        unique_files = stats["reg_paths"]
        unique_bytes = stats["reg_path_bytes"]
        hardlinks = 0

    tmp_hash = hash_path + ".tmp.{}".format(os.getpid())
    with open(tmp_hash, "w", encoding="utf-8") as sf:
        sf.write("{}  {}\n".format(disk_hash, archive_name))
    os.replace(tmp_hash, hash_path)
    os.replace(part_path, final_path)

    for p in (final_path, hash_path, index_gz_path):
        os.chmod(p, os.stat(p).st_mode & ~0o222)

    done_at = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    hash_key = "BLAKE3" if resolved_algo == "blake3" else "SHA256"
    tmp_ok = ok_path + ".tmp.{}".format(os.getpid())
    with open(tmp_ok, "w", encoding="utf-8") as okf:
        okf.write(
            "DONE_AT={} SHARD={} FORMAT=squashfs FILES={} HARDLINKS={} TOTAL_PATHS={} BYTES={} ALL_PATH_BYTES={} SYMLINKS={} HASH_ALGO={} {}={} ARCHIVE={}\n".format(
                done_at,
                slug,
                unique_files,
                hardlinks,
                stats["reg_paths"],
                unique_bytes,
                stats["reg_path_bytes"],
                stats["symlinks"],
                resolved_algo,
                hash_key,
                disk_hash,
                archive_name,
            )
        )
    os.replace(tmp_ok, ok_path)

    elapsed = max(0.1, (datetime.datetime.now() - t0).total_seconds())
    rate_mb = max(archive_bytes, stats["reg_path_bytes"]) / (1024.0 * 1024.0) / elapsed
    log(
        "DONE sqsh {} -> {} ({} unique files, {} paths, {} B payload, {} B sqsh, {}={}, {:.1f} MB/s in {:.1f}s)".format(
            slug, archive_name, unique_files, stats["reg_paths"], unique_bytes, archive_bytes, resolved_algo, disk_hash[:12], rate_mb, elapsed
        )
    )
    return {
        "slug": slug,
        "archive_name": archive_name,
        "files": unique_files,
        "bytes": unique_bytes,
        "hardlinks": hardlinks,
        "total_paths": stats["reg_paths"],
        "all_path_bytes": stats["reg_path_bytes"],
        "sha256": disk_hash if resolved_algo == "sha256" else "{}:{}".format(resolved_algo, disk_hash),
        "hash": disk_hash,
        "hash_algo": resolved_algo,
        "archive_bytes": archive_bytes,
        "skipped": False,
    }


def write_sqsh_manifest_and_summary(dst_dir, prefix, src_label, shard_results, title, topic="", data_summary=""):
    total_files = sum(r["files"] for r in shard_results)
    total_bytes = sum(r["bytes"] for r in shard_results)
    total_hardlinks = sum(r["hardlinks"] for r in shard_results)
    total_paths = sum(r["total_paths"] for r in shard_results)
    total_path_bytes = sum(r["all_path_bytes"] for r in shard_results)
    total_archive_bytes = sum(r["archive_bytes"] for r in shard_results)

    algos_used = sorted({r.get("hash_algo", "sha256") for r in shard_results}) or ["sha256"]
    summary_path = os.path.join(dst_dir, "{}.PACK_SUMMARY.ok".format(prefix))
    tmp_sum = summary_path + ".tmp.{}".format(os.getpid())
    done_at = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    with open(tmp_sum, "w", encoding="utf-8") as sf:
        sf.write(
            "DONE_AT={} PREFIX={} FORMAT=squashfs SHARDS={} TOTAL_FILES={} TOTAL_HARDLINKS={} TOTAL_PATHS={} TOTAL_BYTES={} ALL_PATH_BYTES={} ARCHIVE_BYTES={} HASH_ALGO={}\n".format(
                done_at,
                prefix,
                len(shard_results),
                total_files,
                total_hardlinks,
                total_paths,
                total_bytes,
                total_path_bytes,
                total_archive_bytes,
                "+".join(algos_used),
            )
        )
    os.replace(tmp_sum, summary_path)

    sample_sqsh = shard_results[0]["archive_name"] if shard_results else (prefix + ".sqsh")
    heading = title if title else "{} SquashFS 只读归档清单".format(prefix)

    lines = [
        "# {}".format(heading),
        "",
        "- **生成时间**：{}".format(done_at),
        "- **格式规范**：SquashFS v4 (`-b 1M -noI -noD -noF -noX`, 底层 OpenZFS `lz4` 压缩 + `recordsize=1M`)",
        "- **源目录**：`{}`".format(src_label),
    ]
    if topic:
        lines.append("- **课题主题**：{}".format(topic))
    if data_summary:
        lines.append("- **数据类型**：{}".format(data_summary))
    lines.extend([
        "- **打包前缀**：`{}`（分片数 `{}`）".format(prefix, len(shard_results)),
        "- **精确载荷汇总**：`{:,}` 个唯一常规文件（总路径 `{:,}`，硬链接 `{}`）/ `{:,}` B（`{:.2f} GiB`），`.sqsh` 总占盘 `{:.2f} GiB`".format(
            total_files,
            total_paths,
            total_hardlinks,
            total_bytes,
            total_bytes / (1024.0 ** 3),
            total_archive_bytes / (1024.0 ** 3),
        ),
        "",
        "## 分片文件明细",
        "",
        "| 分片 | 归档镜像 | 唯一文件数 | 总路径 | 原始字节数 | 镜像体积 | 校验摘要 (BLAKE3 / SHA-256) |",
        "|---|---|---:|---:|---:|---:|---|",
    ])
    for r in shard_results:
        lines.append(
            "| `{}` | `{}` | {:,} | {:,} | {:,} | {:.2f} GiB | `{}` |".format(
                r["slug"],
                r["archive_name"],
                r["files"],
                r["total_paths"],
                r["bytes"],
                r["archive_bytes"] / (1024.0 ** 3),
                r["sha256"],
            )
        )

    verify_cmds = []
    if "blake3" in algos_used:
        verify_cmds.append("b3sum -c ./*.sqsh.b3")
    if "sha256" in algos_used:
        verify_cmds.append("sha256sum -c ./*.sqsh.sha256")

    lines.extend([
        "",
        "## 零解压直读、检索与取回命令",
        "",
        "```bash",
        "# 1. 容器内直接只读挂载（论文/训练脚本零修改、零解压、零占本地盘）",
        "apptainer exec --overlay \"$(pwd)/{}\":ro {} ls /".format(
            sample_sqsh,
            str((_CLUSTER_CFG.get("paths") or {}).get("defaultContainerImage") or "/pool/pool1p/shared/containers/alpine_3.20.sif"),
        ),
        "",
        "# 2. 不解压毫秒检索文件明细（或访问内网检索门户 http://192.0.2.29:8088）",
        "zgrep -i \"<关键字>\" ./*.sqsh.index.tsv.gz",
        "",
        "# 3. 校验完整性",
    ] + verify_cmds + [
        "",
        "# 4. 按需免解压提取单个文件或目录到目标位置",
        "unsquashfs -d <目标目录> \"{}\" \"<索引中的相对路径>\"".format(sample_sqsh),
        "```",
        "",
    ])
    manifest_path = os.path.join(dst_dir, "ARCHIVE_PACK_MANIFEST.md")
    tmp_man = manifest_path + ".tmp.{}".format(os.getpid())
    with open(tmp_man, "w", encoding="utf-8") as mf:
        mf.write("\n".join(lines))
    os.replace(tmp_man, manifest_path)

    return {
        "total_files": total_files,
        "total_hardlinks": total_hardlinks,
        "total_paths": total_paths,
        "total_bytes": total_bytes,
        "total_path_bytes": total_path_bytes,
        "total_archive_bytes": total_archive_bytes,
    }


def _try_reuse_existing_shard_map(dst_dir, prefix, items):
    """Reuse existing shard_map.tsv on resume when at least one DONE_SHARD exists and coverage matches."""
    map_path = os.path.join(dst_dir, "{}.shard_map.tsv".format(prefix))
    if not os.path.isfile(map_path):
        return None
    done_prefix = "DONE_SHARD.{}.".format(prefix)
    try:
        has_done = any(
            fn.startswith(done_prefix)
            and fn.endswith(".ok")
            and os.path.isfile(os.path.join(dst_dir, fn))
            for fn in os.listdir(dst_dir)
        )
    except OSError:
        return None
    if not has_done:
        return None

    buckets_by_slug = {}
    slug_order = []
    try:
        with open(map_path, "r", encoding="utf-8", errors="surrogateescape") as mf:
            for line in mf:
                raw = line.rstrip("\r\n")
                if not raw:
                    continue
                parts = raw.split("\t", 1)
                if len(parts) != 2 or not parts[0] or not parts[1]:
                    return None
                slug, item = parts
                if slug not in buckets_by_slug:
                    buckets_by_slug[slug] = []
                    slug_order.append(slug)
                buckets_by_slug[slug].append(item)
    except OSError:
        return None

    shards_spec = [(slug, buckets_by_slug[slug]) for slug in slug_order]
    mapped_items = [it for _, bucket in shards_spec for it in bucket]
    top_set = set(items)
    if not shards_spec or not mapped_items or not top_set:
        return None
    mapped_set = set(mapped_items)
    if len(mapped_set) != len(mapped_items):
        return None

    if mapped_set != top_set:
        if not all(m.split("/", 1)[0] in top_set for m in mapped_items):
            return None
        if not all(t in mapped_set or any(m.startswith(t + "/") for m in mapped_items) for t in top_set):
            return None

    return shards_spec, mapped_items, any("/" in it for it in mapped_items)


def _run_pack_pipeline(
    src_dir,
    dst_dir,
    prefix,
    items,
    shards_arg,
    workers,
    processors,
    remote_host=None,
    ssh_opts_str="",
    remote_sudo=False,
    verify_source=False,
    title=None,
    precomputed_stats=None,
    all_items_mode=False,
    topic="",
    data_summary="",
    hash_algo=DEFAULT_HASH_ALGO,
    max_shard_gib=DEFAULT_MAX_SHARD_GIB,
):
    if workers < 1 or workers > 8:
        raise ValueError("--workers must be between 1 and 8")
    os.makedirs(dst_dir, exist_ok=True)
    ssh_opts_list = select_fast_ssh_opts(remote_host, parse_ssh_opts(ssh_opts_str)) if remote_host else []

    reused = _try_reuse_existing_shard_map(dst_dir, prefix, items)
    if reused is not None:
        shards_spec, planned_items, expanded = reused
        log("REUSE existing shard_map.tsv ({} shards, {} items) to preserve completed DONE_SHARD resume parity".format(
            len(shards_spec), len(planned_items)
        ))
        effective_all_mode = all_items_mode and (not expanded) and (len(shards_spec) == 1)
    else:
        shards_spec, planned_items, expanded = plan_balanced_shards(
            src_dir=src_dir,
            items=items,
            shards_arg=shards_arg,
            prefix=prefix,
            remote_host=remote_host,
            ssh_opts_list=ssh_opts_list,
            remote_sudo=remote_sudo,
            precomputed_stats=precomputed_stats,
            max_shard_gib=max_shard_gib,
        )
        effective_all_mode = all_items_mode and (not expanded) and (len(shards_spec) == 1)

        map_path = os.path.join(dst_dir, "{}.shard_map.tsv".format(prefix))
        tmp_map = map_path + ".tmp.{}".format(os.getpid())
        with open(tmp_map, "w", encoding="utf-8", errors="surrogateescape") as mf:
            for slug, bucket in shards_spec:
                for item in bucket:
                    mf.write("{}\t{}\n".format(slug, item))
        os.replace(tmp_map, map_path)

    resolved_algo = resolve_hash_algo(hash_algo)
    log(
        "Packing {} ({} items -> {} .sqsh shards, expanded={}, hash={}, max_shard_gib={}, workers={}, proc={}, verify_source={}) into {}".format(
            src_dir, len(planned_items), len(shards_spec), expanded, resolved_algo, max_shard_gib, workers, processors, verify_source, dst_dir
        )
    )

    results_by_slug = {}
    if workers == 1 or len(shards_spec) == 1:
        for slug, bucket in shards_spec:
            res = process_one_sqsh_shard(
                slug,
                bucket,
                src_dir,
                dst_dir,
                remote_host=remote_host,
                ssh_opts_list=ssh_opts_list,
                remote_sudo=remote_sudo,
                verify_source=verify_source,
                processors=processors,
                all_items_mode=effective_all_mode,
                hash_algo=resolved_algo,
            )
            results_by_slug[slug] = res
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            fut_map = {}
            for slug, bucket in shards_spec:
                fut = pool.submit(
                    process_one_sqsh_shard,
                    slug,
                    bucket,
                    src_dir,
                    dst_dir,
                    remote_host,
                    ssh_opts_list,
                    remote_sudo,
                    verify_source,
                    processors,
                    False,
                    resolved_algo,
                )
                fut_map[fut] = slug
            for fut in concurrent.futures.as_completed(fut_map):
                res = fut.result()
                results_by_slug[res["slug"]] = res

    ordered = [results_by_slug[slug] for slug, _ in shards_spec]
    src_label = "{}:{}".format(remote_host, src_dir) if remote_host else src_dir
    summary = write_sqsh_manifest_and_summary(
        dst_dir, prefix, src_label, ordered, title, topic=topic, data_summary=data_summary
    )
    summary["shards"] = len(ordered)
    log("COMPLETE sqsh prefix={} files={} paths={} hardlinks={} bytes={}".format(
        prefix, summary["total_files"], summary["total_paths"], summary["total_hardlinks"], summary["total_bytes"]
    ))
    return summary


def _name_looks_like_argo(name):
    lower = name.lower()
    if _ARGO_NAME_RE.search(lower) or _ARGO_COHORT_RE.match(lower):
        return True
    return False


def detect_argo_indicators(
    target_dir,
    items=None,
    remote_host=None,
    ssh_opts_list=None,
    remote_sudo=False,
    max_depth=3,
    restrict_to_items=False,
):
    """Detect ARGO/ICGC indicators via marker, shallow walk, or scoped item scan."""
    hits = []
    seen = set()

    def _add(hit):
        if hit not in seen:
            seen.add(hit)
            hits.append(hit)

    if items:
        for it in items:
            if it == ARGO_HOLD_MARKER:
                _add("marker:{}".format(ARGO_HOLD_MARKER))
            elif _name_looks_like_argo(it):
                _add("item:{}".format(it))

    use_scoped = bool(restrict_to_items and items)

    if not remote_host and target_dir and os.path.isdir(target_dir):
        root_norm = os.path.abspath(target_dir)
        scan_roots = [os.path.join(root_norm, it) for it in items] if use_scoped else [root_norm]
        warned_leaf_cap = False
        for scan_root in scan_roots:
            if not os.path.isdir(scan_root):
                continue
            if os.path.isfile(os.path.join(scan_root, ARGO_HOLD_MARKER)):
                _add("marker:{}".format(ARGO_HOLD_MARKER))
            for dp, dns, fns in os.walk(scan_root, followlinks=False):
                rel_dp = os.path.relpath(dp, root_norm)
                depth_from_scan = 0 if dp == scan_root else len(os.path.relpath(dp, scan_root).split(os.sep))
                if depth_from_scan == 0 and os.path.isfile(os.path.join(dp, ARGO_HOLD_MARKER)):
                    _add("marker:{}".format(ARGO_HOLD_MARKER))
                dns[:] = [
                    d for d in sorted(dns)
                    if d not in ARGO_SCAN_SKIP_DIRS and not d.startswith("packed_")
                ]
                for dn in dns:
                    if _name_looks_like_argo(dn):
                        rel_p = dn if rel_dp == "." else os.path.join(rel_dp, dn)
                        _add("dir:{}".format(rel_p))
                if len(fns) <= 20000:
                    for fn in fns:
                        if _name_looks_like_argo(fn):
                            rel_p = fn if rel_dp == "." else os.path.join(rel_dp, fn)
                            _add("file:{}".format(rel_p))
                elif not warned_leaf_cap:
                    log("WARN_ARGO_LOCAL_LEAF_CAP dir={} files={} -> skip leaf filename scan (marker checked)".format(
                        dp, len(fns)
                    ))
                    warned_leaf_cap = True
                if depth_from_scan >= max_depth:
                    dns[:] = []
                if len(hits) >= 8:
                    break
            if len(hits) >= 8:
                break
    elif remote_host and target_dir:
        search_roots = [os.path.join(target_dir, it) for it in items] if use_scoped else [target_dir]

        def _parse_remote_find(out_bytes):
            for line in out_bytes.decode("utf-8", errors="replace").splitlines():
                rel = os.path.relpath(line, target_dir) if line != target_dir else "."
                if rel in (".", ".."):
                    continue
                base = os.path.basename(line)
                if base == ARGO_HOLD_MARKER:
                    _add("marker:{}".format(ARGO_HOLD_MARKER))
                elif _name_looks_like_argo(base):
                    _add("remote:{}".format(rel))
                if len(hits) >= 8:
                    break

        def _build_remote_find(depth):
            q_roots = " ".join(shlex.quote(p) for p in search_roots)
            rcmd = (
                "find {} -maxdepth {} "
                "\\( -name .git -o -name .conda -o -name .cache -o -name miniconda3 -o -name anaconda3 "
                "-o -name node_modules -o -name packed -o -name 'packed_*' \\) -prune "
                "-o \\( -name {} -o -iname '*argo*' -o -iname '*icgc*' -o -iname '*needfromaws*' "
                "-o -iname '*parabricsout*' -o -iname '1[34]ts0h*' \\) -print"
            ).format(q_roots, int(depth), shlex.quote(ARGO_HOLD_MARKER))
            if remote_sudo:
                rcmd = "sudo -n " + rcmd
            return ["ssh", "-n"] + (ssh_opts_list or []) + [remote_host, rcmd]

        if items is None:
            test_parts = " ".join(
                "test -f {} && printf '%s\\n' {};".format(
                    shlex.quote(os.path.join(p, ARGO_HOLD_MARKER)),
                    shlex.quote(os.path.join(p, ARGO_HOLD_MARKER)),
                )
                for p in search_roots
            )
            if remote_sudo:
                test_parts = "sudo -n sh -c {}".format(shlex.quote(test_parts))
            try:
                t_rc, t_out, _ = run_cmd_bytes(["ssh", "-n"] + (ssh_opts_list or []) + [remote_host, test_parts], timeout=10)
                if t_out:
                    _parse_remote_find(t_out)
            except RuntimeError as exc:
                log("WARN_ARGO_REMOTE_MARKER_CHECK target={} err={}".format(target_dir, exc))

        try:
            rc, out, _err = run_cmd_bytes(_build_remote_find(max_depth), timeout=30)
            if rc == 0 and out:
                _parse_remote_find(out)
        except RuntimeError as exc:
            if "timed out" not in str(exc).lower():
                raise
            log("WARN_ARGO_REMOTE_SCAN_TIMEOUT target={} max_depth={} -> fallback to depth-1 check (million-file dir?)".format(
                target_dir, max_depth
            ))
            try:
                rc1, out1, _err1 = run_cmd_bytes(_build_remote_find(1), timeout=15)
                if rc1 == 0 and out1:
                    _parse_remote_find(out1)
            except RuntimeError as exc1:
                log("WARN_ARGO_REMOTE_DEPTH1_FAILED target={} err={}".format(target_dir, exc1))
    return hits


def _evaluate_argo_policy(cmd_name, target_path, argo_hits, allow_override=False, extra_marker_dirs=()):
    """Enforce HOLD_ARGO_CLASS_A.ok > ALLOW_ARGO_SIDE_PROJECT.ok / --allow-argo-override."""
    has_hold = any(h == "marker:{}".format(ARGO_HOLD_MARKER) for h in argo_hits)
    has_side_allow = False
    for d in extra_marker_dirs:
        if not d:
            continue
        if os.path.isfile(os.path.join(d, ARGO_HOLD_MARKER)):
            has_hold = True
        if os.path.isfile(os.path.join(d, ARGO_SIDE_ALLOW_MARKER)):
            has_side_allow = True
    if has_hold:
        log("REFUSED_ARGO_FLAGSHIP_HOLD cmd={} target={} marker={} -> keep Class A 1:1 (exit {})".format(
            cmd_name, target_path, ARGO_HOLD_MARKER, ARGO_EXIT_CODE
        ))
        return False
    if not argo_hits:
        return True
    if allow_override or has_side_allow:
        log("ALLOWED_ARGO_SIDE_PROJECT cmd={} target={} reason={} hits={}".format(
            cmd_name,
            target_path,
            "--allow-argo-override" if allow_override else ARGO_SIDE_ALLOW_MARKER,
            ", ".join(argo_hits[:5]),
        ))
        return True
    log("REFUSED_ARGO_GUARD cmd={} target={} hits={} -> keep Class A 1:1 read-only or mark {} (exit {})".format(
        cmd_name, target_path, ", ".join(argo_hits[:5]), ARGO_SIDE_ALLOW_MARKER, ARGO_EXIT_CODE
    ))
    return False


def cmd_pack(args):
    src_dir = os.path.normpath(args.src_dir)
    dst_dir = os.path.abspath(args.dst_dir)
    raw_opts = parse_ssh_opts(args.ssh_opts)
    ssh_opts_list = select_fast_ssh_opts(args.remote_host, raw_opts) if args.remote_host else []

    all_items = list_top_items(src_dir, args.remote_host, ssh_opts_list, args.remote_sudo)
    items = filter_items(all_items, args.only_items, args.skip_items)
    if not items:
        raise RuntimeError("No items selected to pack in {}".format(src_dir))

    restrict_items = bool(args.only_items or args.skip_items)
    argo_hits = detect_argo_indicators(
        src_dir,
        items=items,
        remote_host=args.remote_host,
        ssh_opts_list=ssh_opts_list,
        remote_sudo=args.remote_sudo,
        restrict_to_items=restrict_items,
    )
    local_scan_dirs = [os.path.join(src_dir, it) for it in items] if (not args.remote_host and restrict_items) else ([src_dir] if not args.remote_host else [])
    marker_dirs = list(local_scan_dirs) + [dst_dir, os.path.dirname(dst_dir)]
    if not _evaluate_argo_policy(
        "pack", src_dir, argo_hits,
        allow_override=getattr(args, "allow_argo_override", False),
        extra_marker_dirs=marker_dirs,
    ):
        return ARGO_EXIT_CODE

    all_mode = (not args.remote_host) and (not args.only_items) and (not args.skip_items)
    _run_pack_pipeline(
        src_dir=src_dir,
        dst_dir=dst_dir,
        prefix=args.prefix,
        items=items,
        shards_arg=args.shards,
        workers=args.workers,
        processors=args.processors,
        remote_host=args.remote_host,
        ssh_opts_str=args.ssh_opts,
        remote_sudo=args.remote_sudo,
        verify_source=args.verify_source,
        title=args.title,
        all_items_mode=all_mode,
        topic=getattr(args, "topic", ""),
        data_summary=getattr(args, "data_summary", ""),
        hash_algo=getattr(args, "hash_algo", DEFAULT_HASH_ALGO),
        max_shard_gib=getattr(args, "max_shard_gib", DEFAULT_MAX_SHARD_GIB),
    )
    return 0


def _matches_any_glob(name, globs):
    for g in globs:
        if fnmatch.fnmatch(name, g):
            return True
    return False


def _make_writable_tree(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        return
    if stat.S_ISDIR(st.st_mode):
        os.chmod(path, st.st_mode | 0o700)
        for dp, dns, fns in os.walk(path, followlinks=False):
            try:
                os.chmod(dp, os.lstat(dp).st_mode | 0o700)
            except Exception:
                pass
            for dn in dns:
                subp = os.path.join(dp, dn)
                try:
                    sst = os.lstat(subp)
                    if not stat.S_ISLNK(sst.st_mode):
                        os.chmod(subp, sst.st_mode | 0o700)
                except Exception:
                    pass
            for fn in fns:
                fp = os.path.join(dp, fn)
                try:
                    fst = os.lstat(fp)
                    if not stat.S_ISLNK(fst.st_mode):
                        os.chmod(fp, fst.st_mode | 0o200)
                except Exception:
                    pass
    else:
        os.chmod(path, st.st_mode | 0o200)


def _lock_dir_ro_shallow(path):
    for name in os.listdir(path):
        fp = os.path.join(path, name)
        try:
            st = os.lstat(fp)
            if not stat.S_ISLNK(st.st_mode):
                os.chmod(fp, st.st_mode & ~0o222)
        except Exception:
            pass
    try:
        os.chmod(path, os.lstat(path).st_mode & ~0o222)
    except Exception:
        pass


def _remove_tree_fast(path):
    ionice_bin = find_bin("ionice")
    cmd = [ionice_bin, "-c3", "rm", "-rf", path] if ionice_bin else ["rm", "-rf", path]
    rc, _, err = run_cmd_bytes(cmd)
    if rc != 0:
        raise RuntimeError("Failed removing {}: {}".format(path, err.decode("utf-8", errors="replace")))


def _inspect_tar_stream_stats(tar_path):
    """Stream-inspect a .tar/.tar.gz/.tar.zst to get exact path counts & hardlink-aware bytes."""
    reg_files = 0
    reg_bytes = 0
    hardlinks = 0
    all_path_bytes = 0
    seen_sizes = {}
    zstd_proc = None
    tf = None

    try:
        if tar_path.endswith(".tar.zst"):
            zstd_bin = find_bin("zstd")
            if not zstd_bin:
                raise RuntimeError("zstd binary required to read {}".format(tar_path))
            zstd_proc = subprocess.Popen(
                [zstd_bin, "-dc", tar_path],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            tf = tarfile.open(fileobj=zstd_proc.stdout, mode="r|")
        elif tar_path.endswith(".tar.gz") or tar_path.endswith(".tgz"):
            tf = tarfile.open(name=tar_path, mode="r|gz")
        else:
            tf = tarfile.open(name=tar_path, mode="r|")

        idx = 0
        for m in tf:
            idx += 1
            norm_name = m.name.lstrip("./")
            if m.isreg():
                reg_files += 1
                reg_bytes += m.size
                all_path_bytes += m.size
                seen_sizes[norm_name] = m.size
            elif m.islnk():
                hardlinks += 1
                norm_lnk = m.linkname.lstrip("./")
                all_path_bytes += seen_sizes.get(norm_lnk, 0)
            if idx % 5000 == 0:
                tf.members.clear()
    finally:
        if tf is not None:
            try:
                tf.close()
            except Exception:
                pass
        if zstd_proc is not None:
            rc = zstd_proc.wait()
            err = zstd_proc.stderr.read().decode("utf-8", errors="replace")
            if rc != 0:
                raise RuntimeError("zstd decode failed on {} (rc={}): {}".format(tar_path, rc, err))

    return {
        "reg_files": reg_files,
        "reg_bytes": reg_bytes,
        "hardlinks": hardlinks,
        "total_paths": reg_files + hardlinks,
        "all_path_bytes": all_path_bytes,
    }


def _convert_tar_to_sqsh_stream(tar_path, sqsh_part_path, processors):
    sqfstar_bin = find_bin("sqfstar")
    if not sqfstar_bin:
        raise RuntimeError("sqfstar binary not found")

    if tar_path.endswith(".tar.zst"):
        zstd_bin = find_bin("zstd")
        if not zstd_bin:
            raise RuntimeError("zstd binary required for {}".format(tar_path))
        dec_cmd = [zstd_bin, "-dc", tar_path]
    elif tar_path.endswith(".tar.gz") or tar_path.endswith(".tgz"):
        pigz_bin = find_bin("pigz")
        dec_cmd = [pigz_bin, "-dc", tar_path] if pigz_bin else ["gzip", "-dc", tar_path]
    else:
        dec_cmd = ["cat", tar_path]

    sq_cmd = [sqfstar_bin] + SQSH_BLOCK_ARGS + ["-processors", str(processors), "-no-progress", sqsh_part_path]
    dec_proc = subprocess.Popen(dec_cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    sq_proc = subprocess.Popen(sq_cmd, stdin=dec_proc.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    dec_proc.stdout.close()
    _, sq_err = sq_proc.communicate()
    dec_rc = dec_proc.wait()
    dec_err = dec_proc.stderr.read().decode("utf-8", errors="replace")
    if dec_rc != 0:
        raise RuntimeError("Stream decode failed on {} (rc={}): {}".format(tar_path, dec_rc, dec_err))
    if sq_proc.returncode != 0:
        raise RuntimeError("sqfstar failed on {} (rc={}): {}".format(
            tar_path, sq_proc.returncode, sq_err.decode("utf-8", errors="replace")
        ))


def repack_tar_directory(target_dir, prefix=None, processors=DEFAULT_PROCESSORS, purge_tar=False, title=None, hash_algo=DEFAULT_HASH_ALGO):
    target_dir = os.path.abspath(target_dir)
    if not os.path.isdir(target_dir):
        raise RuntimeError("Target directory does not exist: {}".format(target_dir))
    resolved_algo = resolve_hash_algo(hash_algo)

    repack_ok = os.path.join(target_dir, "REPACKED_TAR_TO_SQSH.ok")
    if os.path.isfile(repack_ok):
        log("SKIP already repacked tar->sqsh in {}".format(target_dir))
        return 0

    tar_files = sorted(
        fn for fn in os.listdir(target_dir)
        if fn.endswith((".tar", ".tar.gz", ".tgz", ".tar.zst")) and not fn.endswith(".part")
    )
    if not tar_files:
        log("No legacy tar archives found in {}".format(target_dir))
        return 0

    if not prefix:
        sums = sorted(fn for fn in os.listdir(target_dir) if fn.endswith(".PACK_SUMMARY.ok"))
        if sums:
            prefix = sums[0][:-len(".PACK_SUMMARY.ok")]
        else:
            prefix = re.sub(r"(\.part\d+)?\.(tar\.zst|tar\.gz|tgz|tar)$", "", tar_files[0])

    orig_mode = os.stat(target_dir).st_mode
    if not (orig_mode & 0o200):
        os.chmod(target_dir, orig_mode | 0o700)

    results = []
    old_artifacts = []
    for fn in tar_files:
        tar_path = os.path.join(target_dir, fn)
        slug = re.sub(r"\.(tar\.zst|tar\.gz|tgz|tar)$", "", fn)
        sqsh_name = "{}.sqsh".format(slug)
        sqsh_final = os.path.join(target_dir, sqsh_name)
        sqsh_part = sqsh_final + ".part"
        sqsh_hash = sqsh_final + (".b3" if resolved_algo == "blake3" else ".sha256")
        sqsh_idx = sqsh_final + ".index.tsv.gz"
        shard_ok = os.path.join(target_dir, "DONE_SHARD.{}.ok".format(slug))

        tar_stats = _inspect_tar_stream_stats(tar_path)
        if os.path.exists(sqsh_part):
            os.remove(sqsh_part)
        log("REPACK {} -> {}".format(fn, sqsh_name))
        _convert_tar_to_sqsh_stream(tar_path, sqsh_part, processors)
        sq_stats = verify_and_index_sqsh(sqsh_part, sqsh_idx)
        if (
            sq_stats["reg_paths"] != tar_stats["total_paths"]
            or sq_stats["reg_path_bytes"] != tar_stats["all_path_bytes"]
        ):
            raise RuntimeError(
                "Tar->Sqsh parity mismatch on {}: sqsh(paths={}, path_bytes={}) != tar(paths={}, path_bytes={})".format(
                    fn,
                    sq_stats["reg_paths"],
                    sq_stats["reg_path_bytes"],
                    tar_stats["total_paths"],
                    tar_stats["all_path_bytes"],
                )
            )
        _, disk_hash = compute_file_hash(sqsh_part, hash_algo=resolved_algo, processors=processors)
        tmp_hash = sqsh_hash + ".tmp.{}".format(os.getpid())
        with open(tmp_hash, "w", encoding="utf-8") as sf:
            sf.write("{}  {}\n".format(disk_hash, sqsh_name))
        os.replace(tmp_hash, sqsh_hash)
        os.replace(sqsh_part, sqsh_final)
        for p in (sqsh_final, sqsh_hash, sqsh_idx):
            os.chmod(p, os.stat(p).st_mode & ~0o222)

        done_at = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
        hash_key = "BLAKE3" if resolved_algo == "blake3" else "SHA256"
        tmp_ok = shard_ok + ".tmp.{}".format(os.getpid())
        with open(tmp_ok, "w", encoding="utf-8") as okf:
            okf.write(
                "DONE_AT={} SHARD={} FORMAT=squashfs FILES={} HARDLINKS={} TOTAL_PATHS={} BYTES={} ALL_PATH_BYTES={} SYMLINKS={} HASH_ALGO={} {}={} ARCHIVE={}\n".format(
                    done_at,
                    slug,
                    tar_stats["reg_files"],
                    tar_stats["hardlinks"],
                    sq_stats["reg_paths"],
                    tar_stats["reg_bytes"],
                    sq_stats["reg_path_bytes"],
                    sq_stats["symlinks"],
                    resolved_algo,
                    hash_key,
                    disk_hash,
                    sqsh_name,
                )
            )
        os.replace(tmp_ok, shard_ok)
        results.append({
            "slug": slug,
            "archive_name": sqsh_name,
            "files": tar_stats["reg_files"],
            "bytes": tar_stats["reg_bytes"],
            "hardlinks": tar_stats["hardlinks"],
            "total_paths": sq_stats["reg_paths"],
            "all_path_bytes": sq_stats["reg_path_bytes"],
            "sha256": disk_hash if resolved_algo == "sha256" else "{}:{}".format(resolved_algo, disk_hash),
            "hash": disk_hash,
            "hash_algo": resolved_algo,
            "archive_bytes": os.path.getsize(sqsh_final),
            "skipped": False,
        })
        old_artifacts.extend([tar_path, tar_path + ".sha256", tar_path + ".index.tsv.gz"])

    summary = write_sqsh_manifest_and_summary(
        target_dir, prefix, "repack-tar://{}".format(target_dir), results, title or "{} tar->SquashFS 无损转换清单".format(prefix)
    )
    tmp_rep = repack_ok + ".tmp.{}".format(os.getpid())
    with open(tmp_rep, "w", encoding="utf-8") as rf:
        rf.write(
            "DONE_AT={} PREFIX={} FORMAT=squashfs TOTAL_FILES={} TOTAL_PATHS={} TOTAL_BYTES={} ALL_PATH_BYTES={}\n".format(
                datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S"),
                prefix,
                summary["total_files"],
                summary["total_paths"],
                summary["total_bytes"],
                summary["total_path_bytes"],
            )
        )
    os.replace(tmp_rep, repack_ok)
    os.sync()

    if purge_tar:
        for oldp in old_artifacts:
            if os.path.lexists(oldp):
                os.chmod(oldp, os.stat(oldp).st_mode | 0o200)
                os.remove(oldp)
        log("PURGED {} legacy tar file(s)/sidecars from {}".format(len(tar_files), target_dir))

    _lock_dir_ro_shallow(target_dir)
    os.sync()
    log("COMPLETE repack-tar {} -> .sqsh (locked RO)".format(target_dir))
    return 0


def cmd_repack_tar(args):
    return repack_tar_directory(
        target_dir=args.target_dir,
        prefix=args.prefix,
        processors=args.processors,
        purge_tar=args.purge_tar,
        title=args.title,
        hash_algo=getattr(args, "hash_algo", DEFAULT_HASH_ALGO),
    )


def cmd_consolidate(args):
    target_dir = os.path.abspath(args.target_dir)
    if not os.path.isdir(target_dir):
        raise RuntimeError("Target directory does not exist: {}".format(target_dir))

    argo_hits = detect_argo_indicators(target_dir)
    if not _evaluate_argo_policy(
        "consolidate", target_dir, argo_hits,
        allow_override=getattr(args, "allow_argo_override", False),
        extra_marker_dirs=(target_dir,),
    ):
        return ARGO_EXIT_CODE

    out_subdir = args.out_subdir.strip("/ ")
    if not out_subdir:
        raise ValueError("--out-subdir cannot be empty")
    out_dir = os.path.join(target_dir, out_subdir)

    # If a previous run left legacy .tar files in out_dir, repack them first
    if os.path.isdir(out_dir):
        has_tar = any(
            fn.endswith((".tar", ".tar.gz", ".tgz", ".tar.zst")) and not fn.endswith(".part")
            for fn in os.listdir(out_dir)
        )
        if has_tar:
            log("Found legacy tar files in {}, converting tar->sqsh first".format(out_dir))
            repack_tar_directory(
                out_dir, prefix=args.prefix, processors=args.processors, purge_tar=args.purge_loose, title=args.title
            )

    ok_marker = os.path.join(target_dir, "CONSOLIDATED_TO_SQSH.ok")
    if os.path.isfile(ok_marker):
        info = parse_kv_ok(ok_marker)
        log("SKIP already consolidated {} (UNIQUE_FILES={} TOTAL_PATHS={} UNIQUE_BYTES={})".format(
            target_dir, info.get("UNIQUE_FILES", "?"), info.get("TOTAL_PATHS", "?"), info.get("UNIQUE_BYTES", "?")
        ))
        return 0

    exclude_globs = [g.strip() for g in (args.exclude_glob or "").split(",") if g.strip()]
    all_entries = sorted(os.listdir(target_dir))
    loose_items = [
        name for name in all_entries
        if name != out_subdir and not _matches_any_glob(name, exclude_globs)
    ]

    orig_mode = os.stat(target_dir).st_mode
    need_restore_ro = not (orig_mode & 0o200)
    if need_restore_ro:
        os.chmod(target_dir, orig_mode | 0o700)

    if not loose_items:
        done_at = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
        tmp_ok = ok_marker + ".tmp.{}".format(os.getpid())
        repack_marker = os.path.join(out_dir, "REPACKED_TAR_TO_SQSH.ok")
        sum_marker = os.path.join(out_dir, "{}.PACK_SUMMARY.ok".format(args.prefix))
        if os.path.isfile(sum_marker) or os.path.isfile(repack_marker):
            info = parse_kv_ok(sum_marker if os.path.isfile(sum_marker) else repack_marker)
            line = (
                "DONE_AT={} PREFIX={} FORMAT=squashfs UNIQUE_FILES={} TOTAL_PATHS={} HARDLINKS={} "
                "UNIQUE_BYTES={} ALL_PATH_BYTES={} SHARDS={} PACK_DIR={}\n"
            ).format(
                done_at,
                args.prefix,
                info.get("TOTAL_FILES", "0"),
                info.get("TOTAL_PATHS", info.get("TOTAL_FILES", "0")),
                info.get("TOTAL_HARDLINKS", "0"),
                info.get("TOTAL_BYTES", "0"),
                info.get("ALL_PATH_BYTES", info.get("TOTAL_BYTES", "0")),
                info.get("SHARDS", "1"),
                out_subdir,
            )
        else:
            line = "DONE_AT={} PREFIX={} FORMAT=squashfs UNIQUE_FILES=0 TOTAL_PATHS=0 UNIQUE_BYTES=0 SHARDS=0 PACK_DIR=none\n".format(
                done_at, args.prefix
            )
        with open(tmp_ok, "w", encoding="utf-8") as okf:
            okf.write(line)
        os.replace(tmp_ok, ok_marker)
        if need_restore_ro:
            os.chmod(target_dir, orig_mode & ~0o222)
        log("COMPLETE consolidate {} (0 loose items; converted={})".format(target_dir, os.path.isfile(repack_marker)))
        return 0

    os.makedirs(out_dir, exist_ok=True)
    os.chmod(out_dir, os.stat(out_dir).st_mode | 0o700)

    log("CONSOLIDATE {} ({} loose items -> {}/{})".format(target_dir, len(loose_items), target_dir, out_subdir))
    src_total_stats = scan_items_stats_local(target_dir, loose_items)

    summary = _run_pack_pipeline(
        src_dir=target_dir,
        dst_dir=out_dir,
        prefix=args.prefix,
        items=loose_items,
        shards_arg=args.shards,
        workers=args.workers,
        processors=args.processors,
        remote_host=None,
        ssh_opts_str="",
        remote_sudo=False,
        verify_source=True,
        title=args.title or "{} SquashFS 存量收口归档清单".format(args.prefix),
        precomputed_stats=src_total_stats,
        all_items_mode=False,
        topic=getattr(args, "topic", ""),
        data_summary=getattr(args, "data_summary", ""),
        hash_algo=getattr(args, "hash_algo", DEFAULT_HASH_ALGO),
        max_shard_gib=getattr(args, "max_shard_gib", DEFAULT_MAX_SHARD_GIB),
    )

    if (
        summary["total_paths"] != src_total_stats["total_paths"]
        or summary["total_path_bytes"] != src_total_stats["all_path_bytes"]
    ):
        raise RuntimeError(
            "Parity mismatch after consolidate of {}: sqsh(paths={}, path_bytes={}) != src(paths={}, path_bytes={})".format(
                target_dir,
                summary["total_paths"],
                summary["total_path_bytes"],
                src_total_stats["total_paths"],
                src_total_stats["all_path_bytes"],
            )
        )

    _lock_dir_ro_shallow(out_dir)
    os.sync()

    done_at = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    tmp_ok = ok_marker + ".tmp.{}".format(os.getpid())
    with open(tmp_ok, "w", encoding="utf-8") as okf:
        okf.write(
            "DONE_AT={} PREFIX={} FORMAT=squashfs UNIQUE_FILES={} TOTAL_PATHS={} HARDLINKS={} UNIQUE_BYTES={} ALL_PATH_BYTES={} SHARDS={} PACK_DIR={}\n".format(
                done_at,
                args.prefix,
                summary["total_files"],
                summary["total_paths"],
                summary["total_hardlinks"],
                summary["total_bytes"],
                summary["total_path_bytes"],
                summary["shards"],
                out_subdir,
            )
        )
    os.replace(tmp_ok, ok_marker)
    try:
        os.chmod(ok_marker, 0o444)
    except Exception:
        pass

    if args.purge_loose:
        trash_root = args.trash_root
        if trash_root:
            os.makedirs(trash_root, exist_ok=True)
        for item in loose_items:
            item_path = os.path.join(target_dir, item)
            if not os.path.lexists(item_path):
                continue
            _make_writable_tree(item_path)
            if trash_root:
                safe = re.sub(r"[^A-Za-z0-9._-]", "_", item)
                trash_dst = os.path.join(trash_root, "{}.{}.{}".format(safe, os.getpid(), id(item)))
                try:
                    os.replace(item_path, trash_dst)
                    _remove_tree_fast(trash_dst)
                    continue
                except OSError:
                    pass
            _remove_tree_fast(item_path)
        log("PURGED {} loose item(s) from {}".format(len(loose_items), target_dir))

    is_priv_dir = (orig_mode & 0o007) == 0
    if is_priv_dir:
        for dp, dns, fns in os.walk(out_dir, followlinks=False):
            try:
                os.chmod(dp, 0o700)
            except Exception:
                pass
            for fn in fns:
                try:
                    os.chmod(os.path.join(dp, fn), 0o400)
                except Exception:
                    pass
        for name in os.listdir(target_dir):
            fp = os.path.join(target_dir, name)
            if os.path.isfile(fp) and not os.path.islink(fp):
                try:
                    os.chmod(fp, 0o400)
                except Exception:
                    pass
        os.chmod(target_dir, 0o700)
    else:
        final_top_mode = orig_mode & ~0o222
        if not (final_top_mode & 0o500):
            final_top_mode = 0o555
        os.chmod(target_dir, final_top_mode)
    os.sync()
    log("COMPLETE consolidate {} -> {}/ (locked RO{})".format(
        target_dir, out_subdir, "; 0700 privacy preserved" if is_priv_dir else ""
    ))
    return 0


def cmd_sync_class_a(args):
    src_dir = args.src_dir.rstrip("/") + "/"
    dst_dir = os.path.abspath(args.dst_dir).rstrip("/") + "/"
    os.makedirs(dst_dir, exist_ok=True)
    fpsync_bin = find_bin("fpsync")

    if not args.remote_host and fpsync_bin:
        log("Class A sync via fpsync ({} workers): {} -> {}".format(args.workers, src_dir, dst_dir))
        workdir = tempfile.mkdtemp(prefix="opl_fpsync_")
        try:
            cmd = [
                fpsync_bin,
                "-v",
                "-n", str(args.workers),
                "-f", "1000",
                "-s", str(20 * GIB),
                "-t", workdir,
                "-o", "-lptgoD -H --numeric-ids --partial",
                src_dir,
                dst_dir,
            ]
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            for line in proc.stdout:
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()
            rc = proc.wait()
            if rc != 0:
                raise RuntimeError("fpsync failed (rc={})".format(rc))
        finally:
            shutil.rmtree(workdir, ignore_errors=True)
    else:
        raw_opts = parse_ssh_opts(args.ssh_opts)
        ssh_opts_list = select_fast_ssh_opts(args.remote_host, raw_opts) if args.remote_host else []
        ssh_str = " ".join(["ssh"] + [shlex.quote(x) for x in ssh_opts_list]) if args.remote_host else None
        all_items = list_top_items(src_dir.rstrip("/"), args.remote_host, ssh_opts_list, args.remote_sudo)
        log("Class A parallel rsync ({} workers, {} top items): {} -> {}".format(
            args.workers, len(all_items), src_dir, dst_dir
        ))

        def _sync_one(item):
            s_path = os.path.join(src_dir.rstrip("/"), item)
            is_dir = False
            if args.remote_host:
                chk = "test -d {}".format(shlex.quote(s_path))
                if args.remote_sudo:
                    chk = "sudo -n " + chk
                try:
                    run_remote_cmd(args.remote_host, ssh_opts_list, chk)
                    is_dir = True
                except Exception:
                    is_dir = False
            else:
                is_dir = os.path.isdir(s_path)

            cmd = ["rsync", "-aH", "--numeric-ids", "--partial"]
            if args.remote_host and args.remote_sudo:
                cmd.append("--rsync-path=sudo -n rsync")
            if ssh_str:
                cmd.extend(["-e", ssh_str])
            if args.remote_host:
                src_arg = "{}:{}{}".format(args.remote_host, s_path, "/" if is_dir else "")
            else:
                src_arg = "{}{}".format(s_path, "/" if is_dir else "")
            dst_arg = os.path.join(dst_dir, item) + ("/" if is_dir else "")
            if is_dir:
                os.makedirs(dst_arg, exist_ok=True)
            cmd.extend([src_arg, dst_arg])
            rc, _, err = run_cmd_bytes(cmd)
            if rc != 0:
                raise RuntimeError("rsync failed on {} (rc={}): {}".format(
                    item, rc, err.decode("utf-8", errors="replace")
                ))

        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
            futs = [pool.submit(_sync_one, item) for item in all_items]
            for f in concurrent.futures.as_completed(futs):
                f.result()

    if args.verify_source:
        raw_opts = parse_ssh_opts(args.ssh_opts) if args.remote_host else []
        ssh_opts_list = select_fast_ssh_opts(args.remote_host, raw_opts) if args.remote_host else []
        items = list_top_items(src_dir.rstrip("/"), args.remote_host, ssh_opts_list, args.remote_sudo)
        s_stats = scan_items_stats(src_dir.rstrip("/"), items, args.remote_host, ssh_opts_list, args.remote_sudo)
        d_items = list_top_items(dst_dir.rstrip("/"))
        d_stats = scan_items_stats_local(dst_dir.rstrip("/"), d_items)
        if s_stats["total_paths"] != d_stats["total_paths"] or s_stats["all_path_bytes"] != d_stats["all_path_bytes"]:
            raise RuntimeError("Class A parity mismatch: src={} dst={}".format(s_stats, d_stats))
        log("Class A VERIFIED parity: paths={} bytes={}".format(d_stats["total_paths"], d_stats["all_path_bytes"]))
    return 0


def _is_path_restricted(index_path, extra_privacy_patterns):
    for kw in PRIVACY_KEYWORDS:
        if kw in index_path:
            return True
    for pat in extra_privacy_patterns:
        if pat and pat in index_path:
            return True
    # Walk up up to 3 parent dirs (packed -> batch -> project) to enforce mode 0700 privacy gate
    cur = os.path.dirname(os.path.abspath(index_path))
    for _ in range(3):
        try:
            st = os.stat(cur)
            if (st.st_mode & 0o004) == 0:
                return True
        except Exception:
            return True
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    return False


def _ensure_index_schema(conn):
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA busy_timeout=10000;")
    conn.execute("PRAGMA temp_store=MEMORY;")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS archives (
            archive_id TEXT PRIMARY KEY,
            sealed_date TEXT,
            category TEXT,
            project TEXT,
            source_host TEXT,
            source_path TEXT,
            archive_host TEXT,
            archive_path TEXT,
            files_count TEXT,
            size_gib TEXT,
            verify_method TEXT,
            readonly_state TEXT,
            symlink_in_place TEXT,
            status TEXT,
            notes TEXT,
            is_restricted INTEGER DEFAULT 0
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS indexed_sources (
            index_path TEXT PRIMARY KEY,
            archive_rel TEXT,
            mtime_ns INTEGER,
            size INTEGER,
            is_restricted INTEGER,
            entry_count INTEGER,
            updated_at TEXT
        )
    """)
    conn.execute("""
        CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(
            archive_rel,
            shard_name,
            mtype,
            size_bytes,
            mtime_iso,
            rel_path,
            tokenize='unicode61'
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS dossier (
            dossier_id TEXT PRIMARY KEY,
            archive_class TEXT,
            user_name TEXT,
            uid TEXT,
            account_state TEXT,
            source_host TEXT,
            source_path TEXT,
            archive_host TEXT,
            archive_path TEXT,
            argo_flag TEXT,
            research_topic TEXT,
            data_types TEXT,
            size_gib TEXT,
            files_count TEXT,
            format_state TEXT,
            source_purged TEXT,
            notes TEXT,
            is_restricted INTEGER DEFAULT 0
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS index_meta (
            k TEXT PRIMARY KEY,
            v TEXT
        )
    """)


def cmd_index_build(args):
    db_path = os.path.abspath(args.db_path)
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    work_db = args.work_db or (db_path + ".work")
    os.makedirs(os.path.dirname(os.path.abspath(work_db)), exist_ok=True)
    extra_priv = [x.strip() for x in (args.privacy_paths or "").split(",") if x.strip()]
    roots = [os.path.abspath(x.strip()) for x in (args.roots or "").split(",") if x.strip()]
    if not roots:
        log("FATAL: --roots is empty; aborting index-build")
        return 2

    conn = sqlite3.connect(work_db, timeout=30.0)
    try:
        _ensure_index_schema(conn)
        prev_meta = dict(conn.execute("SELECT k, v FROM index_meta").fetchall())

        cat_sig = ""
        if args.catalog_csv and os.path.isfile(args.catalog_csv):
            cat_st = os.stat(args.catalog_csv)
            cat_sig = "{}:{}".format(getattr(cat_st, "st_mtime_ns", int(cat_st.st_mtime * 1e9)), cat_st.st_size)
            with open(args.catalog_csv, "r", encoding="utf-8-sig", newline="") as cf:
                rows = list(csv.DictReader(cf))
            conn.execute("DELETE FROM archives")
            for r in rows:
                aid = (r.get("archive_id") or "").strip()
                if not aid:
                    continue
                apath = r.get("archive_path") or ""
                proj = r.get("project") or ""
                notes = r.get("notes") or ""
                is_priv = 1 if any(kw in (apath + proj + notes) for kw in PRIVACY_KEYWORDS) else 0
                conn.execute(
                    """INSERT OR REPLACE INTO archives
                    (archive_id, sealed_date, category, project, source_host, source_path,
                     archive_host, archive_path, files_count, size_gib, verify_method,
                     readonly_state, symlink_in_place, status, notes, is_restricted)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        aid, r.get("sealed_date", ""), r.get("category", ""), proj,
                        r.get("source_host", ""), r.get("source_path", ""),
                        r.get("archive_host", ""), apath, r.get("files_count", ""),
                        r.get("size_gib", ""), r.get("verify_method", ""),
                        r.get("readonly_state", ""), r.get("symlink_in_place", ""),
                        r.get("status", ""), notes, is_priv,
                    ),
                )

        dos_sig = ""
        dossier_csv = getattr(args, "dossier_csv", "")
        if dossier_csv and os.path.isfile(dossier_csv):
            dos_st = os.stat(dossier_csv)
            dos_sig = "{}:{}".format(getattr(dos_st, "st_mtime_ns", int(dos_st.st_mtime * 1e9)), dos_st.st_size)
            with open(dossier_csv, "r", encoding="utf-8-sig", newline="") as df:
                drows = list(csv.DictReader(df))
            conn.execute("DELETE FROM dossier")
            for r in drows:
                did = (r.get("dossier_id") or "").strip()
                if not did:
                    continue
                u_name = r.get("user_name") or ""
                spath = r.get("source_path") or ""
                apath = r.get("archive_path") or ""
                aflag = r.get("argo_flag") or ""
                topic = r.get("research_topic") or ""
                dtypes = r.get("data_types") or ""
                notes = r.get("notes") or ""
                blob = " ".join((u_name, spath, apath, aflag, topic, dtypes, notes))
                is_priv = 1 if ("PRIVACY-RESTRICTED" in aflag or any(kw in blob for kw in PRIVACY_KEYWORDS)) else 0
                conn.execute(
                    """INSERT OR REPLACE INTO dossier
                    (dossier_id, archive_class, user_name, uid, account_state,
                     source_host, source_path, archive_host, archive_path,
                     argo_flag, research_topic, data_types, size_gib, files_count,
                     format_state, source_purged, notes, is_restricted)
                    VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        did, r.get("archive_class", ""), u_name, r.get("uid", ""),
                        r.get("account_state", ""), r.get("source_host", ""), spath,
                        r.get("archive_host", ""), apath, aflag, topic, dtypes,
                        r.get("size_gib", ""), r.get("files_count", ""),
                        r.get("format_state", ""), r.get("source_purged", ""), notes, is_priv,
                    ),
                )

        existing = {}
        for row in conn.execute("SELECT index_path, mtime_ns, size, is_restricted FROM indexed_sources"):
            existing[row[0]] = (row[1], row[2], row[3])

        max_depth = getattr(args, "max_depth", 5)
        raw_prune_exact = {
            ".snapshots", ".snapshots", "legacy_import",
            "etc-snap", "hash_verify", "node_modules", ".git", "__pycache__",
            "data_home_backup_conflict", "raw",
        }
        raw_prune_prefixes = (".consolidate_trash", "from-stor-cold-")
        leaf_container_prefixes = (
            "data__", "home__", "a100_cache__", "a100_data_home__",
            "a100_home__", "icfs1_", "icfs2_", "3090_home__",
            "scratch__", "opt__",
        )
        my_uid = os.getuid()

        found_indexes = []
        for root in roots:
            if not os.path.isdir(root):
                continue
            for dp, dns, fns in os.walk(root, followlinks=False):
                for fn in fns:
                    if fn.endswith((".sqsh.index.tsv.gz", ".tar.index.tsv.gz")):
                        found_indexes.append(os.path.join(dp, fn))

                rel = os.path.relpath(dp, root)
                depth = 0 if rel == "." else len(rel.split(os.sep))
                if max_depth is not None and max_depth >= 0 and depth >= max_depth:
                    dns[:] = []
                    continue

                dp_base = os.path.basename(dp)
                # Once consolidated or inside a known leaf data/user container, only descend into packed*
                if (
                    "CONSOLIDATED_TO_SQSH.ok" in fns
                    or (dp != root and (dp_base == "home" or dp_base.startswith(leaf_container_prefixes)))
                ):
                    dns[:] = [d for d in dns if d == "packed" or d.startswith("packed_")]
                    continue

                # Skip hidden trash/temp, Class A raw pools, user unpacked trees, and unreadable 0700 privacy dirs
                pruned = []
                for dn in dns:
                    if dn in raw_prune_exact or dn.startswith(raw_prune_prefixes):
                        continue
                    sub = os.path.join(dp, dn)
                    if any(kw in sub for kw in PRIVACY_KEYWORDS) or any(pat and pat in sub for pat in extra_priv):
                        continue
                    try:
                        st = os.stat(sub)
                        if (st.st_mode & 0o004) == 0:
                            continue
                        # User-owned unpacked dir: only inspect direct index files + packed* subdir if present
                        if st.st_uid >= 1000 and st.st_uid != my_uid and dn != "packed" and not dn.startswith("packed_"):
                            for pack_dn in ("packed", "packed_main", "packed_small_int_jpg"):
                                pack_sub = os.path.join(sub, pack_dn)
                                if os.path.isdir(pack_sub):
                                    pruned.append(os.path.join(dn, pack_dn))
                            try:
                                for sub_fn in os.listdir(sub):
                                    if sub_fn.endswith((".sqsh.index.tsv.gz", ".tar.index.tsv.gz")):
                                        found_indexes.append(os.path.join(sub, sub_fn))
                            except Exception:
                                pass
                            continue
                    except Exception:
                        continue
                    pruned.append(dn)
                dns[:] = pruned

        found_set = set(found_indexes)
        if not found_indexes and existing:
            conn.rollback()
            log(
                "FATAL: 0 archive indexes discovered across {} roots while DB has {} existing sources; refusing to wipe FTS index".format(
                    len(roots), len(existing)
                )
            )
            return 2
        stale_set = set(existing.keys()) - found_set
        removed_cnt = len(stale_set)
        # Remove disappeared indexes
        for stale in stale_set:
            conn.execute("DELETE FROM files_fts WHERE archive_rel = ?", (os.path.dirname(stale),))
            conn.execute("DELETE FROM indexed_sources WHERE index_path = ?", (stale,))

        updated_cnt = 0
        skipped_priv = 0
        unchanged = 0
        now_iso = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")

        for idx_path in sorted(found_indexes):
            try:
                st = os.stat(idx_path)
            except FileNotFoundError:
                continue
            mtime_ns = getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))
            size = st.st_size
            is_priv = 1 if _is_path_restricted(idx_path, extra_priv) else 0
            arch_dir = os.path.dirname(idx_path)
            shard_name = os.path.basename(idx_path)[:-len(".index.tsv.gz")]

            prev = existing.get(idx_path)
            if prev is not None and prev == (mtime_ns, size, is_priv):
                unchanged += 1
                continue

            # Clear old entries for this shard before re-inserting
            conn.execute("DELETE FROM files_fts WHERE archive_rel = ? AND shard_name = ?", (arch_dir, shard_name))

            if is_priv:
                skipped_priv += 1
                conn.execute(
                    "INSERT OR REPLACE INTO indexed_sources VALUES (?,?,?,?,?,?,?)",
                    (idx_path, arch_dir, mtime_ns, size, 1, 0, now_iso),
                )
                continue

            batch = []
            entry_cnt = 0
            with gzip.open(idx_path, "rb") as gz:
                for raw_line in gz:
                    parts = raw_line.rstrip(b"\n").split(b"\t", 3)
                    if len(parts) != 4:
                        continue
                    mtype_s = parts[0].decode("ascii", errors="replace")
                    sz_s = parts[1].decode("ascii", errors="replace")
                    mt_s = parts[2].decode("ascii", errors="replace")
                    rel_s = parts[3].decode("utf-8", errors="replace")
                    if any(kw in rel_s for kw in PRIVACY_KEYWORDS) or any(pat and pat in rel_s for pat in extra_priv):
                        continue
                    batch.append((arch_dir, shard_name, mtype_s, sz_s, mt_s, rel_s))
                    entry_cnt += 1
                    if len(batch) >= 5000:
                        conn.executemany(
                            "INSERT INTO files_fts (archive_rel, shard_name, mtype, size_bytes, mtime_iso, rel_path) VALUES (?,?,?,?,?,?)",
                            batch,
                        )
                        batch.clear()
            if batch:
                conn.executemany(
                    "INSERT INTO files_fts (archive_rel, shard_name, mtype, size_bytes, mtime_iso, rel_path) VALUES (?,?,?,?,?,?)",
                    batch,
                )

            conn.execute(
                "INSERT OR REPLACE INTO indexed_sources VALUES (?,?,?,?,?,?,?)",
                (idx_path, arch_dir, mtime_ns, size, 0, entry_cnt, now_iso),
            )
            updated_cnt += 1

        csv_changed = (
            cat_sig != prev_meta.get("catalog_csv_sig", "")
            or dos_sig != prev_meta.get("dossier_csv_sig", "")
        )
        total_indexed_files = conn.execute("SELECT COALESCE(SUM(entry_count), 0) FROM indexed_sources WHERE is_restricted=0").fetchone()[0]
        total_archives = conn.execute("SELECT COUNT(*) FROM archives").fetchone()[0]
        total_dossier = conn.execute("SELECT COUNT(*) FROM dossier").fetchone()[0]
        argo_flagship_count = conn.execute("SELECT COUNT(*) FROM dossier WHERE argo_flag = 'ARGO-FLAGSHIP'").fetchone()[0]
        argo_side_count = conn.execute("SELECT COUNT(*) FROM dossier WHERE argo_flag = 'ARGO-SIDE-PROJECT'").fetchone()[0]
        argo_hold_count = argo_flagship_count
        conn.execute("INSERT OR REPLACE INTO index_meta VALUES ('last_built_at', ?)", (now_iso,))
        conn.execute("INSERT OR REPLACE INTO index_meta VALUES ('total_indexed_files', ?)", (str(total_indexed_files),))
        conn.execute("INSERT OR REPLACE INTO index_meta VALUES ('total_archives', ?)", (str(total_archives),))
        conn.execute("INSERT OR REPLACE INTO index_meta VALUES ('total_dossier', ?)", (str(total_dossier),))
        conn.execute("INSERT OR REPLACE INTO index_meta VALUES ('argo_flagship_count', ?)", (str(argo_flagship_count),))
        conn.execute("INSERT OR REPLACE INTO index_meta VALUES ('argo_side_count', ?)", (str(argo_side_count),))
        conn.execute("INSERT OR REPLACE INTO index_meta VALUES ('argo_hold_count', ?)", (str(argo_hold_count),))
        conn.execute("INSERT OR REPLACE INTO index_meta VALUES ('catalog_csv_sig', ?)", (cat_sig,))
        conn.execute("INSERT OR REPLACE INTO index_meta VALUES ('dossier_csv_sig', ?)", (dos_sig,))
        conn.commit()
        need_publish = updated_cnt > 0 or removed_cnt > 0 or csv_changed or not os.path.isfile(db_path)
        pub_status = "published"
        if need_publish:
            if hasattr(conn, "backup"):
                tmp_pub = db_path + ".pub.tmp.{}".format(os.getpid())
                if os.path.exists(tmp_pub):
                    os.remove(tmp_pub)
                pub_conn = sqlite3.connect(tmp_pub)
                try:
                    conn.backup(pub_conn)
                    pub_conn.execute("PRAGMA journal_mode=DELETE;")
                    pub_conn.commit()
                finally:
                    pub_conn.close()
                os.chmod(tmp_pub, 0o444)
                os.replace(tmp_pub, db_path)
            else:
                shutil.copy2(work_db, db_path)
        else:
            pub_status = "unchanged_skip"
        log("INDEX_BUILD db={} archives={} indexes={} updated={} removed={} unchanged={} skipped_priv={} total_fts_entries={} publish={}".format(
            db_path, total_archives, len(found_indexes), updated_cnt, removed_cnt, unchanged, skipped_priv, total_indexed_files, pub_status
        ))
    finally:
        conn.close()
    return 0


def _sqlite_has_fts5():
    try:
        c = sqlite3.connect(":memory:")
        c.execute("CREATE VIRTUAL TABLE _t USING fts5(x)")
        c.close()
        return True
    except sqlite3.OperationalError:
        return False


def run_self_test():
    # 1. Pure-Python unit tests (always run even without squashfs-tools, e.g., on macOS)
    samples = [
        (b"drwxr-xr-x 0/0 31 2026-12-13 09:51 squashfs-root/subdir\n", ("d", 0, "2026-12-13T09:51:00", b"subdir")),
        (b"-rw-r--r-- 0/0 21 2026-12-13 09:51 squashfs-root/a -> b.txt\n", ("f", 21, "2026-12-13T09:51:00", b"a -> b.txt")),
        (b"lrwxrwxrwx 0/0 5 2026-12-13 09:51 squashfs-root/sym -> target\n", ("l", 5, "2026-12-13T09:51:00", b"sym")),
        (b"crw-rw-rw- 0/0 1, 3 2026-12-13 09:51 squashfs-root/dev/null\n", ("o", 0, "2026-12-13T09:51:00", b"dev/null")),
    ]
    for raw, exp in samples:
        got = parse_unsquashfs_lln_line(raw)
        assert got == exp, "lln parse mismatch: {} != {}".format(got, exp)
    assert parse_unsquashfs_lln_line(b"drwxrwxrwx 0/0 60 2026-12-13 09:51 squashfs-root\n") is None

    tmp_root = tempfile.mkdtemp(prefix="opl_arch_test_")
    try:
        has_fts5 = _sqlite_has_fts5()
        if has_fts5:
            # Test FTS5 index-build + privacy exclusion with synthetic .sqsh.index.tsv.gz
            pub_dir = os.path.join(tmp_root, "pool/public_batch/packed")
            priv_dir = os.path.join(tmp_root, "pool/priv_batch/packed")
            os.makedirs(pub_dir, mode=0o755)
            for _pub_anc in (os.path.join(tmp_root, "pool"), os.path.dirname(pub_dir), pub_dir):
                os.chmod(_pub_anc, 0o755)
            os.makedirs(os.path.dirname(priv_dir), mode=0o700)
            os.makedirs(priv_dir, mode=0o700)
            with gzip.open(os.path.join(pub_dir, "pub.sqsh.index.tsv.gz"), "wb") as gz:
                gz.write("f\t1234\t2026-12-13T09:00:00\tWGS_sample_01/R1.fq.gz\n".encode("utf-8"))
            with gzip.open(os.path.join(priv_dir, "priv.sqsh.index.tsv.gz"), "wb") as gz:
                gz.write("f\t999\t2026-12-13T09:00:00\tSECRET_PATIENT_NAME_01.avi\n".encode("utf-8"))

            cat_csv = os.path.join(tmp_root, "catalog.csv")
            with open(cat_csv, "w", encoding="utf-8", newline="") as cf:
                cf.write("archive_id,sealed_date,category,project,source_host,source_path,archive_host,archive_path,files_count,size_gib,verify_method,readonly_state,symlink_in_place,status,notes\n")
                cf.write("ARCH-TEST-1,2026-12-13,raw,test-wgs,node1,/src,z01,/dg1/test,1,1.0,sqsh,server-ro,false,sealed,public test\n")
            dos_csv = os.path.join(tmp_root, "dossier.csv")
            with open(dos_csv, "w", encoding="utf-8", newline="") as df:
                df.write("dossier_id,archive_class,user_name,uid,account_state,source_host,source_path,archive_host,archive_path,argo_flag,research_topic,data_types,size_gib,files_count,format_state,source_purged,notes\n")
                df.write("DOS-TEST-1,A-FLAGSHIP,member24,1110,active-flagship,stor-pool2p,/pool/pool2p/wgbs,stor-zfs-02,/dg2/wgbs,ARGO-FLAGSHIP,ICGC-ARGO Flagship WGBS,BAM/CX,154788.0,79599,1to1-class-a-soak,kept,Flagship\n")
                df.write("DOS-TEST-2,B-ARGO-SIDE,wt,1003,former,edge-01,/mnt/data/wt,stor-zfs-01,/dg5/wt,ARGO-SIDE-PROJECT,Side-project WGS,VCF,2369.8,52568,sqsh-consolidating,kept,Side\n")
                df.write("DOS-TEST-3,B,endo,1130,former,edge-01,/mnt/data/endo,stor-zfs-01,/dg5/endo,PRIVACY-RESTRICTED,retired10,MP4,0.6,10,privacy-0700,purged,restricted\n")
            with gzip.open(os.path.join(pub_dir, "leakcheck.sqsh.index.tsv.gz"), "wb") as gz:
                gz.write("f\t100\t2026-12-13T09:00:00\tsub/总病人.txt\n".encode("utf-8"))
                gz.write("f\t100\t2026-12-13T09:00:00\tsub/patient_video_map2.csv\n".encode("utf-8"))
                gz.write("f\t100\t2026-12-13T09:00:00\tsub/public_readme.txt\n".encode("utf-8"))
            db_p = os.path.join(tmp_root, "index.db")
            ns = argparse.Namespace(db_path=db_p, work_db="", catalog_csv=cat_csv, dossier_csv=dos_csv, roots=os.path.join(tmp_root, "pool"), privacy_paths="")
            cmd_index_build(ns)
            c = sqlite3.connect(db_p)
            hits_pub = c.execute("SELECT rel_path FROM files_fts WHERE files_fts MATCH 'WGS_sample_01'").fetchall()
            hits_priv = c.execute("SELECT rel_path FROM files_fts WHERE files_fts MATCH 'SECRET_PATIENT_NAME_01'").fetchall()
            hits_map = c.execute("SELECT rel_path FROM files_fts WHERE files_fts MATCH 'patient_video_map2'").fetchall()
            hits_br = c.execute("SELECT rel_path FROM files_fts WHERE files_fts MATCH '总病人'").fetchall()
            dos_cnt = c.execute("SELECT COUNT(*) FROM dossier").fetchone()[0]
            dos_priv = c.execute("SELECT is_restricted FROM dossier WHERE dossier_id='DOS-TEST-3'").fetchone()[0]
            meta_map = dict(c.execute("SELECT k, v FROM index_meta").fetchall())
            c.close()
            assert len(hits_pub) == 1, "Public FTS5 hit missing"
            assert len(hits_priv) == 0, "Restricted 0700 index leaked into FTS5!"
            assert len(hits_map) == 0 and len(hits_br) == 0, "PRIVACY_KEYWORDS file leaked into FTS5!"
            assert dos_cnt == 3 and dos_priv == 1, "Dossier index check failed!"
            assert meta_map.get("argo_flagship_count") == "1" and meta_map.get("argo_side_count") == "1", meta_map

            # Regression guards: empty --roots / zero-index discovery vs populated DB / unchanged publish skip
            rc_empty = cmd_index_build(argparse.Namespace(
                db_path=db_p, work_db="", catalog_csv=cat_csv, dossier_csv=dos_csv, roots=" , ", privacy_paths=""
            ))
            assert rc_empty == 2, f"expected rc=2 for empty --roots, got {rc_empty}"

            empty_root = os.path.join(tmp_root, "empty_roots")
            os.makedirs(empty_root, exist_ok=True)
            work_db_p = db_p + ".work"
            rc_zero = cmd_index_build(argparse.Namespace(
                db_path=db_p, work_db=work_db_p, catalog_csv=cat_csv, dossier_csv=dos_csv, roots=empty_root, privacy_paths=""
            ))
            assert rc_zero == 2, f"expected rc=2 when 0 indexes discovered against populated DB, got {rc_zero}"
            cw = sqlite3.connect(work_db_p)
            assert cw.execute("SELECT COUNT(*) FROM indexed_sources").fetchone()[0] == 2
            assert len(cw.execute("SELECT rel_path FROM files_fts WHERE files_fts MATCH 'WGS_sample_01'").fetchall()) == 1
            cw.close()

            ino_before = os.stat(db_p).st_ino
            rc_noop = cmd_index_build(argparse.Namespace(
                db_path=db_p, work_db=work_db_p, catalog_csv=cat_csv, dossier_csv=dos_csv,
                roots=os.path.join(tmp_root, "pool"), privacy_paths=""
            ))
            assert rc_noop == 0, rc_noop
            assert os.stat(db_p).st_ino == ino_before, "published DB should not be rewritten when unchanged"

        # ARGO guard tests (run without squashfs binaries too)
        argo_dir = os.path.join(tmp_root, "argo_guard_case")
        os.makedirs(os.path.join(argo_dir, "S3_argo"), exist_ok=True)
        os.makedirs(os.path.join(argo_dir, "ARGO_sub"), exist_ok=True)
        with open(os.path.join(argo_dir, "ARGO_clin_date.csv"), "w") as fh:
            fh.write("ok\n")
        non_argo_dir = os.path.join(tmp_root, "non_argo_argparse")
        os.makedirs(os.path.join(non_argo_dir, "target_models"), exist_ok=True)
        with open(os.path.join(non_argo_dir, "argparse_helper.py"), "w") as fh:
            fh.write("pass\n")
        assert len(detect_argo_indicators(argo_dir)) >= 1, "ARGO indicator not detected!"
        assert len(detect_argo_indicators(non_argo_dir)) == 0, "False positive on argparse/target!"
        rc_argo = cmd_consolidate(argparse.Namespace(
            target_dir=argo_dir, prefix="argo_test", out_subdir="packed", shards="auto",
            workers=1, processors=2, exclude_glob=DEFAULT_EXCLUDE_GLOBS,
            trash_root=None, purge_loose=False, title=None, allow_argo_override=False,
        ))
        assert rc_argo == ARGO_EXIT_CODE, "cmd_consolidate must refuse ARGO with rc=3, got {}".format(rc_argo)
        rc_pack_argo = cmd_pack(argparse.Namespace(
            src_dir=argo_dir, dst_dir=os.path.join(tmp_root, "argo_pack_out"), prefix="argo_p",
            remote_host=None, ssh_opts="", remote_sudo=False, shards="auto", workers=1,
            processors=2, skip_items=None, only_items=None, verify_source=False, title=None,
            allow_argo_override=False,
        ))
        assert rc_pack_argo == ARGO_EXIT_CODE, "cmd_pack must refuse ARGO with rc=3, got {}".format(rc_pack_argo)
        mixed_parent = os.path.join(tmp_root, "mixed_parent")
        os.makedirs(os.path.join(mixed_parent, "clean_user"), exist_ok=True)
        os.makedirs(os.path.join(mixed_parent, "ICGC-ARGO"), exist_ok=True)
        with open(os.path.join(mixed_parent, "clean_user/normal.txt"), "w") as fh:
            fh.write("ok\n")
        with open(os.path.join(mixed_parent, "ICGC-ARGO/sample.bam"), "w") as fh:
            fh.write("bam\n")
        assert detect_argo_indicators(mixed_parent, items=["clean_user"], restrict_to_items=True) == [], (
            "Scoped --only-items scan leaked into sibling ARGO directory!"
        )
        assert len(detect_argo_indicators(mixed_parent, items=["ICGC-ARGO"], restrict_to_items=True)) >= 1
        # Test ALLOW_ARGO_SIDE_PROJECT.ok vs HOLD_ARGO_CLASS_A.ok precedence
        with open(os.path.join(argo_dir, ARGO_SIDE_ALLOW_MARKER), "w") as fh:
            fh.write("side=true\n")
        assert _evaluate_argo_policy("consolidate", argo_dir, ["dir:ARGO_sub"], False, (argo_dir,)) is True
        with open(os.path.join(argo_dir, ARGO_HOLD_MARKER), "w") as fh:
            fh.write("hold=true\n")
        assert _evaluate_argo_policy("consolidate", argo_dir, ["dir:ARGO_sub"], True, (argo_dir,)) is False
        rc_hold_over_allow = cmd_consolidate(argparse.Namespace(
            target_dir=argo_dir, prefix="argo_test", out_subdir="packed", shards="auto",
            workers=1, processors=2, exclude_glob=DEFAULT_EXCLUDE_GLOBS,
            trash_root=None, purge_loose=False, title=None, allow_argo_override=True,
        ))
        assert rc_hold_over_allow == ARGO_EXIT_CODE, "HOLD must override ALLOW/override!"

        # Test remote million-file scan timeout fallback + Fail-Closed depth-1 marker preservation
        orig_run_cmd_bytes = globals()["run_cmd_bytes"]
        try:
            def _mock_timeout_clean(cmd_list, input_bytes=None, timeout=None):
                joined = " ".join(cmd_list)
                if "-maxdepth 3" in joined:
                    raise RuntimeError("Command timed out: mock find -maxdepth 3")
                return 0, b"", b""

            globals()["run_cmd_bytes"] = _mock_timeout_clean
            assert detect_argo_indicators(
                "/remote/small_int_jpg", items=["sub01"], remote_host="mock-host", max_depth=3
            ) == [], "Remote timeout fallback must not raise on non-ARGO million-file dir!"

            def _mock_timeout_with_hold(cmd_list, input_bytes=None, timeout=None):
                joined = " ".join(cmd_list)
                if "-maxdepth 3" in joined:
                    raise RuntimeError("Command timed out: mock find -maxdepth 3")
                return 0, ("/remote/argo_dir/" + ARGO_HOLD_MARKER + "\n").encode("utf-8"), b""

            globals()["run_cmd_bytes"] = _mock_timeout_with_hold
            hold_hits = detect_argo_indicators(
                "/remote/argo_dir", items=["sub01"], remote_host="mock-host", max_depth=3
            )
            assert hold_hits == ["marker:{}".format(ARGO_HOLD_MARKER)], (
                "Depth-1 fallback must still enforce HOLD_ARGO_CLASS_A.ok, got {}".format(hold_hits)
            )
        finally:
            globals()["run_cmd_bytes"] = orig_run_cmd_bytes

        has_sqsh_bins = bool(find_bin("mksquashfs") and find_bin("sqfstar") and find_bin("unsquashfs"))
        if not has_sqsh_bins:
            print("PASS opl-archive --self-test (Python/FTS5/privacy/lln checks passed; squashfs binaries absent -> binary integration skipped)")
            return 0

        # 2. Full binary integration test: pack, hardlinks, consolidate --purge-loose, tar->sqsh repack
        src = os.path.join(tmp_root, "src")
        dst = os.path.join(tmp_root, "dst")
        os.makedirs(os.path.join(src, "alpha dir"), exist_ok=True)
        os.makedirs(os.path.join(src, "测试 中文 目录"), exist_ok=True)
        os.makedirs(os.path.join(src, "empty_sub"), exist_ok=True)
        f1 = os.path.join(src, "alpha dir/file -> arrow.txt")
        f2 = os.path.join(src, "测试 中文 目录/图片 01.jpg")
        f3 = os.path.join(src, "alpha dir/hardlink_copy.txt")
        with open(f1, "wb") as fh:
            fh.write(b"hello_arrow_" * 50)
        with open(f2, "wb") as fh:
            fh.write(b"\xff\xd8\xff\xe0" + os.urandom(2048))
        os.link(f1, f3)
        os.symlink("file -> arrow.txt", os.path.join(src, "alpha dir/sym_link"))

        summary = _run_pack_pipeline(
            src_dir=src, dst_dir=dst, prefix="unit_sq", items=sorted(os.listdir(src)),
            shards_arg="2", workers=2, processors=2, verify_source=True, title="Unit Test Sqsh"
        )
        assert summary["total_files"] == 2, summary
        assert summary["total_paths"] == 3, summary
        assert summary["total_hardlinks"] == 1, summary

        # Consolidate read-only loose directory
        cons_dir = os.path.join(tmp_root, "cons_ro")
        os.makedirs(os.path.join(cons_dir, "sub"))
        orig = os.path.join(cons_dir, "sub/a.bin")
        with open(orig, "wb") as fh:
            fh.write(b"SQSH_CONS_DATA_" + os.urandom(1024))
        os.link(orig, os.path.join(cons_dir, "sub/a_hl.bin"))
        with open(os.path.join(cons_dir, "DONE.case.ok"), "w") as fh:
            fh.write("OK\n")
        for dp, dns, fns in os.walk(cons_dir):
            for fn in fns:
                os.chmod(os.path.join(dp, fn), 0o444)
            for dn in dns:
                os.chmod(os.path.join(dp, dn), 0o555)
        os.chmod(cons_dir, 0o555)

        cons_ns = argparse.Namespace(
            target_dir=cons_dir, prefix="cons_test", out_subdir="packed", shards="auto",
            workers=1, processors=2, exclude_glob=DEFAULT_EXCLUDE_GLOBS,
            trash_root=os.path.join(tmp_root, "trash"), purge_loose=True, title=None
        )
        cmd_consolidate(cons_ns)
        assert os.path.isfile(os.path.join(cons_dir, "CONSOLIDATED_TO_SQSH.ok"))
        assert os.path.isfile(os.path.join(cons_dir, "DONE.case.ok"))
        assert not os.path.exists(os.path.join(cons_dir, "sub"))
        assert os.path.isfile(os.path.join(cons_dir, "packed/cons_test.sqsh"))

        # Consolidate 0700 privacy-restricted side-project dir with ALLOW_ARGO_SIDE_PROJECT.ok
        priv_cons = os.path.join(tmp_root, "cons_priv_side")
        os.makedirs(os.path.join(priv_cons, "argo_sub"), exist_ok=True)
        with open(os.path.join(priv_cons, "argo_sub/ARGO_sample.txt"), "w") as fh:
            fh.write("side_project_data\n")
        with open(os.path.join(priv_cons, ARGO_SIDE_ALLOW_MARKER), "w") as fh:
            fh.write("APPROVED=PI\n")
        os.chmod(priv_cons, 0o700)
        rc_priv = cmd_consolidate(argparse.Namespace(
            target_dir=priv_cons, prefix="cons_priv", out_subdir="packed", shards="auto",
            workers=1, processors=2, exclude_glob=DEFAULT_EXCLUDE_GLOBS,
            trash_root=os.path.join(tmp_root, "trash"), purge_loose=True, title=None, allow_argo_override=False,
        ))
        assert rc_priv == 0, rc_priv
        assert os.path.isfile(os.path.join(priv_cons, "packed/cons_priv.sqsh"))
        assert (os.stat(priv_cons).st_mode & 0o077) == 0
        assert (os.stat(os.path.join(priv_cons, "packed")).st_mode & 0o077) == 0
        assert (os.stat(os.path.join(priv_cons, "packed/cons_priv.sqsh")).st_mode & 0o077) == 0

        # Test tar -> sqsh repack
        tar_dir = os.path.join(tmp_root, "tar_repack")
        os.makedirs(tar_dir)
        tar_p = os.path.join(tar_dir, "legacy.part01.tar")
        with tarfile.open(tar_p, "w") as tf:
            tf.add(src, arcname=".")
        repack_tar_directory(tar_dir, prefix="legacy", processors=2, purge_tar=True)
        assert os.path.isfile(os.path.join(tar_dir, "REPACKED_TAR_TO_SQSH.ok"))
        assert os.path.isfile(os.path.join(tar_dir, "legacy.part01.sqsh"))
        assert not os.path.exists(tar_p)

        # Test oversized dir expansion (> max_shard_gib equivalent) + LPT balancing preserving parent prefix
        lpt_items = ["small_a", "small_b", "big_top", "mid_top"]
        lpt_sizes = {"small_a": 10, "small_b": 20, "big_top": 900, "mid_top": 300}
        lpt_spec = assign_shards(lpt_items, 2, "lpt", item_bytes=lpt_sizes)
        b0 = sum(lpt_sizes[x] for x in lpt_spec[0][1])
        b1 = sum(lpt_sizes[x] for x in lpt_spec[1][1])
        assert sorted([b0, b1]) == [330, 900], (lpt_spec, b0, b1)

        exp_src = os.path.join(tmp_root, "exp_src")
        exp_dst = os.path.join(tmp_root, "exp_dst")
        os.makedirs(os.path.join(exp_src, "huge_parent/sub_a"), exist_ok=True)
        os.makedirs(os.path.join(exp_src, "huge_parent/sub_b"), exist_ok=True)
        with open(os.path.join(exp_src, "huge_parent/sub_a/f1.bin"), "wb") as fh:
            fh.write(b"A" * 4096)
        with open(os.path.join(exp_src, "huge_parent/sub_b/f2.bin"), "wb") as fh:
            fh.write(b"B" * 4096)
        # Mock GIB temporarily via resolve/plan with direct child expansion test
        global GIB
        old_gib = GIB
        try:
            GIB = 1024
            spec_exp, exp_items, did_expand = plan_balanced_shards(
                exp_src, ["huge_parent"], "auto", "exp_test", max_shard_gib=5
            )
            assert did_expand is True, (spec_exp, exp_items)
            assert set(exp_items) == {"huge_parent/sub_a", "huge_parent/sub_b"}, exp_items
            assert len(spec_exp) == 2, spec_exp
            exp_sum = _run_pack_pipeline(
                src_dir=exp_src, dst_dir=exp_dst, prefix="exp_test", items=["huge_parent"],
                shards_arg="auto", workers=1, processors=2, verify_source=True, max_shard_gib=5,
                hash_algo="sha256",
            )
            assert exp_sum["total_paths"] == 2 and exp_sum["shards"] == 2, exp_sum
            with gzip.open(os.path.join(exp_dst, "exp_test.part01.sqsh.index.tsv.gz"), "rt", encoding="utf-8") as gz:
                idx_txt = gz.read()
            assert "huge_parent/sub_" in idx_txt, idx_txt
        finally:
            GIB = old_gib

        if find_bin("b3sum"):
            b3_dst = os.path.join(tmp_root, "b3_dst")
            b3_sum = _run_pack_pipeline(
                src_dir=exp_src, dst_dir=b3_dst, prefix="b3_test", items=["huge_parent"],
                shards_arg="1", workers=1, processors=2, verify_source=True,
                max_shard_gib=0, hash_algo="auto",
            )
            assert b3_sum["total_paths"] == 2, b3_sum
            assert os.path.isfile(os.path.join(b3_dst, "b3_test.sqsh.b3"))
            b3_ok = parse_kv_ok(os.path.join(b3_dst, "DONE_SHARD.b3_test.ok"))
            assert b3_ok.get("HASH_ALGO") == "blake3" and b3_ok.get("BLAKE3"), b3_ok

        # Resume shard_map.tsv reuse regression (SHA-256 part01 preserved, part02 keeps original map & upgrades to auto/b3sum)
        reuse_src = os.path.join(tmp_root, "reuse_src")
        reuse_dst = os.path.join(tmp_root, "reuse_dst")
        os.makedirs(os.path.join(reuse_src, "item_a"), exist_ok=True)
        os.makedirs(os.path.join(reuse_src, "item_b"), exist_ok=True)
        os.makedirs(os.path.join(reuse_src, "item_c"), exist_ok=True)
        os.makedirs(reuse_dst, exist_ok=True)
        with open(os.path.join(reuse_src, "item_a/a.bin"), "wb") as fh:
            fh.write(b"a" * 2048)
        with open(os.path.join(reuse_src, "item_b/b.bin"), "wb") as fh:
            fh.write(b"b" * 8192)
        with open(os.path.join(reuse_src, "item_c/c.bin"), "wb") as fh:
            fh.write(b"c" * 4096)
        process_one_sqsh_shard(
            "reuse_test.part01", ["item_c"], reuse_src, reuse_dst,
            verify_source=True, processors=2, hash_algo="sha256",
        )
        reuse_map_text = (
            "reuse_test.part01\titem_c\n"
            "reuse_test.part02\titem_a\n"
            "reuse_test.part02\titem_b\n"
        )
        reuse_map_path = os.path.join(reuse_dst, "reuse_test.shard_map.tsv")
        with open(reuse_map_path, "w", encoding="utf-8") as mf:
            mf.write(reuse_map_text)
        reuse_sum = _run_pack_pipeline(
            src_dir=reuse_src, dst_dir=reuse_dst, prefix="reuse_test",
            items=["item_a", "item_b", "item_c"], shards_arg="auto",
            workers=1, processors=2, verify_source=True, max_shard_gib=0,
            hash_algo="auto",
        )
        assert reuse_sum["shards"] == 2 and reuse_sum["total_paths"] == 3, reuse_sum
        with open(reuse_map_path, "r", encoding="utf-8") as mf:
            assert mf.read() == reuse_map_text
        p1_ok = parse_kv_ok(os.path.join(reuse_dst, "DONE_SHARD.reuse_test.part01.ok"))
        assert p1_ok.get("HASH_ALGO") == "sha256" and os.path.isfile(os.path.join(reuse_dst, "reuse_test.part01.sqsh.sha256"))
        with gzip.open(os.path.join(reuse_dst, "reuse_test.part02.sqsh.index.tsv.gz"), "rt", encoding="utf-8") as gz:
            p2_idx = gz.read()
        assert "item_a/a.bin" in p2_idx and "item_b/b.bin" in p2_idx and "item_c" not in p2_idx, p2_idx
        if find_bin("b3sum"):
            p2_ok = parse_kv_ok(os.path.join(reuse_dst, "DONE_SHARD.reuse_test.part02.ok"))
            assert p2_ok.get("HASH_ALGO") == "blake3" and os.path.isfile(os.path.join(reuse_dst, "reuse_test.part02.sqsh.b3"))
            pack_sum_ok = parse_kv_ok(os.path.join(reuse_dst, "reuse_test.PACK_SUMMARY.ok"))
            assert pack_sum_ok.get("HASH_ALGO") == "blake3+sha256", pack_sum_ok

        print("PASS opl-archive --self-test (full SquashFS pack + hardlinks + consolidate RO + repack-tar + LPT/expand + FTS5 privacy)")
        return 0
    finally:
        for dp, dns, fns in os.walk(tmp_root):
            for p in [dp] + [os.path.join(dp, d) for d in dns] + [os.path.join(dp, f) for f in fns]:
                try:
                    os.chmod(p, 0o700)
                except Exception:
                    pass
        shutil.rmtree(tmp_root, ignore_errors=True)


def main():
    if "--self-test" in sys.argv[1:]:
        return run_self_test()

    parser = argparse.ArgumentParser(description="OplCluster v2 Archive Engine (SquashFS + fpsync + FTS5).")
    sub = parser.add_subparsers(dest="command")

    p_pack = sub.add_parser("pack", help="Pack local or remote directory into SquashFS (.sqsh)")
    p_pack.add_argument("--src-dir", required=True)
    p_pack.add_argument("--dst-dir", required=True)
    p_pack.add_argument("--prefix", required=True)
    p_pack.add_argument("--remote-host", default=None)
    p_pack.add_argument("--ssh-opts", default="")
    p_pack.add_argument("--remote-sudo", action="store_true")
    p_pack.add_argument("--shards", default="auto")
    p_pack.add_argument("--workers", type=int, default=2)
    p_pack.add_argument("--processors", type=int, default=DEFAULT_PROCESSORS)
    p_pack.add_argument("--skip-items", default=None)
    p_pack.add_argument("--only-items", default=None)
    p_pack.add_argument("--verify-source", action="store_true")
    p_pack.add_argument("--title", default=None)
    p_pack.add_argument("--topic", default="", help="Optional research topic metadata")
    p_pack.add_argument("--data-summary", default="", help="Optional data types metadata")
    p_pack.add_argument("--allow-argo-override", action="store_true", help="Explicitly override Class-A ARGO guard")
    p_pack.add_argument("--hash-algo", choices=["auto", "blake3", "sha256"], default=DEFAULT_HASH_ALGO)
    p_pack.add_argument("--max-shard-gib", type=int, default=DEFAULT_MAX_SHARD_GIB, help="Target max shard size in GiB before expanding subdirs (0 disables)")

    p_cons = sub.add_parser("consolidate", help="In-place convert loose Class B dir into .sqsh")
    p_cons.add_argument("--target-dir", required=True)
    p_cons.add_argument("--prefix", required=True)
    p_cons.add_argument("--out-subdir", default="packed")
    p_cons.add_argument("--shards", default="auto")
    p_cons.add_argument("--workers", type=int, default=1)
    p_cons.add_argument("--processors", type=int, default=DEFAULT_PROCESSORS)
    p_cons.add_argument("--exclude-glob", default=DEFAULT_EXCLUDE_GLOBS)
    p_cons.add_argument("--trash-root", default=None)
    p_cons.add_argument("--purge-loose", action="store_true")
    p_cons.add_argument("--title", default=None)
    p_cons.add_argument("--topic", default="", help="Optional research topic metadata")
    p_cons.add_argument("--data-summary", default="", help="Optional data types metadata")
    p_cons.add_argument("--allow-argo-override", action="store_true", help="Explicitly override Class-A ARGO guard")
    p_cons.add_argument("--hash-algo", choices=["auto", "blake3", "sha256"], default=DEFAULT_HASH_ALGO)
    p_cons.add_argument("--max-shard-gib", type=int, default=DEFAULT_MAX_SHARD_GIB, help="Target max shard size in GiB before expanding subdirs (0 disables)")

    p_rep = sub.add_parser("repack-tar", help="Losslessly stream-convert legacy .tar* shards to .sqsh")
    p_rep.add_argument("--target-dir", required=True)
    p_rep.add_argument("--prefix", default=None)
    p_rep.add_argument("--processors", type=int, default=DEFAULT_PROCESSORS)
    p_rep.add_argument("--purge-tar", action="store_true")
    p_rep.add_argument("--title", default=None)
    p_rep.add_argument("--hash-algo", choices=["auto", "blake3", "sha256"], default=DEFAULT_HASH_ALGO)

    p_sync = sub.add_parser("sync-class-a", help="Parallel Class A sync via fpsync or multi-worker rsync")
    p_sync.add_argument("--src-dir", required=True)
    p_sync.add_argument("--dst-dir", required=True)
    p_sync.add_argument("--remote-host", default=None)
    p_sync.add_argument("--ssh-opts", default="")
    p_sync.add_argument("--remote-sudo", action="store_true")
    p_sync.add_argument("--workers", type=int, default=4)
    p_sync.add_argument("--verify-source", action="store_true")

    p_idx = sub.add_parser("index-build", help="Incrementally index archive catalog & .sqsh.index.tsv.gz into SQLite FTS5")
    p_idx.add_argument("--db-path", required=True)
    p_idx.add_argument("--work-db", default="", help="Optional WAL incremental work db path")
    p_idx.add_argument("--catalog-csv", default="")
    p_idx.add_argument("--dossier-csv", default="", help="Optional Class B & ARGO-hold dossier CSV")
    p_idx.add_argument("--roots", required=True)
    p_idx.add_argument("--privacy-paths", default="")
    p_idx.add_argument("--max-depth", type=int, default=5, help="Max directory walk depth under each root")

    args = parser.parse_args()
    if args.command == "pack":
        return cmd_pack(args)
    if args.command == "consolidate":
        return cmd_consolidate(args)
    if args.command == "repack-tar":
        return cmd_repack_tar(args)
    if args.command == "sync-class-a":
        return cmd_sync_class_a(args)
    if args.command == "index-build":
        return cmd_index_build(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
