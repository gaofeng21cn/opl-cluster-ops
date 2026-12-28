#!/usr/bin/env python3
"""[DEPRECATED] Legacy v1 streaming sharded tar archive tool.

Replaced by `scripts/opl-archive.py` (SquashFS v2: -b 1M -noI -noD -noF -noX on
OpenZFS lz4 + 1M recordsize, single-pass `unsquashfs -lln` indexing & Apptainer
--overlay native mounting). Kept only for historical audit / backward-compat tests.
"""

import os as _opl_os, sys as _opl_sys
for _opl_d in (_opl_os.path.dirname(_opl_os.path.abspath(__file__)), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), _opl_os.path.join(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))), 'telemetry'), _opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.dirname(_opl_os.path.abspath(__file__))))):
    if _opl_os.path.isdir(_opl_d) and _opl_d not in _opl_sys.path:
        _opl_sys.path.insert(0, _opl_d)

import argparse
import concurrent.futures
import datetime
import fnmatch
import gzip
import hashlib
import os
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading

CHUNK_SIZE = 4 * 1024 * 1024
INDEX_CLEAR_INTERVAL = 5000
GIB = 1024 * 1024 * 1024
DEFAULT_EXCLUDE_GLOBS = (
    "DONE*,VERIFY*,SHA256*,PURGE*,INCIDENT_RECORD*,CONSOLIDATED*,"
    "归档说明.md,ARCHIVE_PACK_MANIFEST.md,stats.*,*.log,RESTORE.*"
)

_PRINT_LOCK = threading.Lock()


def log(msg):
    ts = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    with _PRINT_LOCK:
        sys.stdout.write("[{}] {}\n".format(ts, msg))
        sys.stdout.flush()


def parse_ssh_opts(ssh_opts_str):
    if not ssh_opts_str:
        return []
    return shlex.split(ssh_opts_str)


def run_remote_cmd(remote_host, ssh_opts_list, cmd_str, input_bytes=None, use_stdin=False):
    ssh_cmd = ["ssh"]
    if not use_stdin:
        ssh_cmd.append("-n")
    ssh_cmd.extend(ssh_opts_list)
    ssh_cmd.append(remote_host)
    ssh_cmd.append(cmd_str)
    proc = subprocess.Popen(
        ssh_cmd,
        stdin=subprocess.PIPE if use_stdin else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    out, err = proc.communicate(input=input_bytes)
    if proc.returncode != 0:
        raise RuntimeError(
            "Remote command failed (rc={}): {}\nstderr: {}".format(
                proc.returncode,
                cmd_str,
                err.decode("utf-8", errors="replace"),
            )
        )
    return out


def list_top_items(src_dir, remote_host, ssh_opts_list, remote_sudo):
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
    cmd = "{}python3 -c {} {}".format(
        prefix, shlex.quote(py_code), shlex.quote(src_dir)
    )
    raw = run_remote_cmd(remote_host, ssh_opts_list, cmd)
    if not raw:
        return []
    parts = raw.split(b"\0")
    return [p.decode("utf-8", errors="surrogateescape") for p in parts if p]


def filter_items(items, only_items_str, skip_items_str):
    res = list(items)
    if only_items_str:
        wanted = set([x for x in only_items_str.split(",") if x != ""])
        missing = sorted(list(wanted - set(res)))
        if missing:
            raise RuntimeError(
                "Requested --only-items not found in source directory: {}".format(
                    ", ".join(missing)
                )
            )
        res = [x for x in res if x in wanted]
    if skip_items_str:
        skipped = set([x for x in skip_items_str.split(",") if x != ""])
        res = [x for x in res if x not in skipped]
    return res


def scan_items_stats_local(src_dir, items):
    seen_inodes = set()
    unique_inodes = 0
    unique_bytes = 0
    total_paths = 0
    all_path_bytes = 0

    for item in items:
        p = os.path.join(src_dir, item)
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            continue
        if stat.S_ISREG(st.st_mode):
            total_paths += 1
            all_path_bytes += st.st_size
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
                    key = (fst.st_dev, fst.st_ino)
                    if key not in seen_inodes:
                        seen_inodes.add(key)
                        unique_inodes += 1
                        unique_bytes += fst.st_size

    return {
        "unique_inodes": unique_inodes,
        "unique_bytes": unique_bytes,
        "total_paths": total_paths,
        "all_path_bytes": all_path_bytes,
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


def resolve_shards(shards_arg, src_dir, items, remote_host, ssh_opts_list, remote_sudo, precomputed_stats=None):
    s = str(shards_arg).strip().lower()
    if s != "auto":
        n = int(s)
        if n < 1:
            raise ValueError("--shards must be >= 1 or 'auto'")
        return n, precomputed_stats

    if len(items) <= 1:
        return 1, precomputed_stats

    stats = precomputed_stats
    if stats is None:
        stats = scan_items_stats(src_dir, items, remote_host, ssh_opts_list, remote_sudo)
    est_bytes = stats["unique_bytes"]
    if est_bytes < 250 * GIB:
        return 1, stats
    n = max(2, int((est_bytes + 199 * GIB) // (200 * GIB)))
    n = min(8, len(items), n)
    return n, stats


def assign_shards(items, shards, prefix):
    if shards < 1:
        raise ValueError("--shards must be >= 1")
    if not items:
        return []
    if shards == 1:
        return [(prefix, list(items))]
    actual_shards = min(shards, len(items))
    buckets = [[] for _ in range(actual_shards)]
    for idx, item in enumerate(items):
        buckets[idx % actual_shards].append(item)
    width = max(2, len(str(actual_shards)))
    result = []
    for i, bucket in enumerate(buckets, 1):
        slug = "{}.part{}".format(prefix, str(i).zfill(width))
        result.append((slug, bucket))
    return result


def get_compress_ext_and_cmd(compress):
    if compress == "none":
        return ".tar", None
    if compress == "zstd":
        return ".tar.zst", "zstd -T0 -3 -c"
    if compress == "gzip":
        return ".tar.gz", "gzip"
    raise ValueError("Unsupported compress mode: {}".format(compress))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            buf = fh.read(CHUNK_SIZE)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def parse_done_shard(ok_path):
    data = {}
    with open(ok_path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read().strip()
    for token in text.split():
        if "=" in token:
            k, v = token.split("=", 1)
            data[k] = v
    return data


def _format_tar_type(member):
    if member.isreg():
        return "f"
    if member.isdir():
        return "d"
    if member.issym():
        return "l"
    if member.islnk():
        return "h"
    return "o"


def verify_and_index_tar(part_path, compress, index_gz_path):
    reg_files = 0
    reg_bytes = 0
    hardlinks = 0
    symlinks = 0
    total_members = 0

    tmp_index = index_gz_path + ".tmp.{}".format(os.getpid())
    zstd_proc = None
    tf = None

    try:
        if compress == "zstd":
            zstd_bin = shutil.which("zstd")
            if not zstd_bin:
                raise RuntimeError("zstd binary required to verify .tar.zst archive")
            zstd_proc = subprocess.Popen(
                [zstd_bin, "-dc", part_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            tf = tarfile.open(fileobj=zstd_proc.stdout, mode="r|")
        elif compress == "gzip":
            tf = tarfile.open(name=part_path, mode="r|gz")
        else:
            tf = tarfile.open(name=part_path, mode="r|")

        with gzip.open(tmp_index, "wb") as gz:
            for member in tf:
                total_members += 1
                mtype = _format_tar_type(member)
                if member.isreg():
                    reg_files += 1
                    reg_bytes += member.size
                elif member.islnk():
                    hardlinks += 1
                elif member.issym():
                    symlinks += 1
                mtime_iso = datetime.datetime.fromtimestamp(
                    int(member.mtime)
                ).strftime("%Y-%m-%dT%H:%M:%S")
                line = "{}\t{}\t{}\t{}\n".format(
                    mtype, member.size, mtime_iso, member.name
                )
                gz.write(line.encode("utf-8", errors="surrogateescape"))
                if total_members % INDEX_CLEAR_INTERVAL == 0:
                    tf.members.clear()
    finally:
        if tf is not None:
            try:
                tf.close()
            except Exception:
                pass
        if zstd_proc is not None:
            rc = zstd_proc.wait()
            stderr_out = zstd_proc.stderr.read().decode("utf-8", errors="replace")
            if rc != 0:
                if os.path.exists(tmp_index):
                    os.remove(tmp_index)
                raise RuntimeError(
                    "zstd decompression verification failed (rc={}): {}".format(
                        rc, stderr_out
                    )
                )

    os.replace(tmp_index, index_gz_path)
    return {
        "reg_files": reg_files,
        "reg_bytes": reg_bytes,
        "hardlinks": hardlinks,
        "symlinks": symlinks,
        "total_members": total_members,
    }


def _stream_local_shard(src_dir, items, part_path, compress):
    tmp_list = part_path + ".list.nul"
    with open(tmp_list, "wb") as lf:
        lf.write(b"\0".join(x.encode("utf-8", errors="surrogateescape") for x in items))

    tar_proc = None
    comp_proc = None
    try:
        tar_cmd = ["tar", "--numeric-owner", "-cf", "-", "-C", src_dir, "--null", "-T", tmp_list]
        if compress == "none":
            tar_proc = subprocess.Popen(
                tar_cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            stream_stdout = tar_proc.stdout
        else:
            if compress == "zstd":
                comp_bin = shutil.which("zstd")
                if not comp_bin:
                    raise RuntimeError("zstd binary not found locally")
                comp_cmd = [comp_bin, "-T0", "-3", "-c"]
            else:
                pigz_bin = shutil.which("pigz")
                if pigz_bin:
                    comp_cmd = [pigz_bin, "-p", "8", "-1", "-c"]
                else:
                    comp_cmd = ["gzip", "-1", "-c"]
            tar_proc = subprocess.Popen(
                tar_cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            comp_proc = subprocess.Popen(
                comp_cmd,
                stdin=tar_proc.stdout,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            tar_proc.stdout.close()
            stream_stdout = comp_proc.stdout

        h = hashlib.sha256()
        with open(part_path, "wb") as out_fh:
            while True:
                buf = stream_stdout.read(CHUNK_SIZE)
                if not buf:
                    break
                h.update(buf)
                out_fh.write(buf)
            out_fh.flush()
            os.fsync(out_fh.fileno())

        stream_stdout.close()
        if comp_proc is not None:
            comp_rc = comp_proc.wait()
            comp_err = comp_proc.stderr.read().decode("utf-8", errors="replace")
            if comp_rc != 0:
                raise RuntimeError("Local compression failed (rc={}): {}".format(comp_rc, comp_err))
        tar_rc = tar_proc.wait()
        tar_err = tar_proc.stderr.read().decode("utf-8", errors="replace")
        if tar_rc != 0:
            raise RuntimeError("Local tar failed (rc={}): {}".format(tar_rc, tar_err))
        return h.hexdigest()
    finally:
        if os.path.exists(tmp_list):
            try:
                os.remove(tmp_list)
            except Exception:
                pass


_REMOTE_WRAPPER = r"""
import hashlib, os, shutil, subprocess, sys
src_dir, compress, sha_receipt = sys.argv[1], sys.argv[2], sys.argv[3]
raw_list = sys.stdin.buffer.read()
if not raw_list:
    sys.stderr.write("Empty item list on stdin\n")
    sys.exit(2)
list_path = "/tmp/.asp_list_{}.nul".format(os.getpid())
if os.path.exists(sha_receipt):
    os.remove(sha_receipt)
tar_proc = None
comp_proc = None
try:
    with open(list_path, "wb") as lf:
        lf.write(raw_list)
    tar_cmd = ["tar", "--numeric-owner", "-cf", "-", "-C", src_dir, "--null", "-T", list_path]
    if compress == "none":
        tar_proc = subprocess.Popen(tar_cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stream = tar_proc.stdout
    else:
        if compress == "zstd":
            b = shutil.which("zstd")
            if not b:
                raise RuntimeError("zstd not found on remote")
            cc = [b, "-T0", "-3", "-c"]
        else:
            b = shutil.which("pigz")
            cc = [b, "-p", "8", "-1", "-c"] if b else ["gzip", "-1", "-c"]
        tar_proc = subprocess.Popen(tar_cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        comp_proc = subprocess.Popen(cc, stdin=tar_proc.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        tar_proc.stdout.close()
        stream = comp_proc.stdout
    h = hashlib.sha256()
    out_buf = sys.stdout.buffer
    while True:
        chunk = stream.read(4194304)
        if not chunk:
            break
        h.update(chunk)
        out_buf.write(chunk)
    out_buf.flush()
    stream.close()
    if comp_proc is not None:
        crc = comp_proc.wait()
        cerr = comp_proc.stderr.read().decode("utf-8", errors="replace")
        if crc != 0:
            sys.stderr.write("remote compress rc={}: {}\n".format(crc, cerr))
            sys.exit(crc)
    trc = tar_proc.wait()
    terr = tar_proc.stderr.read().decode("utf-8", errors="replace")
    if trc != 0:
        sys.stderr.write("remote tar rc={}: {}\n".format(trc, terr))
        sys.exit(trc)
    tmp_sha = sha_receipt + ".tmp"
    with open(tmp_sha, "w", encoding="utf-8") as sf:
        sf.write(h.hexdigest() + "\n")
    os.replace(tmp_sha, sha_receipt)
finally:
    if os.path.exists(list_path):
        try:
            os.remove(list_path)
        except Exception:
            pass
"""


def _stream_remote_shard(src_dir, items, part_path, compress, remote_host, ssh_opts_list, remote_sudo, slug):
    safe_slug = re.sub(r"[^A-Za-z0-9._-]", "_", slug)
    sha_receipt = "/tmp/.asp_sha_{}_{}.txt".format(os.getpid(), safe_slug)
    prefix = "sudo -n " if remote_sudo else ""
    remote_cmd = "{}python3 -c {} {} {} {}".format(
        prefix,
        shlex.quote(_REMOTE_WRAPPER),
        shlex.quote(src_dir),
        shlex.quote(compress),
        shlex.quote(sha_receipt),
    )
    ssh_cmd = ["ssh"] + ssh_opts_list + [remote_host, remote_cmd]
    list_bytes = b"\0".join(x.encode("utf-8", errors="surrogateescape") for x in items)

    proc = subprocess.Popen(
        ssh_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    stderr_chunks = []

    def _drain_stderr():
        while True:
            b = proc.stderr.read(4096)
            if not b:
                break
            stderr_chunks.append(b)

    t_err = threading.Thread(target=_drain_stderr, daemon=True)
    t_err.start()

    try:
        proc.stdin.write(list_bytes)
        proc.stdin.close()
    except BrokenPipeError:
        pass

    recv_h = hashlib.sha256()
    with open(part_path, "wb") as out_fh:
        while True:
            buf = proc.stdout.read(CHUNK_SIZE)
            if not buf:
                break
            recv_h.update(buf)
            out_fh.write(buf)
        out_fh.flush()
        os.fsync(out_fh.fileno())

    proc.stdout.close()
    rc = proc.wait()
    t_err.join(timeout=10)
    err_str = b"".join(stderr_chunks).decode("utf-8", errors="replace")

    if rc != 0:
        cleanup_cmd = "{}rm -f {}".format(prefix, shlex.quote(sha_receipt))
        try:
            run_remote_cmd(remote_host, ssh_opts_list, cleanup_cmd)
        except Exception:
            pass
        raise RuntimeError(
            "Remote stream failed for {} (rc={}): {}".format(slug, rc, err_str)
        )

    fetch_cmd = "{}bash -c {}".format(
        prefix,
        shlex.quote("cat {r} && rm -f {r}".format(r=shlex.quote(sha_receipt))),
    )
    src_sha = run_remote_cmd(remote_host, ssh_opts_list, fetch_cmd).decode("utf-8").strip()
    recv_sha = recv_h.hexdigest()
    if not src_sha or src_sha != recv_sha:
        raise RuntimeError(
            "End-to-end SHA-256 mismatch during transfer of {}: src={} recv={}".format(
                slug, src_sha, recv_sha
            )
        )
    return src_sha


def process_one_shard(
    slug,
    items,
    src_dir,
    dst_dir,
    compress,
    remote_host,
    ssh_opts_list,
    remote_sudo,
    verify_source=False,
):
    ext, _ = get_compress_ext_and_cmd(compress)
    archive_name = "{}{}".format(slug, ext)
    final_path = os.path.join(dst_dir, archive_name)
    part_path = final_path + ".part"
    sha_path = final_path + ".sha256"
    index_gz_path = final_path + ".index.tsv.gz"
    ok_path = os.path.join(dst_dir, "DONE_SHARD.{}.ok".format(slug))

    if os.path.isfile(ok_path) and os.path.isfile(final_path):
        info = parse_done_shard(ok_path)
        files = int(info["FILES"])
        hardlinks = int(info.get("HARDLINKS", 0))
        total_paths = int(info.get("TOTAL_PATHS", files + hardlinks))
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
            "sha256": info["SHA256"],
            "archive_bytes": os.path.getsize(final_path),
            "skipped": True,
        }

    if os.path.exists(part_path):
        os.remove(part_path)

    t0 = datetime.datetime.now()
    log("START shard {} ({} top-level items, compress={})".format(slug, len(items), compress))

    src_stats = None
    if verify_source:
        src_stats = scan_items_stats(
            src_dir, items, remote_host, ssh_opts_list, remote_sudo
        )

    if remote_host:
        stream_sha = _stream_remote_shard(
            src_dir, items, part_path, compress, remote_host, ssh_opts_list, remote_sudo, slug
        )
    else:
        stream_sha = _stream_local_shard(src_dir, items, part_path, compress)

    disk_sha = sha256_file(part_path)
    if stream_sha != disk_sha:
        raise RuntimeError(
            "Disk readback SHA-256 mismatch on {}: stream={} disk={}".format(
                part_path, stream_sha, disk_sha
            )
        )

    stats = verify_and_index_tar(part_path, compress, index_gz_path)
    archive_bytes = os.path.getsize(part_path)
    total_paths = stats["reg_files"] + stats["hardlinks"]

    if src_stats is not None:
        if (
            stats["reg_files"] != src_stats["unique_inodes"]
            or stats["reg_bytes"] != src_stats["unique_bytes"]
            or total_paths != src_stats["total_paths"]
        ):
            raise RuntimeError(
                "Source parity mismatch on {}: tar(reg={}, reg_bytes={}, hardlinks={}, paths={}) "
                "!= src(unique={}, unique_bytes={}, paths={})".format(
                    slug,
                    stats["reg_files"],
                    stats["reg_bytes"],
                    stats["hardlinks"],
                    total_paths,
                    src_stats["unique_inodes"],
                    src_stats["unique_bytes"],
                    src_stats["total_paths"],
                )
            )

    tmp_sha = sha_path + ".tmp.{}".format(os.getpid())
    with open(tmp_sha, "w", encoding="utf-8") as sf:
        sf.write("{}  {}\n".format(disk_sha, archive_name))
    os.replace(tmp_sha, sha_path)
    os.replace(part_path, final_path)

    for p in (final_path, sha_path, index_gz_path):
        mode = os.stat(p).st_mode
        os.chmod(p, mode & ~0o222)

    done_at = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    tmp_ok = ok_path + ".tmp.{}".format(os.getpid())
    with open(tmp_ok, "w", encoding="utf-8") as okf:
        okf.write(
            "DONE_AT={} SHARD={} FILES={} HARDLINKS={} TOTAL_PATHS={} BYTES={} SYMLINKS={} SHA256={} ARCHIVE={}\n".format(
                done_at,
                slug,
                stats["reg_files"],
                stats["hardlinks"],
                total_paths,
                stats["reg_bytes"],
                stats["symlinks"],
                disk_sha,
                archive_name,
            )
        )
    os.replace(tmp_ok, ok_path)

    elapsed = max(0.1, (datetime.datetime.now() - t0).total_seconds())
    rate_mb = archive_bytes / (1024.0 * 1024.0) / elapsed
    log(
        "DONE shard {} -> {} ({} unique files, {} hardlinks, {} B payload, {} B archive, {:.1f} MB/s in {:.1f}s)".format(
            slug,
            archive_name,
            stats["reg_files"],
            stats["hardlinks"],
            stats["reg_bytes"],
            archive_bytes,
            rate_mb,
            elapsed,
        )
    )

    return {
        "slug": slug,
        "archive_name": archive_name,
        "files": stats["reg_files"],
        "bytes": stats["reg_bytes"],
        "hardlinks": stats["hardlinks"],
        "total_paths": total_paths,
        "sha256": disk_sha,
        "archive_bytes": archive_bytes,
        "skipped": False,
    }


def write_manifest_and_summary(dst_dir, prefix, src_dir, remote_host, compress, shard_results, title):
    total_files = sum(r["files"] for r in shard_results)
    total_bytes = sum(r["bytes"] for r in shard_results)
    total_hardlinks = sum(r["hardlinks"] for r in shard_results)
    total_paths = sum(r.get("total_paths", r["files"] + r["hardlinks"]) for r in shard_results)
    total_archive_bytes = sum(r["archive_bytes"] for r in shard_results)
    ext, _ = get_compress_ext_and_cmd(compress)

    summary_path = os.path.join(dst_dir, "{}.PACK_SUMMARY.ok".format(prefix))
    tmp_sum = summary_path + ".tmp.{}".format(os.getpid())
    done_at = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    with open(tmp_sum, "w", encoding="utf-8") as sf:
        sf.write(
            "DONE_AT={} PREFIX={} SHARDS={} TOTAL_FILES={} TOTAL_HARDLINKS={} TOTAL_PATHS={} TOTAL_BYTES={} ARCHIVE_BYTES={}\n".format(
                done_at,
                prefix,
                len(shard_results),
                total_files,
                total_hardlinks,
                total_paths,
                total_bytes,
                total_archive_bytes,
            )
        )
    os.replace(tmp_sum, summary_path)

    manifest_path = os.path.join(dst_dir, "ARCHIVE_PACK_MANIFEST.md")
    if len(shard_results) > 0:
        sample_arc = shard_results[0]["archive_name"]
    else:
        sample_arc = prefix + ext

    if compress == "zstd":
        extract_flag = "--zstd -xf"
    elif compress == "gzip":
        extract_flag = "-zxf"
    else:
        extract_flag = "-xf"

    src_label = "{}:{}".format(remote_host, src_dir) if remote_host else src_dir
    heading = title if title else "{} 分片流式打包归档清单".format(prefix)

    lines = [
        "# {}".format(heading),
        "",
        "- **生成时间**：{}".format(done_at),
        "- **源目录**：`{}`".format(src_label),
        "- **打包前缀**：`{}`（分片数 `{}`，压缩 `{}`）".format(prefix, len(shard_results), compress),
        "- **精确载荷汇总**：`{:,}` 个唯一常规文件（含硬链接总路径 `{:,}`，硬链接 `{}`）/ `{:,}` B（`{:.2f} GiB`），归档总占盘 `{:.2f} GiB`".format(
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
        "| 分片 | 归档文件 | 唯一文件数 | 硬链接 | 原始字节数 | 包体积 | SHA-256 |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    for r in shard_results:
        lines.append(
            "| `{}` | `{}` | {:,} | {} | {:,} | {:.2f} GiB | `{}` |".format(
                r["slug"],
                r["archive_name"],
                r["files"],
                r["hardlinks"],
                r["bytes"],
                r["archive_bytes"] / (1024.0 ** 3),
                r["sha256"],
            )
        )

    lines.extend([
        "",
        "## 不解压检索与取回命令",
        "",
        "```bash",
        "# 1. 不解压检索具体文件或子目录所在分片（明细均在 .index.tsv.gz 与 .shard_map.tsv）",
        "zgrep -i \"<关键字>\" ./*.index.tsv.gz",
        "",
        "# 2. 校验完整性",
        "sha256sum -c ./*.sha256",
        "",
        "# 3. 按需提取单个子目录或整包解压到目标目录",
        "tar {} \"{}\" -C <目标目录> \"<索引中查到的相对路径>\"".format(extract_flag, sample_arc),
        "for f in ./*{}; do tar {} \"$f\" -C <目标目录>; done".format(ext, extract_flag),
        "```",
        "",
        "> 索引与分片映射仅存本目录 `*.index.tsv.gz` 与 `*.shard_map.tsv`。",
        "",
    ])

    tmp_man = manifest_path + ".tmp.{}".format(os.getpid())
    with open(tmp_man, "w", encoding="utf-8") as mf:
        mf.write("\n".join(lines))
    os.replace(tmp_man, manifest_path)
    return {
        "total_files": total_files,
        "total_hardlinks": total_hardlinks,
        "total_paths": total_paths,
        "total_bytes": total_bytes,
        "total_archive_bytes": total_archive_bytes,
    }


def _run_pack_pipeline(
    src_dir,
    dst_dir,
    prefix,
    items,
    shards_arg,
    workers,
    compress,
    remote_host=None,
    ssh_opts_str="",
    remote_sudo=False,
    verify_source=False,
    title=None,
    precomputed_stats=None,
):
    if workers < 1 or workers > 4:
        raise ValueError("--workers must be between 1 and 4")
    os.makedirs(dst_dir, exist_ok=True)
    ssh_opts_list = parse_ssh_opts(ssh_opts_str)

    shards_num, _ = resolve_shards(
        shards_arg, src_dir, items, remote_host, ssh_opts_list, remote_sudo, precomputed_stats
    )
    shards_spec = assign_shards(items, shards_num, prefix)
    map_path = os.path.join(dst_dir, "{}.shard_map.tsv".format(prefix))
    tmp_map = map_path + ".tmp.{}".format(os.getpid())
    with open(tmp_map, "w", encoding="utf-8", errors="surrogateescape") as mf:
        for slug, bucket in shards_spec:
            for item in bucket:
                mf.write("{}\t{}\n".format(slug, item))
    os.replace(tmp_map, map_path)

    log(
        "Packing {} ({} top items -> {} shards, workers={}, compress={}, verify_source={}) into {}".format(
            src_dir, len(items), len(shards_spec), workers, compress, verify_source, dst_dir
        )
    )

    results_by_slug = {}
    if workers == 1 or len(shards_spec) == 1:
        for slug, bucket in shards_spec:
            res = process_one_shard(
                slug,
                bucket,
                src_dir,
                dst_dir,
                compress,
                remote_host,
                ssh_opts_list,
                remote_sudo,
                verify_source=verify_source,
            )
            results_by_slug[slug] = res
    else:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            fut_map = {}
            for slug, bucket in shards_spec:
                fut = pool.submit(
                    process_one_shard,
                    slug,
                    bucket,
                    src_dir,
                    dst_dir,
                    compress,
                    remote_host,
                    ssh_opts_list,
                    remote_sudo,
                    verify_source,
                )
                fut_map[fut] = slug
            for fut in concurrent.futures.as_completed(fut_map):
                res = fut.result()
                results_by_slug[res["slug"]] = res

    ordered_results = [results_by_slug[slug] for slug, _ in shards_spec]
    summary = write_manifest_and_summary(
        dst_dir, prefix, src_dir, remote_host, compress, ordered_results, title
    )
    summary["shards"] = len(ordered_results)
    log(
        "COMPLETE prefix={} files={} paths={} hardlinks={} bytes={}".format(
            prefix,
            summary["total_files"],
            summary["total_paths"],
            summary["total_hardlinks"],
            summary["total_bytes"],
        )
    )
    return summary


def cmd_pack(args):
    src_dir = os.path.normpath(args.src_dir)
    dst_dir = os.path.abspath(args.dst_dir)
    ssh_opts_list = parse_ssh_opts(args.ssh_opts)

    all_items = list_top_items(src_dir, args.remote_host, ssh_opts_list, args.remote_sudo)
    items = filter_items(all_items, args.only_items, args.skip_items)
    if not items:
        raise RuntimeError("No items selected to pack in {}".format(src_dir))

    _run_pack_pipeline(
        src_dir=src_dir,
        dst_dir=dst_dir,
        prefix=args.prefix,
        items=items,
        shards_arg=args.shards,
        workers=args.workers,
        compress=args.compress,
        remote_host=args.remote_host,
        ssh_opts_str=args.ssh_opts,
        remote_sudo=args.remote_sudo,
        verify_source=args.verify_source,
        title=args.title,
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
                dst = os.lstat(dp)
                os.chmod(dp, dst.st_mode | 0o700)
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
        pst = os.lstat(path)
        os.chmod(path, pst.st_mode & ~0o222)
    except Exception:
        pass


def _remove_tree_fast(path):
    ionice_bin = shutil.which("ionice")
    cmd = [ionice_bin, "-c3", "rm", "-rf", path] if ionice_bin else ["rm", "-rf", path]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    _, err = proc.communicate()
    if proc.returncode != 0:
        raise RuntimeError("Failed removing {}: {}".format(
            path, err.decode("utf-8", errors="replace")
        ))


def cmd_consolidate(args):
    target_dir = os.path.abspath(args.target_dir)
    if not os.path.isdir(target_dir):
        raise RuntimeError("Target directory does not exist: {}".format(target_dir))

    ok_marker = os.path.join(target_dir, "CONSOLIDATED_TO_PACK.ok")
    if os.path.isfile(ok_marker):
        info = parse_done_shard(ok_marker)
        log("SKIP already consolidated {} (UNIQUE_FILES={} TOTAL_PATHS={} UNIQUE_BYTES={})".format(
            target_dir,
            info.get("UNIQUE_FILES", "?"),
            info.get("TOTAL_PATHS", "?"),
            info.get("UNIQUE_BYTES", "?"),
        ))
        return 0

    exclude_globs = [g.strip() for g in (args.exclude_glob or "").split(",") if g.strip()]
    out_subdir = args.out_subdir.strip("/ ")
    if not out_subdir:
        raise ValueError("--out-subdir cannot be empty")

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
        with open(tmp_ok, "w", encoding="utf-8") as okf:
            okf.write(
                "DONE_AT={} PREFIX={} UNIQUE_FILES=0 TOTAL_PATHS=0 UNIQUE_BYTES=0 SHARDS=0 PACK_DIR=none\n".format(
                    done_at, args.prefix
                )
            )
        os.replace(tmp_ok, ok_marker)
        if need_restore_ro:
            os.chmod(target_dir, orig_mode & ~0o222)
        log("COMPLETE consolidate {} (0 loose items, marker written)".format(target_dir))
        return 0

    out_dir = os.path.join(target_dir, out_subdir)
    os.makedirs(out_dir, exist_ok=True)
    # Ensure out_dir writable in case resuming an interrupted run
    os.chmod(out_dir, os.stat(out_dir).st_mode | 0o700)

    log("CONSOLIDATE {} ({} loose items -> {}/{})".format(
        target_dir, len(loose_items), target_dir, out_subdir
    ))
    src_total_stats = scan_items_stats_local(target_dir, loose_items)

    summary = _run_pack_pipeline(
        src_dir=target_dir,
        dst_dir=out_dir,
        prefix=args.prefix,
        items=loose_items,
        shards_arg=args.shards,
        workers=args.workers,
        compress=args.compress,
        remote_host=None,
        ssh_opts_str="",
        remote_sudo=False,
        verify_source=True,
        title=args.title or "{} 存量归档统一分片打包清单".format(args.prefix),
        precomputed_stats=src_total_stats,
    )

    if summary["total_paths"] != src_total_stats["total_paths"]:
        raise RuntimeError(
            "Total path count mismatch after consolidate of {}: packed_paths={} != src_paths={}".format(
                target_dir, summary["total_paths"], src_total_stats["total_paths"]
            )
        )

    _lock_dir_ro_shallow(out_dir)
    os.sync()

    done_at = datetime.datetime.now().strftime("%Y-%m-%dT%H:%M:%S")
    tmp_ok = ok_marker + ".tmp.{}".format(os.getpid())
    with open(tmp_ok, "w", encoding="utf-8") as okf:
        okf.write(
            "DONE_AT={} PREFIX={} UNIQUE_FILES={} TOTAL_PATHS={} HARDLINKS={} UNIQUE_BYTES={} SHARDS={} PACK_DIR={}\n".format(
                done_at,
                args.prefix,
                summary["total_files"],
                summary["total_paths"],
                summary["total_hardlinks"],
                summary["total_bytes"],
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
                trash_dst = os.path.join(
                    trash_root, "{}.{}.{}".format(safe, os.getpid(), id(item))
                )
                try:
                    os.replace(item_path, trash_dst)
                    _remove_tree_fast(trash_dst)
                    continue
                except OSError:
                    pass
            _remove_tree_fast(item_path)
        log("PURGED {} loose item(s) from {}".format(len(loose_items), target_dir))

    # Lock top-level directory read-only so Class B archive remains uniformly immutable
    final_top_mode = orig_mode & ~0o222
    if not (final_top_mode & 0o500):
        final_top_mode = 0o555
    os.chmod(target_dir, final_top_mode)
    os.sync()
    log("COMPLETE consolidate {} -> {}/ (locked RO)".format(target_dir, out_subdir))
    return 0


def run_self_test():
    tmp_root = tempfile.mkdtemp(prefix="asp_selftest_")
    try:
        src = os.path.join(tmp_root, "src")
        dst = os.path.join(tmp_root, "dst")
        os.makedirs(src)

        test_entries = [
            ("alpha dir/sub file 1.txt", b"hello world " * 100),
            ("测试 中文 目录/图片 01.jpg", b"\xff\xd8\xff\xe0" + os.urandom(2048)),
            ("beta/data.bin", os.urandom(4096)),
            ("gamma with space.dat", b"1234567890" * 50),
        ]
        expected_bytes = 0
        for rel, payload in test_entries:
            fp = os.path.join(src, rel)
            os.makedirs(os.path.dirname(fp), exist_ok=True)
            with open(fp, "wb") as fh:
                fh.write(payload)
            expected_bytes += len(payload)

        # 1. Test pack with 2 shards + 2 workers + --verify-source
        _run_pack_pipeline(
            src_dir=src,
            dst_dir=dst,
            prefix="unit_test",
            items=sorted(os.listdir(src)),
            shards_arg="2",
            workers=2,
            compress="none",
            verify_source=True,
            title="Self Test Pack",
        )

        sum_file = os.path.join(dst, "unit_test.PACK_SUMMARY.ok")
        assert os.path.isfile(sum_file), "Missing PACK_SUMMARY.ok"
        summary = parse_done_shard(sum_file)
        assert int(summary["TOTAL_FILES"]) == len(test_entries), summary
        assert int(summary["TOTAL_BYTES"]) == expected_bytes, summary

        idx_hits = 0
        for p_idx in ("01", "02"):
            arc = os.path.join(dst, "unit_test.part{}.tar".format(p_idx))
            sha_f = arc + ".sha256"
            idx_f = arc + ".index.tsv.gz"
            assert os.path.isfile(arc) and os.path.isfile(sha_f) and os.path.isfile(idx_f)
            expected_hash = open(sha_f, "r", encoding="utf-8").read().split()[0]
            assert sha256_file(arc) == expected_hash
            with gzip.open(idx_f, "rb") as gz:
                txt = gz.read().decode("utf-8")
                if "图片 01.jpg" in txt:
                    idx_hits += 1
        assert idx_hits == 1, "Chinese filename with space missing from index"

        # 2. Test idempotent rerun
        _run_pack_pipeline(
            src_dir=src,
            dst_dir=dst,
            prefix="unit_test",
            items=sorted(os.listdir(src)),
            shards_arg="2",
            workers=2,
            compress="none",
            verify_source=True,
        )

        # 3. Test hardlink-aware consolidate --purge-loose on a read-only locked archive
        cons_dir = os.path.join(tmp_root, "archive_case_ro")
        trash_dir = os.path.join(tmp_root, "trash")
        os.makedirs(os.path.join(cons_dir, "conda_env/pkgs"))
        os.makedirs(os.path.join(cons_dir, "conda_env/bin"))
        orig_lib = os.path.join(cons_dir, "conda_env/pkgs/libfoo.so")
        hard_lib = os.path.join(cons_dir, "conda_env/bin/libfoo.so")
        payload_lib = b"ELF_HARDLINK_TEST_" + os.urandom(3000)
        with open(orig_lib, "wb") as lf:
            lf.write(payload_lib)
        os.link(orig_lib, hard_lib)
        with open(os.path.join(cons_dir, "data_file.bin"), "wb") as df:
            df.write(b"DATA_PAYLOAD_12345")
        # Metadata markers that must be preserved untouched
        for mf, mc in (("DONE.case.ok", "DONE_AT=2026-12-13\n"), ("VERIFY.case.txt", "PARITY OK\n")):
            with open(os.path.join(cons_dir, mf), "w", encoding="utf-8") as fh:
                fh.write(mc)
        # Lock entire cons_dir read-only (simulating Gate 3 chmod -R a-w)
        for dp, dns, fns in os.walk(cons_dir):
            for fn in fns:
                os.chmod(os.path.join(dp, fn), 0o444)
            for dn in dns:
                os.chmod(os.path.join(dp, dn), 0o555)
        os.chmod(cons_dir, 0o555)

        cons_ns = argparse.Namespace(
            target_dir=cons_dir,
            prefix="case_ro",
            out_subdir="packed",
            shards="auto",
            workers=2,
            compress="none",
            exclude_glob=DEFAULT_EXCLUDE_GLOBS,
            trash_root=trash_dir,
            purge_loose=True,
            title=None,
        )
        cmd_consolidate(cons_ns)

        assert os.path.isfile(os.path.join(cons_dir, "DONE.case.ok")), "Metadata DONE file lost"
        assert os.path.isfile(os.path.join(cons_dir, "VERIFY.case.txt")), "Metadata VERIFY file lost"
        assert os.path.isfile(os.path.join(cons_dir, "CONSOLIDATED_TO_PACK.ok")), "Missing consolidate ok"
        assert not os.path.exists(os.path.join(cons_dir, "conda_env")), "Loose dir not purged"
        assert not os.path.exists(os.path.join(cons_dir, "data_file.bin")), "Loose file not purged"
        cons_info = parse_done_shard(os.path.join(cons_dir, "CONSOLIDATED_TO_PACK.ok"))
        assert int(cons_info["UNIQUE_FILES"]) == 2, cons_info
        assert int(cons_info["HARDLINKS"]) == 1, cons_info
        assert int(cons_info["TOTAL_PATHS"]) == 3, cons_info
        assert int(cons_info["UNIQUE_BYTES"]) == len(payload_lib) + 18, cons_info
        # Rerun consolidate should be idempotent skip
        cmd_consolidate(cons_ns)

        print(
            "PASS archive-stream-pack --self-test (pack 2-shard/2-worker + hardlinks + consolidate RO --purge-loose + idempotent)"
        )
        return 0
    finally:
        for dp, dns, fns in os.walk(tmp_root):
            try:
                os.chmod(dp, 0o700)
            except Exception:
                pass
            for dn in dns:
                try:
                    os.chmod(os.path.join(dp, dn), 0o700)
                except Exception:
                    pass
            for fn in fns:
                try:
                    os.chmod(os.path.join(dp, fn), 0o600)
                except Exception:
                    pass
        shutil.rmtree(tmp_root, ignore_errors=True)


def main():
    if "--self-test" in sys.argv[1:]:
        return run_self_test()

    parser = argparse.ArgumentParser(
        description="Unified streaming sharded tar archive & consolidate tool."
    )
    sub = parser.add_subparsers(dest="command")

    p_pack = sub.add_parser("pack", help="Stream-pack a directory into sharded archives")
    p_pack.add_argument("--src-dir", required=True, help="Absolute path of source directory")
    p_pack.add_argument("--dst-dir", required=True, help="Destination archive directory")
    p_pack.add_argument("--prefix", required=True, help="Output archive prefix")
    p_pack.add_argument("--remote-host", default=None, help="Optional user@host for remote SSH pull")
    p_pack.add_argument("--ssh-opts", default="", help="Optional SSH options string")
    p_pack.add_argument("--remote-sudo", action="store_true", help="Use sudo -n on remote host")
    p_pack.add_argument("--shards", default="1", help="Number of shards (>=1 or 'auto')")
    p_pack.add_argument("--workers", type=int, default=1, help="Parallel workers (1..4)")
    p_pack.add_argument(
        "--compress",
        choices=["none", "zstd", "gzip"],
        default="none",
        help="Compression mode (default: none)",
    )
    p_pack.add_argument("--skip-items", default=None, help="Comma-separated top-level items to exclude")
    p_pack.add_argument("--only-items", default=None, help="Comma-separated top-level items to include")
    p_pack.add_argument("--verify-source", action="store_true", help="Verify tar counts against source stats")
    p_pack.add_argument("--title", default=None, help="Title for ARCHIVE_PACK_MANIFEST.md")

    p_cons = sub.add_parser("consolidate", help="Convert existing loose archive dir into sharded tar")
    p_cons.add_argument("--target-dir", required=True, help="Existing archive directory to consolidate")
    p_cons.add_argument("--prefix", required=True, help="Output archive prefix")
    p_cons.add_argument("--out-subdir", default="packed", help="Subdir inside target-dir for packs")
    p_cons.add_argument("--shards", default="auto", help="Number of shards (>=1 or 'auto')")
    p_cons.add_argument("--workers", type=int, default=1, help="Parallel workers (1..4)")
    p_cons.add_argument(
        "--compress",
        choices=["none", "zstd", "gzip"],
        default="none",
        help="Compression mode (default: none)",
    )
    p_cons.add_argument("--exclude-glob", default=DEFAULT_EXCLUDE_GLOBS, help="Metadata globs to keep loose")
    p_cons.add_argument("--trash-root", default=None, help="Same-pool trash dir for fast mv+rm")
    p_cons.add_argument("--purge-loose", action="store_true", help="Remove loose originals after full parity")
    p_cons.add_argument("--title", default=None, help="Title for ARCHIVE_PACK_MANIFEST.md")

    args = parser.parse_args()
    if args.command == "pack":
        return cmd_pack(args)
    if args.command == "consolidate":
        return cmd_consolidate(args)
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
