"""Atomic persistence, monotonic state machine, WAL SQLite, and bounded execution primitives.

Implements invariants SM-R1..SM-R3 and SE-R1..SE-R5 using only the Python 3.9+ standard library.
"""

from __future__ import annotations

import collections
import contextlib
import dataclasses
import fcntl
import hashlib
import json
import os
import random
import signal
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Mapping, Optional, Sequence, Set, Tuple, Union


class StateTransitionError(RuntimeError):
    """Raised when a state transition violates guarded transitions or readback verification."""


class TerminalStateSealedError(StateTransitionError):
    """Raised when a late or out-of-order event targets a sealed terminal state (SM-R1)."""


class LeaseConflictError(StateTransitionError):
    """Raised when another active worker holds a valid lease on the state record (SM-R2)."""


@dataclasses.dataclass(frozen=True)
class CommandOutcome:
    argv: Tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    elapsed_sec: float


@contextlib.contextmanager
def FileLock(lock_path: Union[str, Path]) -> Iterator[None]:
    """Exclusive OS-level flock guard for cross-process read-modify-write critical sections (SM-R2)."""
    p = Path(lock_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(p), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _fsync_parent_dir(path: Path) -> None:
    try:
        dir_fd = os.open(str(path.parent), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def atomic_write_bytes(target: Union[str, Path], payload: bytes, mode: int = 0o644) -> Path:
    """Write sibling temp file + flush + fsync + atomic os.replace + parent dir fsync (SM-R2)."""
    dest = Path(target)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(str(tmp_path), str(dest))
        _fsync_parent_dir(dest)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise
    return dest


def atomic_write_text(target: Union[str, Path], content: str, mode: int = 0o644) -> Path:
    return atomic_write_bytes(target, content.encode("utf-8"), mode=mode)


def atomic_write_json(target: Union[str, Path], obj: Any, mode: int = 0o644, sort_keys: bool = True) -> Path:
    rendered = json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=sort_keys) + "\n"
    return atomic_write_text(target, rendered, mode=mode)


def open_wal_sqlite(db_path: Union[str, Path], read_only: bool = False, busy_timeout_ms: int = 5000) -> sqlite3.Connection:
    """Open SQLite with mandatory WAL, synchronous=NORMAL, busy_timeout >= 5000ms, foreign_keys=ON (SE-R3)."""
    p = Path(db_path)
    eff_timeout_ms = max(5000, int(busy_timeout_ms))
    if read_only:
        uri = f"file:{p.as_posix()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=eff_timeout_ms / 1000.0)
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout={eff_timeout_ms};")
        conn.execute("PRAGMA query_only=ON;")
        return conn

    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p), timeout=eff_timeout_ms / 1000.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute(f"PRAGMA busy_timeout={eff_timeout_ms};")
    conn.execute("PRAGMA foreign_keys=ON;")
    return conn


class StatWatermarkCache:
    """Incremental (mtime_ns, size) watermark cache with bounded LRU eviction (SE-R5)."""

    def __init__(self, max_entries: int = 128) -> None:
        self._max_entries = max(4, int(max_entries))
        self._lock = threading.Lock()
        self._entries: "collections.OrderedDict[str, Tuple[Tuple[int, int], Any]]" = collections.OrderedDict()

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def get_or_load(self, path: Union[str, Path], loader: Callable[[Path], Any]) -> Any:
        p = Path(path).resolve()
        st = p.stat()
        sig = (int(st.st_mtime_ns), int(st.st_size))
        key = str(p)
        with self._lock:
            cached = self._entries.get(key)
            if cached is not None and cached[0] == sig:
                self._entries.move_to_end(key)
                return cached[1]
        value = loader(p)
        with self._lock:
            self._entries[key] = (sig, value)
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
        return value


class MonotonicStateStore:
    """WAL SQLite state machine enforcing SM-R1 (single state, terminal seal, monotonic epoch),
    SM-R2 (BEGIN IMMEDIATE single-writer CAS + lease ownership), and SM-R3 (readback receipt before watermark).
    """

    def __init__(
        self,
        db_path: Union[str, Path],
        allowed_transitions: Mapping[str, Set[str]],
        terminal_states: Set[str],
    ) -> None:
        self._db_path = Path(db_path)
        self._allowed = {k: set(v) for k, v in allowed_transitions.items()}
        self._terminals = set(terminal_states)
        self._thread_lock = threading.Lock()
        self._init_schema()

    def _init_schema(self) -> None:
        conn = open_wal_sqlite(self._db_path)
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS state_records (
                    entity_id TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    epoch INTEGER NOT NULL,
                    lease_owner TEXT NOT NULL DEFAULT '',
                    lease_expires_at REAL NOT NULL DEFAULT 0.0,
                    watermark TEXT NOT NULL DEFAULT '',
                    receipt_sha256 TEXT NOT NULL DEFAULT '',
                    payload_json TEXT NOT NULL DEFAULT '{}',
                    updated_at REAL NOT NULL
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_state_records_state_lease ON state_records(state, lease_expires_at);"
            )
            conn.execute("COMMIT;")
        except BaseException:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def get(self, entity_id: str) -> Optional[Dict[str, Any]]:
        conn = open_wal_sqlite(self._db_path)
        try:
            row = conn.execute(
                "SELECT entity_id, state, epoch, lease_owner, lease_expires_at, watermark, receipt_sha256, payload_json, updated_at "
                "FROM state_records WHERE entity_id = ?;",
                (entity_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "entity_id": row["entity_id"],
                "state": row["state"],
                "epoch": int(row["epoch"]),
                "lease_owner": row["lease_owner"],
                "lease_expires_at": float(row["lease_expires_at"]),
                "watermark": row["watermark"],
                "receipt_sha256": row["receipt_sha256"],
                "payload": json.loads(row["payload_json"]),
                "updated_at": float(row["updated_at"]),
            }
        finally:
            conn.close()

    def create_or_claim(
        self,
        entity_id: str,
        initial_state: str,
        worker_id: str,
        lease_ttl_sec: float = 60.0,
        now_ts: Optional[float] = None,
        payload: Optional[Mapping[str, Any]] = None,
    ) -> Dict[str, Any]:
        now = float(time.time() if now_ts is None else now_ts)
        exp = now + max(1.0, float(lease_ttl_sec))
        with self._thread_lock:
            conn = open_wal_sqlite(self._db_path)
            try:
                conn.execute("BEGIN IMMEDIATE;")
                row = conn.execute(
                    "SELECT state, epoch, lease_owner, lease_expires_at, watermark, receipt_sha256, payload_json "
                    "FROM state_records WHERE entity_id = ?;",
                    (entity_id,),
                ).fetchone()
                if row is None:
                    p_json = json.dumps(dict(payload or {}), ensure_ascii=False, sort_keys=True)
                    conn.execute(
                        "INSERT INTO state_records(entity_id, state, epoch, lease_owner, lease_expires_at, watermark, receipt_sha256, payload_json, updated_at) "
                        "VALUES (?, ?, 1, ?, ?, '', '', ?, ?);",
                        (entity_id, initial_state, worker_id, exp, p_json, now),
                    )
                    conn.execute("COMMIT;")
                else:
                    cur_state = row["state"]
                    if cur_state in self._terminals:
                        conn.execute("ROLLBACK;")
                        raise TerminalStateSealedError(
                            f"Entity {entity_id!r} is sealed in terminal state {cur_state!r} (epoch={row['epoch']})"
                        )
                    cur_owner = row["lease_owner"]
                    cur_exp = float(row["lease_expires_at"])
                    if cur_owner and cur_owner != worker_id and cur_exp > now:
                        conn.execute("ROLLBACK;")
                        raise LeaseConflictError(
                            f"Entity {entity_id!r} is actively leased by {cur_owner!r} until {cur_exp:.3f}"
                        )
                    next_epoch = int(row["epoch"]) + 1
                    merged_payload = json.loads(row["payload_json"])
                    if payload:
                        merged_payload.update(payload)
                    conn.execute(
                        "UPDATE state_records SET lease_owner = ?, lease_expires_at = ?, epoch = ?, payload_json = ?, updated_at = ? "
                        "WHERE entity_id = ?;",
                        (worker_id, exp, next_epoch, json.dumps(merged_payload, ensure_ascii=False, sort_keys=True), now, entity_id),
                    )
                    conn.execute("COMMIT;")
            except BaseException:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()
        rec = self.get(entity_id)
        assert rec is not None
        return rec

    def renew_lease(
        self,
        entity_id: str,
        worker_id: str,
        expected_epoch: int,
        lease_ttl_sec: float = 60.0,
        now_ts: Optional[float] = None,
    ) -> Dict[str, Any]:
        if not worker_id:
            raise LeaseConflictError(f"Non-empty worker_id is required to renew lease on {entity_id!r}")
        now = float(time.time() if now_ts is None else now_ts)
        exp = now + max(1.0, float(lease_ttl_sec))
        with self._thread_lock:
            conn = open_wal_sqlite(self._db_path)
            try:
                conn.execute("BEGIN IMMEDIATE;")
                row = conn.execute(
                    "SELECT state, epoch, lease_owner, lease_expires_at FROM state_records WHERE entity_id = ?;",
                    (entity_id,),
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK;")
                    raise StateTransitionError(f"Unknown entity {entity_id!r}")
                if row["state"] in self._terminals:
                    conn.execute("ROLLBACK;")
                    raise TerminalStateSealedError(f"Entity {entity_id!r} is already terminal ({row['state']!r})")
                if int(row["epoch"]) != int(expected_epoch) or row["lease_owner"] != worker_id:
                    conn.execute("ROLLBACK;")
                    raise LeaseConflictError(
                        f"Lease renewal CAS mismatch on {entity_id!r}: expected (owner={worker_id!r}, epoch={expected_epoch}), "
                        f"actual (owner={row['lease_owner']!r}, epoch={row['epoch']})"
                    )
                if float(row["lease_expires_at"]) <= now:
                    conn.execute("ROLLBACK;")
                    raise LeaseConflictError(
                        f"Lease expired on {entity_id!r}: owner={worker_id!r}, "
                        f"lease_expires_at={float(row['lease_expires_at']):.3f}, now={now:.3f}"
                    )
                conn.execute(
                    "UPDATE state_records SET lease_expires_at = ?, updated_at = ? WHERE entity_id = ?;",
                    (exp, now, entity_id),
                )
                conn.execute("COMMIT;")
            except BaseException:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()
        rec = self.get(entity_id)
        assert rec is not None
        return rec

    def transition(
        self,
        entity_id: str,
        target_state: str,
        *,
        expected_epoch: int,
        worker_id: str = "",
        seal_terminal: bool = False,
        watermark: Optional[str] = None,
        readback_path: Optional[Union[str, Path]] = None,
        expected_sha256: Optional[str] = None,
        payload_updates: Optional[Mapping[str, Any]] = None,
        now_ts: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Advance state monotonically with CAS epoch check and SM-R3 readback verification before watermark."""
        receipt_digest = ""
        if watermark is not None:
            if readback_path is None:
                raise StateTransitionError("SM-R3 violation: advancing watermark requires readback_path verification")
            rb = Path(readback_path)
            if not rb.is_file():
                raise StateTransitionError(f"SM-R3 readback missing target file: {rb}")
            data = rb.read_bytes()
            if not data:
                raise StateTransitionError(f"SM-R3 readback empty target file: {rb}")
            receipt_digest = hashlib.sha256(data).hexdigest()
            if expected_sha256 and receipt_digest != expected_sha256:
                raise StateTransitionError(
                    f"SM-R3 readback SHA-256 mismatch: expected {expected_sha256}, actual {receipt_digest}"
                )

        now = float(time.time() if now_ts is None else now_ts)
        with self._thread_lock:
            conn = open_wal_sqlite(self._db_path)
            try:
                conn.execute("BEGIN IMMEDIATE;")
                row = conn.execute(
                    "SELECT state, epoch, lease_owner, lease_expires_at, watermark, receipt_sha256, payload_json "
                    "FROM state_records WHERE entity_id = ?;",
                    (entity_id,),
                ).fetchone()
                if row is None:
                    conn.execute("ROLLBACK;")
                    raise StateTransitionError(f"Unknown entity {entity_id!r}")
                cur_state = row["state"]
                cur_epoch = int(row["epoch"])
                if cur_state in self._terminals:
                    conn.execute("ROLLBACK;")
                    raise TerminalStateSealedError(
                        f"Terminal state {cur_state!r} on {entity_id!r} is sealed (epoch={cur_epoch})"
                    )
                if cur_epoch != int(expected_epoch):
                    conn.execute("ROLLBACK;")
                    raise StateTransitionError(
                        f"Stale epoch on {entity_id!r}: expected {expected_epoch}, actual {cur_epoch}"
                    )
                if seal_terminal:
                    if target_state not in self._terminals:
                        conn.execute("ROLLBACK;")
                        raise StateTransitionError(
                            f"seal_terminal=True requires a terminal target state, got {target_state!r}"
                        )
                elif row["lease_owner"]:
                    if not worker_id or row["lease_owner"] != worker_id:
                        conn.execute("ROLLBACK;")
                        raise LeaseConflictError(
                            f"Worker {worker_id!r} does not hold lease on {entity_id!r} (held by {row['lease_owner']!r})"
                        )
                    if float(row["lease_expires_at"]) <= now:
                        conn.execute("ROLLBACK;")
                        raise LeaseConflictError(
                            f"Lease expired on {entity_id!r}: owner={worker_id!r}, "
                            f"lease_expires_at={float(row['lease_expires_at']):.3f}, now={now:.3f}"
                        )
                allowed_next = self._allowed.get(cur_state, set())
                if target_state != cur_state and target_state not in allowed_next:
                    conn.execute("ROLLBACK;")
                    raise StateTransitionError(
                        f"Disallowed transition on {entity_id!r}: {cur_state!r} -> {target_state!r}"
                    )
                next_epoch = cur_epoch + 1
                next_wm = row["watermark"] if watermark is None else watermark
                next_receipt = receipt_digest or row["receipt_sha256"]
                merged = json.loads(row["payload_json"])
                if payload_updates:
                    merged.update(payload_updates)
                next_owner = "" if target_state in self._terminals else row["lease_owner"]
                next_exp = 0.0 if target_state in self._terminals else now + 60.0
                conn.execute(
                    "UPDATE state_records SET state = ?, epoch = ?, lease_owner = ?, lease_expires_at = ?, "
                    "watermark = ?, receipt_sha256 = ?, payload_json = ?, updated_at = ? WHERE entity_id = ?;",
                    (
                        target_state,
                        next_epoch,
                        next_owner,
                        next_exp,
                        next_wm,
                        next_receipt,
                        json.dumps(merged, ensure_ascii=False, sort_keys=True),
                        now,
                        entity_id,
                    ),
                )
                conn.execute("COMMIT;")
            except BaseException:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK;")
                raise
            finally:
                conn.close()
        rec = self.get(entity_id)
        assert rec is not None
        return rec


def run_command_bounded(
    argv: Sequence[str],
    *,
    timeout_sec: float = 15.0,
    cwd: Optional[Union[str, Path]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> CommandOutcome:
    """Execute external command with explicit deadline, concurrent pipe draining, and process-group SIGTERM->SIGKILL (SE-R1)."""
    cmd_tuple = tuple(str(x) for x in argv)
    t0 = time.monotonic()
    proc = subprocess.Popen(
        cmd_tuple,
        cwd=str(cwd) if cwd is not None else None,
        env=dict(env) if env is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        start_new_session=True,
    )
    out_chunks = []
    err_chunks = []

    def _drain(pipe: Any, sink: list) -> None:
        try:
            if pipe is not None:
                sink.append(pipe.read())
        finally:
            with contextlib.suppress(Exception):
                if pipe is not None:
                    pipe.close()

    t_out = threading.Thread(target=_drain, args=(proc.stdout, out_chunks), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, err_chunks), daemon=True)
    t_out.start()
    t_err.start()

    timed_out = False
    try:
        proc.wait(timeout=max(0.05, float(timeout_sec)))
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except OSError:
            with contextlib.suppress(OSError):
                proc.terminate()
        try:
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                with contextlib.suppress(OSError):
                    proc.kill()
            proc.wait(timeout=1.0)
    finally:
        t_out.join(timeout=1.0)
        t_err.join(timeout=1.0)

    elapsed = round(time.monotonic() - t0, 4)
    return CommandOutcome(
        argv=cmd_tuple,
        returncode=-9 if timed_out and proc.returncode is None else int(proc.returncode or 0),
        stdout="".join(out_chunks),
        stderr="".join(err_chunks),
        timed_out=timed_out,
        elapsed_sec=elapsed,
    )


def http_json_request(
    url: str,
    *,
    method: str = "GET",
    payload: Optional[Mapping[str, Any]] = None,
    headers: Optional[Mapping[str, str]] = None,
    timeout_sec: float = 10.0,
    max_attempts: int = 2,
    idempotency_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Bounded HTTP JSON client with explicit socket timeout, jittered backoff, and Idempotency-Key (SE-R1, SE-R4)."""
    req_headers = {
        "Accept": "application/json",
        "User-Agent": "opl-cluster-ops/0.1",
    }
    if headers:
        req_headers.update(headers)
    if idempotency_key:
        req_headers.setdefault("Idempotency-Key", idempotency_key)
    body_bytes = None
    if payload is not None:
        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json; charset=utf-8")

    attempts = max(1, int(max_attempts))
    last_exc: Optional[BaseException] = None
    for idx in range(attempts):
        req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=max(0.5, float(timeout_sec))) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else {}
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            last_exc = exc
            if idx + 1 < attempts:
                time.sleep(0.15 * (2 ** idx) + random.uniform(0.01, 0.05))
    raise RuntimeError(f"HTTP request failed after {attempts} attempts ({method} {url}): {last_exc}")
