# OPL Cluster Ops Architecture (`ADR-10`)

## Three-Engine Separation of Concerns

The OPL cluster operations stack separates public status sentinels, read-only visualization, and privileged control-plane automation into three independent fault and privilege domains:

1. **`opl-status` (External Sentinel)**: Receives dead-man watchdog heartbeats from outside the campus/datacenter network so power or WAN blackouts still alert reliably.
2. **`opl-ops-portal` (Read-Only Workbench UI)**: Renders `#overview`, `#alerts`, `#compute`, `#infra`, and `/cost/` solely from standardized JSON contracts (`compute-snapshot.v2.json`, `cost-ledger.v2.json`, `disk-fleet.v1.json`, `optical-fleet.v1.json`). It holds zero SSH keys and zero mutation privileges.
3. **`opl-cluster-ops` (Declarative Control-Plane Engine)**: Pure Python 3.9+ standard-library engine running on the cluster control node(s) via `systemd` timers. It consumes a team's private declarative instance repository (`configs/cluster.json` + `configs/policies/*.json` + `inventory/*.json`) and emits the JSON contracts above plus rendered Prometheus, Alertmanager, Open OnDemand (`bc_opl_*`), Keepalived HA, and cold-archive catalogs.

## State Machine & Reliability Invariants

- **Single Explicit State & Monotonic Epoch (`SM-R1`)**: Alert lifecycles, interactive GPU idle leases, and 6-stage small-file SquashFS remediations advance via guarded transitions in `MonotonicStateStore`, sealing terminal states against late/out-of-order callbacks.
- **Atomic Persistence & Single-Writer Lock (`SM-R2`)**: Every JSON contract and rendered config is written via sibling temp file + `flush` + `os.fsync` + `os.replace` + parent directory `fsync`. SQLite databases run in `WAL` mode with `synchronous=NORMAL`, `busy_timeout >= 5000ms`, and `BEGIN IMMEDIATE` write transactions (`SE-R3`).
- **Effect & Readback Before Watermark (`SM-R3`)**: Watermarks advance only after reading back target artifacts and verifying non-empty SHA-256 receipts.
- **Bounded External Subprocesses & HTTP (`SE-R1`, `SE-R4`, `SE-R5`)**: Subprocesses run in isolated sessions with concurrent stdout/stderr draining and `SIGTERM -> SIGKILL` deadlines; configuration and FTS5 bundle caches use `(mtime_ns, size)` watermarks and bounded LRU eviction.
