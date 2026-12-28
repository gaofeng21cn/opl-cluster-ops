# OPL Cluster Ops (`v0.2.0`)

**Zero-dependency declarative control-plane and production operations engine for research HPC & AI GPU clusters.**

`opl-cluster-ops` decouples universal cluster operations engines—telemetry collection, multi-channel Alertmanager & Syslog notification routing, gentle fair-share GPU/storage governance, immutable OpenZFS + SquashFS cold archiving, and Open OnDemand / read-only observability portal rendering—from private cluster instance repositories (`cluster.json` + `configs/policies/*.json` + `inventory/`).

## Key Capabilities (`v0.2.0`)

- **100% Python Standard Library (`dependencies = []`)**: Verified under `python3 -I` and `--without-pip` virtual environments across Python 3.9–3.15 (`sqlite3` WAL + FTS5, `http.server.ThreadingHTTPServer`, `urllib`, `hmac`, `hashlib`, `subprocess`).
- **36 Production Runtime Modules Across 5 Pillars (`~52k` lines)**:
  - **Persistent Services (`opl-cluster-ops serve`)**:
    - `alert-bridge`: ThreadingHTTPServer (`/webhook`, `/notify-user`, `/watchdog`, `/digest`, `/healthz`, `/recent`), Resend / Tencent Cloud SES (`TC3-HMAC-SHA256`) / SMTP 3-engine failover, cooldown deduplication, atomic SSH login-banner notice writer, and UDP `:1514` Syslog-to-VictoriaLogs batch forwarder.
    - `archive-portal`: Read-only SQLite FTS5 cold-archive & hot dataset catalog portal with 0-RTT SSR initial payload, `ETag` / `304 Not Modified`, Gzip compression, and bounded LRU bundle cache.
  - **Telemetry (`opl-cluster-ops run`)**: `collect-compute` (`compute-snapshot.v2`), `prom-projection`, `collect-storage`, `collect-cost` (`cost-ledger.v2`), `collect-disk-fleet` (`disk-fleet.v1`), `collect-optical-fleet` (`optical-fleet.v1`), `compute-attr` (cgroup v2 GPU/CPU attribution), `slurm-metrics`, `bmc-redfish-metrics`, `hw-metrics`.
  - **Notify (`opl-cluster-ops run`)**: `weekly-digest` (3-tier precomputed -> LLM -> deterministic rule advice), `member-evidence` (5D efficiency diagnostics), `sync-member-dir`.
  - **Archive (`opl-cluster-ops run`)**: `archive` (`fpsync` + `mksquashfs` zstd + SHA-256 + OpenZFS WORM), `archive-ctl`, `archive-stream-pack`, `smallfile-remediate` (6-stage SquashFS containerization with SM-R3 readback), `sync-archive-view`.
  - **Governance (`opl-cluster-ops run`)**: `gpu-idle-patrol` (30m gentle warning + 60m auto-restoring lease convergence), `qos-boost`, `evict-autopurge` (4-gate verified cleanup), `edge-login-guard`, `ipa-onboarding-card`, `sync-accounts`, `sync-bmc-accounts`, `sync-storage-quotas`, `sync-cluster-network`, `slurm-nhc`.
  - **Edge Stack (`opl-cluster-ops run`)**: `sync-ood-portal`, `build-portal-docs`, `sync-control-plane`, `mgt-ha-sync`.
- **Native `opl-ops-portal` Compatibility**: `opl-cluster-ops render` emits schema-valid `overlays/portal.edge.config.json` and `overlays/capabilities.config.json` across Profile `S`, `M`, and `L`, plus 1-to-1 paired `systemd/*.{service,timer}` units.
- **Zero-Disclosure Public Release Gate**: `scripts/public-release-check.py --check-git-history` scans working tree files, commit messages, and every git blob in history.

## CLI Quickstart

```bash
# 1. Scaffold a new declarative instance repository (Profile S / M / L)
python3 -m opl_cluster_ops init ./my-cluster-ops --profile M --cluster-id acme-hpc --brand "ACME Research Lab"

# 2. Validate schemas, adapter invariants, and zero-secret rules
python3 -m opl_cluster_ops validate --instance ./my-cluster-ops

# 3. Render Prometheus, Alertmanager, paired systemd units, OOD apps, and opl-ops-portal overlays
python3 -m opl_cluster_ops render --instance ./my-cluster-ops --out ./my-cluster-ops/.rendered

# 4. Run persistent services or operational modules against an instance directory
python3 -m opl_cluster_ops serve alert-bridge --instance ./my-cluster-ops --http-host 127.0.0.1 --http-port 8095
python3 -m opl_cluster_ops serve archive-portal --instance ./my-cluster-ops --host 127.0.0.1 --port 8088
python3 -m opl_cluster_ops run collect-compute --instance ./my-cluster-ops --dry-run
python3 -m opl_cluster_ops run gpu-idle-patrol --instance ./my-cluster-ops --dry-run
```

## License

Apache License 2.0 (`Apache-2.0`).
