<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/branding/opl-cluster-ops-logo-dark.webp" />
    <source media="(prefers-color-scheme: light)" srcset="assets/branding/opl-cluster-ops-logo.webp" />
    <img src="assets/branding/opl-cluster-ops-logo.webp" alt="OPL Cluster Ops logo" width="132" decoding="async" />
  </picture>
</p>

<p align="center"><strong>English</strong> | <a href="./README.zh-CN.md">简体中文</a></p>

<h1 align="center">OPL Cluster Ops</h1>

<p align="center"><strong>Zero-dependency declarative control-plane and operations engine for research HPC &amp; AI GPU clusters.</strong></p>

**OPL Cluster Ops** separates reusable cluster operations engines—telemetry collection, multi-channel Alertmanager &amp; Syslog notification routing, gentle fair-share GPU and storage governance, immutable OpenZFS + SquashFS cold archiving, and Open OnDemand / read-only portal rendering—from private team instance repositories (`cluster.json` + `configs/policies/*.json` + `inventory/`). Run it with **zero third-party Python packages** across Ubuntu, CentOS 7, Enterprise Linux, and macOS workstations, and upgrade cleanly by pinning `engine.lock` without forking.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/branding/opl-cluster-ops-overview-dark.webp" />
    <source media="(prefers-color-scheme: light)" srcset="assets/branding/opl-cluster-ops-overview.webp" />
    <img src="assets/branding/opl-cluster-ops-overview.webp" alt="OPL Cluster Ops Declarative Control-Plane Architecture Overview" width="100%" decoding="async" loading="lazy" />
  </picture>
</p>

## Key Capabilities

- **Zero Runtime Dependencies (`dependencies = []`)**: Pure Python 3.9+ standard library (`sqlite3` WAL + FTS5, `http.server.ThreadingHTTPServer`, `urllib`, `hmac`, `hashlib`, `subprocess`) plus `systemd`, continuously verified under `python3 -I` and `--without-pip` isolated environments.
- **5 Pluggable Pillars &amp; 2 Persistent Services (36 Production Modules)**:
  - **Persistent Services (`serve`)**: `alert-bridge` (HTTP `/webhook`, `/notify-user`, `/watchdog`, `/digest`, `/healthz`, `/recent`, Resend / Tencent Cloud SES / SMTP 3-engine failover, cooldown deduplication, atomic SSH login-banner writer, UDP `:1514` Syslog forwarder) and `archive-portal` (read-only SQLite FTS5 cold-archive &amp; dataset catalog with `ETag` / `304`, Gzip, and bounded LRU cache).
  - **Telemetry (`run`)**: `collect-compute` (`compute-snapshot.v2`), `prom-projection`, `collect-storage`, `collect-cost` (`cost-ledger.v2`), `collect-disk-fleet` (`disk-fleet.v1`), `collect-optical-fleet` (`optical-fleet.v1`), `compute-attr` (cgroup v2 GPU/CPU attribution), `slurm-metrics`, `bmc-redfish-metrics`, and `hw-metrics`.
  - **Notify (`run`)**: `weekly-digest` (3-tier precomputed → OpenAI-compatible LLM → deterministic rule advice), `member-evidence` (5D efficiency diagnostics), and `sync-member-dir`.
  - **Governance (`run`)**: `gpu-idle-patrol` (30m gentle reminder + 60m auto-restoring lease convergence), `qos-boost`, `evict-autopurge` (4-gate verified cleanup), `edge-login-guard`, `ipa-onboarding-card`, `sync-accounts`, `sync-bmc-accounts`, `sync-storage-quotas`, `sync-cluster-network`, and `slurm-nhc`.
  - **Archive (`run`)**: `archive` (`fpsync` + `mksquashfs` zstd + SHA-256 + OpenZFS WORM), `archive-ctl`, `archive-stream-pack`, `smallfile-remediate` (6-stage SquashFS containerization with readback gates), and `sync-archive-view`.
  - **Edge Stack (`run`)**: `sync-ood-portal`, `build-portal-docs`, `sync-control-plane`, and `mgt-ha-sync`.
- **Dry-Run First &amp; Production Reliability (`SM-R1..SM-R4` / `SE-R1..SE-R5`)**: Every mutating command defaults to `--dry-run` (requiring explicit `--apply`). State updates use monotonic epoch sealing, sibling temp-file `fsync` + `os.replace`, `WAL` SQLite with `BEGIN IMMEDIATE`, readback verification before watermark advances, bounded external subprocess deadlines, and `(mtime_ns, size)` incremental caches.
- **Native `opl-ops-portal` Rendering &amp; Paired `systemd` Units**: `render` emits schema-valid `overlays/portal.edge.config.json`, `overlays/capabilities.config.json`, Prometheus/Alertmanager configs, Open OnDemand (`bc_opl_*`) apps, and 1-to-1 paired `systemd/*.{service,timer}` units across Profile `S`, `M`, and `L`.
- **27-Rule Zero-Disclosure Gate**: `scripts/public-release-check.py --check-git-history` scans working tree files, commit messages, and every Git blob for private domains, LAN IPv4 addresses, real SSH keys, non-test MAC addresses, emails, and credentials.

## Quickstart &amp; Zero-Fork Instance Workflow

```bash
# 1. Scaffold a new declarative private instance repository (Profile S / M / L)
python3 -m opl_cluster_ops init ./acme-cluster-ops --profile m --cluster-id acme-hpc --brand "ACME Research Lab"

# 2. Validate JSON schemas, adapter invariants, and zero-secret rules
python3 -m opl_cluster_ops validate --instance ./acme-cluster-ops

# 3. Render Prometheus, Alertmanager, paired systemd units, OOD apps, and opl-ops-portal overlays
python3 -m opl_cluster_ops render --instance ./acme-cluster-ops --out ./acme-cluster-ops/.rendered
python3 -m opl_cluster_ops render --instance ./acme-cluster-ops --out ./acme-cluster-ops/.rendered --check

# 4. Run offline diagnostics and preview control-plane sync (dry-run by default)
python3 -m opl_cluster_ops doctor --instance ./acme-cluster-ops --offline
python3 -m opl_cluster_ops sync --instance ./acme-cluster-ops --dry-run

# 5. Run persistent services or individual operational modules
python3 -m opl_cluster_ops serve alert-bridge --instance ./acme-cluster-ops --http-host 127.0.0.1 --http-port 8095
python3 -m opl_cluster_ops serve archive-portal --instance ./acme-cluster-ops --host 127.0.0.1 --port 8088
python3 -m opl_cluster_ops run collect-compute --instance ./acme-cluster-ops --dry-run
python3 -m opl_cluster_ops run gpu-idle-patrol --instance ./acme-cluster-ops --dry-run
```

### Private Instance Repository Layout

Teams keep their own site data and custom extensions inside a separate private repository and upgrade by bumping `engine.lock`:

```text
acme-cluster-ops/
├── cluster.json                  # Single authoritative JSON config bus (zero secrets)
├── engine.lock                   # Pinned opl-cluster-ops & opl-ops-portal refs/SHAs
├── configs/policies/             # notify / digest / governance / archive policy specs
├── inventory/                    # Nodes, members, rate cards, BMC, infra-map.json
├── overlays/                     # portal.edge.config.json, custom alerts, OOD branding
├── extensions/                   # Site-specific workflows (kept outside open-source core)
└── scripts/check-no-secrets.py   # Secret scanner (real credentials live under 0700 secrets/)
```

## Progressive Profiles (`S` / `M` / `L`) &amp; Four Adapters

| Capability | Profile S (2–8 GPUs) | Profile M (8–30 Slurm Nodes) | Profile L (30+ Node HA) |
| --- | --- | --- | --- |
| Enabled Pillars | `telemetry`, `notify` | `telemetry`, `notify`, `governance`, `edgeStack` | All 5 (`+ archive`) |
| Control Plane | `single` (`ctrl-01`) | `single` (`ctrl-01`) | `keepalived_ha` (`ctrl-01`, `ctrl-02` + VIP) |
| Identity Adapter | `local_unix` | `local_unix` | `freeipa` |
| Storage &amp; Quota | `nfs` (`quota: none`) | `nfs`, `zfs` (`quota: zfs`) | `nfs`, `zfs` (`quota: zfs`, immutable WORM) |
| Accelerators | `nvidia` | `nvidia` | `nvidia`, `rocm` (or `ppu`) |
| OOD &amp; FTS5 Archive | Optional / Disabled | OOD Enabled | OOD + Archive Portal Enabled |

| Adapter | Built-In Implementations | Boundary Responsibility |
| --- | --- | --- |
| `StorageAdapter` | `nfs` / `zfs` / optional pluggable quota backends | Capacity &amp; file-count collection, optional quota read/write |
| `IdentityAdapter` | `local_unix` / `freeipa` | Active member lookup, UID/GID guardrails, dry-run account sync |
| `AcceleratorAdapter` | `nvidia` / `rocm` / `ppu` / `none` | Uniform `gpus[]` telemetry and PID-to-VRAM attribution |
| `ControlPlaneSyncAdapter` | `single` / `keepalived_ha` | Lockstep engine + instance distribution with VIP &amp; rollback guards |

## Three-Engine Sister Architecture &amp; Shared JSON Contracts

**OPL Cluster Ops** forms a physically isolated three-engine stack alongside [**OPL Ops Portal**](https://github.com/gaofeng21cn/opl-ops-portal) and [**OPL Status**](https://github.com/gaofeng21cn/opl-status):

| Engine | Privilege &amp; Fault Domain | Core Responsibility |
| --- | --- | --- |
| **`opl-cluster-ops`** | Control plane (`systemd`, `0700` out-of-git secrets) | Telemetry collection, notifications, governance state machines, cold archive, config rendering |
| **`opl-ops-portal`** | Edge / tunnel read-only UI (zero SSH keys, zero writes) | `#overview`, `#alerts`, `#compute`, `#infra` 42U racks, `/cost/` ledgers |
| **`opl-status`** | Independent public cloud / edge fault domain | 90-day uptime, dead-man watchdog reception, multi-cloud FinOps, encrypted spaces |

Standardized read-only contracts exported under `contracts/schemas/`:

- `compute-snapshot.v2.json` — Host, scheduler, accelerator slot, tiered storage, and per-member resource attribution.
- `cost-ledger.v2.json` — Compute and storage metering ledger compatible with `opl-ops-portal` cost views.
- `disk-fleet.v1.json` — Physical drive SMART / RAID health fleet inventory.
- `optical-fleet.v1.json` — Transceiver DOM optical power and switch-link health telemetry.

## Verification &amp; Zero-Disclosure Gate

```bash
python3 -I scripts/public-release-check.py --self-test
python3 -I scripts/public-release-check.py --check-git-history
python3 -I -m opl_cluster_ops --help
python3 -I -m unittest discover -s tests -p "test_*.py" -v
```

## Security, Contributing &amp; License

Please report vulnerabilities privately via GitHub Security Advisories. See [Security Policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Architecture](docs/architecture.md) · [Profiles](docs/profiles.md) · [Migration Guide](docs/migration-from-monorepo.md).

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
