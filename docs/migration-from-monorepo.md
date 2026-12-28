# Migrating from a Single-Cluster Ops Monorepo

Follow this four-step zero-downtime path to decouple an existing single-cluster operations repository onto `opl-cluster-ops`:

1. **Externalize Configuration Bus (Phase 0)**:
   Extract cluster hostnames, IPs, storage pool mounts, recipients, QoS exemptions, and capacity thresholds into `configs/cluster.json` and `configs/policies/{notify,digest,governance,archive}-policy.json`. Keep runtime credentials strictly outside git under `/srv/<clusterId>/secrets/`.
2. **Classify Site-Specific Extensions (Class C)**:
   Keep domain-specific scientific workflows (e.g., bioinformatics pipelines), campus/hospital VPN relays, vendor-specific inference model routers, and historical migration logs permanently inside your private instance repository's `extensions/` manifest.
3. **Verify Dual-Track `--dry-run` Parity**:
   Pin the engine commit in `engine.lock`, run `opl-cluster-ops validate` and `opl-cluster-ops render --check`, and compare rendered contracts (`compute-snapshot.v2.json`, `cost-ledger.v2.json`, `disk-fleet.v1.json`, `optical-fleet.v1.json`, `.prom`, alert routing, and governance plans) offline before touching live `systemd` units.
4. **Gradual Cutover**:
   Only during an approved maintenance window, switch one pillar at a time (`notify` -> `telemetry` -> `archive` -> `governance` -> `edge_stack`) while observing live metrics for at least 7 days.
