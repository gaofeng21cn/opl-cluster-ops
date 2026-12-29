# Contributing to OPL Cluster Ops

Thank you for contributing to **OPL Cluster Ops**! To keep the control-plane engine portable across small GPU racks, university Slurm clusters, and dual-master HA research facilities without forking, please follow these engineering rules:

## Architectural Boundaries

1. **Declarative Configuration Over Hardcoding**: Organization names, domains, LAN/OOB subnets, node inventories, storage pool names, member directories, alert templates, and site-specific schedules belong strictly in instance repositories (`cluster.json`, `configs/policies/*.json`, `inventory/*`). Never hardcode real lab identifiers or vendor-only workflows inside `opl_cluster_ops/`.
2. **Four Minimal Adapters**: Keep heterogeneous infrastructure behind `StorageAdapter`, `IdentityAdapter`, `AcceleratorAdapter`, and `ControlPlaneSyncAdapter`. Optional site extensions belong inside private instance repositories rather than the open-source engine.
3. **Strict Trust-Domain Separation**: Keep `opl-ops-portal` read-only and keep `opl-status` isolated outside the datacenter fault domain. All cross-engine sharing happens through standardized JSON contracts (`compute-snapshot.v2`, `cost-ledger.v2`, `disk-fleet.v1`, `optical-fleet.v1`), Prometheus, and Alertmanager.
4. **Zero Third-Party Runtime Dependencies**: Core code must stay pure Python 3.9+ standard library (`dependencies = []`) and pass `python3 -I` isolated execution.
5. **Reliability & State-Machine Guardrails (`SM-R1..SM-R4` & `SE-R1..SE-R5`)**: Default mutating operations to `--dry-run`, use atomic temp-file + `fsync` + `os.replace` writes, run SQLite in `WAL` mode with `BEGIN IMMEDIATE`, verify readbacks before advancing watermarks, enforce deadlines on external calls, and bound caches.

## Verification Checklist Before Opening a PR

```bash
python3 -I scripts/public-release-check.py --self-test
python3 -I scripts/public-release-check.py --check-git-history
python3 -I -m opl_cluster_ops --help
python3 -I -m unittest discover -s tests -p "test_*.py" -v
```

Use strictly RFC 2606 domains (`*.example.test`, `*.example.com`) and RFC 5737 IPv4 addresses (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) in tests, templates, fixtures, and documentation.
