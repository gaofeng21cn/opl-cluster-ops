# AGENTS.md — AI Coding Agent Guide for `opl-cluster-ops`

## Architecture Invariants

1. **Zero Runtime Dependencies (Pure Python 3.9+ Standard Library + `systemd`)**:
   - `opl_cluster_ops` MUST run under `python3 -I -m opl_cluster_ops` with zero third-party `pip` packages, zero Ansible/Terraform/Operator dependencies, and pure JSON `cluster.json` as the single authoritative configuration bus.
   - Optional YAML import is fail-open only when `PyYAML` happens to be present; JSON is always the source of truth.
2. **Strict Trust-Domain Separation**:
   - `opl-cluster-ops` owns control-plane collectors, notifications, governance state machines, archive sealing, and declarative config rendering.
   - `opl-ops-portal` remains a strictly read-only visualization workbench consuming `compute-snapshot.v2.json`, `cost-ledger.v2.json`, `disk-fleet.v1.json`, `optical-fleet.v1.json`, `infra-map.json`, Prometheus, and Alertmanager. Never move control-plane write logic or SSH credentials into `opl-ops-portal`.
3. **Zero-Disclosure Public Release Gate**:
   - Run `python3 scripts/public-release-check.py` before every commit.
   - Never introduce real lab/hospital/organization domains, private LAN IPv4 addresses (`192.168.*`, `10.*`, `172.16-31.*`), private storage pool names, personal email addresses, real researcher names, rack codes, cloud account/billing IDs, or credentials anywhere in source code, schemas, templates, fixtures, or docs.
   - All examples and fixtures MUST exclusively use `127.0.0.1`, RFC 2606 (`*.example.test`, `*.example.com`), and RFC 5737 (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`).
4. **State Machine & Production Stability Guardrails (`SM-R1..SM-R4` & `SE-R1..SE-R5`)**:
   - Default all mutating commands and sync adapters to `--dry-run` (`dry_run=True`), requiring explicit `--apply` for live mutations.
   - Persist files exclusively via sibling temp file + `flush` + `os.fsync` + `os.replace` (`SM-R2`), guarded by `fcntl.flock` or SQLite WAL `BEGIN IMMEDIATE` (`SE-R3`).
   - Seal terminal states monotonically (`SM-R1`), verify effects before advancing watermarks (`SM-R3`), enforce explicit deadlines and process-group reaping on subprocess/HTTP calls (`SE-R1`), and bound caches by `(path, mtime_ns, size)` (`SE-R5`).

## Local Verification Gates

```bash
python3 scripts/public-release-check.py
python3 scripts/public-release-check.py --self-test
python3 -I -m opl_cluster_ops --help
python3 -I -m unittest discover -s tests -p "test_*.py" -v
```
