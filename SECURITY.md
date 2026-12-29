# Security Policy

## Scope & Safety Boundaries

`opl-cluster-ops` is a zero-dependency declarative control-plane and execution engine for research HPC and AI GPU clusters. It separates privileged cluster automation from read-only visualization (`opl-ops-portal`) and independent public monitoring (`opl-status`).

1. **Out-of-Git Credentials Only**: Instance repositories (`cluster.json`, `configs/policies/*.json`, `inventory/*`) store only declarative topology, non-secret operational policy, and runbook links. Passwords, SSH private keys, API tokens, raw spreadsheets, and sensitive cohort files must stay strictly outside Git under control-plane `secrets/` directories (`0700`).
2. **Dry-Run by Default**: Mutating CLI commands and sync adapters default to `--dry-run` (`dry_run=True`), requiring an explicit `--apply` flag for live changes.
3. **Loopback Defaults & Bounded Execution**: Persistent services (`serve alert-bridge`, `serve archive-portal`) bind strictly to `127.0.0.1` by default unless placed behind an authenticated internal gateway or VPN. Subprocess and HTTP calls enforce explicit deadlines and process-group reaping (`SE-R1`), and persistent files use sibling temp-file atomic replacement (`SM-R2`).
4. **Privilege-Domain Separation**: Never place SSH private keys, FreeIPA/Slurm write credentials, Redfish passwords, or mail API keys inside the read-only `opl-ops-portal` workbench.
5. **Automated Zero-Disclosure Gate**: Every commit and PR must pass `python3 -I scripts/public-release-check.py --check-git-history` (27 rules covering private domains, LAN IPv4 addresses, storage/node prefixes, SSH public keys, non-test MAC addresses, emails, and secrets).

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on `gaofeng21cn/opl-cluster-ops` instead of opening public issues containing exploit details, internal topologies, or live endpoints.
