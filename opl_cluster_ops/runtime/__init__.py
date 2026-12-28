"""OPL Cluster Ops v0.2.0 migrated Class-B production runtime registry.

Exposes 2 persistent HTTP/UDP services (`serve`) and 32 operational CLI modules + 2 shared
telemetry/cost libraries (`run` / `lib`) across all 5 control-plane pillars.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Tuple

RUNTIME_ROOT = Path(__file__).resolve().parent


@dataclass(frozen=True)
class RuntimeTarget:
    name: str
    kind: str  # "serve" | "run" | "lib"
    pillar: str
    rel_path: str
    summary: str

    @property
    def abs_path(self) -> Path:
        return RUNTIME_ROOT / self.rel_path

    @property
    def is_shell(self) -> bool:
        return self.rel_path.endswith(".sh")


SERVE_TARGETS: Tuple[RuntimeTarget, ...] = (
    RuntimeTarget(
        "alert-bridge",
        "serve",
        "notify",
        "services/alert_bridge_server.py",
        "Alertmanager webhook router, Resend/Tencent-SES/SMTP 3-engine failover, SSH notice writer & UDP :1514 Syslog->VictoriaLogs bridge",
    ),
    RuntimeTarget(
        "archive-portal",
        "serve",
        "archive",
        "services/archive_portal_server.py",
        "Read-only SQLite FTS5 cold-archive & hot dataset catalog HTTP portal (0-RTT SSR + ETag/304 + Gzip + LRU bundle cache)",
    ),
)

RUN_TARGETS: Tuple[RuntimeTarget, ...] = (
    # Telemetry (10 run targets)
    RuntimeTarget("collect-compute", "run", "telemetry", "telemetry/collect_compute_status.py", "Collect live Slurm/GPU/node telemetry into compute-snapshot.v2"),
    RuntimeTarget("prom-projection", "run", "telemetry", "opl_prom_projection.py", "Project compute/storage/fleet snapshots into Prometheus textfile metrics"),
    RuntimeTarget("collect-storage", "run", "telemetry", "telemetry/collect_storage_facts.py", "Probe warm shared pools, cold ZFS pools, and per-user quotas"),
    RuntimeTarget("collect-cost", "run", "telemetry", "telemetry/collect_cost_ledger.py", "Aggregate SQLite WAL usage metering & cloud-equivalent cost-ledger.v2"),
    RuntimeTarget("collect-disk-fleet", "run", "telemetry", "telemetry/collect_disk_fleet.py", "Collect NVMe/SATA/SAS/MegaRAID physical drive health into disk-fleet.v1"),
    RuntimeTarget("collect-optical-fleet", "run", "telemetry", "telemetry/collect_optical_fleet.py", "Collect SFP28/QSFP28 DOM optical transceiver lanes into optical-fleet.v1"),
    RuntimeTarget("compute-attr", "run", "telemetry", "telemetry/opl_compute_attr.py", "Node-side cgroup v2 CPU/RAM/GPU/VRAM process attribution exporter"),
    RuntimeTarget("slurm-metrics", "run", "telemetry", "telemetry/opl_slurm_metrics.py", "Slurm queue, partition, and fair-share Prometheus metrics collector"),
    RuntimeTarget("bmc-redfish-metrics", "run", "telemetry", "telemetry/opl_bmc_redfish_metrics.py", "Out-of-band BMC Redfish thermal/power/PSU Prometheus collector"),
    RuntimeTarget("hw-metrics", "run", "telemetry", "telemetry/opl-hw-metrics-collector.sh", "Node-side SMART/storcli/edac/Xid hardware telemetry textfile collector"),
    # Notify (3 run targets)
    RuntimeTarget("weekly-digest", "run", "notify", "notify/opl_weekly_digest.py", "Weekly & monthly 3-tier efficiency digest (precomputed -> LLM -> deterministic rules)"),
    RuntimeTarget("member-evidence", "run", "notify", "opl_member_evidence.py", "5-dimensional member compute/storage/inode/OOM evidence extractor"),
    RuntimeTarget("sync-member-dir", "run", "notify", "notify/sync_alert_member_directory.py", "Synchronize managed member notification directory for Alert Bridge"),
    # Archive (5 run targets)
    RuntimeTarget("archive", "run", "archive", "archive/opl_archive.py", "Archive v2 cold sealing worker (fpsync + mksquashfs zstd + SHA-256 + OpenZFS WORM)"),
    RuntimeTarget("archive-ctl", "run", "archive", "archive/opl_archive_ctl.py", "Policy-driven cold archive controller & capacity/health preflight orchestrator"),
    RuntimeTarget("archive-stream-pack", "run", "archive", "archive/archive_stream_pack.py", "Streaming archive packer with manifest verification"),
    RuntimeTarget("smallfile-remediate", "run", "archive", "archive/opl_smallfile_remediate.py", "6-stage small-file SquashFS container remediation engine (SM-R3 readback)"),
    RuntimeTarget("sync-archive-view", "run", "archive", "archive/sync_archive_view.py", "Declarative read-only cold archive NFS/fscache mount & logical view synchronizer"),
    # Governance (10 run targets)
    RuntimeTarget("gpu-idle-patrol", "run", "governance", "governance/opl_gpu_idle_patrol.py", "Gentle 30m idle warning & 60m auto-restoring interactive GPU lease patrol"),
    RuntimeTarget("qos-boost", "run", "governance", "governance/opl_qos_boost.py", "Temporary deadline QoS boost manager with automatic expiry convergence"),
    RuntimeTarget("evict-autopurge", "run", "governance", "governance/opl_evict_autopurge.py", "Four-gate verified staging & cold-archive post-seal source autopurge"),
    RuntimeTarget("edge-login-guard", "run", "governance", "governance/opl_edge_login_guard.py", "Login-node cgroup v2 CPU/RSS/Swap guard & runaway process throttle"),
    RuntimeTarget("ipa-onboarding-card", "run", "governance", "governance/opl_ipa_onboarding_card.py", "Member onboarding credential & SSH key guide generator"),
    RuntimeTarget("sync-accounts", "run", "governance", "governance/sync_accounts.py", "Declarative FreeIPA / POSIX user, group, and slice-limit synchronizer"),
    RuntimeTarget("sync-bmc-accounts", "run", "governance", "governance/sync_bmc_accounts.py", "Out-of-band BMC account & credential vault synchronizer"),
    RuntimeTarget("sync-storage-quotas", "run", "governance", "governance/sync_storage_quotas.py", "Tiered home/scratch/work storage quota & 7-day scratch TTL synchronizer"),
    RuntimeTarget("sync-cluster-network", "run", "governance", "governance/sync_cluster_network.py", "Declarative /etc/hosts, DNS, proxy hub, and mirror network synchronizer"),
    RuntimeTarget("slurm-nhc", "run", "governance", "governance/opl-slurm-nhc.sh", "Slurm Node Health Check (mount liveness, scratch, link, GPU/PPU count & monotonic Xid ack)"),
    # Edge Stack (4 run targets)
    RuntimeTarget("sync-ood-portal", "run", "edge_stack", "edge_stack/sync_ood_portal.py", "Declarative Open OnDemand, user-env, ops-portal overlay & /docs/ synchronizer"),
    RuntimeTarget("build-portal-docs", "run", "edge_stack", "edge_stack/build_portal_docs.py", "Zero-CDN static HTML/Markdown documentation & Cmd+K search index builder"),
    RuntimeTarget("sync-control-plane", "run", "edge_stack", "edge_stack/sync-control-plane.sh", "Control-plane repository & timer bundle dry-run/apply synchronizer"),
    RuntimeTarget("mgt-ha-sync", "run", "edge_stack", "edge_stack/opl-mgt-ha-sync.sh", "Keepalived primary-to-standby control-plane state & SQLite HA synchronizer"),
)

SHARED_LIBRARIES: Tuple[RuntimeTarget, ...] = (
    RuntimeTarget("compute-contract-v2", "lib", "telemetry", "opl_compute_contract_v2.py", "compute-snapshot.v2 & storage volume enrichment contract library"),
    RuntimeTarget("cloud-cost", "lib", "telemetry", "opl_cloud_cost.py", "Cloud-equivalent CPU/GPU/storage billing rate & window aggregation library"),
)

SERVE_REGISTRY: Dict[str, RuntimeTarget] = {t.name: t for t in SERVE_TARGETS}
RUN_REGISTRY: Dict[str, RuntimeTarget] = {t.name: t for t in RUN_TARGETS}
LIB_REGISTRY: Dict[str, RuntimeTarget] = {t.name: t for t in SHARED_LIBRARIES}


def resolve_runtime_target(kind: str, name: str) -> RuntimeTarget:
    norm_kind = kind.strip().lower()
    norm_name = name.strip().lower()
    reg = SERVE_REGISTRY if norm_kind == "serve" else RUN_REGISTRY
    if norm_name not in reg:
        valid = ", ".join(sorted(reg))
        raise KeyError(f"Unknown {norm_kind} target {name!r}; expected one of: {valid}")
    return reg[norm_name]


__all__ = [
    "LIB_REGISTRY",
    "RUNTIME_ROOT",
    "RUN_REGISTRY",
    "RUN_TARGETS",
    "SERVE_REGISTRY",
    "SERVE_TARGETS",
    "SHARED_LIBRARIES",
    "RuntimeTarget",
    "resolve_runtime_target",
]
