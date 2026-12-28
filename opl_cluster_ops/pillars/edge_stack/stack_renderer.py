"""Full-instance deterministic configuration renderer across all enabled pillars (v0.2.0).

Closes Gap 2 & Gap 3:
- Zero fake `doctor --offline` `ExecStart` commands; every `.service` invokes a real
  `python3 -m opl_cluster_ops serve/run <module> --instance <remote_repo_dir>` command,
  and every `.timer` is paired 1-to-1 with a matching `.service` unit (zero orphan timers).
- Renders `overlays/portal.edge.config.json` and `overlays/capabilities.config.json`
  strictly compatible with `opl_ops_portal.config.load_runtime_configs` & `PortalCollector`
  across all Profiles (S / M / L).
"""

from __future__ import annotations

import html
import json
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Mapping, Tuple, Union

from opl_cluster_ops.core.adapters import build_adapter_suite
from opl_cluster_ops.core.config import load_cluster_config, load_policy, resolve_instance_paths
from opl_cluster_ops.core.renderer import RenderArtifact, render_template_text
from opl_cluster_ops.pillars.edge_stack.ood_templates import render_ood_apps
from opl_cluster_ops.pillars.governance.sync_planners import (
    build_cluster_hosts_block,
    render_edge_login_guard_conf,
    render_slurm_nhc_conf,
)
from opl_cluster_ops.pillars.telemetry.compute_snapshot import build_compute_snapshot_v2
from opl_cluster_ops.pillars.telemetry.prom_projection import render_prometheus_textfile

_PROM_TMPL = """# Auto-generated Prometheus configuration for {{CLUSTER_ID}} (Profile {{PROFILE}})
global:
  scrape_interval: 30s
  evaluation_interval: 30s
  external_labels:
    cluster: "{{CLUSTER_ID}}"

rule_files:
  - "alerts.yml"

alerting:
  alertmanagers:
    - static_configs:
        - targets: ["{{ALERTMANAGER_HOSTPORT}}"]

scrape_configs:
  - job_name: "opl-control-plane"
    static_configs:
      - targets: [{{CONTROL_TARGETS}}]
  - job_name: "opl-compute-nodes"
    static_configs:
      - targets: [{{NODE_TARGETS}}]
"""

_ALERTS_TMPL = """groups:
  - name: opl-cluster-core
    rules:
      - alert: GpuIdleHoldDetected
        expr: opl_gpu_slot_util_pct{cluster="{{CLUSTER_ID}}",state="hold"} < {{IDLE_UTIL_PCT}}
        for: {{IDLE_MINUTES}}m
        labels:
          severity: warning
        annotations:
          summary: "Interactive GPU slot held below utilization floor on {{ORG_NAME}}"
      - alert: MemberStorageQuotaHigh
        expr: opl_storage_volume_used_pct{cluster="{{CLUSTER_ID}}"} >= {{STORAGE_WARN_PCT}}
        for: 15m
        labels:
          severity: warning
        annotations:
          summary: "Shared storage volume approaching capacity floor on {{ORG_NAME}}"
"""

_ALERTMANAGER_TMPL = """# Auto-generated Alertmanager routing for {{CLUSTER_ID}}
route:
  receiver: "opl-alert-bridge"
  group_by: ["alertname", "cluster", "user"]
  group_wait: 30s
  group_interval: 5m
  repeat_interval: 4h

receivers:
  - name: "opl-alert-bridge"
    webhook_configs:
      - url: "{{ALERT_BRIDGE_URL}}/webhook"
        send_resolved: true
"""

_SYSTEMD_SERVICE_TMPL = """[Unit]
Description=OPL Cluster Ops — {{UNIT_TITLE}} ({{CLUSTER_ID}})
After=network-online.target
Wants=network-online.target

[Service]
Type={{SERVICE_TYPE}}
WorkingDirectory={{REMOTE_REPO_DIR}}
Environment=OPL_CLUSTER_CONFIG={{REMOTE_REPO_DIR}}/configs/cluster.json
ExecStart={{EXEC_START}}
User={{SSH_USER}}

[Install]
WantedBy=multi-user.target
"""

_SYSTEMD_TIMER_TMPL = """[Unit]
Description=OPL Cluster Ops Timer — {{UNIT_TITLE}} ({{CLUSTER_ID}})

[Timer]
OnCalendar={{ON_CALENDAR}}
Unit={{UNIT_NAME}}.service
Persistent=true
RandomizedDelaySec=15

[Install]
WantedBy=timers.target
"""


def _strip_scheme(url: str) -> str:
    for pfx in ("http://", "https://"):
        if url.startswith(pfx):
            return url[len(pfx):].rstrip("/")
    return url.rstrip("/")


def _parse_host_port(url: str, default_host: str = "127.0.0.1", default_port: int = 9090) -> Tuple[str, int]:
    raw = str(url or "").strip()
    if not raw:
        return default_host, default_port
    if "://" not in raw:
        raw = "http://" + raw
    parsed = urllib.parse.urlsplit(raw)
    host = parsed.hostname or default_host
    port = int(parsed.port or default_port)
    return host, port


def _emit_systemd_pair(
    artifacts: List[RenderArtifact],
    *,
    unit_name: str,
    title: str,
    cluster_id: str,
    remote_dir: str,
    ssh_user: str,
    exec_start: str,
    on_calendar: str,
    service_type: str = "oneshot",
) -> None:
    artifacts.append(
        RenderArtifact(
            f"systemd/{unit_name}.service",
            render_template_text(
                _SYSTEMD_SERVICE_TMPL,
                {
                    "UNIT_TITLE": title,
                    "CLUSTER_ID": cluster_id,
                    "SERVICE_TYPE": service_type,
                    "REMOTE_REPO_DIR": remote_dir,
                    "EXEC_START": exec_start,
                    "SSH_USER": ssh_user,
                },
            ),
        )
    )
    artifacts.append(
        RenderArtifact(
            f"systemd/{unit_name}.timer",
            render_template_text(
                _SYSTEMD_TIMER_TMPL,
                {
                    "UNIT_TITLE": title,
                    "CLUSTER_ID": cluster_id,
                    "ON_CALENDAR": on_calendar,
                    "UNIT_NAME": unit_name,
                },
            ),
        )
    )


def _render_portal_docs_html(cluster_cfg: Mapping[str, Any], enabled: Mapping[str, Any]) -> str:
    brand = cluster_cfg.get("brand", {})
    org = html.escape(str(brand.get("orgName", "OPL Cluster")))
    short = html.escape(str(brand.get("shortName", "CLUSTER")))
    portal_url = html.escape(str(brand.get("portalUrl", "#")))
    cost_url = html.escape(str(brand.get("costUrl", "#")))
    enabled_badges = "".join(
        f"<li><strong>{html.escape(k)}</strong>: {'enabled' if v else 'disabled'}</li>"
        for k, v in sorted(enabled.items())
    )
    return (
        "<!doctype html>\n"
        "<html lang='en'>\n"
        "<head>\n"
        "  <meta charset='utf-8'>\n"
        "  <meta name='viewport' content='width=device-width, initial-scale=1'>\n"
        f"  <title>{org} — Operations & User Handbook</title>\n"
        "  <style>body{font-family:system-ui,-apple-system,sans-serif;max-width:52rem;margin:2rem auto;padding:0 1rem;color:#0f172a;line-height:1.6;}code{background:#f1f5f9;padding:0.15rem 0.35rem;border-radius:4px;}</style>\n"
        "</head>\n"
        "<body>\n"
        f"  <h1>{short} · Cluster User & Operations Guide</h1>\n"
        f"  <p>Zero-CDN offline documentation bundle generated by <code>opl-cluster-ops</code> for <strong>{org}</strong>.</p>\n"
        f"  <p><a href='{portal_url}'>Live Read-Only Ops Portal</a> · <a href='{cost_url}'>Resource Cost Ledger</a></p>\n"
        "  <h2>Active Control-Plane Pillars</h2>\n"
        f"  <ul>{enabled_badges}</ul>\n"
        "</body>\n"
        "</html>\n"
    )


def build_ops_portal_overlays(
    cluster_cfg: Mapping[str, Any],
    nodes: List[Dict[str, Any]],
    partitions: List[Dict[str, Any]],
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Build `portal.edge.config.json` and `capabilities.config.json` matching `opl-ops-portal` schema."""
    cid = str(cluster_cfg.get("clusterId") or "example-hpc")
    brand = cluster_cfg.get("brand") or {}
    domain = cluster_cfg.get("domain") or {}
    edge = cluster_cfg.get("edge") or {}
    enabled = cluster_cfg.get("enabledModules") or {}
    telem_paths = ((cluster_cfg.get("telemetry") or {}).get("paths")) or {}
    pools = cluster_cfg.get("storagePools") or {}

    org_name = str(brand.get("orgName") or cid)
    parent_name = str(brand.get("parentName") or brand.get("shortName") or org_name)
    short_name = str(brand.get("shortName") or cid.upper())
    public_host = str(domain.get("publicHostname") or "hpc.example.test")
    portal_base = str(brand.get("portalBaseUrl") or f"https://{public_host}").rstrip("/")
    workbench_url = str(brand.get("workbenchUrl") or "/pun/sys/dashboard")
    docs_url = str(brand.get("docsUrl") or f"{portal_base}/docs/")
    cost_url = str(brand.get("costUrl") or f"{portal_base}/cost/")
    arch_path = str(brand.get("archiveSearchPath") or "/archive-search/")

    prom_url = str(edge.get("prometheusUrl") or "http://127.0.0.1:9090").rstrip("/")
    am_url = str(edge.get("alertmanagerUrl") or "http://127.0.0.1:9093").rstrip("/")
    prom_host, prom_port = _parse_host_port(prom_url, "127.0.0.1", 9090)
    am_host, am_port = _parse_host_port(am_url, "127.0.0.1", 9093)

    compute_snap_path = str(telem_paths.get("computeSnapshot") or f"/run/{cid}-compute-status.json")
    cost_snap_path = str(telem_paths.get("costLedgerSnapshot") or f"/run/{cid}-cost-ledger.json")
    disk_snap_path = str(telem_paths.get("diskFleetOut") or f"/run/{cid}-disk-fleet.json")
    opt_snap_path = str(telem_paths.get("opticalFleetOut") or f"/run/{cid}-optical-fleet.json")

    kpi_cards: List[Dict[str, Any]] = []
    pub_storage: List[Dict[str, Any]] = []
    for pool_id, spec in (pools.items() if isinstance(pools, Mapping) else ()):
        if not isinstance(spec, Mapping):
            continue
        p_title = str(spec.get("shortTitle") or pool_id)
        p_mount = str(spec.get("mount") or f"/pool/{pool_id}")
        p_tier = str(spec.get("tier") or "warm")
        kpi_cards.append(
            {
                "id": f"pool-{pool_id}",
                "title": p_title,
                "badge": f"{p_tier} · {p_mount}",
                "headline": {"mode": "sum_rw", "unit": "bps"},
                "capacity": {
                    "label": "Capacity",
                    "query": f'opl_storage_volume_used_pct{{cluster="{cid}",mount="{p_mount}"}} / 100',
                    "unit": "ratio_percent",
                    "warnPct": 80,
                    "dangerPct": 90,
                },
                "rwSplit": {
                    "readLabel": "Read",
                    "readQuery": "sum(rate(node_disk_read_bytes_total[2m]))",
                    "writeLabel": "Write",
                    "writeQuery": "sum(rate(node_disk_written_bytes_total[2m]))",
                    "unit": "bps",
                },
                "pills": [
                    {
                        "id": "iops",
                        "label": "IOPS",
                        "dot": "net",
                        "query": "sum(rate(node_disk_reads_completed_total[2m]) + rate(node_disk_writes_completed_total[2m]))",
                        "unit": "iops",
                    }
                ],
                "primaryAction": {"label": "Storage Metrics", "jumpView": "storage"},
            }
        )
        pub_storage.append(
            {
                "id": f"pool-{pool_id}",
                "label": p_title,
                "pathHint": p_mount,
                "ratioQuery": f'opl_storage_volume_used_pct{{cluster="{cid}",mount="{p_mount}"}} / 100',
                "availBytesQuery": f'sum(node_filesystem_avail_bytes{{mountpoint="{p_mount}"}})',
                "totalBytesQuery": f'sum(node_filesystem_size_bytes{{mountpoint="{p_mount}"}})',
                "warnPct": 80,
                "dangerPct": 90,
            }
        )

    gpu_parts = [p for p in partitions if isinstance(p, Mapping) and "gpu" in str(p.get("id") or "").lower()]
    if not gpu_parts:
        gpu_parts = [{"id": "gpu", "label": "GPU Accelerator Pool"}]
    pub_gpus = [
        {
            "id": f"gpu-{p.get('id', 'gpu')}",
            "label": str(p.get("label") or p.get("id") or "GPU Pool"),
            "partition": str(p.get("id") or "gpu"),
            "mode": "slurm",
            "totalQuery": f'opl_cluster_gpus_total{{cluster="{cid}"}}',
            "freeQuery": f'opl_cluster_gpus_total{{cluster="{cid}"}} - opl_cluster_gpus_alloc{{cluster="{cid}"}}',
            "utilPctQuery": f'avg(opl_gpu_slot_util_pct{{cluster="{cid}"}})',
            "vramUsedPctQuery": f'avg(opl_gpu_slot_util_pct{{cluster="{cid}"}})',
        }
        for p in gpu_parts
    ]

    infra_nodes: List[Dict[str, Any]] = []
    node_partitions: Dict[str, str] = {}
    for idx, n in enumerate(nodes):
        if not isinstance(n, Mapping):
            continue
        nid = str(n.get("nodeId") or n.get("id") or n.get("hostName") or f"node-{idx + 1:02d}")
        nip = str(n.get("ip") or f"192.0.2.{31 + idx}")
        has_gpus = bool(n.get("gpus")) or "gpu" in nid.lower()
        n_parts = n.get("partitions") if isinstance(n.get("partitions"), list) else []
        if n_parts:
            node_partitions[nid] = str(n_parts[0])
        u_start = 4 + (idx * 2) % 32
        infra_nodes.append(
            {
                "id": nid,
                "name": str(n.get("hostName") or nid),
                "group": "grp-gpu" if has_gpus else "grp-cpu",
                "tier": "gpu" if has_gpus else "cpu",
                "rackId": "R-01",
                "uStart": u_start,
                "uEnd": u_start + 1,
                "role": str(n.get("roleLabel") or ("GPU Compute Node" if has_gpus else "CPU Compute Node")),
                "model": str(n.get("hardwareGroupLabel") or "2U Rack Server"),
                "ip": nip,
                "links": [
                    {
                        "ifName": "bond0",
                        "plane": "biz",
                        "planeLabel": "Cluster Data Plane",
                        "mode": "802.3ad LACP",
                        "mtu": 1500,
                        "bandwidthGbps": 25,
                        "ip": nip,
                        "switchId": "sw-core-01",
                        "switchPortsSummary": f"eth-0-{idx + 1}",
                        "cables": [
                            {
                                "nic": "ens1f0",
                                "switchId": "sw-core-01",
                                "switchLabel": "sw-core-01",
                                "switchPort": f"eth-0-{idx + 1}",
                                "agg": f"agg{idx + 1}",
                                "speedGbps": 25,
                            }
                        ],
                    }
                ],
            }
        )

    storage_dashboard = {
        "title": f"{short_name} · Storage & Node Throughput",
        "defaultRange": "1h",
        "refreshSec": 30,
        "sections": [
            {
                "id": "sec-pool-io",
                "title": "Shared Storage Throughput & Capacity",
                "panels": [
                    {
                        "id": "panel-pool-cap",
                        "type": "bargauge",
                        "title": "Storage Volume Used %",
                        "unit": "percent",
                        "targets": [
                            {
                                "expr": f'opl_storage_volume_used_pct{{cluster="{cid}"}}',
                                "legend": "{mount}",
                            }
                        ],
                    },
                    {
                        "id": "panel-disk-rw",
                        "type": "timeseries",
                        "title": "Aggregate Disk Read / Write Bandwidth",
                        "unit": "Bps",
                        "targets": [
                            {"expr": "sum(rate(node_disk_read_bytes_total[2m]))", "legend": "Read"},
                            {"expr": "sum(rate(node_disk_written_bytes_total[2m]))", "legend": "Write"},
                        ],
                    },
                ],
            }
        ],
    }

    switcher_items: List[Dict[str, Any]] = [
        {
            "id": "sw-overview",
            "name": "Ops Console",
            "desc": "Cluster health & storage",
            "icon": "grid",
            "jumpView": "overview",
        },
        {
            "id": "sw-compute",
            "name": "Live Compute",
            "desc": "Nodes, GPUs & queues",
            "icon": "activity",
            "jumpView": "compute",
        },
        {
            "id": "sw-docs",
            "name": "Tutorials & Docs",
            "desc": "Quickstart & FAQ",
            "icon": "book",
            "url": docs_url,
        },
        {
            "id": "sw-cost",
            "name": "Cost Ledger",
            "desc": "Fair-share & resource usage",
            "icon": "database",
            "url": cost_url,
        },
    ]
    if enabled.get("archive", False):
        switcher_items.append(
            {
                "id": "sw-archive",
                "name": "Archive Catalog",
                "desc": "Cold FTS5 & datasets",
                "icon": "archive",
                "url": arch_path,
            }
        )

    default_cpu_part = next(
        (str(p.get("id")) for p in partitions if isinstance(p, Mapping) and "gpu" not in str(p.get("id") or "").lower()),
        "cpu",
    )
    default_gpu_part = str(gpu_parts[0].get("id") or "gpu")

    portal_cfg: Dict[str, Any] = {
        "brand": {
            "parentName": parent_name,
            "productName": "Ops Console",
            "pageTitle": f"{short_name} · Ops Console",
            "homeView": "overview",
            "logoUrl": str(brand.get("logoUrl") or "/public/logo.svg"),
            "externalAction": {
                "label": "Workbench",
                "url": workbench_url,
                "title": f"Open {short_name} interactive workbench",
            },
            "footerNote": f"Declarative read-only operations console rendered by opl-cluster-ops for {org_name}.",
            "footerLink": {
                "label": "User Tutorials & Handbook",
                "url": docs_url,
            },
        },
        "switcher": {
            "caption": f"{parent_name} · Operations Matrix",
            "footerLink": {
                "label": "Resource & Fair-Share Cost Ledger",
                "url": cost_url,
            },
            "footerMeta": public_host,
            "items": switcher_items,
        },
        "providers": {
            "prometheus": {
                "enabled": True,
                "baseUrl": prom_url,
                "timeoutSec": 2.5,
            },
            "alertmanager": {
                "enabled": True,
                "baseUrl": am_url,
                "timeoutSec": 2.5,
            },
            "computeStatus": {
                "enabled": True,
                "filePath": compute_snap_path,
                "timeoutSec": 3.5,
                "staleThresholdSec": 600.0,
            },
            "costLedger": {
                "enabled": True,
                "filePath": cost_snap_path,
                "timeoutSec": 4.0,
                "staleThresholdSec": 1800.0,
            },
            "diskFleet": {
                "enabled": True,
                "filePath": disk_snap_path,
                "timeoutSec": 4.0,
                "staleThresholdSec": 691200.0,
            },
            "opticalFleet": {
                "enabled": True,
                "filePath": opt_snap_path,
                "timeoutSec": 4.0,
                "staleThresholdSec": 691200.0,
            },
        },
        "upstreams": {
            "prometheus": {
                "label": "Prometheus",
                "host": prom_host,
                "port": prom_port,
                "timeoutSec": 0.4,
                "required": True,
            },
            "alertmanager": {
                "label": "Alertmanager",
                "host": am_host,
                "port": am_port,
                "timeoutSec": 0.4,
                "required": False,
            },
        },
        "banner": {
            "pollIntervalMs": 15000,
            "onlineNodesQuery": f'opl_cluster_nodes_online{{cluster="{cid}"}}',
            "totalNodesQuery": f'opl_cluster_nodes_total{{cluster="{cid}"}}',
            "fallbackTotalNodes": max(1, len(infra_nodes)),
            "operationalTitle": "All cluster channels and telemetry healthy",
            "subtitle": f"Real-time compute, storage, and alert telemetry for {org_name}",
            "outageTitle": "Upstream telemetry reconnecting",
            "partialTunnelTitle": "Partial upstream degradation ({downList})",
            "disconnectTitle": "Portal hub connection lost",
            "labels": {
                "tunnel": "Telemetry",
                "tunnelUp": "Connected",
                "tunnelPartial": "Partial",
                "tunnelDown": "Reconnecting",
                "tunnelLost": "Disconnected",
                "nodes": "Online Nodes",
                "alerts": "Active Alerts",
                "updated": "Updated",
            },
        },
        "alerts": {
            "drawerTitle": "Active Cluster Alerts",
            "drawerSubtitle": "Live correlation across Prometheus & Alertmanager",
            "emptyText": "No active cluster alerts firing.",
            "dedupeRules": [],
            "knownIssues": [],
        },
        "kpiSection": {
            "title": "Real-Time Storage & Network Throughput",
            "meta": "15s auto-refresh · Prometheus 2m rate aggregation",
            "cards": kpi_cards,
        },
        "publicOverview": {
            "statusLabels": {
                "operational": "Core compute, storage, and research services operational",
                "degraded": "Partial service degradation or high storage usage",
                "unavailable": "Live telemetry temporarily unavailable",
            },
            "cluster": {
                "nodesOnlineQuery": f'opl_cluster_nodes_online{{cluster="{cid}"}}',
                "nodesTotalQuery": f'opl_cluster_nodes_total{{cluster="{cid}"}}',
                "fallbackNodesTotal": max(1, len(infra_nodes)),
                "cpuCoresTotalQuery": f'opl_cluster_cores_total{{cluster="{cid}"}}',
                "cpuUtilPctQuery": '100 * (1 - avg(rate(node_cpu_seconds_total{mode="idle"}[2m])))',
                "memTotalBytesQuery": "sum(node_memory_MemTotal_bytes)",
                "memAvailBytesQuery": "sum(node_memory_MemAvailable_bytes)",
                "jobsRunningQuery": "sum(slurm_jobs_running)",
                "jobsPendingQuery": f'opl_cluster_pending_jobs{{cluster="{cid}"}}',
            },
            "gpus": pub_gpus,
            "storage": pub_storage,
            "services": [
                {
                    "id": "prometheus",
                    "label": "Prometheus Telemetry",
                    "upstream": "prometheus",
                    "required": True,
                },
                {
                    "id": "alertmanager",
                    "label": "Alertmanager",
                    "upstream": "alertmanager",
                    "required": False,
                },
            ],
        },
        "agentStatus": {
            "portalUrl": portal_base,
            "defaultCpuPartition": default_cpu_part,
            "defaultGpuPartition": default_gpu_part,
            "defaultGpusPerJob": 1,
            "discovery": {
                "llmsTxt": "/llms.txt",
                "skillMd": "/skill.md",
                "wellKnownSkills": "/.well-known/agent-skills/index.json",
                "agentStatusJson": "/agent/status.json",
            },
        },
        "computeStatus": {
            "hideIpForViewers": True,
            "showSshCopy": True,
            "defaultView": "cards",
            "nodePartitions": node_partitions,
        },
        "costLedger": {
            "pageTitle": f"{short_name} · Resource & Fair-Share Cost Ledger",
            "productName": "Cost Ledger",
        },
        "infraMap": {
            "defaultMode": "racks",
            "racks": [
                {
                    "id": "R-01",
                    "name": "R-01",
                    "role": "Core Switching & Compute",
                    "totalU": 42,
                }
            ],
            "switches": [
                {
                    "id": "sw-core-01",
                    "name": "sw-core-01",
                    "rackId": "R-01",
                    "uStart": 41,
                    "uEnd": 41,
                    "ip": "192.0.2.254",
                    "plane": "biz",
                    "supportedPlanes": ["biz"],
                    "model": "48x25G / 8x100G Core Switch",
                    "role": "25G LACP Core Switch",
                    "shortCap": "25G/100G",
                    "capacityLabel": "48x25G SFP28 + 8x100G QSFP28",
                }
            ],
            "groups": [
                {
                    "id": "grp-gpu",
                    "title": "GPU Accelerator Nodes",
                    "shortTitle": "GPU Nodes",
                    "primarySwitch": "sw-core-01",
                    "uplinkBadge": "25G LACP",
                    "portsHint": "eth-0-1..16",
                },
                {
                    "id": "grp-cpu",
                    "title": "CPU Compute Nodes",
                    "shortTitle": "CPU Nodes",
                    "primarySwitch": "sw-core-01",
                    "uplinkBadge": "25G LACP",
                    "portsHint": "eth-0-17..32",
                },
            ],
            "nodes": infra_nodes,
            "telemetry": {
                "nodeLabel": "node",
                "deviceLabel": "device",
                "bondLabel": "bond",
                "nodeUpQuery": 'up{job="opl-compute-nodes"}',
                "linkRxBpsQuery": 'rate(node_network_receive_bytes_total{device=~"bond.*"}[2m])',
                "linkTxBpsQuery": 'rate(node_network_transmit_bytes_total{device=~"bond.*"}[2m])',
            },
        },
        "views": [
            {"id": "overview", "navLabel": "Overview", "kind": "native"},
            {"id": "compute", "navLabel": "Compute & GPUs", "kind": "compute-status"},
            {"id": "infra", "navLabel": "Racks & Wiring", "kind": "infra-map"},
            {
                "id": "storage",
                "navLabel": "Storage",
                "kind": "metrics-dashboard",
                "title": f"{short_name} · Storage & Node Throughput",
                "defaultRange": "1h",
                "refreshSec": 30,
                "dashboard": storage_dashboard,
            },
            {
                "id": "prometheus",
                "navLabel": "PromQL",
                "kind": "promql-console",
                "adminOnly": True,
                "presets": [
                    {
                        "category": "Cluster",
                        "label": "Online Compute Nodes",
                        "expr": f'opl_cluster_nodes_online{{cluster="{cid}"}}',
                        "mode": "instant",
                    },
                    {
                        "category": "GPU",
                        "label": "Per-Slot GPU Utilization %",
                        "expr": f'opl_gpu_slot_util_pct{{cluster="{cid}"}}',
                        "mode": "range",
                    },
                ],
            },
            {
                "id": "alerts",
                "navLabel": "Alerts",
                "kind": "alerts-console",
                "showAlertBadge": True,
            },
        ],
        "serviceSection": {
            "title": "Operations & Observability Services",
            "meta": "Single-entry read-only observability & user portals",
            "cards": [
                {
                    "id": "svc-compute",
                    "title": "Live Compute & GPU Board",
                    "icon": "activity",
                    "description": "Per-node CPU, memory, Slurm queue, and single-card GPU idle telemetry.",
                    "primaryAction": {"label": "Open Compute", "jumpView": "compute"},
                    "secondaryAction": {"label": "Cost Ledger", "url": cost_url},
                },
                {
                    "id": "svc-storage",
                    "title": "Storage Throughput & Capacity",
                    "icon": "database",
                    "upstream": "prometheus",
                    "description": "Shared pool capacity watermarks and aggregate read/write bandwidth.",
                    "primaryAction": {"label": "Open Metrics", "jumpView": "storage"},
                    "secondaryAction": {"label": "Tutorials", "url": docs_url},
                },
                {
                    "id": "svc-alerts",
                    "title": "Alert Center",
                    "icon": "bell",
                    "upstream": "alertmanager",
                    "description": "Inspect grouped firing alerts, deduplication rules, and maintenance silences.",
                    "primaryAction": {"label": "Open Alerts", "jumpView": "alerts"},
                },
            ],
        },
    }

    capabilities_cfg: Dict[str, Any] = {
        "appSwitcher": True,
        "nativeAlertDrawer": True,
        "kpiSection": True,
        "serviceMatrix": True,
        "alertDeduplication": True,
        "knownIssueAnnotations": True,
        "offlineFrameGuard": True,
        "publicOverview": True,
        "agentStatus": True,
        "infraMap": True,
        "computeStatus": True,
        "diskFleet": True,
        "opticalFleet": True,
        "metricsDashboards": True,
        "alertsConsole": True,
        "promqlConsole": True,
        "snapshotCacheTtlSec": 2.5,
        "publicOverviewCacheTtlSec": 30.0,
        "agentStatusCacheTtlSec": 30.0,
        "computeStatusCacheTtlSec": 15.0,
        "costLedgerCacheTtlSec": 30.0,
        "diskFleetCacheTtlSec": 30.0,
        "opticalFleetCacheTtlSec": 30.0,
        "metricsDashboardCacheTtlSec": 15.0,
    }
    return portal_cfg, capabilities_cfg


def render_instance_artifacts(instance_dir: Union[str, Path]) -> List[RenderArtifact]:
    inst_root, _ = resolve_instance_paths(instance_dir)
    cfg = load_cluster_config(inst_root)
    gov_pol = load_policy("governance", instance_dir=inst_root, cluster_cfg=cfg)
    dig_pol = load_policy("digest", instance_dir=inst_root, cluster_cfg=cfg)
    arch_pol = load_policy("archive", instance_dir=inst_root, cluster_cfg=cfg)
    suite = build_adapter_suite(cfg, gov_pol)

    inv_dir = inst_root / str(cfg.get("paths", {}).get("inventoryDir", "inventory"))
    nodes_path = inv_dir / "nodes.json"
    parts_path = inv_dir / "partitions.json"
    nodes_raw = json.loads(nodes_path.read_text(encoding="utf-8")) if nodes_path.is_file() else []
    nodes = nodes_raw.get("nodes", nodes_raw) if isinstance(nodes_raw, dict) else list(nodes_raw)
    parts_raw = json.loads(parts_path.read_text(encoding="utf-8")) if parts_path.is_file() else []
    partitions = parts_raw.get("partitions", parts_raw) if isinstance(parts_raw, dict) else list(parts_raw)

    cid = str(cfg["clusterId"])
    prof = str(cfg["profile"])
    enabled = cfg.get("enabledModules", {})
    cp = cfg.get("controlPlane", {})
    edge = cfg.get("edge", {})
    brand = cfg.get("brand", {})
    remote_dir = str(cp.get("remoteRepoDir", f"/srv/{cid}"))
    ssh_user = str(cp.get("defaultSshUser", "opsadmin"))

    artifacts: List[RenderArtifact] = []

    # 1. Telemetry & Prometheus/Alertmanager rules + real collector systemd pairs
    if enabled.get("telemetry", True):
        ctrl_targets = ", ".join(f'"{ip}:9100"' for ip in (cp.get("hostIps") or {}).values()) or '"127.0.0.1:9100"'
        node_targets = ", ".join(f'"{n.get("ip", "192.0.2.31")}:9100"' for n in nodes) or '"192.0.2.31:9100"'
        prom_ctx: Dict[str, Any] = {
            "CLUSTER_ID": cid,
            "PROFILE": prof,
            "ORG_NAME": brand.get("orgName", cid),
            "ALERTMANAGER_HOSTPORT": _strip_scheme(str(edge.get("alertmanagerUrl", "http://127.0.0.1:9093"))),
            "CONTROL_TARGETS": ctrl_targets,
            "NODE_TARGETS": node_targets,
            "IDLE_UTIL_PCT": float(gov_pol.get("gpuIdlePatrol", {}).get("utilThresholdRatio", 0.05)) * 100.0,
            "IDLE_MINUTES": int(gov_pol.get("gpuIdlePatrol", {}).get("idleMinutes", 30)),
            "STORAGE_WARN_PCT": float(dig_pol.get("ruleAdviceThresholds", {}).get("storageUsedPctWarn", 80.0)),
        }
        artifacts.append(RenderArtifact("prometheus/prometheus.yml", render_template_text(_PROM_TMPL, prom_ctx)))
        artifacts.append(RenderArtifact("prometheus/alerts.yml", render_template_text(_ALERTS_TMPL, prom_ctx)))

        snap = build_compute_snapshot_v2(
            cfg,
            nodes_inventory=nodes,
            partitions_inventory=partitions,
            collected_at="2026-12-28T00:00:00Z",
        )
        artifacts.append(
            RenderArtifact(
                "telemetry/compute-status.json",
                json.dumps(snap, ensure_ascii=False, indent=2) + "\n",
            )
        )
        artifacts.append(
            RenderArtifact(
                "telemetry/opl-cluster.prom",
                render_prometheus_textfile(snap, cluster_id=cid),
            )
        )
        _emit_systemd_pair(
            artifacts,
            unit_name="opl-telemetry-collect",
            title="Telemetry Compute Snapshot Collector",
            cluster_id=cid,
            remote_dir=remote_dir,
            ssh_user=ssh_user,
            exec_start=f"/usr/bin/python3 -m opl_cluster_ops run collect-compute --instance {remote_dir}",
            on_calendar="*:0/2",
        )
        _emit_systemd_pair(
            artifacts,
            unit_name="opl-storage-facts",
            title="Shared Storage & Quota Facts Collector",
            cluster_id=cid,
            remote_dir=remote_dir,
            ssh_user=ssh_user,
            exec_start=f"/usr/bin/python3 -m opl_cluster_ops run collect-storage --instance {remote_dir}",
            on_calendar="*:0/10",
        )
        _emit_systemd_pair(
            artifacts,
            unit_name="opl-cost-ledger",
            title="Usage Metering & Cloud Cost Ledger Collector",
            cluster_id=cid,
            remote_dir=remote_dir,
            ssh_user=ssh_user,
            exec_start=f"/usr/bin/python3 -m opl_cluster_ops run collect-cost --instance {remote_dir}",
            on_calendar="*:0/5",
        )

    # 2. Notify Pillar: Alertmanager config + persistent alert-bridge.service + paired weekly-digest.{service,timer}
    if enabled.get("notify", True):
        bridge_port = int(edge.get("alertBridgePort", 8095))
        am_ctx = {
            "CLUSTER_ID": cid,
            "ALERT_BRIDGE_URL": str(edge.get("alertBridgeUrl", f"http://127.0.0.1:{bridge_port}")).rstrip("/"),
        }
        artifacts.append(RenderArtifact("alertmanager/alertmanager.yml", render_template_text(_ALERTMANAGER_TMPL, am_ctx)))
        artifacts.append(
            RenderArtifact(
                "systemd/opl-alert-bridge.service",
                render_template_text(
                    _SYSTEMD_SERVICE_TMPL,
                    {
                        "UNIT_TITLE": f"Alertmanager & Syslog Notification Bridge (:{bridge_port})",
                        "CLUSTER_ID": cid,
                        "SERVICE_TYPE": "simple",
                        "REMOTE_REPO_DIR": remote_dir,
                        "EXEC_START": (
                            f"/usr/bin/python3 -m opl_cluster_ops serve alert-bridge "
                            f"--instance {remote_dir} --http-host 127.0.0.1 --http-port {bridge_port}"
                        ),
                        "SSH_USER": ssh_user,
                    },
                ),
            )
        )
        _emit_systemd_pair(
            artifacts,
            unit_name="opl-weekly-digest",
            title="Weekly Fair-Share & Efficiency Digest",
            cluster_id=cid,
            remote_dir=remote_dir,
            ssh_user=ssh_user,
            exec_start=f"/usr/bin/python3 -m opl_cluster_ops run weekly-digest --instance {remote_dir} --weekly-personal",
            on_calendar="Mon *-*-* 08:30:00",
        )

    # 3. Governance Pillar: guard/NHC/network configs + paired gpu-idle-patrol & edge-login-guard units
    if enabled.get("governance", False):
        artifacts.append(RenderArtifact("governance/edge-login-guard.conf", render_edge_login_guard_conf(gov_pol)))
        artifacts.append(RenderArtifact("governance/nhc.conf", render_slurm_nhc_conf(cfg, gov_pol)))
        artifacts.append(RenderArtifact("network/hosts.block", build_cluster_hosts_block(cfg, nodes)))
        _emit_systemd_pair(
            artifacts,
            unit_name="opl-gpu-idle-patrol",
            title="Interactive GPU Idle Patrol",
            cluster_id=cid,
            remote_dir=remote_dir,
            ssh_user=ssh_user,
            exec_start=f"/usr/bin/python3 -m opl_cluster_ops run gpu-idle-patrol --instance {remote_dir}",
            on_calendar="*:0/5",
        )
        _emit_systemd_pair(
            artifacts,
            unit_name="opl-edge-login-guard",
            title="Edge Login Resource Guard",
            cluster_id=cid,
            remote_dir=remote_dir,
            ssh_user=ssh_user,
            exec_start=f"/usr/bin/python3 -m opl_cluster_ops run edge-login-guard --instance {remote_dir}",
            on_calendar="*:0/1",
        )

    # 4. Archive Pillar: persistent archive-portal.service
    if enabled.get("archive", False):
        port = int(arch_pol.get("portal", {}).get("defaultPort", edge.get("archiveSearchPort", 8088)))
        artifacts.append(
            RenderArtifact(
                "systemd/opl-archive-portal.service",
                render_template_text(
                    _SYSTEMD_SERVICE_TMPL,
                    {
                        "UNIT_TITLE": f"Cold Archive FTS5 & Dataset Catalog Portal (:{port})",
                        "CLUSTER_ID": cid,
                        "SERVICE_TYPE": "simple",
                        "REMOTE_REPO_DIR": remote_dir,
                        "EXEC_START": (
                            f"/usr/bin/python3 -m opl_cluster_ops serve archive-portal "
                            f"--instance {remote_dir} --host 127.0.0.1 --port {port}"
                        ),
                        "SSH_USER": ssh_user,
                    },
                ),
            )
        )

    # 5. Ops Portal Overlays (emitted for ALL Profiles S/M/L whenever telemetry or edgeStack is active)
    if enabled.get("telemetry", True) or enabled.get("edgeStack", False):
        portal_overlay, cap_overlay = build_ops_portal_overlays(cfg, nodes, partitions)
        artifacts.append(
            RenderArtifact(
                "overlays/portal.edge.config.json",
                json.dumps(portal_overlay, ensure_ascii=False, indent=2) + "\n",
            )
        )
        artifacts.append(
            RenderArtifact(
                "overlays/capabilities.config.json",
                json.dumps(cap_overlay, ensure_ascii=False, indent=2) + "\n",
            )
        )

    # 6. Edge Stack OOD Apps & Static Docs
    if enabled.get("edgeStack", False):
        artifacts.extend(render_ood_apps(cfg, partitions))
        artifacts.append(RenderArtifact("portal-docs/index.html", _render_portal_docs_html(cfg, enabled)))

    # 7. Control-Plane Keepalived HA configs (Profile L)
    for fn, content in suite.control_plane_sync.render_keepalived_configs(cid).items():
        artifacts.append(RenderArtifact(f"keepalived/{fn}", content))

    return artifacts
