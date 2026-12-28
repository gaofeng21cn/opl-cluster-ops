"""Declarative account, quota, network `/etc/hosts`, edge login cgroup guard, and Slurm NHC planners."""

from __future__ import annotations

from typing import Any, Dict, List, Mapping, Sequence

from opl_cluster_ops.core.adapters import build_adapter_suite


def build_cluster_hosts_block(
    cluster_cfg: Mapping[str, Any],
    nodes_inventory: Sequence[Mapping[str, Any]],
) -> str:
    cid = str(cluster_cfg.get("clusterId", "example-hpc"))
    dom = str(cluster_cfg.get("domain", {}).get("internalDnsDomain", "cluster.example.test"))
    lines: List[str] = [f"# BEGIN OPL-CLUSTER-OPS MANAGED HOSTS ({cid})"]

    cp = cluster_cfg.get("controlPlane", {})
    for h, ip in sorted((cp.get("hostIps") or {}).items()):
        lines.append(f"{ip}\t{h}.{dom} {h}")
    if cp.get("vip"):
        alias = cp.get("vipAlias") or f"ctrl-vip.{dom}"
        lines.append(f"{cp['vip']}\t{alias}")

    edge = cluster_cfg.get("edge", {})
    if edge.get("ip") and edge.get("host"):
        eh = str(edge["host"])
        lines.append(f"{edge['ip']}\t{eh}.{dom} {eh}")

    for n in sorted(nodes_inventory, key=lambda item: str(item.get("nodeId", ""))):
        nid = str(n.get("nodeId", ""))
        nip = str(n.get("ip", ""))
        if nid and nip:
            lines.append(f"{nip}\t{nid}.{dom} {nid}")

    lines.append(f"# END OPL-CLUSTER-OPS MANAGED HOSTS ({cid})")
    return "\n".join(lines) + "\n"


def render_edge_login_guard_conf(governance_policy: Mapping[str, Any]) -> str:
    guard = governance_policy.get("edgeLoginGuard") or {}
    cpu_pct = int(guard.get("cpuQuotaPct", 200))
    mem_gib = int(guard.get("memoryMaxGib", 16))
    exempt = ",".join(str(u) for u in (guard.get("exemptUsers") or ("root", "opsadmin")))
    return (
        "# Auto-generated systemd user-.slice.d cgroup v2 login guard\n"
        "[Slice]\n"
        f"CPUQuota={cpu_pct}%\n"
        f"MemoryMax={mem_gib}G\n"
        f"# ExemptUsers={exempt}\n"
    )


def render_slurm_nhc_conf(cluster_cfg: Mapping[str, Any], governance_policy: Mapping[str, Any]) -> str:
    nhc = governance_policy.get("nhc") or {}
    mounts = list(nhc.get("requireMountPaths") or [])
    if not mounts:
        mounts = [str(p.get("mount", "/pool")) for p in (cluster_cfg.get("storagePools") or {}).values()]
    lines = ["# Auto-generated OPL Slurm Node Health Check (NHC) rules"]
    for m in sorted(set(mounts)):
        lines.append(f"* || check_fs_mount_rw -f {m}")
    if "nvidia" in (cluster_cfg.get("adapters", {}).get("accelerators") or ()):
        lines.append("* || check_hw_nvidia_smi")
    return "\n".join(lines) + "\n"


def plan_declarative_sync(
    cluster_cfg: Mapping[str, Any],
    governance_policy: Mapping[str, Any],
    *,
    members: Sequence[Mapping[str, Any]],
    nodes: Sequence[Mapping[str, Any]],
    dry_run: bool = True,
) -> Dict[str, Any]:
    suite = build_adapter_suite(cluster_cfg, governance_policy)
    acc_plans = suite.identity.plan_account_sync(members)

    q_cfg = governance_policy.get("storageQuotas") or {}
    default_soft = int(q_cfg.get("defaultSoftGib", 1024))
    default_hard = int(q_cfg.get("defaultHardGib", 1280))
    quota_plans: List[Dict[str, Any]] = []
    active_members = suite.identity.filter_active_members(members)
    for pool_id, pinfo in sorted((cluster_cfg.get("storagePools") or {}).items()):
        if pinfo.get("readOnly"):
            continue
        mnt = str(pinfo.get("mount", f"/pool/{pool_id}"))
        for m in active_members:
            quota_plans.append(
                suite.storage.plan_user_quota(
                    username=str(m["username"]),
                    uid=int(m["uid"]),
                    soft_gib=int(m.get("quotaSoftGib", default_soft)),
                    hard_gib=int(m.get("quotaHardGib", default_hard)),
                    mount=mnt,
                )
            )

    return {
        "dryRun": bool(dry_run),
        "identityDriver": suite.identity.driver,
        "quotaDriver": suite.storage.quota_driver,
        "accountPlans": acc_plans,
        "quotaPlans": quota_plans,
        "hostsBlock": build_cluster_hosts_block(cluster_cfg, nodes),
    }
