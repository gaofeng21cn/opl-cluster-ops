"""Four minimal composable Adapters isolating site-specific storage, identity, accelerator, and HA differences."""

from __future__ import annotations

import dataclasses
from typing import Any, Dict, List, Mapping, Sequence, Tuple


@dataclasses.dataclass(frozen=True)
class StorageAdapter:
    """Storage & quota adapter (`nfs`, `zfs`, optional `icfs`/`cephfs`/`lustre`)."""

    backends: Tuple[str, ...]
    quota_driver: str
    pools: Mapping[str, Mapping[str, Any]]

    def health_probe_commands(self) -> List[Dict[str, Any]]:
        cmds: List[Dict[str, Any]] = []
        if "zfs" in self.backends:
            cmds.append({"backend": "zfs", "argv": ["zpool", "status", "-x"]})
            cmds.append({"backend": "zfs", "argv": ["zfs", "list", "-Hp", "-o", "name,used,avail,mountpoint"]})
        if "icfs" in self.backends:
            cmds.append({"backend": "icfs", "argv": ["df", "-Pk"] + [str(p.get("mount", "/pool")) for p in self.pools.values()]})
        if "nfs" in self.backends or not cmds:
            mounts = [str(p.get("mount", "/pool")) for p in self.pools.values()] or ["/pool"]
            cmds.append({"backend": "nfs", "argv": ["df", "-Pk"] + mounts})
        return cmds

    def plan_user_quota(self, username: str, uid: int, soft_gib: int, hard_gib: int, mount: str) -> Dict[str, Any]:
        if self.quota_driver == "none":
            return {"driver": "none", "action": "noop", "argv": [], "user": username, "mount": mount}
        if self.quota_driver == "zfs":
            dataset = mount.lstrip("/")
            return {
                "driver": "zfs",
                "action": "set_userquota",
                "argv": ["zfs", "set", f"userquota@{username}={int(hard_gib)}G", dataset],
                "user": username,
                "mount": mount,
            }
        if self.quota_driver == "icfs":
            return {
                "driver": "icfs",
                "action": "set_dir_quota",
                "argv": ["setfattr", "-n", "ceph.quota.max_bytes", "-v", str(int(hard_gib) * (1024 ** 3)), f"{mount.rstrip('/')}/{username}"],
                "user": username,
                "mount": mount,
            }
        if self.quota_driver == "ext4_xfs":
            soft_k = int(soft_gib) * 1024 * 1024
            hard_k = int(hard_gib) * 1024 * 1024
            return {
                "driver": "ext4_xfs",
                "action": "setquota",
                "argv": ["setquota", "-u", str(uid), str(soft_k), str(hard_k), "0", "0", mount],
                "user": username,
                "mount": mount,
            }
        raise ValueError(f"Unsupported quota driver: {self.quota_driver!r}")


@dataclasses.dataclass(frozen=True)
class IdentityAdapter:
    """Identity directory & account provisioning adapter (`local_unix`, `freeipa`)."""

    driver: str
    ldap_base_dn: str
    min_managed_uid: int = 2000
    default_shell: str = "/bin/bash"

    def filter_active_members(
        self,
        members: Sequence[Mapping[str, Any]],
        inactive_states: Sequence[str] = ("retired", "alumni", "disabled"),
    ) -> List[Dict[str, Any]]:
        inactive = {s.lower() for s in inactive_states}
        active: List[Dict[str, Any]] = []
        for m in members:
            state = str(m.get("state", "active")).lower()
            uid = int(m.get("uid", 0) or 0)
            if state in inactive or uid < self.min_managed_uid:
                continue
            active.append(dict(m))
        return active

    def plan_account_sync(self, members: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
        plans: List[Dict[str, Any]] = []
        for m in members:
            username = str(m["username"])
            uid = int(m["uid"])
            state = str(m.get("state", "active")).lower()
            if uid < self.min_managed_uid:
                # System/retired-low-UID guardrail: never mutate system accounts
                continue
            if state in {"retired", "alumni", "disabled"}:
                if self.driver == "freeipa":
                    argv = ["ipa", "user-disable", username]
                else:
                    argv = ["usermod", "--lock", "--expiredate", "1", username]
                plans.append({"username": username, "uid": uid, "action": "lock_retired", "driver": self.driver, "argv": argv})
                continue
            if self.driver == "freeipa":
                argv = [
                    "ipa",
                    "user-add",
                    username,
                    f"--uid={uid}",
                    f"--gidnumber={int(m.get('gid', uid))}",
                    f"--shell={m.get('shell', self.default_shell)}",
                    f"--first={m.get('givenName', username)}",
                    f"--last={m.get('sn', 'Member')}",
                ]
            else:
                argv = [
                    "useradd",
                    "--uid",
                    str(uid),
                    "--create-home",
                    "--shell",
                    str(m.get("shell", self.default_shell)),
                    username,
                ]
            plans.append({"username": username, "uid": uid, "action": "ensure_active", "driver": self.driver, "argv": argv})
        return plans


@dataclasses.dataclass(frozen=True)
class AcceleratorAdapter:
    """Heterogeneous accelerator probe & slot state classifier (`nvidia`, `rocm`, `ppu`, `none`)."""

    vendors: Tuple[str, ...]
    idle_util_floor_pct: float = 5.0

    def probe_commands(self) -> List[Dict[str, Any]]:
        cmds: List[Dict[str, Any]] = []
        for v in self.vendors:
            if v == "nvidia":
                cmds.append(
                    {
                        "vendor": "nvidia",
                        "argv": [
                            "nvidia-smi",
                            "--query-gpu=index,name,utilization.gpu,memory.used,memory.total",
                            "--format=csv,noheader,nounits",
                        ],
                    }
                )
            elif v == "rocm":
                cmds.append({"vendor": "rocm", "argv": ["rocm-smi", "--showuse", "--showmeminfo", "vram", "--json"]})
            elif v == "ppu":
                cmds.append({"vendor": "ppu", "argv": ["ppu-smi", "query", "--json"]})
        return cmds

    def classify_slot_state(
        self,
        *,
        online: bool,
        util_pct: float,
        mem_used_mib: float,
        owner_details: Sequence[Mapping[str, Any]],
        reserved: bool = False,
    ) -> str:
        if not online:
            return "offline"
        if reserved:
            return "reserved"
        if any(str(o.get("source", "")).startswith("service:") or o.get("serviceName") for o in owner_details):
            return "service"
        if mem_used_mib <= 64.0 and not owner_details and util_pct < self.idle_util_floor_pct:
            return "free"
        if util_pct >= self.idle_util_floor_pct:
            return "active"
        return "hold"


@dataclasses.dataclass(frozen=True)
class ControlPlaneSyncAdapter:
    """Control-plane synchronization & Keepalived HA adapter (`single`, `keepalived_ha`)."""

    mode: str
    hosts: Tuple[str, ...]
    host_ips: Mapping[str, str]
    vip: str
    nic: str
    remote_repo_dir: str
    ssh_user: str

    def build_sync_plan(self, source_bundle_dir: str, *, dry_run: bool = True) -> Dict[str, Any]:
        steps: List[Dict[str, Any]] = []
        rsync_flags = ["-az", "--delete", "--delay-updates"]
        if dry_run:
            rsync_flags.insert(0, "--dry-run")
        for idx, host in enumerate(self.hosts):
            ip = self.host_ips.get(host, host)
            target = f"{self.ssh_user}@{ip}:{self.remote_repo_dir.rstrip('/')}/"
            steps.append(
                {
                    "host": host,
                    "ip": ip,
                    "role": "MASTER" if idx == 0 else "BACKUP",
                    "dryRun": bool(dry_run),
                    "argv": ["rsync", *rsync_flags, f"{source_bundle_dir.rstrip('/')}/", target],
                }
            )
        return {
            "mode": self.mode,
            "dryRun": bool(dry_run),
            "vip": self.vip if self.mode == "keepalived_ha" else None,
            "targetCount": len(steps),
            "steps": steps,
        }

    def render_keepalived_configs(self, cluster_id: str) -> Dict[str, str]:
        if self.mode != "keepalived_ha":
            return {}
        rendered: Dict[str, str] = {}
        router_id = sum(ord(ch) for ch in cluster_id) % 200 + 20
        for idx, host in enumerate(self.hosts):
            state = "MASTER" if idx == 0 else "BACKUP"
            priority = 150 - idx * 20
            rendered[f"keepalived-{host}.conf"] = (
                f"! Auto-generated by opl-cluster-ops for {cluster_id} ({host})\n"
                "vrrp_script chk_opl_snapshot {\n"
                f"    script \"/usr/bin/test -f {self.remote_repo_dir}/var/compute-snapshot.v2.json\"\n"
                "    interval 5\n"
                "    fall 2\n"
                "    rise 2\n"
                "}\n\n"
                f"vrrp_instance VI_{cluster_id.upper().replace('-', '_')} {{\n"
                f"    state {state}\n"
                f"    interface {self.nic}\n"
                f"    virtual_router_id {router_id}\n"
                f"    priority {priority}\n"
                "    advert_int 1\n"
                "    virtual_ipaddress {\n"
                f"        {self.vip}\n"
                "    }\n"
                "    track_script {\n"
                "        chk_opl_snapshot\n"
                "    }\n"
                "}\n"
            )
        return rendered


@dataclasses.dataclass(frozen=True)
class AdapterSuite:
    storage: StorageAdapter
    identity: IdentityAdapter
    accelerator: AcceleratorAdapter
    control_plane_sync: ControlPlaneSyncAdapter


def build_adapter_suite(
    cluster_cfg: Mapping[str, Any],
    governance_policy: Mapping[str, Any],
) -> AdapterSuite:
    ad = cluster_cfg.get("adapters", {})
    cp = cluster_cfg.get("controlPlane", {})
    dom = cluster_cfg.get("domain", {})
    acc_sync = governance_policy.get("accountSync", {})
    idle_pol = governance_policy.get("gpuIdlePatrol", {})

    return AdapterSuite(
        storage=StorageAdapter(
            backends=tuple(ad.get("storage") or ["nfs"]),
            quota_driver=str(ad.get("quota", "none")),
            pools=cluster_cfg.get("storagePools", {}),
        ),
        identity=IdentityAdapter(
            driver=str(ad.get("identity", "local_unix")),
            ldap_base_dn=str(dom.get("ldapBaseDn", "dc=cluster,dc=example,dc=test")),
            min_managed_uid=int(acc_sync.get("minManagedUid", 2000)),
            default_shell=str(acc_sync.get("defaultShell", "/bin/bash")),
        ),
        accelerator=AcceleratorAdapter(
            vendors=tuple(ad.get("accelerators") or ["none"]),
            idle_util_floor_pct=float(idle_pol.get("utilThresholdRatio", 0.05)) * 100.0,
        ),
        control_plane_sync=ControlPlaneSyncAdapter(
            mode=str(ad.get("controlPlaneSync", cp.get("mode", "single"))),
            hosts=tuple(cp.get("hosts") or ["ctrl-01"]),
            host_ips=dict(cp.get("hostIps") or {}),
            vip=str(cp.get("vip") or ""),
            nic=str(cp.get("nic", "eth0")),
            remote_repo_dir=str(cp.get("remoteRepoDir", "/srv/example-hpc")),
            ssh_user=str(cp.get("defaultSshUser", "opsadmin")),
        ),
    )
