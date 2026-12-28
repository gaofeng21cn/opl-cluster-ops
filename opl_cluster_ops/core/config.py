"""Declarative cluster configuration bus (`cluster.json` + `configs/policies/*.json`).

Key Closure #1 (ADR-10): Contains ZERO private instance fallbacks (`clusterId`-specific
branches or private org/IP/pool tables). Only neutral RFC 2606 (`*.example.test`) and
RFC 5737 (`192.0.2.x`) structural defaults exist here. Both `opl_cluster_ops.cli` and all
36 production modules in `opl_cluster_ops.runtime` route through this single bus.
"""

from __future__ import annotations

import copy
import json
import os
import re
import sys
import threading
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

from opl_cluster_ops.core.atomic import StatWatermarkCache
from opl_cluster_ops.core.schema_validator import validate_json_schema

_CONFIG_CACHE = StatWatermarkCache(max_entries=128)
_PACKAGE_DIR = Path(__file__).resolve().parent.parent
_SELFTEST_INSTANCE_DIR = _PACKAGE_DIR / "runtime" / "_selftest_instance"

_REPLACE_MAP_KEYS = frozenset({
    "hostIps",
    "storagePools",
    "hostMap",
    "categoryPoolPolicy",
    "degradedPoolsBlacklist",
    "virtualPools",
    "rfilesRoots",
    "projectRoots",
    "multiVipExpectedCounts",
    "bmcVaultPrefixes",
    "storcliTargetOverrides",
    "smartSkipDevices",
    "tiers",
})

STRUCTURAL_CLUSTER_SKELETON: Dict[str, Any] = {
    "schemaVersion": 1,
    "clusterId": "example-hpc",
    "profile": "M",
    "brand": {
        "orgName": "Example Research Lab",
        "parentName": "Example Institute",
        "shortName": "EXAMPLE-HPC",
        "stewardTitle": "Cluster Ops Steward",
        "portalBaseUrl": "https://hpc.example.test",
        "portalUrl": "https://hpc.example.test/ops-portal/",
        "docsUrl": "https://hpc.example.test/docs/",
        "costUrl": "https://hpc.example.test/cost/",
        "archiveSearchPath": "/archive-search/",
        "archiveBrowserUrl": "/pun/sys/dashboard/files/fs/pool/archive",
        "workbenchUrl": "/pun/sys/dashboard",
        "ipaUiUrl": "/ipa/ui/",
        "logoUrl": "/public/logo.svg",
        "senderName": "Cluster Ops Bot <ops@example.test>",
        "smtpFallbackFrom": "",
        "replyToEmail": "",
        "adminEmails": ["admin@example.test"],
        "digestEmails": ["pi@example.test"],
        "driftEmails": [],
    },
    "domain": {
        "publicHostname": "hpc.example.test",
        "internalDnsDomain": "cluster.example.test",
        "ldapBaseDn": "dc=cluster,dc=example,dc=test",
        "llmBaseUrl": "http://llm.cluster.example.test:8001/v1",
        "llmEndpoint": "http://llm.cluster.example.test:8001/v1/chat/completions",
        "gatewayBaseUrl": "",
        "llmModel": "default-chat-model",
    },
    "enabledModules": {
        "telemetry": True,
        "notify": True,
        "governance": True,
        "archive": False,
        "edgeStack": True,
    },
    "controlPlane": {
        "mode": "single",
        "hosts": ["ctrl-01"],
        "hostIps": {"ctrl-01": "192.0.2.10"},
        "vip": None,
        "vipAlias": "",
        "collectorHostLabel": "",
        "nic": "eth0",
        "remoteRepoDir": "/srv/example-hpc",
        "secretsDir": "/srv/example-hpc/secrets",
        "collectorKeyPath": "",
        "haSyncKeyPath": "",
        "defaultSshUser": "opsadmin",
        "snapshotHttpPort": 8090,
    },
    "edge": {
        "host": "edge-01",
        "sshLoginAlias": "edge-01",
        "ip": "192.0.2.20",
        "prometheusUrl": "http://127.0.0.1:9090",
        "alertmanagerUrl": "http://127.0.0.1:9093",
        "alertBridgeUrl": "http://127.0.0.1:8095",
        "alertBridgePort": 8095,
        "alertBridgeDigestUrl": "",
        "alertBridgeNotifyUserUrl": "",
        "archiveSearchPort": 8088,
        "archiveBrowserPort": 8089,
        "outboundProxyUrl": "",
        "alertBridgeMemberDirPath": "/srv/monitoring/alert-bridge/member-directory.json",
        "watchdogSourceId": "",
    },
    "adapters": {
        "storage": ["nfs", "zfs"],
        "quota": "none",
        "identity": "local_unix",
        "accelerators": ["nvidia"],
        "controlPlaneSync": "single",
    },
    "storagePools": {
        "work-primary": {
            "mount": "/pool/work-primary",
            "shortTitle": "Primary Work Pool",
            "fullTitle": "Primary Shared Work Pool (100.0 TiB)",
            "role": "warm_active",
            "tier": "warm",
            "readOnly": False,
            "searchAliases": ["primary work pool", "/pool/work-primary"],
            "coldQueryAliases": ["work#1"],
            "coldQueryTarget": "work-primary",
        }
    },
    "paths": {
        "inventoryDir": "inventory",
        "policiesDir": "configs/policies",
        "overlaysDir": "overlays",
        "extensionsDir": "extensions",
        "managedAccountsFile": "inventory/managed-accounts.json",
        "identityDirectoryFile": "inventory/identity-directory.json",
        "archiveRoot": "/pool/archive",
        "catalogDir": "/pool/work-primary/shared/CATALOG/",
        "defaultContainerImage": "/pool/shared/containers/runtime-base.sif",
    },
    "telemetry": {
        "lanSubnetPrefix": "",
        "lanGatewayIp": "",
        "lanCidrLabel": "",
        "oobSubnetPrefix": "",
        "oobSwitchIp": "",
        "coreSwitch25gIp": "",
        "bizSwitch10gIp": "",
        "piUsername": "",
        "llmInternalHostname": "",
        "statusIngestUrl": "",
        "legacySshHosts": [],
        "sudoSshHosts": [],
        "preemptibleQos": [],
        "bmcVaultPrefixes": {},
        "hardwareSafety": {
            "storcliTargetOverrides": {},
            "smartSkipDevices": {},
        },
        "paths": {},
    },
    "policies": {
        "notify": "configs/policies/notify-policy.json",
        "digest": "configs/policies/digest-policy.json",
        "governance": "configs/policies/governance-policy.json",
        "archive": "configs/policies/archive-policy.json",
    },
}

DEFAULT_POLICIES: Dict[str, Dict[str, Any]] = {
    "notify": {
        "schemaVersion": 1,
        "userAgent": "opl-cluster-ops-notify/0.2",
        "barkGroup": "cluster-ops",
        "defaultDigestTitle": "Cluster Operations Alert",
        "cooldownSec": 1800,
        "activeNoticeTtlSec": 86400,
        "userStateMaxEntries": 500,
        "userStateMaxAgeSec": 30 * 86400,
        "eventsMaxBytes": 10 * 1024 * 1024,
        "watchdogForwardIntervalSec": 240,
        "ignoredMemberNames": ["root", "nobody", "slurm", "prometheus", "admin", "system", "shared", "public", "cluster"],
        "inactiveMemberStates": ["retired", "alumni", "disabled", "locked"],
        "ccOnSeverities": ["critical"],
        "memberNoticeRules": [
            {
                "id": "gpu_idle_hold",
                "matchAlertNames": ["GpuIdleHoldDetected", "InteractiveGpuIdleLease"],
                "subjectTemplate": "[{shortName}] GPU Fair-Share Idle Notice ({member})",
                "intro": "Your interactive GPU allocation has remained below the utilization floor.",
            },
            {
                "id": "storage_quota_high",
                "matchAlertNames": ["MemberStorageQuotaHigh", "SmallfileInodePressure"],
                "subjectTemplate": "[{shortName}] Storage Quota & Inode Hygiene Notice ({member})",
                "intro": "Your workspace is approaching the configured capacity or inode threshold.",
            },
        ],
        "defaultMemberNoticeRule": {
            "id": "general_member_notice",
            "subjectTemplate": "[{shortName}] Resource Operations Notice ({alertname})",
            "intro": "Please review the cluster operations alert associated with your account.",
        },
        "memberDirectorySync": {
            "excludedRoles": ["ops_vendor"],
        },
    },
    "digest": {
        "schemaVersion": 1,
        "branding": {
            "reportTitle": "Weekly Resource & Fair-Share Digest",
            "footerNote": "Generated by OPL Cluster Ops declarative control plane.",
            "reportOrgPhrase": "Research Computing Cluster",
            "piInternalGroupLabel": "Research Computing Cluster (PI Group)",
            "defaultPiLead": "",
        },
        "paths": {
            "outputDir": "var/digests",
            "precomputedAdviceFile": "var/digests/precomputed-advice.json",
            "rfilesRoots": {},
            "projectRoots": {},
        },
        "precomputedAdvice": {
            "enabled": True,
            "maxAgeSec": 86400,
            "weeklyMaxAgeDays": 6,
            "monthlyMaxAgeDays": 25,
            "skipStatuses": ["draft", "rejected"],
        },
        "backgroundWorkloadExemptions": {
            "opsBackgroundQos": ["ops_bg", "backfill_low"],
            "excludedRoles": ["service", "ops_automation", "ops_vendor"],
        },
        "ruleAdviceThresholds": {
            "idleGpuWasteRatioWarn": 0.25,
            "storageUsedPctWarn": 80.0,
            "cpuEfficiencyMinPct": 20.0,
            "personal": {
                "idleGpuWasteYuan": 50.0,
                "oomJobs": 3,
                "smallFilesCount": 1000000,
                "quotaUsedPct": 80.0,
                "tokenYuan": 1000.0,
                "storageMonthlyYuan": 2000.0,
            },
            "team": {
                "idleGpuWasteYuan": 100.0,
                "smallFilesCount": 1000000,
                "tokenYuan": 2000.0,
            },
            "pi": {
                "smallFilesCount": 1000000,
                "tokenYuan": 1000.0,
            },
            "weeklySummaryIdleWasteMinYuan": 20.0,
        },
        "accountHealthThresholds": {
            "failedLoginLockRisk": 5,
            "expiringSoonDays": 30,
            "dormantIdleDays": 60,
            "sacctActiveLookbackDays": 90,
        },
        "llmAdvice": {
            "enabled": False,
            "timeoutSec": 12.0,
            "temperature": 0.2,
            "maxTokens": 600,
            "reasoningEffort": "none",
        },
        "driftPatrol": {
            "multiVipExpectedCounts": {},
        },
    },
    "governance": {
        "schemaVersion": 1,
        "gpuIdlePatrol": {
            "enabled": True,
            "idleMinutes": 30,
            "graceMinutes": 60,
            "utilThresholdRatio": 0.05,
            "min30mSamples": 20,
            "convergeHysteresisMinutes": 5,
            "historyLimit": 200,
            "gpuPartitions": ["gpu"],
            "interactiveDevJobRegex": "^dev-[A-Za-z0-9_-]{1,24}$",
            "interactiveOodJobRegex": "^ood-(?:jupyter|vscode|rstudio)$",
            "exemptInferenceMetrics": [
                'opl_compute_attr_inference_active{job="cluster_nodes",role="gpu"}',
                'opl_vllm_engine_up{job="cluster_nodes",role="gpu"}',
            ],
        },
        "qosBoost": {
            "enabled": True,
            "defaultExpiryDays": 30,
            "historyLimit": 200,
            "reservedQos": ["normal", "admin", "internal", "collab_trusted", "collab_ext", "debug", "ops_bg"],
            "collabExtPreemptParents": ["admin", "internal", "collab_trusted", "debug"],
        },
        "edgeLoginGuard": {
            "enabled": True,
            "cpuQuotaPct": 200,
            "memoryMaxGib": 16,
            "exemptUsers": ["root", "opsadmin"],
            "adminUids": [],
            "cpuTimeThresholdSec": 900,
            "procTreeRssThresholdGib": 6,
            "sliceAnonThresholdGib": 6,
            "throttleDebounceSec": 180,
            "throttleToKillSec": 600,
            "recoverCleanSec": 1800,
            "throttleCpuQuota": "100%",
            "normalCpuQuota": "600%",
            "perUserSwapMax": "512M",
            "totalUserSwapMax": "2G",
            "sshdMaxStartups": "64:30:256",
        },
        "nhc": {
            "enabled": True,
            "checkIntervalSec": 300,
            "requireMountPaths": ["/pool/work-primary"],
            "defaultPools": "/pool/work-primary",
            "neverResumeNodes": "",
            "scratchDir": "/scratch",
            "scratchMaxPct": 95,
        },
        "onboardingCard": {
            "ipaContainer": "freeipa-01",
            "adminContactsLabel": "Cluster Administrators",
            "joinedIpaHosts": [],
            "legacyNotesOrder": [],
        },
        "accountSync": {
            "minManagedUid": 2000,
            "defaultShell": "/bin/bash",
            "retiredUidsCsv": "inventory/retired-uids.csv",
            "givenFirstUsers": [],
            "legacySshHosts": [],
        },
        "bmcSync": {
            "unifiedVaultFile": "bmc-unified-vault.env",
            "recoveredEnvFile": "",
            "remoteXlsxFile": "",
            "localXlsxPath": "",
            "oobTunnelContainer": "",
        },
        "storageQuotas": {
            "defaultSoftGib": 1024,
            "defaultHardGib": 1280,
            "quotaHosts": [],
            "tiers": {
                "admin": {"home_soft_kib": 0, "home_hard_kib": 0, "scratch_soft": "0", "scratch_hard": "0"},
                "internal": {"home_soft_kib": 10485760, "home_hard_kib": 15728640, "scratch_soft": "1200g", "scratch_hard": "1536g"},
                "collab_trusted": {"home_soft_kib": 10485760, "home_hard_kib": 15728640, "scratch_soft": "1200g", "scratch_hard": "1536g"},
                "collab_ext": {"home_soft_kib": 5242880, "home_hard_kib": 8388608, "scratch_soft": "400g", "scratch_hard": "512g"},
            },
            "ttlDays": 7,
            "ttlSchedule": "*-*-* 04:45:00",
        },
        "clusterNetwork": {
            "manageEtcHosts": True,
            "hubPort": 7890,
            "ociMirrorPort": 5000,
            "llmApiIp": "",
            "dnsServers": ["1.1.1.1", "8.8.8.8"],
            "pypiIndexUrl": "https://pypi.org/simple",
            "pypiTrustedHost": "pypi.org",
            "protectedExcludedHosts": [],
            "managedNodes": [],
        },
        "evictAutopurge": {
            "enabled": True,
            "minAgeDays": 30,
            "protectedUsers": ["root", "opsadmin"],
            "lockFile": "/run/opl-evict-autopurge.lock",
            "logFile": "/var/log/opl-archive/opl-evict-autopurge.log",
            "logRotateBytes": 10 * 1024 * 1024,
            "allowedToArchivePrefixes": [],
            "allowedToArchivePurgingPrefixes": [],
            "forbiddenPathSubstrings": ["/rawdata/"],
        },
    },
    "archive": {
        "schemaVersion": 1,
        "controller": {
            "archiveHosts": [],
            "extraStatusHosts": [],
            "poolHosts": [],
            "portalHost": "edge-01",
            "portalIndexService": "opl-archive-index.service",
            "unitPrefix": "opl-arch-",
            "jobScriptPrefix": "/usr/local/sbin/opl-arch-job-",
            "remoteArchiveBin": "/usr/local/sbin/opl-archive.py",
            "archiveLogDir": "/var/log/opl-archive",
            "maxPoolCapPct": 80,
            "zfsPoolCandidates": ["dg1", "dg2", "dg3", "dg4", "dg5"],
            "degradedPoolsBlacklist": {},
            "hostMap": {},
            "categories": ["project-cold", "alumni-freeze", "dataset-release", "raw", "paper", "former-users", "abuse-reclaimed", "pre-reinstall", "software-vault"],
            "categoryPoolPolicy": {},
            "excludeGlobs": ["*.tmp", ".DS_Store", "__pycache__/*"],
        },
        "portal": {
            "defaultDbPath": "/data/archive_index.db",
            "defaultCatalogJsonPath": "/data/data-catalog.json",
            "defaultPort": 8088,
            "bundleCacheMax": 96,
            "pageTitleSuffix": "Cold Archive Catalog",
            "maxSearchHits": 100,
            "warmActiveMemberPools": [],
            "coldArchiveMemberPools": [],
            "virtualPools": {},
        },
        "archiveView": {
            "fscacheNodes": [],
            "zfsServerIps": [],
            "targetNodes": [],
            "mounts": [],
            "logicalLinks": [],
        },
        "smallfileRemediation": {
            "enabled": True,
            "minFileCount": 50000,
            "maxAvgFileBytes": 65536,
            "compression": "zstd",
            "modeADefaultGid": 60020,
            "maxRecentDays": 2.0,
            "timeoutSec": 14400,
            "poolMountRoot": "/pool",
            "purgeDirName": ".opl_smallfile_purging",
            "defaultWorkers": 2,
            "defaultProcs": 16,
            "defaultScratchDir": "/scratch/opl-sf-work",
            "defaultStateDb": "/var/lib/opl-sf/state.db",
            "defaultLogJsonl": "/var/log/opl-sf-remediate.jsonl",
            "readmeTitleSuffix": "SquashFS 只读数据容器使用说明",
        },
    },
}

PROFILE_PRESETS: Dict[str, Dict[str, Any]] = {
    "S": {
        "profile": "S",
        "enabledModules": {
            "telemetry": True,
            "notify": True,
            "governance": False,
            "archive": False,
            "edgeStack": False,
        },
        "controlPlane": {
            "mode": "single",
            "hosts": ["ctrl-01"],
            "hostIps": {"ctrl-01": "192.0.2.10"},
            "vip": None,
            "vipAlias": "",
        },
        "adapters": {
            "storage": ["nfs"],
            "quota": "none",
            "identity": "local_unix",
            "accelerators": ["nvidia"],
            "controlPlaneSync": "single",
        },
    },
    "M": {
        "profile": "M",
        "enabledModules": {
            "telemetry": True,
            "notify": True,
            "governance": True,
            "archive": False,
            "edgeStack": True,
        },
        "controlPlane": {
            "mode": "single",
            "hosts": ["ctrl-01"],
            "hostIps": {"ctrl-01": "192.0.2.10"},
            "vip": None,
            "vipAlias": "",
        },
        "adapters": {
            "storage": ["nfs", "zfs"],
            "quota": "zfs",
            "identity": "local_unix",
            "accelerators": ["nvidia"],
            "controlPlaneSync": "single",
        },
    },
    "L": {
        "profile": "L",
        "enabledModules": {
            "telemetry": True,
            "notify": True,
            "governance": True,
            "archive": True,
            "edgeStack": True,
        },
        "controlPlane": {
            "mode": "keepalived_ha",
            "hosts": ["ctrl-01", "ctrl-02"],
            "hostIps": {"ctrl-01": "192.0.2.10", "ctrl-02": "192.0.2.11"},
            "vip": "192.0.2.12",
            "vipAlias": "ctrl-vip.cluster.example.test",
        },
        "adapters": {
            "storage": ["nfs", "zfs"],
            "quota": "zfs",
            "identity": "freeipa",
            "accelerators": ["nvidia", "rocm"],
            "controlPlaneSync": "keepalived_ha",
        },
        "storagePools": {
            "work-primary": {
                "mount": "/pool/work-primary",
                "shortTitle": "Primary Work Pool",
                "fullTitle": "Primary Shared Work Pool (250.0 TiB)",
                "role": "warm_active",
                "tier": "warm",
                "readOnly": False,
                "searchAliases": ["primary work pool", "/pool/work-primary"],
                "coldQueryAliases": ["work#1"],
                "coldQueryTarget": "archive-cold",
            },
            "archive-cold": {
                "mount": "/pool/archive",
                "shortTitle": "Cold ZFS Archive",
                "fullTitle": "Immutable OpenZFS + SquashFS Archive Pool (500.0 TiB)",
                "role": "cold_archive",
                "tier": "cold",
                "readOnly": True,
                "searchAliases": ["cold archive", "/pool/archive"],
                "coldQueryAliases": ["arch#1"],
                "coldQueryTarget": "archive-cold",
            },
        },
    },
}


def clear_config_cache() -> None:
    _CONFIG_CACHE.clear()


def atomic_write_json(
    path: Union[str, os.PathLike[str]],
    payload: Mapping[str, Any],
    *,
    mode: int = 0o644,
) -> None:
    """Atomically write JSON via sibling tempfile + flush + fsync + os.replace (SM-R2)."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.tmp.{os.getpid()}.{threading.get_ident()}")
    data = json.dumps(dict(payload), ensure_ascii=False, indent=2) + "\n"
    try:
        with tmp.open("w", encoding="utf-8") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, target)
    except Exception:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
        raise


def deep_merge(base: Mapping[str, Any], override: Mapping[str, Any]) -> Dict[str, Any]:
    merged: Dict[str, Any] = copy.deepcopy(dict(base))
    for k, v in (override or {}).items():
        if v is None:
            merged[k] = None
        elif isinstance(v, Mapping) and isinstance(merged.get(k), Mapping) and k not in _REPLACE_MAP_KEYS:
            merged[k] = deep_merge(merged[k], v)
        else:
            merged[k] = copy.deepcopy(v)
    return merged


def build_profile_cluster_config(
    profile: str,
    *,
    cluster_id: str = "acme-hpc",
    org_name: str = "ACME Research Lab",
    public_hostname: str = "hpc.example.test",
) -> Dict[str, Any]:
    prof_key = profile.strip().upper()
    if prof_key not in PROFILE_PRESETS:
        raise ValueError(f"Unsupported profile {profile!r}; expected S, M, or L")
    cfg = deep_merge(STRUCTURAL_CLUSTER_SKELETON, PROFILE_PRESETS[prof_key])
    short_name = cluster_id.upper()
    base_url = f"https://{public_hostname}"
    cfg["clusterId"] = cluster_id
    cfg["brand"].update(
        {
            "orgName": org_name,
            "parentName": org_name,
            "shortName": short_name,
            "stewardTitle": f"{short_name} Ops Steward",
            "portalBaseUrl": base_url,
            "portalUrl": f"{base_url}/ops-portal/",
            "docsUrl": f"{base_url}/docs/",
            "costUrl": f"{base_url}/cost/",
            "senderName": f"{short_name} Cluster Bot <ops@example.test>",
        }
    )
    cfg["domain"]["publicHostname"] = public_hostname
    cfg["controlPlane"]["remoteRepoDir"] = f"/srv/{cluster_id}"
    cfg["controlPlane"]["secretsDir"] = f"/srv/{cluster_id}/secrets"
    return _derive_missing_cluster_fields(cfg)


def resolve_instance_paths(instance_dir: Optional[Union[str, Path]] = None) -> Tuple[Path, Path]:
    """Return (instance_root, cluster_json_path) honoring OPL_CLUSTER_CONFIG or OPL_CLUSTER_INSTANCE."""
    if instance_dir is not None:
        p = Path(instance_dir).resolve()
        if p.is_file():
            root = p.parent.parent if p.parent.name == "configs" else p.parent
            return root, p
        cand_configs = p / "configs" / "cluster.json"
        if cand_configs.is_file():
            return p, cand_configs
        cand_root = p / "cluster.json"
        if cand_root.is_file():
            return p, cand_root
        return p, cand_configs

    env_cfg = os.environ.get("OPL_CLUSTER_CONFIG", "").strip()
    if env_cfg:
        cp = Path(env_cfg).resolve()
        root = cp.parent.parent if cp.parent.name == "configs" else cp.parent
        return root, cp

    env_inst = os.environ.get("OPL_CLUSTER_INSTANCE", "").strip()
    if env_inst:
        return resolve_instance_paths(env_inst)

    cwd = Path.cwd().resolve()
    if (cwd / "configs" / "cluster.json").is_file():
        return cwd, cwd / "configs" / "cluster.json"
    if (cwd / "cluster.json").is_file():
        return cwd, cwd / "cluster.json"
    return cwd, cwd / "configs" / "cluster.json"


def _read_json_file(path: Path) -> Dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def _derive_missing_cluster_fields(cfg: Dict[str, Any], raw_override: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    """Derive missing URLs, SSH key paths, and telemetry runtime paths purely from clusterId/brand/domain."""
    ov = dict(raw_override or {})
    ov_brand = ov.get("brand") if isinstance(ov.get("brand"), Mapping) else {}
    ov_domain = ov.get("domain") if isinstance(ov.get("domain"), Mapping) else {}
    ov_edge = ov.get("edge") if isinstance(ov.get("edge"), Mapping) else {}

    cluster_id = str(cfg.get("clusterId") or "example-hpc").strip()
    brand = cfg.setdefault("brand", {})
    short_name = str(brand.get("shortName") or cluster_id.upper()).strip()
    brand["shortName"] = short_name
    if not brand.get("orgName"):
        brand["orgName"] = short_name
    if not brand.get("parentName") or ("orgName" in ov_brand and "parentName" not in ov_brand):
        brand["parentName"] = str(brand["orgName"])
    if not brand.get("stewardTitle") or ("shortName" in ov_brand and "stewardTitle" not in ov_brand):
        brand["stewardTitle"] = f"{short_name} Ops Steward"

    portal_url = str(brand.get("portalUrl") or "").strip()
    portal_base = str(brand.get("portalBaseUrl") or "").strip().rstrip("/")
    if ("portalUrl" in ov_brand and "portalBaseUrl" not in ov_brand) or (not portal_base and portal_url):
        parsed = urllib.parse.urlsplit(portal_url)
        if parsed.scheme and parsed.netloc:
            portal_base = f"{parsed.scheme}://{parsed.netloc}"
            brand["portalBaseUrl"] = portal_base
    if portal_base:
        if not portal_url:
            brand["portalUrl"] = f"{portal_base}/ops-portal/"
        if not brand.get("docsUrl") or ("portalBaseUrl" not in ov_brand and "portalUrl" in ov_brand and "docsUrl" not in ov_brand):
            brand["docsUrl"] = f"{portal_base}/docs/"
        if not brand.get("costUrl") or ("costUrl" not in ov_brand and ("portalUrl" in ov_brand or "portalBaseUrl" in ov_brand)):
            brand["costUrl"] = f"{portal_base}/cost/"

    domain = cfg.setdefault("domain", {})
    internal_dns = str(domain.get("internalDnsDomain") or "cluster.example.test").strip()
    if (not domain.get("publicHostname") or "publicHostname" not in ov_domain) and portal_base:
        parsed_b = urllib.parse.urlsplit(portal_base)
        if parsed_b.hostname:
            domain["publicHostname"] = parsed_b.hostname
    if not brand.get("smtpFallbackFrom"):
        brand["smtpFallbackFrom"] = f"noreply@{internal_dns}"

    ctrl = cfg.setdefault("controlPlane", {})
    secrets_dir = str(ctrl.get("secretsDir") or f"/srv/{cluster_id}/secrets").rstrip("/")
    if not ctrl.get("collectorKeyPath"):
        ctrl["collectorKeyPath"] = f"{secrets_dir}/id_ed25519_collector"
    if not ctrl.get("haSyncKeyPath"):
        ctrl["haSyncKeyPath"] = f"{secrets_dir}/id_ed25519_ha_sync"

    edge = cfg.setdefault("edge", {})
    edge_host = str(edge.get("host") or "edge-01").strip()
    edge_ip = str(edge.get("ip") or "127.0.0.1").strip()
    bridge_port = int(edge.get("alertBridgePort") or 8095)
    bridge_base = str(edge.get("alertBridgeUrl") or "").strip().rstrip("/")
    if not bridge_base or ("ip" in ov_edge and "alertBridgeUrl" not in ov_edge):
        bridge_base = f"http://{edge_ip}:{bridge_port}"
        edge["alertBridgeUrl"] = bridge_base
    if not edge.get("alertBridgeDigestUrl"):
        edge["alertBridgeDigestUrl"] = f"{bridge_base}/digest"
    if not edge.get("alertBridgeNotifyUserUrl"):
        edge["alertBridgeNotifyUserUrl"] = f"{bridge_base}/notify-user"
    if not edge.get("watchdogSourceId"):
        edge["watchdogSourceId"] = f"{cluster_id}-{edge_host}"

    paths_cfg = cfg.setdefault("paths", {})
    inv_dir = str(paths_cfg.get("inventoryDir") or "inventory").rstrip("/")
    ov_dir = str(paths_cfg.get("overlaysDir") or "overlays").rstrip("/")

    telem = cfg.setdefault("telemetry", {})
    if not telem.get("llmInternalHostname"):
        telem["llmInternalHostname"] = f"llm.{internal_dns}"
    t_paths = telem.setdefault("paths", {})
    derived_t_paths = {
        "computeSnapshot": f"/run/{cluster_id}-compute-status.json",
        "fallbackComputeSnapshot": f"/var/cache/{cluster_id}-compute-status.json",
        "storageFacts": f"/var/cache/{cluster_id}-storage-facts.json",
        "fallbackStorageFacts": f"/var/cache/{cluster_id}-storage-facts.json",
        "localStorageCache": f"/var/cache/{cluster_id}-local-user-storage.json",
        "costLedgerSnapshot": f"/run/{cluster_id}-cost-ledger.json",
        "fallbackCostLedgerSnapshot": f"/var/cache/{cluster_id}-cost-ledger.json",
        "meteringDb": f"/var/lib/{cluster_id}-metering/usage-ledger.db",
        "statusSecretsEnv": f"{secrets_dir}/opl-status.env",
        "assetsLedgerCsv": f"{inv_dir}/assets-ledger.csv",
        "ratesFile": f"{inv_dir}/cloud-cost-rates.json",
        "oodIdentityMapFile": f"{inv_dir}/ood-identity-map.json",
        "infraMapFile": f"{ov_dir}/infra-map.json",
        "diskFleetState": f"/var/lib/{cluster_id}-disk-fleet/baseline.json",
        "diskFleetOut": f"/run/{cluster_id}-disk-fleet.json",
        "opticalFleetState": f"/var/lib/{cluster_id}-optical-fleet/baseline.json",
        "opticalFleetOut": f"/run/{cluster_id}-optical-fleet.json",
    }
    for tpk, tpv in derived_t_paths.items():
        if not t_paths.get(tpk):
            t_paths[tpk] = tpv
    return cfg


def load_cluster_config(
    instance_dir: Optional[Union[str, Path]] = None,
    *,
    config_path: Optional[Union[str, Path]] = None,
    allow_skeleton_fallback: bool = False,
) -> Dict[str, Any]:
    """Load and merge cluster.json over the neutral STRUCTURAL_CLUSTER_SKELETON."""
    if config_path is not None:
        target = Path(config_path).resolve()
    else:
        _, target = resolve_instance_paths(instance_dir)

    if not target.is_file():
        if allow_skeleton_fallback:
            return _derive_missing_cluster_fields(copy.deepcopy(STRUCTURAL_CLUSTER_SKELETON))
        raise FileNotFoundError(f"cluster.json not found at {target}")

    raw = _CONFIG_CACHE.get_or_load(target, _read_json_file)
    return _derive_missing_cluster_fields(deep_merge(STRUCTURAL_CLUSTER_SKELETON, raw), raw)


def load_policy(
    policy_name: str,
    *,
    instance_dir: Optional[Union[str, Path]] = None,
    cluster_cfg: Optional[Mapping[str, Any]] = None,
    allow_default_fallback: bool = True,
    explicit_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    key = policy_name.strip().lower()
    if key.endswith("-policy"):
        key = key[: -len("-policy")]
    if key not in DEFAULT_POLICIES:
        raise ValueError(f"Unknown policy {policy_name!r}; expected one of {sorted(DEFAULT_POLICIES)}")

    if explicit_path is not None:
        pol_path = Path(explicit_path).resolve()
    else:
        env_specific = os.environ.get(f"OPL_{key.upper()}_POLICY", "").strip()
        if env_specific:
            pol_path = Path(env_specific).resolve()
        else:
            inst_root, _ = resolve_instance_paths(instance_dir)
            meta_root = str(((cluster_cfg or {}).get("_meta") or {}).get("instanceRoot") or "").strip() if isinstance(cluster_cfg, Mapping) else ""
            if instance_dir is None and meta_root:
                inst_root = Path(meta_root).resolve()
            env_dir = os.environ.get("OPL_POLICIES_DIR", "").strip()
            if env_dir:
                pol_path = Path(env_dir).resolve() / f"{key}-policy.json"
            else:
                cfg = dict(cluster_cfg) if cluster_cfg is not None else load_cluster_config(inst_root, allow_skeleton_fallback=True)
                rel_pol = cfg.get("policies", {}).get(key, f"configs/policies/{key}-policy.json")
                pol_path = (inst_root / str(rel_pol)).resolve()

    raw: Optional[Dict[str, Any]] = None
    if not pol_path.is_file():
        if not allow_default_fallback:
            raise FileNotFoundError(f"Policy file {key!r} not found at {pol_path}")
        merged = copy.deepcopy(DEFAULT_POLICIES[key])
    else:
        raw = _CONFIG_CACHE.get_or_load(pol_path, _read_json_file)
        merged = deep_merge(DEFAULT_POLICIES[key], raw)

    if isinstance(cluster_cfg, Mapping):
        merged = _align_policy_with_cluster(key, merged, cluster_cfg, raw)
    return merged


def _align_policy_with_cluster(
    key: str,
    policy: Dict[str, Any],
    cluster_cfg: Mapping[str, Any],
    raw_override: Optional[Mapping[str, Any]],
) -> Dict[str, Any]:
    cid = str(cluster_cfg.get("clusterId") or "example-hpc").strip()
    brand = cluster_cfg.get("brand") if isinstance(cluster_cfg.get("brand"), Mapping) else {}
    ctrl = cluster_cfg.get("controlPlane") if isinstance(cluster_cfg.get("controlPlane"), Mapping) else {}
    brand_short = str(brand.get("shortName") or cid.upper()).strip()
    org_name = str(brand.get("orgName") or brand_short).strip()
    ov = dict(raw_override or {})

    if key == "notify":
        if "userAgent" not in ov:
            policy["userAgent"] = f"{brand_short}-AlertBridge/1.0"
        if "barkGroup" not in ov:
            policy["barkGroup"] = brand_short
        if "defaultDigestTitle" not in ov:
            policy["defaultDigestTitle"] = f"📊 {brand_short} Operations Digest"
    elif key == "digest":
        remote_repo = str(ctrl.get("remoteRepoDir") or f"/srv/{cid}").rstrip("/")
        secrets_dir = str(ctrl.get("secretsDir") or f"{remote_repo}/secrets").rstrip("/")
        ov_brand = ov.get("branding") if isinstance(ov.get("branding"), Mapping) else {}
        b_pol = policy.setdefault("branding", {})
        if "reportOrgPhrase" not in ov_brand:
            b_pol["reportOrgPhrase"] = org_name
        if "piInternalGroupLabel" not in ov_brand:
            b_pol["piInternalGroupLabel"] = f"{org_name} (PI Group)"
        ov_paths = ov.get("paths") if isinstance(ov.get("paths"), Mapping) else {}
        p_pol = policy.setdefault("paths", {})
        for pk, pv in (
            ("reportDir", f"{remote_repo}/logs"),
            ("costLedgerSnapshot", f"/run/{cid}-cost-ledger.json"),
            ("fallbackCostLedgerSnapshot", f"/var/cache/{cid}-cost-ledger.json"),
            ("computeSnapshot", f"/run/{cid}-compute-status.json"),
            ("fallbackComputeSnapshot", f"/var/cache/{cid}-compute-status.json"),
            ("meteringDb", f"/var/lib/{cid}-metering/usage-ledger.db"),
            ("smtpEnvFile", f"{secrets_dir}/smtp-digest.env"),
            ("llmEnvFile", f"{secrets_dir}/llm-digest.env"),
            ("aiAdviceDir", f"/var/lib/{cid}-digest/ai-advice"),
            ("weeklyPersonalOutDir", f"/var/log/{cid}-digest/weekly-personal"),
            ("monthlyPersonalOutDir", f"/var/log/{cid}-digest/monthly-personal"),
        ):
            if pk not in ov_paths:
                p_pol[pk] = pv
        if "rfilesRoots" not in ov_paths or "projectRoots" not in ov_paths:
            warm_rfiles: Dict[str, str] = {}
            warm_projects: Dict[str, str] = {}
            for pid, pspec in ((cluster_cfg.get("storagePools") or {}).items() if isinstance(cluster_cfg.get("storagePools"), Mapping) else ()):
                if isinstance(pspec, Mapping) and not pspec.get("readOnly"):
                    mnt = str(pspec.get("mount") or f"/pool/{pid}").rstrip("/")
                    warm_rfiles[str(pid)] = f"{mnt}/shared/.opl-rfiles-stats/users"
                    warm_projects[str(pid)] = f"{mnt}/projects"
            if "rfilesRoots" not in ov_paths:
                p_pol["rfilesRoots"] = warm_rfiles
            if "projectRoots" not in ov_paths:
                p_pol["projectRoots"] = warm_projects
    elif key == "governance":
        ov_gip = ov.get("gpuIdlePatrol") if isinstance(ov.get("gpuIdlePatrol"), Mapping) else {}
        if "stateDir" not in ov_gip:
            policy.setdefault("gpuIdlePatrol", {})["stateDir"] = f"/var/lib/{cid}-gpu-idle-patrol"
        ov_qb = ov.get("qosBoost") if isinstance(ov.get("qosBoost"), Mapping) else {}
        if "stateDir" not in ov_qb:
            policy.setdefault("qosBoost", {})["stateDir"] = f"/var/lib/{cid}-qos-boost"
        ov_elg = ov.get("edgeLoginGuard") if isinstance(ov.get("edgeLoginGuard"), Mapping) else {}
        if "stateDir" not in ov_elg:
            policy.setdefault("edgeLoginGuard", {})["stateDir"] = f"/var/lib/{cid}-edge-login-guard"
        ov_acc = ov.get("accountSync") if isinstance(ov.get("accountSync"), Mapping) else {}
        if "sliceLimitsFilename" not in ov_acc:
            policy.setdefault("accountSync", {})["sliceLimitsFilename"] = f"50-{cid}-limits.conf"
        ov_nhc = ov.get("nhc") if isinstance(ov.get("nhc"), Mapping) else {}
        if "defaultPools" not in ov_nhc:
            warm_mounts = [
                str(s.get("mount")).strip()
                for s in ((cluster_cfg.get("storagePools") or {}).values() if isinstance(cluster_cfg.get("storagePools"), Mapping) else ())
                if isinstance(s, Mapping) and not s.get("readOnly") and str(s.get("mount") or "").strip()
            ]
            if warm_mounts:
                policy.setdefault("nhc", {})["defaultPools"] = " ".join(warm_mounts)
    return policy


# --- Runtime script bus adapters (used by all 36 migrated Class-B modules) ---

def _is_selftest_invocation() -> bool:
    return "--self-test" in sys.argv


def resolve_cluster_config_path(explicit_path: Optional[Union[str, os.PathLike[str]]] = None) -> Path:
    if explicit_path:
        return Path(explicit_path)
    env_p = os.environ.get("OPL_CLUSTER_CONFIG", "").strip()
    if env_p:
        return Path(env_p)
    env_inst = os.environ.get("OPL_CLUSTER_INSTANCE", "").strip()
    if env_inst:
        _, cp = resolve_instance_paths(env_inst)
        return cp
    cwd = Path.cwd().resolve()
    for cand in (cwd / "configs" / "cluster.json", cwd / "cluster.json"):
        if cand.is_file():
            return cand
    if _is_selftest_invocation() and (_SELFTEST_INSTANCE_DIR / "configs" / "cluster.json").is_file():
        return _SELFTEST_INSTANCE_DIR / "configs" / "cluster.json"
    return cwd / "configs" / "cluster.json"


def load_runtime_cluster_config(
    explicit_path: Optional[Union[str, os.PathLike[str]]] = None,
    *,
    force_reload: bool = False,
) -> Dict[str, Any]:
    if force_reload:
        clear_config_cache()
    cfg_path = resolve_cluster_config_path(explicit_path)
    if cfg_path.is_file():
        raw = _CONFIG_CACHE.get_or_load(cfg_path.resolve(), _read_json_file)
        cfg = _derive_missing_cluster_fields(deep_merge(STRUCTURAL_CLUSTER_SKELETON, raw), raw)
        parent = cfg_path.resolve().parent
        inst_root = parent.parent if parent.name == "configs" else parent
        loaded_ok = True
    else:
        cfg = _derive_missing_cluster_fields(copy.deepcopy(STRUCTURAL_CLUSTER_SKELETON))
        inst_root = Path.cwd().resolve()
        loaded_ok = False
    cfg["_meta"] = {
        "configPath": str(cfg_path),
        "loadedFromFile": loaded_ok,
        "instanceRoot": str(inst_root),
    }
    return cfg


def load_runtime_policy(
    policy_name: str,
    cluster_cfg: Optional[Mapping[str, Any]] = None,
    *,
    explicit_path: Optional[Union[str, os.PathLike[str]]] = None,
    force_reload: bool = False,
) -> Dict[str, Any]:
    if force_reload:
        clear_config_cache()
    cfg = dict(cluster_cfg) if isinstance(cluster_cfg, Mapping) else load_runtime_cluster_config()
    meta_root = str((cfg.get("_meta") or {}).get("instanceRoot") or "").strip()
    inst_dir = Path(meta_root) if meta_root else None
    return load_policy(
        policy_name,
        instance_dir=inst_dir,
        cluster_cfg=cfg,
        allow_default_fallback=True,
        explicit_path=Path(explicit_path) if explicit_path else None,
    )


def resolve_instance_root(cluster_cfg: Optional[Mapping[str, Any]] = None) -> Path:
    cfg = cluster_cfg if isinstance(cluster_cfg, Mapping) else load_runtime_cluster_config()
    meta = cfg.get("_meta") if isinstance(cfg.get("_meta"), Mapping) else {}
    raw_root = str(meta.get("instanceRoot") or "").strip()
    if raw_root:
        return Path(raw_root)
    root, _ = resolve_instance_paths(None)
    return root


def resolve_instance_path(
    rel_or_abs: Union[str, os.PathLike[str]],
    cluster_cfg: Optional[Mapping[str, Any]] = None,
) -> Path:
    p = Path(rel_or_abs)
    if p.is_absolute():
        return p
    return resolve_instance_root(cluster_cfg) / p


def get_config_value(obj: Any, dot_path: str, default: Any = None) -> Any:
    cur = obj
    for seg in [s for s in str(dot_path or "").split(".") if s]:
        if isinstance(cur, Mapping) and seg in cur:
            cur = cur[seg]
        elif isinstance(cur, list) and seg.isdigit() and 0 <= int(seg) < len(cur):
            cur = cur[int(seg)]
        else:
            return default
    return default if cur is None else cur


def build_pool_search_aliases(
    cluster_cfg: Optional[Mapping[str, Any]] = None,
    archive_policy: Optional[Mapping[str, Any]] = None,
) -> Dict[str, str]:
    cfg = dict(cluster_cfg) if isinstance(cluster_cfg, Mapping) else load_runtime_cluster_config()
    arch_pol = dict(archive_policy) if isinstance(archive_policy, Mapping) else load_runtime_policy("archive", cfg)
    out: Dict[str, str] = {}
    pools = cfg.get("storagePools") or {}
    if isinstance(pools, Mapping):
        for pool_id, spec in pools.items():
            if not isinstance(spec, Mapping):
                continue
            raw_aliases = spec.get("searchAliases")
            if isinstance(raw_aliases, list) and raw_aliases:
                tokens = [str(a).strip().lower() for a in raw_aliases if str(a).strip()]
                if tokens:
                    out[str(pool_id)] = " ".join(tokens)
            elif "searchAliases" not in spec:
                auto_parts = [
                    str(spec.get("shortTitle") or "").strip().lower(),
                    str(spec.get("mount") or "").strip().lower(),
                    str(spec.get("targetHost") or "").strip().lower(),
                ]
                tokens = [x for x in auto_parts if x]
                if tokens:
                    out[str(pool_id)] = " ".join(tokens)
    vpools = ((arch_pol.get("portal") or {}).get("virtualPools")) or {}
    if isinstance(vpools, Mapping):
        for vpool_id, vspec in vpools.items():
            if isinstance(vspec, Mapping) and isinstance(vspec.get("searchAliases"), list):
                tokens = [str(a).strip().lower() for a in vspec["searchAliases"] if str(a).strip()]
                if tokens:
                    out[str(vpool_id)] = " ".join(tokens)
    return out


def build_cold_query_aliases(cluster_cfg: Optional[Mapping[str, Any]] = None) -> Dict[str, str]:
    cfg = dict(cluster_cfg) if isinstance(cluster_cfg, Mapping) else load_runtime_cluster_config()
    out: Dict[str, str] = {}
    pools = cfg.get("storagePools") or {}
    if not isinstance(pools, Mapping):
        return out
    for pool_id, spec in pools.items():
        if not isinstance(spec, Mapping):
            continue
        target = str(spec.get("coldQueryTarget") or spec.get("targetHost") or pool_id).strip()
        aliases = spec.get("coldQueryAliases")
        if isinstance(aliases, list):
            for raw_alias in aliases:
                norm_k = re.sub(r"\s+", "", str(raw_alias or "").strip().lower())
                if norm_k and target:
                    out[norm_k] = target
    return out


def build_pool_labels(
    cluster_cfg: Optional[Mapping[str, Any]] = None,
    archive_policy: Optional[Mapping[str, Any]] = None,
) -> Dict[str, str]:
    cfg = dict(cluster_cfg) if isinstance(cluster_cfg, Mapping) else load_runtime_cluster_config()
    arch_pol = dict(archive_policy) if isinstance(archive_policy, Mapping) else load_runtime_policy("archive", cfg)
    labels: Dict[str, str] = {}
    for pool_id, spec in (cfg.get("storagePools") or {}).items():
        if isinstance(spec, Mapping) and spec.get("shortTitle"):
            labels[str(pool_id)] = str(spec["shortTitle"])
    for vpool_id, vspec in (((arch_pol.get("portal") or {}).get("virtualPools")) or {}).items():
        if isinstance(vspec, Mapping) and vspec.get("shortTitle"):
            labels[str(vpool_id)] = str(vspec["shortTitle"])
    labels.setdefault("unassigned", "Unassigned Pool")
    return labels


def load_engine_lock(instance_root: Optional[Path] = None) -> Dict[str, Any]:
    root = instance_root if isinstance(instance_root, Path) else resolve_instance_root()
    lock_file = root / "engine.lock"
    if not lock_file.is_file():
        return {}
    try:
        return _CONFIG_CACHE.get_or_load(lock_file.resolve(), _read_json_file)
    except Exception:
        return {}


def _resolve_nodes_inventory(inst_root: Path, inv_dir: Path, cfg: Dict[str, Any]) -> Optional[Path]:
    paths_cfg = cfg.get("paths", {}) if isinstance(cfg.get("paths"), dict) else {}
    tel_paths = (
        cfg.get("telemetry", {}).get("paths", {})
        if isinstance(cfg.get("telemetry"), dict) and isinstance(cfg.get("telemetry", {}).get("paths"), dict)
        else {}
    )
    candidates: List[Path] = []
    if paths_cfg.get("nodesFile"):
        candidates.append((inst_root / str(paths_cfg["nodesFile"])).resolve())
    candidates.extend([inv_dir / "nodes.json", inv_dir / "compute-asset-metadata.json"])
    if tel_paths.get("assetsLedgerCsv"):
        candidates.append((inst_root / str(tel_paths["assetsLedgerCsv"])).resolve())
    candidates.append(inv_dir / "assets-ledger.csv")
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _resolve_members_inventory(inst_root: Path, inv_dir: Path, cfg: Dict[str, Any]) -> Optional[Path]:
    paths_cfg = cfg.get("paths", {}) if isinstance(cfg.get("paths"), dict) else {}
    candidates: List[Path] = []
    if paths_cfg.get("membersFile"):
        candidates.append((inst_root / str(paths_cfg["membersFile"])).resolve())
    if paths_cfg.get("managedAccountsFile"):
        candidates.append((inst_root / str(paths_cfg["managedAccountsFile"])).resolve())
    candidates.extend([inv_dir / "members.json", inv_dir / "managed-accounts.json"])
    if paths_cfg.get("identityDirectoryFile"):
        candidates.append((inst_root / str(paths_cfg["identityDirectoryFile"])).resolve())
    candidates.append(inv_dir / "identity-directory.json")
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _validate_inventory_file(inv_file: Path, label: str, errors: List[str], checked_files: List[str]) -> None:
    checked_files.append(str(inv_file))
    suffix = inv_file.suffix.lower()
    if suffix == ".csv":
        try:
            text = inv_file.read_text(encoding="utf-8")
            lines = [ln for ln in text.splitlines() if ln.strip()]
            if not lines or "," not in lines[0]:
                errors.append(f"{inv_file.name}: expected non-empty CSV with header row")
        except Exception as exc:
            errors.append(f"{inv_file.name}: invalid CSV ({exc})")
        return
    try:
        inv_obj = json.loads(inv_file.read_text(encoding="utf-8"))
        if not isinstance(inv_obj, (dict, list)):
            errors.append(f"{inv_file.name}: expected JSON object or array")
    except Exception as exc:
        errors.append(f"{inv_file.name}: invalid JSON ({exc})")


def validate_instance_bundle(instance_dir: Union[str, Path]) -> Dict[str, Any]:
    """Validate cluster.json, all 4 policies, adapter rules, and inventory files in an instance directory."""
    inst_root, cfg_path = resolve_instance_paths(instance_dir)
    errors: List[str] = []
    checked_files: List[str] = []

    if not cfg_path.is_file():
        return {"ok": False, "instanceRoot": str(inst_root), "checkedFiles": [], "errors": [f"Missing {cfg_path}"]}

    try:
        raw_cluster = _read_json_file(cfg_path)
    except Exception as exc:
        return {"ok": False, "instanceRoot": str(inst_root), "checkedFiles": [str(cfg_path)], "errors": [str(exc)]}

    checked_files.append(str(cfg_path))
    for err in validate_json_schema(raw_cluster, schema_name="cluster.v1", raise_on_error=False):
        errors.append(f"cluster.json {err}")

    cfg = deep_merge(STRUCTURAL_CLUSTER_SKELETON, raw_cluster)

    cp = cfg.get("controlPlane", {})
    adapters = cfg.get("adapters", {})
    if cp.get("mode") != adapters.get("controlPlaneSync"):
        errors.append(
            f"controlPlane.mode ({cp.get('mode')!r}) must match adapters.controlPlaneSync ({adapters.get('controlPlaneSync')!r})"
        )
    if cp.get("mode") == "keepalived_ha":
        hosts = cp.get("hosts") or []
        if len(hosts) < 2:
            errors.append("keepalived_ha mode requires at least 2 controlPlane.hosts")
        if not cp.get("vip"):
            errors.append("keepalived_ha mode requires non-empty controlPlane.vip")
    for h in cp.get("hosts", ()):
        if h not in (cp.get("hostIps") or {}):
            errors.append(f"controlPlane.hostIps missing IP mapping for host {h!r}")

    for pol_key in ("notify", "digest", "governance", "archive"):
        rel = cfg.get("policies", {}).get(pol_key, f"configs/policies/{pol_key}-policy.json")
        pol_file = (inst_root / str(rel)).resolve()
        if not pol_file.is_file():
            errors.append(f"Missing policy file for {pol_key!r}: {pol_file}")
            continue
        checked_files.append(str(pol_file))
        try:
            pol_data = _read_json_file(pol_file)
            for err in validate_json_schema(pol_data, schema_name=f"{pol_key}-policy.v1", raise_on_error=False):
                errors.append(f"{pol_file.name} {err}")
        except Exception as exc:
            errors.append(f"{pol_file.name}: {exc}")

    inv_dir = (inst_root / str(cfg.get("paths", {}).get("inventoryDir", "inventory"))).resolve()
    if not inv_dir.is_dir():
        errors.append(f"Missing inventory directory: {inv_dir}")
    else:
        nodes_inv = _resolve_nodes_inventory(inst_root, inv_dir, cfg)
        if nodes_inv is None:
            errors.append(
                "Missing required nodes inventory file "
                "(expected inventory/nodes.json or configured inventory metadata)"
            )
        else:
            _validate_inventory_file(nodes_inv, "nodes", errors, checked_files)

        members_inv = _resolve_members_inventory(inst_root, inv_dir, cfg)
        if members_inv is None:
            errors.append(
                "Missing required members inventory file "
                "(expected inventory/members.json or configured paths.managedAccountsFile)"
            )
        else:
            _validate_inventory_file(members_inv, "members", errors, checked_files)

    return {
        "ok": len(errors) == 0,
        "instanceRoot": str(inst_root),
        "clusterId": cfg.get("clusterId"),
        "profile": cfg.get("profile"),
        "checkedFiles": checked_files,
        "errors": errors,
    }
