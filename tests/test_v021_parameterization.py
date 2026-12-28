"""Regression tests for v0.2.1 runtime parameterization (zero private literals)."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNTIME_ROOT = REPO_ROOT / "opl_cluster_ops" / "runtime"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load_runtime_module(rel_path: str, mod_name: str):
    rt_dirs = [
        str(REPO_ROOT),
        str(RUNTIME_ROOT),
        str(RUNTIME_ROOT / "telemetry"),
        str(RUNTIME_ROOT / "notify"),
        str(RUNTIME_ROOT / "archive"),
        str(RUNTIME_ROOT / "governance"),
        str(RUNTIME_ROOT / "services"),
        str(RUNTIME_ROOT / "edge_stack"),
    ]
    for d in rt_dirs:
        if d not in sys.path:
            sys.path.insert(0, d)
    spec = importlib.util.spec_from_file_location(mod_name, RUNTIME_ROOT / rel_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestV021Parameterization(unittest.TestCase):
    def _write_synthetic_instance(self, root: Path) -> Path:
        (root / "configs" / "policies").mkdir(parents=True, exist_ok=True)
        (root / "inventory").mkdir(parents=True, exist_ok=True)
        cluster_cfg = {
            "schemaVersion": 1,
            "clusterId": "acme-lab",
            "profile": "L",
            "brand": {
                "orgName": "ACME Research Lab",
                "parentName": "ACME Lab",
                "shortName": "ACME",
                "portalBaseUrl": "https://portal.acme.example.test",
                "logoUrl": "/public/acme-logo.svg",
            },
            "domain": {
                "publicHostname": "portal.acme.example.test",
                "internalDnsDomain": "acme.example.test",
            },
            "enabledModules": {
                "telemetry": True,
                "notify": True,
                "governance": True,
                "archive": True,
                "edgeStack": True,
            },
            "controlPlane": {
                "mode": "keepalived_ha",
                "hosts": ["node-a", "node-b"],
                "hostIps": {"node-a": "192.0.2.10", "node-b": "192.0.2.11"},
                "vip": "192.0.2.20",
                "remoteRepoDir": "/srv/acme-lab",
                "secretsDir": "/srv/acme-lab/secrets",
                "haSync": {
                    "statePrefix": "acmelab",
                    "dataCatalogDir": "/srv/acmelab-data-catalog",
                    "managedScriptPrefix": "acmelab",
                    "engineDir": "/srv/opl-cluster-ops",
                },
            },
            "edge": {"host": "edge-x", "ip": "192.0.2.30"},
            "adapters": {
                "storage": ["nfs", "zfs"],
                "quota": "none",
                "identity": "local_unix",
                "accelerators": ["nvidia"],
                "controlPlaneSync": "keepalived_ha",
            },
            "storagePools": {
                "pool-alpha": {
                    "mount": "/pool/pool-alpha",
                    "shortTitle": "Alpha #1 计算区",
                    "role": "warm_active",
                    "readOnly": False,
                    "targetHost": "stor-alpha",
                    "searchAliases": ["alpha #1", "/pool/pool-alpha"],
                },
                "pool-beta": {
                    "mount": "/pool/pool-beta",
                    "shortTitle": "Beta #2 组学区",
                    "role": "warm_active",
                    "readOnly": False,
                    "targetHost": "stor-beta",
                    "searchAliases": ["beta #2", "/pool/pool-beta"],
                },
            },
            "paths": {
                "catalogDir": "/pool/pool-alpha/shared/CATALOG/",
                "defaultContainerImage": "/pool/pool-alpha/shared/containers/base.sif",
            },
            "telemetry": {
                "coreSwitch25gIp": "192.0.2.254",
                "bizSwitch10gIp": "192.0.2.251",
                "storageProbe": {
                    "xattrPrefixes": ["customfs"],
                    "extraDfExcludeFsTypes": ["customfs", "fuse.customfs"],
                    "extraSkipDirs": ["vendor_tmp_dir"],
                    "extraProcessNames": ["customfs-daemon"],
                    "extraMountRegexes": [r"/mnt/custom_share/([a-zA-Z0-9_.-]+)"],
                    "publicItemsKey": "publicCustomfsItems",
                    "sharedKeyPrefixes": ["customfs:alpha"],
                    "extraPublicTopLabels": {"vendor_pub": "Vendor Pub"},
                },
                "diskFleet": {
                    "storageNodePrefixes": ["stor-alpha"],
                    "lvmKeywords": ["ceph", "customfs", "osd"],
                    "extraBmcFallbackUsers": ["vendorop"],
                },
                "opticalFleet": {
                    "coreSwitchIds": ["sw-mycore"],
                    "accessSwitchIds": ["sw-myacc-01", "sw-myacc-02"],
                },
                "bmcFallbackUsers": ["vendorop"],
                "bmcIgnoredHostPrefixes": ["sw-", "old-"],
                "hwMetricsFsAdapter": {
                    "cmd": "customfsctl",
                    "mode": "customfs",
                    "metricPrefix": "opl_customfs",
                },
            },
            "policies": {
                "notify": "configs/policies/notify-policy.json",
                "digest": "configs/policies/digest-policy.json",
                "governance": "configs/policies/governance-policy.json",
                "archive": "configs/policies/archive-policy.json",
            },
        }
        (root / "configs" / "cluster.json").write_text(json.dumps(cluster_cfg), encoding="utf-8")
        (root / "configs" / "policies" / "notify-policy.json").write_text('{"schemaVersion": 1}\n', encoding="utf-8")
        (root / "configs" / "policies" / "governance-policy.json").write_text('{"schemaVersion": 1}\n', encoding="utf-8")
        (root / "configs" / "policies" / "digest-policy.json").write_text(
            json.dumps({
                "schemaVersion": 1,
                "weekly": {
                    "cpuTierPrefixes": [
                        {"label": "tier-a", "prefix": "cpu-alpha-"},
                        {"label": "tier-b", "prefix": "cpu-beta-"},
                    ]
                },
                "driftPatrol": {
                    "allowedLocalUsers": ["vendor_ext"],
                    "rwNfsSpecs": [
                        {"tag": "alpha", "mount": "/mnt/alpha", "altMount": "/mnt/alpha_alt"},
                        {"tag": "beta", "mount": "/mnt/beta", "altMount": "/mnt/beta"},
                    ],
                    "hosts": [
                        {
                            "alias": "node-a",
                            "ip": "192.0.2.10",
                            "check_irq": True,
                            "check_slurm": False,
                            "check_pam_adopt": False,
                            "check_idmap": False,
                            "check_user_boundary": False,
                            "expected_rmem": 33554432,
                            "check_rw_nfs": False,
                            "check_nfs_ra": True,
                            "expected_hw_modes": ["bond", "smart"],
                            "check_ctrl_ha_sync": True,
                        },
                        {
                            "alias": "gpu-x",
                            "ip": "192.0.2.40",
                            "check_irq": True,
                            "check_slurm": True,
                            "check_pam_adopt": True,
                            "check_idmap": True,
                            "check_user_boundary": True,
                            "expected_rmem": 33554432,
                            "check_rw_nfs": True,
                            "check_nfs_ra": True,
                            "expected_hw_modes": ["gpu", "bond", "smart"],
                            "check_pcie_acs": True,
                        },
                    ]
                },
            }),
            encoding="utf-8",
        )
        (root / "configs" / "policies" / "archive-policy.json").write_text(
            json.dumps({
                "schemaVersion": 1,
                "controller": {"extraUnitGlobs": ["mig-*", "batch-*"]},
                "portal": {
                    "warmActiveMemberPools": ["pool-alpha", "pool-beta"],
                    "legacyExcludedStatuses": ["active-reclaimed", "legacy-custom"],
                },
            }),
            encoding="utf-8",
        )
        return root / "configs" / "cluster.json"

    def test_parameterized_modules_honour_custom_instance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = self._write_synthetic_instance(root)
            env_patch = {
                "OPL_CLUSTER_INSTANCE": str(root),
                "OPL_CLUSTER_CONFIG": str(cfg_path),
            }
            with mock.patch.dict(os.environ, env_patch, clear=False):
                import opl_cluster_ops.core.config as core_cfg
                core_cfg.clear_config_cache()

                ccs = _load_runtime_module("telemetry/collect_compute_status.py", "_t_ccs_v021")
                self.assertIn("customfs.dir.rbytes", ccs.REMOTE_dfs_PROBE_SH_TMPL)
                self.assertIn("customfs.quota.max_bytes", ccs.REMOTE_dfs_PROBE_SH_TMPL)
                self.assertIn("-x customfs", ccs.REMOTE_COMPUTE_PROBE_SH)
                self.assertIn("-x fuse.customfs", ccs.REMOTE_COMPUTE_PROBE_SH)
                self.assertIn("'vendor_tmp_dir'", ccs.REMOTE_LOCAL_USER_STORAGE_SH)
                self.assertEqual(ccs._SP_PUBLIC_ITEMS_KEY, "publicCustomfsItems")

                ap = _load_runtime_module("services/archive_portal_server.py", "_t_ap_v021")
                ap.reload_runtime_config(str(cfg_path))
                self.assertIn("ACME Lab", ap.INDEX_HTML_TEMPLATE)
                self.assertIn("portal.acme.example.test", ap.INDEX_HTML_TEMPLATE)
                self.assertIn("/public/acme-logo.svg", ap.INDEX_HTML_TEMPLATE)
                self.assertIn("Alpha #1 计算区 (/pool/pool-alpha)", ap.INDEX_HTML_TEMPLATE)
                self.assertNotIn("OPL Cluster", ap.INDEX_HTML_TEMPLATE)
                self.assertNotIn("hpc.example.test", ap.INDEX_HTML_TEMPLATE)
                self.assertIn("legacy-custom", ap._LEGACY_EXCLUDED_STATUSES)

                wd = _load_runtime_module("notify/opl_weekly_digest.py", "_t_wd_v021")
                self.assertEqual(len(wd.DRIFT_HOSTS), 2)
                self.assertEqual(wd.DRIFT_HOSTS[0].alias, "node-a")
                self.assertTrue(wd.DRIFT_HOSTS[0].check_ctrl_ha_sync)
                self.assertTrue(wd.DRIFT_HOSTS[1].check_pcie_acs)
                self.assertEqual(wd.DRIFT_HOSTS[1].expected_hw_modes, ("gpu", "bond", "smart"))
                rendered_sh = wd._render_drift_probe_sh('for _spec in "dfs_pool2:/mnt/dfs_pool2:/wai_dfs_pool2_share" "dfs_pool1:/mnt/dfs_pool1:/mnt/dfs_pool1"; do _repo="/srv/opl-cluster"; opl-cluster-mgt-ha-sync; ip.startswith("192.0.2."); /pool/pool1p/shared/CATALOG; nobody|nfsnobody|opsadmin|ubuntu|sysadmin|slurm|install; done')
                self.assertIn('"/srv/acme-lab"', rendered_sh)
                self.assertIn("acmelab-mgt-ha-sync", rendered_sh)
                self.assertIn("/pool/pool-alpha/shared/CATALOG", rendered_sh)
                self.assertIn("vendor_ext", rendered_sh)

                ca = _load_runtime_module("telemetry/opl_compute_attr.py", "_t_ca_v021")
                self.assertTrue(any("custom_share" in p.pattern for p in ca.MEMBER_PATH_PATTERNS))
                self.assertEqual(ccs.PUBLIC_dfs_TOP_LABELS.get("vendor_pub"), "Vendor Pub")

                me = _load_runtime_module("opl_member_evidence.py", "_t_me_v021")
                res = me.aggregate_sacct_text(
                    "100|u1|job1|cpu|COMPLETED|0:0|4|8G|1G|01:00:00|2026-12-20T00:00:00|lab_admin|custom_bg|336:00:00\n",
                    target_users={"u1"},
                    ops_bg_qos=frozenset({"custom_bg"}),
                )
                self.assertIn("u1", res)
                self.assertIn("custom_bg", res["u1"]["cancelled_breakdown"])

                ac = _load_runtime_module("archive/opl_archive_ctl.py", "_t_ac_v021")
                self.assertIn("batch-*", ac._build_status_remote_script())

                df_mod = _load_runtime_module("telemetry/collect_disk_fleet.py", "_t_df_v021")
                self.assertEqual(df_mod.STORAGE_NODE_PREFIXES, ("stor-alpha",))
                self.assertIn("vendorop", df_mod.EXTRA_BMC_FALLBACK_USERS)

            # Shell adapter parameterization check for hw-metrics-collector & opl-mgt-ha-sync
            with tempfile.TemporaryDirectory() as tf_dir:
                env_sh = dict(os.environ)
                env_sh.update(env_patch)
                env_sh["OPL_TEXTFILE_DIR"] = tf_dir
                env_sh["OPL_HW_SAMPLE_dfs"] = "health: HEALTH_OK\n4 osds: 4 up, 4 in\n10 TB used, 90 TB / 100 TB avail\n"
                proc = subprocess.run(
                    ["bash", str(RUNTIME_ROOT / "telemetry" / "opl-hw-metrics-collector.sh"), "--mode", "customfs", "--textfile-dir", tf_dir],
                    env=env_sh,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertEqual(proc.returncode, 0)
                prom_file = Path(tf_dir) / "opl_customfs.prom"
                self.assertTrue(prom_file.is_file())
                self.assertIn("opl_customfs_health_status 0", prom_file.read_text(encoding="utf-8"))

                ha_proc = subprocess.run(
                    ["bash", str(RUNTIME_ROOT / "edge_stack" / "opl-mgt-ha-sync.sh"), "--self-test"],
                    env=env_sh,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn("state_prefix=acmelab", ha_proc.stdout)

    def test_flexible_inventory_resolution_in_validate_doctor_and_sync(self) -> None:
        from opl_cluster_ops.__main__ import main as cli_main

        with tempfile.TemporaryDirectory(prefix="opl_v026_inv_") as td:
            inst = Path(td) / "inst-alt"
            self.assertEqual(
                cli_main(
                    [
                        "init",
                        str(inst),
                        "--profile",
                        "M",
                        "--cluster-id",
                        "alt-inv",
                        "--brand",
                        "ACME Alt Inventory",
                        "--hostname",
                        "alt.example.test",
                    ]
                ),
                0,
            )
            # Replace default nodes.json / members.json with configured alternative inventory files
            (inst / "inventory" / "nodes.json").unlink()
            (inst / "inventory" / "members.json").unlink()
            (inst / "inventory" / "compute-asset-metadata.json").write_text(
                json.dumps({"gpu-node-01": {"role": "gpu", "ip": "192.0.2.31"}}),
                encoding="utf-8",
            )
            (inst / "inventory" / "managed-accounts.json").write_text(
                json.dumps([{"username": "alice", "uid": 2001, "email": "alice@example.test"}]),
                encoding="utf-8",
            )
            cfg_path = inst / "configs" / "cluster.json"
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            cfg.setdefault("paths", {})["managedAccountsFile"] = "inventory/managed-accounts.json"
            cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

            self.assertEqual(cli_main(["validate", "--instance", str(inst)]), 0)
            self.assertEqual(cli_main(["doctor", "--offline", "--instance", str(inst)]), 0)
            self.assertEqual(cli_main(["sync", "--dry-run", "--instance", str(inst)]), 0)

            # Removing both nodes and members alternatives must still fail validation cleanly
            (inst / "inventory" / "compute-asset-metadata.json").unlink()
            (inst / "inventory" / "managed-accounts.json").unlink()
            self.assertEqual(cli_main(["validate", "--instance", str(inst)]), 1)
            self.assertEqual(cli_main(["doctor", "--offline", "--instance", str(inst)]), 1)


if __name__ == "__main__":
    unittest.main()
