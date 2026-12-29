"""End-to-end unit tests for all 5 Pillars and CLI subcommands (`init`, `validate`, `render`, `doctor`, `sync`)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from opl_cluster_ops.__main__ import main as cli_main
from opl_cluster_ops.core import DEFAULT_POLICIES, build_profile_cluster_config, find_unrendered_placeholders
from opl_cluster_ops.pillars.archive import (
    ArchiveCapacityGuardError,
    ArchiveCatalogPortal,
    ArchiveDegradedPoolError,
    ArchiveRollbackError,
    SmallfileRemediator,
    init_archive_fts_catalog,
    plan_cold_archive_bundle,
)
from opl_cluster_ops.pillars.edge_stack import OOD_APP_IDS
from opl_cluster_ops.pillars.governance import (
    GpuIdlePatrolEngine,
    plan_four_gate_eviction,
    plan_qos_boost,
)
from opl_cluster_ops.pillars.notify import AlertBridgeRouter, generate_weekly_digest
from opl_cluster_ops.pillars.telemetry import (
    CostLedgerStore,
    build_compute_snapshot_v2,
    build_cost_ledger_v2,
    build_disk_fleet_v1,
    build_optical_fleet_v1,
    render_prometheus_textfile,
)


class TestPillarsAndCli(unittest.TestCase):
    def test_telemetry_subset_partition_conservation_and_contracts(self) -> None:
        cfg = build_profile_cluster_config("M", cluster_id="demo-m", org_name="Demo M Lab")
        nodes = [
            {
                "nodeId": "cpu-big-01",
                "cpuCores": 256,
                "allocCores": 64,
                "cpuUtilPct1m": 25.0,
                "memoryUsedGib": 256.0,
                "memoryTotalGib": 1024.0,
                "partitions": ["cpu", "cpu-bigmem"],
                "gpus": [],
            },
            {
                "nodeId": "gpu-01",
                "cpuCores": 128,
                "allocCores": 32,
                "cpuUtilPct1m": 25.0,
                "memoryUsedGib": 128.0,
                "memoryTotalGib": 512.0,
                "partitions": ["gpu"],
                "gpus": [
                    {
                        "index": 0,
                        "name": "A100 80GB",
                        "utilPct": 90.0,
                        "memUsedMib": 65536.0,
                        "memTotalMib": 81920.0,
                        "ownerDetails": [{"userId": "alice", "displayName": "Alice", "vramMib": 65536.0, "source": "cgroup_v2"}],
                    }
                ],
            },
        ]
        parts = [
            {"id": "cpu", "label": "CPU Queue", "isDefault": True, "isSubsetOf": None, "nodeIds": ["cpu-big-01"], "pendingJobs": 2},
            {"id": "cpu-bigmem", "label": "BigMem Subset Queue", "isDefault": False, "isSubsetOf": "cpu", "nodeIds": ["cpu-big-01"], "pendingJobs": 2},
            {"id": "gpu", "label": "GPU Queue", "isDefault": False, "isSubsetOf": None, "nodeIds": ["gpu-01"], "pendingJobs": 1},
        ]
        snap = build_compute_snapshot_v2(cfg, nodes_inventory=nodes, partitions_inventory=parts)
        # Subset partition MUST NOT double-count physical cores or pending jobs
        self.assertEqual(snap["scheduler"]["summary"]["totalCores"], 384)
        self.assertEqual(snap["scheduler"]["summary"]["pendingJobs"], 3)

        with tempfile.TemporaryDirectory() as td:
            ledger_store = CostLedgerStore(Path(td) / "ledger.sqlite")
            ledger_store.record_sample(
                sample_id="s1",
                user_id="alice",
                display_name="Alice",
                recorded_ts=1000,
                gpu_hours=10.0,
                idle_gpu_hours=4.0,
                cpu_core_hours=100.0,
                storage_gib=500.0,
            )
            summaries = ledger_store.summarize_window(500)
            ledger = build_cost_ledger_v2(cfg, user_summaries=summaries, storage_volumes=snap["storageVolumes"])
            self.assertGreater(ledger["cloudCost"]["windows"]["7d"]["summary"]["personalTotalYuan"], 0)

        disk = build_disk_fleet_v1(cfg, nodes_drives=[{"id": "gpu-01", "drives": [{"slot": "nvme0", "media": "NVMe", "wearPct": 5}]}])
        opt = build_optical_fleet_v1(
            cfg,
            switches=[{"id": "sw-01", "ports": []}],
            links=[{"id": "gpu-01:ens1", "nodeId": "gpu-01", "nic": "ens1", "switchId": "sw-01", "switchPort": "1/0/1", "mediaKind": "AOC", "switchRxDbm": -1.1}],
        )
        self.assertEqual(opt["summary"]["aocExemptCount"], 1)
        prom = render_prometheus_textfile(snap, disk_fleet=disk, optical_fleet=opt, cluster_id="demo-m")
        self.assertIn('opl_cluster_cores_total{cluster="demo-m"} 384', prom)

    def test_notify_alert_bridge_and_three_tier_digest(self) -> None:
        cfg = build_profile_cluster_config("M", cluster_id="notify-lab", org_name="Notify Lab")
        with tempfile.TemporaryDirectory() as td:
            router = AlertBridgeRouter(
                cfg,
                DEFAULT_POLICIES["notify"],
                state_db_path=Path(td) / "alerts.sqlite",
                notices_dir=Path(td) / "notices",
            )
            members = {
                "alice": {"email": "alice@example.test", "state": "active"},
                "olduser": {"email": "old@example.test", "state": "retired"},
            }
            alerts = [
                {"fingerprint": "fp-alice-1", "status": "firing", "labels": {"alertname": "GpuIdleHoldDetected", "user": "alice", "severity": "critical"}},
                {"fingerprint": "fp-old-1", "status": "firing", "labels": {"alertname": "GpuIdleHoldDetected", "user": "olduser", "severity": "warning"}},
            ]
            out1 = router.process_alerts(alerts, member_directory=members, now_ts=1000.0, dry_run=False)
            self.assertEqual(len(out1["dispatched"]), 1)
            self.assertEqual(out1["dispatched"][0]["to"], ["alice@example.test"])
            self.assertEqual(out1["suppressed"][0]["reason"], "inactive_member")
            self.assertTrue((Path(td) / "notices" / "fp-alice-1.json").is_file())

            # Cooldown suppresses duplicate within 1800s
            out2 = router.process_alerts([alerts[0]], member_directory=members, now_ts=1200.0, dry_run=False)
            self.assertEqual(out2["suppressed"][0]["reason"], "cooldown_active")

            # Resolve removes active banner notice and seals terminal state
            out3 = router.process_alerts([{"fingerprint": "fp-alice-1", "status": "resolved", "labels": {"alertname": "GpuIdleHoldDetected"}}], member_directory=members, now_ts=1300.0, dry_run=False)
            self.assertEqual(out3["resolved"], ["fp-alice-1"])
            self.assertFalse((Path(td) / "notices" / "fp-alice-1.json").exists())

            # Weekly digest 3-tier fallback & background QoS exemption
            snap = build_compute_snapshot_v2(cfg, nodes_inventory=[])
            ledger = build_cost_ledger_v2(
                cfg,
                user_summaries=[{"user_id": "alice", "display_name": "Alice", "gpu_hours": 20.0, "idle_gpu_hours": 10.0}],
                storage_volumes=snap["storageVolumes"],
            )
            dig = generate_weekly_digest(
                cfg,
                DEFAULT_POLICIES["digest"],
                compute_snapshot=snap,
                cost_ledger=ledger,
                jobs=[
                    {"userId": "alice", "qos": "ops_bg", "gpuHours": 999.0},
                    {"userId": "alice", "qos": "normal", "gpuHours": 20.0},
                ],
            )
            self.assertEqual(dig["adviceTier"], "tier3_rules")
            self.assertEqual(dig["memberEvidence"][0]["billableJobs"], 1)

    def test_governance_idle_patrol_qos_and_four_gate_eviction(self) -> None:
        gov_pol = DEFAULT_POLICIES["governance"]
        with tempfile.TemporaryDirectory() as td:
            engine = GpuIdlePatrolEngine(gov_pol, state_db_path=Path(td) / "idle.sqlite")
            # 35m idle -> warn
            a1 = engine.evaluate_leases([{"leaseId": "L1", "userId": "bob", "utilPct": 0.5, "idleDurationSec": 35 * 60}], now_ts=100.0)
            self.assertEqual(a1[0]["action"], "notify_idle_30m")
            # 65m idle -> converge
            a2 = engine.evaluate_leases([{"leaseId": "L1", "userId": "bob", "utilPct": 0.5, "idleDurationSec": 65 * 60}], now_ts=200.0)
            self.assertEqual(a2[0]["action"], "converge_lease_60m")
            # GPU activity resumes -> auto-restore!
            a3 = engine.evaluate_leases([{"leaseId": "L1", "userId": "bob", "utilPct": 65.0, "idleDurationSec": 0}], now_ts=300.0)
            self.assertEqual(a3[0]["action"], "auto_restore_lease")

        boost = plan_qos_boost(gov_pol, user_id="alice", target_qos="deadline_boost", duration_days=2)
        self.assertEqual(boost["durationDays"], 2)
        with self.assertRaises(ValueError):
            plan_qos_boost(gov_pol, user_id="alice", target_qos="ops_bg")

        ev = plan_four_gate_eviction(
            gov_pol,
            DEFAULT_POLICIES["archive"],
            candidates=[
                {"path": "/scratch/active", "userId": "alice", "uid": 2001, "ageDays": 45, "openFdCount": 0, "poolId": "work-primary"},
                {"path": "/scratch/openfd", "userId": "bob", "uid": 2002, "ageDays": 45, "openFdCount": 2, "poolId": "work-primary"},
                {"path": "/scratch/degraded", "userId": "bob", "uid": 2002, "ageDays": 45, "openFdCount": 0, "poolId": "pool-bad"},
                {"path": "/scratch/sys", "userId": "root", "uid": 0, "ageDays": 90, "openFdCount": 0, "poolId": "work-primary"},
                {"path": "/scratch/cleanme", "userId": "bob", "uid": 2002, "ageDays": 45, "openFdCount": 0, "poolId": "work-primary"},
            ],
            active_job_users={"alice"},
            degraded_pools={"pool-bad"},
        )
        self.assertEqual(ev["approvedCount"], 1)
        self.assertEqual(ev["approved"][0]["path"], "/scratch/cleanme")
        self.assertEqual(ev["blockedCount"], 4)

    def test_archive_guards_smallfile_sm_r3_and_templated_fts5_portal(self) -> None:
        cfg = build_profile_cluster_config("L", cluster_id="vault-hpc", org_name="Vault Research Institute", public_hostname="vault.example.test")
        arch_pol = DEFAULT_POLICIES["archive"]

        plan = plan_cold_archive_bundle(
            cfg,
            arch_pol,
            bundle_id="proj-2026-q4",
            category="project-cold",
            source_dir="/pool/work-primary/proj",
            target_pool_id="archive-cold",
            target_pool_used_pct=42.0,
            manifest_epoch=2,
            existing_manifest_epoch=1,
        )
        self.assertTrue(plan["squashfsPath"].endswith("proj-2026-q4.sqsh"))

        with self.assertRaises(ArchiveCapacityGuardError):
            plan_cold_archive_bundle(
                cfg, arch_pol, bundle_id="b1", category="project-cold", source_dir="/src", target_pool_id="archive-cold", target_pool_used_pct=85.0
            )
        with self.assertRaises(ArchiveDegradedPoolError):
            plan_cold_archive_bundle(
                cfg, arch_pol, bundle_id="b1", category="project-cold", source_dir="/src", target_pool_id="archive-cold", target_pool_used_pct=30.0, target_pool_health="DEGRADED"
            )
        with self.assertRaises(ArchiveRollbackError):
            plan_cold_archive_bundle(
                cfg, arch_pol, bundle_id="b1", category="project-cold", source_dir="/src", target_pool_id="archive-cold", target_pool_used_pct=30.0, manifest_epoch=2, existing_manifest_epoch=2
            )

        with tempfile.TemporaryDirectory() as td:
            remediator = SmallfileRemediator(Path(td) / "smallfile.sqlite")
            rec = remediator.execute_verified_pack_and_seal(
                "sf-job-01",
                source_payload=b"squashfs-packed-archive-stream",
                bundle_output_path=Path(td) / "sf-job-01.sqsh",
                manifest_output_path=Path(td) / "sf-job-01.manifest.json",
            )
            self.assertEqual(rec["state"], "cleaned")

            cat_db = init_archive_fts_catalog(
                Path(td) / "catalog.sqlite",
                [
                    {
                        "bundle_id": "genomics-2026",
                        "category": "dataset-release",
                        "pool_id": "archive-cold",
                        "owner_user": "alice",
                        "sqsh_rel_path": "dataset-release/genomics-2026.sqsh",
                        "file_count": 2,
                        "total_bytes": 4096,
                        "files": ["cohort_A/sample01.cram", "cohort_A/readme.txt"],
                    }
                ],
            )
            portal = ArchiveCatalogPortal(cfg, arch_pol, catalog_db_path=cat_db)
            hits = portal.search("sample01")
            self.assertEqual(len(hits), 1)
            self.assertIn("apptainer exec --bind /pool/archive/dataset-release/genomics-2026.sqsh", hits[0]["mountExample"])

            html_page = portal.render_html_page("sample01")
            self.assertIn("Vault Research Institute", html_page)
            self.assertIn("https://vault.example.test/ops-portal/", html_page)
            self.assertEqual(find_unrendered_placeholders(html_page), [])

    def test_cli_full_lifecycle_across_profiles_s_m_l(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for prof in ("s", "m", "l"):
                inst = Path(td) / f"inst-{prof}"
                out = Path(td) / f"rendered-{prof}"
                cid = f"cli-{prof}"
                self.assertEqual(cli_main(["init", str(inst), "--profile", prof, "--cluster-id", cid, "--brand", f"CLI {prof.upper()} Lab"]), 0)
                self.assertEqual(cli_main(["validate", "--instance", str(inst)]), 0)
                self.assertEqual(cli_main(["render", "--instance", str(inst), "--out", str(out)]), 0)
                self.assertEqual(cli_main(["render", "--instance", str(inst), "--out", str(out), "--check"]), 0)
                self.assertEqual(cli_main(["doctor", "--instance", str(inst), "--offline"]), 0)
                self.assertEqual(cli_main(["sync", "--instance", str(inst), "--dry-run"]), 0)

                # Verify zero unrendered placeholders across all emitted files
                for p in out.rglob("*"):
                    if p.is_file():
                        self.assertEqual(find_unrendered_placeholders(p.read_text(encoding="utf-8")), [], f"Leftover placeholder in {p}")

                if prof in ("m", "l"):
                    for app_id in OOD_APP_IDS:
                        self.assertTrue((out / "ood" / app_id / "manifest.yml").is_file())
                if prof == "l":
                    self.assertTrue((out / "keepalived" / "keepalived-ctrl-01.conf").is_file())
                    self.assertTrue((out / "keepalived" / "keepalived-ctrl-02.conf").is_file())

            # Refuses --apply without --yes
            self.assertNotEqual(cli_main(["sync", "--instance", str(Path(td) / "inst-s"), "--apply"]), 0)

    def test_validate_allow_runtime_secrets_scopes_strictly_to_secrets_dir(self) -> None:
        fake_pem = ("-----BEGIN " + "OPENSSH PRIVATE KEY-----\n" + "b3BlbnNzaC1rZXktdjEAAAA=\n" + "-----END " + "OPENSSH PRIVATE KEY-----\n")
        with tempfile.TemporaryDirectory() as td:
            inst = Path(td) / "inst-sec"
            self.assertEqual(cli_main(["init", str(inst), "--profile", "s", "--cluster-id", "sec-lab", "--brand", "Sec Lab"]), 0)

            sec_dir = inst / "secrets"
            sec_dir.mkdir(parents=True, exist_ok=True)
            (sec_dir / "id_ed25519_test").write_text(fake_pem, encoding="utf-8")

            # Default validate remains strictly fail-closed even for secrets/
            self.assertEqual(cli_main(["validate", "--instance", str(inst)]), 1)
            # Explicit --allow-runtime-secrets permits runtime keys inside secrets/ only
            self.assertEqual(cli_main(["validate", "--instance", str(inst), "--allow-runtime-secrets"]), 0)

            # Secret outside secrets/ MUST still fail even when --allow-runtime-secrets is enabled
            (inst / "configs" / "leak.txt").write_text(fake_pem, encoding="utf-8")
            self.assertEqual(cli_main(["validate", "--instance", str(inst), "--allow-runtime-secrets"]), 1)


if __name__ == "__main__":
    unittest.main()
