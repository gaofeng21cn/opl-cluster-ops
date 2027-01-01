"""Unit tests for `opl_cluster_ops.core` and the 3 mandatory `SM-R4` adversarial state-machine regressions."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
import sys as _sys
_sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from opl_cluster_ops.core import (
    DEFAULT_POLICIES,
    STRUCTURAL_CLUSTER_SKELETON,
     MonotonicStateStore,
    SchemaValidationError,
    StateTransitionError,
    TerminalStateSealedError,
    atomic_write_json,
    build_adapter_suite,
    build_profile_cluster_config,
    clear_config_cache,
    load_cluster_config,
    load_policy,
    run_command_bounded,
    validate_json_schema,
)
from opl_cluster_ops.core.atomic import LeaseConflictError

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURES_DIR = REPO_ROOT / "contracts" / "fixtures"


class TestCoreAndSmR4(unittest.TestCase):
    def setUp(self) -> None:
        clear_config_cache()

    def test_key_closure_1_zero_private_fallbacks_in_config_module(self) -> None:
        import opl_cluster_ops.core.config as cfg_mod

        self.assertFalse(hasattr(cfg_mod, "_".join(("FALL", "BACK_CLUSTER_CONFIG"))))
        self.assertFalse(hasattr(cfg_mod, "_".join(("FALL", "BACK_POLICIES"))))
        self.assertEqual(STRUCTURAL_CLUSTER_SKELETON["clusterId"], "example-hpc")
        self.assertTrue(STRUCTURAL_CLUSTER_SKELETON["domain"]["publicHostname"].endswith(".example.test"))

    def test_all_contract_fixtures_validate_and_v1_keys_rejected(self) -> None:
        mapping = {
            "cluster.profile-m.json": "cluster.v1",
            "compute-snapshot.v2.json": "compute-snapshot.v2",
            "cost-ledger.v2.json": "cost-ledger.v2",
            "disk-fleet.v1.json": "disk-fleet.v1",
            "optical-fleet.v1.json": "optical-fleet.v1",
        }
        for fname, schema_name in mapping.items():
            data = json.loads((FIXTURES_DIR / fname).read_text(encoding="utf-8"))
            self.assertEqual(validate_json_schema(data, schema_name=schema_name), [])

        for pol_key, pol_obj in DEFAULT_POLICIES.items():
            self.assertEqual(validate_json_schema(pol_obj, schema_name=f"{pol_key}-policy.v1"), [])

        # Legacy v1 top-level keys (`cloudCost`, `slurm`, `pveHosts`) MUST be rejected by compute-snapshot.v2
        bad_snap = json.loads((FIXTURES_DIR / "compute-snapshot.v2.json").read_text(encoding="utf-8"))
        bad_snap["cloudCost"] = {"total": 1}
        with self.assertRaises(SchemaValidationError):
            validate_json_schema(bad_snap, schema_name="compute-snapshot.v2")

    def test_config_env_override_and_stat_watermark_reload(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            cfg_path = Path(td) / "configs" / "cluster.json"
            pol_path = Path(td) / "configs" / "policies" / "notify-policy.json"
            cfg_obj = build_profile_cluster_config("S", cluster_id="unit-s", org_name="Unit S Lab")
            atomic_write_json(cfg_path, cfg_obj)
            pol_obj = dict(DEFAULT_POLICIES["notify"], cooldownSec=900)
            atomic_write_json(pol_path, pol_obj)

            old_env = os.environ.get("OPL_CLUSTER_CONFIG")
            os.environ["OPL_CLUSTER_CONFIG"] = str(cfg_path)
            try:
                loaded1 = load_cluster_config()
                self.assertEqual(loaded1["clusterId"], "unit-s")
                npol = load_policy("notify", cluster_cfg=loaded1)
                self.assertEqual(npol["cooldownSec"], 900)

                # Modify file size/mtime -> StatWatermarkCache must auto-reload
                cfg_obj["brand"]["orgName"] = "Unit S Lab Updated V2"
                time.sleep(0.01)
                atomic_write_json(cfg_path, cfg_obj)
                loaded2 = load_cluster_config()
                self.assertEqual(loaded2["brand"]["orgName"], "Unit S Lab Updated V2")
            finally:
                if old_env is None:
                    os.environ.pop("OPL_CLUSTER_CONFIG", None)
                else:
                    os.environ["OPL_CLUSTER_CONFIG"] = old_env

    def test_four_adapters_coverage(self) -> None:
        cfg_l = build_profile_cluster_config("L", cluster_id="ha-lab", org_name="HA Lab")
        suite = build_adapter_suite(cfg_l, DEFAULT_POLICIES["governance"])

        # StorageAdapter
        probes = suite.storage.health_probe_commands()
        self.assertTrue(any(p["backend"] == "zfs" for p in probes))
        q_plan = suite.storage.plan_user_quota("alice", 2001, 500, 600, "/pool/work-primary")
        self.assertEqual(q_plan["driver"], "zfs")
        self.assertIn("userquota@alice=600G", q_plan["argv"])

        # IdentityAdapter (FreeIPA + retired/low-UID guard)
        members = [
            {"username": "root", "uid": 0, "state": "active"},
            {"username": "alice", "uid": 2001, "state": "active"},
            {"username": "charlie", "uid": 2003, "state": "retired"},
        ]
        plans = suite.identity.plan_account_sync(members)
        self.assertEqual([p["username"] for p in plans], ["alice", "charlie"])
        self.assertEqual(plans[0]["action"], "ensure_active")
        self.assertEqual(plans[1]["action"], "lock_retired")

        # AcceleratorAdapter
        self.assertEqual(suite.accelerator.classify_slot_state(online=True, util_pct=0.0, mem_used_mib=10.0, owner_details=[]), "free")
        self.assertEqual(suite.accelerator.classify_slot_state(online=True, util_pct=0.5, mem_used_mib=8192.0, owner_details=[{"userId": "bob"}]), "hold")
        self.assertEqual(suite.accelerator.classify_slot_state(online=True, util_pct=82.0, mem_used_mib=16384.0, owner_details=[{"userId": "alice"}]), "active")

        # ControlPlaneSyncAdapter (Keepalived HA)
        ka = suite.control_plane_sync.render_keepalived_configs("ha-lab")
        self.assertIn("keepalived-ctrl-01.conf", ka)
        self.assertIn("keepalived-ctrl-02.conf", ka)
        sync_plan = suite.control_plane_sync.build_sync_plan("/tmp/bundle", dry_run=True)
        self.assertTrue(sync_plan["dryRun"])
        self.assertEqual(sync_plan["targetCount"], 2)

    def test_se_r1_bounded_subprocess_timeout_terminates_cleanly(self) -> None:
        res = run_command_bounded([sys.executable, "-c", "import time; time.sleep(10)"], timeout_sec=0.2)
        self.assertTrue(res.timed_out)
        self.assertLess(res.elapsed_sec, 3.0)

    def test_sm_r4_a_concurrent_write_contention(self) -> None:
        """SM-R4 (a): Concurrent claim contention allows exactly one active lease holder while preserving JSON integrity."""
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "sm.sqlite"
            json_target = Path(td) / "shared.json"
            store = MonotonicStateStore(
                db,
                allowed_transitions={"queued": {"running"}, "running": {"done"}, "done": set()},
                terminal_states={"done"},
            )
            winners = []
            conflicts = []
            lock = threading.Lock()

            def _worker(idx: int) -> None:
                atomic_write_json(json_target, {"writer": idx, "items": list(range(20))})
                try:
                    rec = store.create_or_claim("job-contend-1", "queued", worker_id=f"w-{idx}", lease_ttl_sec=30.0, now_ts=1000.0)
                    with lock:
                        winners.append((idx, rec["epoch"]))
                except LeaseConflictError:
                    with lock:
                        conflicts.append(idx)

            threads = [threading.Thread(target=_worker, args=(i,)) for i in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()

            self.assertEqual(len(winners), 1)
            self.assertEqual(len(conflicts), 7)
            parsed = json.loads(json_target.read_text(encoding="utf-8"))
            self.assertIn("writer", parsed)

    def test_sm_r4_b_mid_flight_crash_timeout_idempotent_resume_and_lease_renewal(self) -> None:
        """SM-R4 (b): Crashed worker's expired lease can be reclaimed idempotently, and stale worker CAS is rejected."""
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "sm.sqlite"
            artifact = Path(td) / "output.bin"
            store = MonotonicStateStore(
                db,
                allowed_transitions={"staged": {"packed"}, "packed": {"verified"}, "verified": set()},
                terminal_states={"verified"},
            )
            # Worker A claims and advances to 'packed', then crashes before verifying
            rec_a1 = store.create_or_claim("bundle-crash-1", "staged", worker_id="worker-A", lease_ttl_sec=10.0, now_ts=100.0)
            rec_a2 = store.renew_lease("bundle-crash-1", worker_id="worker-A", expected_epoch=rec_a1["epoch"], lease_ttl_sec=10.0, now_ts=105.0)
            rec_a3 = store.transition("bundle-crash-1", "packed", expected_epoch=rec_a2["epoch"], worker_id="worker-A", now_ts=106.0)

            # Before lease expiry (t=110 < 166), Worker B cannot steal lease
            with self.assertRaises(LeaseConflictError):
                store.create_or_claim("bundle-crash-1", "staged", worker_id="worker-B", lease_ttl_sec=10.0, now_ts=110.0)

            # After lease expiry (t=200), Worker B reclaims idempotently in state 'packed'
            rec_b1 = store.create_or_claim("bundle-crash-1", "staged", worker_id="worker-B", lease_ttl_sec=30.0, now_ts=200.0)
            self.assertEqual(rec_b1["state"], "packed")
            self.assertGreater(rec_b1["epoch"], rec_a3["epoch"])

            # Stale Worker A waking up late MUST be rejected by epoch/owner CAS
            with self.assertRaises(StateTransitionError):
                store.transition("bundle-crash-1", "verified", expected_epoch=rec_a3["epoch"], worker_id="worker-A", now_ts=201.0)

            # SM-R3: Worker B cannot advance watermark without readback artifact
            with self.assertRaises(StateTransitionError):
                store.transition(
                    "bundle-crash-1",
                    "verified",
                    expected_epoch=rec_b1["epoch"],
                    worker_id="worker-B",
                    watermark="wm-1",
                    readback_path=artifact,
                    now_ts=202.0,
                )

            artifact.write_bytes(b"verified-squashfs-bytes")
            rec_done = store.transition(
                "bundle-crash-1",
                "verified",
                expected_epoch=rec_b1["epoch"],
                worker_id="worker-B",
                watermark="wm-1",
                readback_path=artifact,
                now_ts=203.0,
            )
            self.assertEqual(rec_done["state"], "verified")
            self.assertEqual(rec_done["watermark"], "wm-1")
            self.assertTrue(len(rec_done["receipt_sha256"]) == 64)

    def test_sm_r4_c_late_post_terminal_events_leave_terminal_state_intact(self) -> None:
        """SM-R4 (c): Late or out-of-order callbacks arriving after terminal seal raise TerminalStateSealedError."""
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "sm.sqlite"
            receipt_file = Path(td) / "final.json"
            receipt_file.write_text('{"ok":true}\n', encoding="utf-8")
            store = MonotonicStateStore(
                db,
                allowed_transitions={"firing": {"notified", "resolved"}, "notified": {"resolved"}, "resolved": set()},
                terminal_states={"resolved"},
            )
            r1 = store.create_or_claim("alert-fp-99", "firing", worker_id="bridge", now_ts=500.0)
            r2 = store.transition(
                "alert-fp-99",
                "resolved",
                expected_epoch=r1["epoch"],
                worker_id="bridge",
                watermark="resolved:510",
                readback_path=receipt_file,
                now_ts=510.0,
            )
            sealed_epoch = r2["epoch"]
            sealed_receipt = r2["receipt_sha256"]

            with self.assertRaises(TerminalStateSealedError):
                store.transition("alert-fp-99", "notified", expected_epoch=sealed_epoch, now_ts=515.0)
            with self.assertRaises(TerminalStateSealedError):
                store.create_or_claim("alert-fp-99", "firing", worker_id="late-worker", now_ts=520.0)

            after = store.get("alert-fp-99")
            assert after is not None
            self.assertEqual(after["state"], "resolved")
            self.assertEqual(after["epoch"], sealed_epoch)
            self.assertEqual(after["receipt_sha256"], sealed_receipt)

    def test_inv_s04_02_rejects_expired_or_blank_owner_lease_ops(self) -> None:
        """INV-S04-02: renew_lease and non-terminal transition reject expired leases and blank worker_id."""
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "sm.sqlite"
            store = MonotonicStateStore(
                db,
                allowed_transitions={"open": {"active", "closed"}, "active": {"closed"}, "closed": set()},
                terminal_states={"closed"},
            )
            r1 = store.create_or_claim("lease-1", "open", worker_id="worker-1", lease_ttl_sec=10.0, now_ts=100.0)
            with self.assertRaises(LeaseConflictError):
                store.renew_lease("lease-1", worker_id="", expected_epoch=r1["epoch"], now_ts=105.0)
            with self.assertRaises(LeaseConflictError):
                store.renew_lease("lease-1", worker_id="worker-1", expected_epoch=r1["epoch"], now_ts=110.0)
            with self.assertRaises(LeaseConflictError):
                store.transition("lease-1", "active", expected_epoch=r1["epoch"], worker_id="", now_ts=105.0)
            with self.assertRaises(LeaseConflictError):
                store.transition("lease-1", "active", expected_epoch=r1["epoch"], worker_id="worker-1", now_ts=110.0)
            with self.assertRaises(StateTransitionError):
                store.transition("lease-1", "active", expected_epoch=r1["epoch"], seal_terminal=True, now_ts=115.0)
            sealed = store.transition("lease-1", "closed", expected_epoch=r1["epoch"], seal_terminal=True, now_ts=115.0)
            self.assertEqual(sealed["state"], "closed")


if __name__ == "__main__":
    unittest.main()
