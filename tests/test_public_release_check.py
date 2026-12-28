"""Unit tests for Zero-Disclosure `scripts/public-release-check.py` (27 rules + git history)."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCANNER_PATH = REPO_ROOT / "scripts" / "public-release-check.py"


def _load_scanner():
    spec = importlib.util.spec_from_file_location("public_release_check", SCANNER_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestPublicReleaseCheck(unittest.TestCase):
    def test_self_test_and_full_repository_zero_violations(self) -> None:
        mod = _load_scanner()
        self.assertEqual(mod.run_self_test(), 0)
        self.assertGreaterEqual(mod.TOTAL_RULE_COUNT, 27)
        checked_count, violations = mod.scan_directory(REPO_ROOT)
        self.assertGreaterEqual(checked_count, 100)
        self.assertEqual(violations, [], f"Public release violations detected: {violations}")

    def test_adversarial_rules_24_to_27_and_synthetic_selftest_cap(self) -> None:
        mod = _load_scanner()
        # Synthetic _selftest_instance must remain compact (<= 25 pure synthetic files)
        st_dir = REPO_ROOT / "opl_cluster_ops" / "runtime" / "_selftest_instance"
        st_files = [p for p in st_dir.rglob("*") if p.is_file() and "__pycache__" not in p.parts]
        self.assertLessEqual(len(st_files), 25, f"_selftest_instance exceeds 25 files: {len(st_files)}")

        # Rule 24: non-allowlisted email domain rejected; allowlisted accepted
        self.assertEqual(mod.scan_text("contact=alice@example.test noreply=noreply@cluster.local"), [])
        r24 = mod.scan_text("leak=" + "user@" + "univ.edu.cn")
        self.assertTrue(any(h["rule"] == "email_non_allowlisted_domain" for h in r24), r24)

        # Rule 25: unmarked SSH public key rejected; TestKey accepted
        self.assertEqual(mod.scan_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey0001 alice@example.test"), [])
        r25 = mod.scan_text("ssh-ed25519 " + "AAAAC3NzaC1lZDI1NTE5AAAAILiveKeyMaterial987654321")
        self.assertTrue(any(h["rule"] == "real_ssh_public_key" for h in r25), r25)

        # Rule 26: vendor OUI MAC rejected; RFC locally administered test MAC 02:00:00:* accepted
        self.assertEqual(mod.scan_text("mac=02:00:00:00:00:01"), [])
        r26 = mod.scan_text("mac=" + "9c:dc:71" + ":11:22:33")
        self.assertTrue(any(h["rule"] == "non_test_mac_address" for h in r26), r26)

        # Rule 27: hospital tags, legacy topology, blind-replacement words & escaped private LAN IPs rejected
        for tok in ("GZZ" + "L-001", "sw-core" + "-25g", "DC1/" + "R20", "Corp" + "VPN", "REPRO_ICFS" + "1P"):
            hits = mod.scan_text(tok)
            self.assertTrue(any(h["rule"] == "legacy_asset_and_topology_leak" for h in hits), (tok, hits))


if __name__ == "__main__":
    unittest.main()
