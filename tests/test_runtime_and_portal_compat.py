"""v0.2.0 production runtime, systemd unit pairing, and live `opl-ops-portal` compatibility tests."""

from __future__ import annotations

import gzip
import http.client
import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from opl_cluster_ops import __version__
from opl_cluster_ops.__main__ import main as cli_main
from opl_cluster_ops.runtime import LIB_REGISTRY, RUN_REGISTRY, SERVE_REGISTRY

PORTAL_REPO_ROOT = Path(
    os.environ.get("OPL_OPS_PORTAL_ROOT")
    or (Path(__file__).resolve().parents[2] / "opl-ops-portal")
)


def _allocate_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_http_ready(url: str, timeout_sec: float = 8.0) -> None:
    deadline = time.monotonic() + timeout_sec
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                if resp.status == 200:
                    return
        except Exception as exc:
            last_err = exc
            time.sleep(0.1)
    raise AssertionError(f"Service did not become ready at {url}: {last_err}")


class TestV020RuntimeAndPortalCompat(unittest.TestCase):
    def test_version_and_complete_36_module_registry(self) -> None:
        self.assertEqual(__version__, "0.2.17")
        self.assertEqual(len(SERVE_REGISTRY), 2)
        self.assertEqual(len(RUN_REGISTRY), 32)
        self.assertEqual(len(LIB_REGISTRY), 2)
        self.assertEqual(len(SERVE_REGISTRY) + len(RUN_REGISTRY) + len(LIB_REGISTRY), 36)

        for reg in (SERVE_REGISTRY, RUN_REGISTRY, LIB_REGISTRY):
            for name, target in reg.items():
                self.assertTrue(target.abs_path.is_file(), f"Missing migrated runtime file for {name}: {target.abs_path}")

    def test_cli_serve_and_run_dispatch_under_isolated_python(self) -> None:
        self.assertEqual(cli_main(["serve", "--help"]), 0)
        self.assertEqual(cli_main(["run", "--help"]), 0)
        for srv_name in ("alert-bridge", "archive-portal"):
            self.assertEqual(cli_main(["serve", srv_name, "--self-test"]), 0, f"serve {srv_name} --self-test failed")
        for mod_name in (
            "collect-compute",
            "prom-projection",
            "weekly-digest",
            "gpu-idle-patrol",
            "archive-ctl",
            "smallfile-remediate",
            "bmc-redfish-metrics",
        ):
            self.assertEqual(cli_main(["run", mod_name, "--self-test"]), 0, f"run {mod_name} --self-test failed")
        # Also verify real subprocess CLI path (os.execvpe in __main__) exits 0
        repo_dir = str(Path(__file__).resolve().parent.parent)
        env = {"PATH": os.environ.get("PATH", ""), "PYTHONPATH": repo_dir}
        proc = subprocess.run(
            [sys.executable, "-m", "opl_cluster_ops", "run", "collect-storage", "--self-test"],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def test_live_loopback_serve_archive_portal_and_alert_bridge(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opl_v020_srv_") as td:
            inst = Path(td) / "inst-l"
            self.assertEqual(cli_main(["init", str(inst), "--profile", "L", "--cluster-id", "srv-test"]), 0)

            # Build temporary FTS5 archive DB & catalog JSON
            db_path = Path(td) / "archive_index.db"
            cat_path = Path(td) / "data-catalog.json"
            conn = sqlite3.connect(str(db_path))
            conn.executescript(
                """
                CREATE TABLE index_meta (k TEXT PRIMARY KEY, v TEXT);
                INSERT INTO index_meta VALUES ('last_built_at', '2026-12-28T00:00:00Z');
                INSERT INTO index_meta VALUES ('total_archives', '1');
                INSERT INTO index_meta VALUES ('total_dossier', '0');
                INSERT INTO index_meta VALUES ('total_indexed_files', '1');
                CREATE TABLE archives (
                    archive_id TEXT, sealed_date TEXT, category TEXT, project TEXT,
                    source_host TEXT, source_path TEXT, archive_host TEXT, archive_path TEXT,
                    files_count TEXT, size_gib TEXT, verify_method TEXT, readonly_state TEXT,
                    status TEXT, notes TEXT, is_restricted INTEGER
                );
                INSERT INTO archives VALUES (
                    'ARCH-LIVE-01', '2026-12-28', 'dataset-release', 'demo-wgs', 'stor-work', '/pool/work-primary/wgs',
                    'stor-cold', '/pool/archive/demo-wgs.sqsh', '10', '64.0', 'sha256', 'ro', 'sealed', 'ok', 0
                );
                CREATE VIRTUAL TABLE files_fts USING fts5(
                    archive_rel, shard_name, mtype, size_bytes, mtime_iso, rel_path
                );
                INSERT INTO files_fts VALUES (
                    '/pool/archive', 'demo-wgs.sqsh', 'file', '4096', '2026-12-28', 'cohort/demo.cram'
                );
                """
            )
            conn.commit()
            conn.close()
            cat_path.write_text(
                json.dumps({"generated_date": "2026-12-28", "summary": {"cards_count": 0}, "datasets": [], "members": []}),
                encoding="utf-8",
            )

            repo_dir = str(Path(__file__).resolve().parent.parent)
            iso_boot = "import sys; sys.path.insert(0, sys.argv[1]); from opl_cluster_ops.__main__ import main; sys.argv=['opl-cluster-ops']+sys.argv[2:]; raise SystemExit(main())"
            arch_port = _allocate_free_port()
            proc_arch = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    iso_boot,
                    repo_dir,
                    "serve",
                    "archive-portal",
                    "--instance",
                    str(inst),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(arch_port),
                    "--db",
                    str(db_path),
                    "--catalog",
                    str(cat_path),
                ],
                cwd=str(Path(__file__).resolve().parent.parent),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                _wait_http_ready(f"http://127.0.0.1:{arch_port}/healthz")
                hc = http.client.HTTPConnection("127.0.0.1", arch_port, timeout=3)
                hc.request("GET", "/api/search?q=demo.cram", headers={"Accept-Encoding": "gzip"})
                resp = hc.getresponse()
                wire = resp.read()
                self.assertEqual(resp.status, 200)
                etag = resp.getheader("ETag")
                self.assertTrue(etag)
                body = gzip.decompress(wire) if resp.getheader("Content-Encoding") == "gzip" else wire
                data = json.loads(body.decode("utf-8"))
                self.assertEqual(len(data["files"]), 1)
                self.assertIn("--overlay", data["files"][0]["apptainer_cmd"])

                hc.request("GET", "/api/search?q=demo.cram", headers={"If-None-Match": etag})
                r304 = hc.getresponse()
                r304.read()
                self.assertEqual(r304.status, 304)
                hc.close()
            finally:
                proc_arch.terminate()
                try:
                    proc_arch.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc_arch.kill()
                    proc_arch.communicate(timeout=5)

            ab_http_port = _allocate_free_port()
            ab_syslog_port = _allocate_free_port()
            ab_env = dict(os.environ)
            ab_env["ALERT_BRIDGE_STATE_DIR"] = str(Path(td) / "ab-state")
            ab_env["ALERT_BRIDGE_NOTICE_DIR"] = str(Path(td) / "ab-notices")
            proc_ab = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    iso_boot,
                    repo_dir,
                    "serve",
                    "alert-bridge",
                    "--instance",
                    str(inst),
                    "--host",
                    "127.0.0.1",
                    "--port",
                    str(ab_http_port),
                    "--syslog-host",
                    "127.0.0.1",
                    "--syslog-port",
                    str(ab_syslog_port),
                ],
                cwd=str(Path(__file__).resolve().parent.parent),
                env=ab_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            try:
                _wait_http_ready(f"http://127.0.0.1:{ab_http_port}/healthz")
                with urllib.request.urlopen(f"http://127.0.0.1:{ab_http_port}/recent", timeout=3) as r_rec:
                    self.assertEqual(r_rec.status, 200)
            finally:
                proc_ab.terminate()
                try:
                    proc_ab.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    proc_ab.kill()
                    proc_ab.communicate(timeout=5)

    def test_systemd_unit_pairing_and_real_execstart_across_profiles(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opl_v020_sysd_") as td:
            for prof in ("S", "M", "L"):
                inst = Path(td) / f"inst-{prof}"
                out = Path(td) / f"out-{prof}"
                self.assertEqual(cli_main(["init", str(inst), "--profile", prof, "--cluster-id", f"sysd-{prof.lower()}"]), 0)
                self.assertEqual(cli_main(["render", "--instance", str(inst), "--out", str(out)]), 0)

                sysd_dir = out / "systemd"
                self.assertTrue(sysd_dir.is_dir())
                timers = sorted(p.stem for p in sysd_dir.glob("*.timer"))
                services = sorted(p.stem for p in sysd_dir.glob("*.service"))
                self.assertGreater(len(timers), 0)
                for t_stem in timers:
                    self.assertIn(t_stem, services, f"Orphan .timer without matching .service in Profile {prof}: {t_stem}.timer")

                for svc_file in sysd_dir.glob("*.service"):
                    txt = svc_file.read_text(encoding="utf-8")
                    self.assertNotIn("doctor --offline", txt, f"Fake ExecStart found in {svc_file}")
                    exec_lines = [ln for ln in txt.splitlines() if ln.startswith("ExecStart=")]
                    self.assertEqual(len(exec_lines), 1)
                    cmd_tokens = exec_lines[0].split("=", 1)[1].split()
                    # Expect: /usr/bin/python3 -m opl_cluster_ops <serve|run> <target> ...
                    self.assertEqual(cmd_tokens[1:3], ["-m", "opl_cluster_ops"])
                    subkind, subtarget = cmd_tokens[3], cmd_tokens[4]
                    if subkind == "serve":
                        self.assertIn(subtarget, SERVE_REGISTRY)
                    elif subkind == "run":
                        self.assertIn(subtarget, RUN_REGISTRY)
                    else:
                        self.fail(f"Unexpected systemd ExecStart subcommand in {svc_file}: {exec_lines[0]}")

    def test_rendered_portal_overlays_load_and_serve_in_opl_ops_portal_across_profiles_s_m_l(self) -> None:
        with tempfile.TemporaryDirectory(prefix="opl_v020_portal_") as td:
            portal_available = (PORTAL_REPO_ROOT / "opl_ops_portal" / "config.py").is_file()
            if portal_available and str(PORTAL_REPO_ROOT) not in sys.path:
                sys.path.insert(0, str(PORTAL_REPO_ROOT))

            for prof in ("S", "M", "L"):
                inst = Path(td) / f"inst-{prof}"
                out = Path(td) / f"out-{prof}"
                cid = f"portal-{prof.lower()}"
                self.assertEqual(cli_main(["init", str(inst), "--profile", prof, "--cluster-id", cid, "--brand", f"Portal {prof} Lab"]), 0)
                self.assertEqual(cli_main(["render", "--instance", str(inst), "--out", str(out)]), 0)

                edge_cfg_p = out / "overlays" / "portal.edge.config.json"
                cap_cfg_p = out / "overlays" / "capabilities.config.json"
                comp_snap_p = out / "telemetry" / "compute-status.json"
                self.assertTrue(edge_cfg_p.is_file(), f"Missing portal.edge.config.json for Profile {prof}")
                self.assertTrue(cap_cfg_p.is_file(), f"Missing capabilities.config.json for Profile {prof}")
                self.assertTrue(comp_snap_p.is_file(), f"Missing compute-status.json for Profile {prof}")

                raw_edge = json.loads(edge_cfg_p.read_text(encoding="utf-8"))
                for req_key in ("brand", "switcher", "providers", "upstreams", "banner", "alerts", "kpiSection", "publicOverview", "infraMap", "views", "serviceSection"):
                    self.assertIn(req_key, raw_edge, f"Missing required schema key {req_key} in Profile {prof}")

                if portal_available:
                    import threading
                    from opl_ops_portal.config import load_runtime_configs, validate_capabilities, validate_portal_config
                    from opl_ops_portal.server import create_portal_server

                    prev_cs_env = os.environ.get("OPL_PORTAL_COMPUTE_STATUS_FILE")
                    os.environ["OPL_PORTAL_COMPUTE_STATUS_FILE"] = str(comp_snap_p)
                    try:
                        loaded_portal, loaded_caps = load_runtime_configs(str(edge_cfg_p), str(cap_cfg_p))
                        validate_portal_config(loaded_portal)
                        validate_capabilities(loaded_caps)
                        srv, collector = create_portal_server(
                            host="127.0.0.1",
                            port=0,
                            portal_config=loaded_portal,
                            capabilities=loaded_caps,
                        )
                        port = srv.server_address[1]
                        th = threading.Thread(target=srv.serve_forever, daemon=True)
                        th.start()
                        base = f"http://127.0.0.1:{port}"
                        try:
                            with urllib.request.urlopen(f"{base}/healthz", timeout=3) as r_hz:
                                self.assertEqual(r_hz.status, 200)
                            for ep in ("/api/summary", "/api/public-overview", "/api/public-agent-status", "/api/compute-live", "/api/compute-status", "/api/infra"):
                                with urllib.request.urlopen(f"{base}{ep}", timeout=4) as r_ep:
                                    self.assertEqual(r_ep.status, 200, f"Profile {prof} endpoint {ep} returned {r_ep.status}")
                                    payload = json.loads(r_ep.read().decode("utf-8"))
                                    self.assertTrue(payload.get("ok"), f"Profile {prof} endpoint {ep} ok!=True: {payload}")
                                    if ep == "/api/compute-live":
                                        self.assertTrue(payload.get("available"), f"Profile {prof} compute-live not available")
                        finally:
                            srv.shutdown()
                            srv.server_close()
                            collector.close()
                    finally:
                        if prev_cs_env is None:
                            os.environ.pop("OPL_PORTAL_COMPUTE_STATUS_FILE", None)
                        else:
                            os.environ["OPL_PORTAL_COMPUTE_STATUS_FILE"] = prev_cs_env


    def test_slurm_gres_idx_slot_attribution_and_low_vram_owner_state(self) -> None:
        from opl_cluster_ops.runtime import opl_compute_contract_v2 as contract_v2
        from opl_cluster_ops.runtime import opl_prom_projection as prom_proj

        self.assertEqual(contract_v2.parse_gres_gpu_indices("gpu:rtx3090:1(IDX:2)"), [2])
        self.assertEqual(contract_v2.parse_gres_gpu_indices("gpu:rtx3090:3(IDX:0,4-5)"), [0, 4, 5])
        self.assertEqual(contract_v2.parse_gres_gpu_indices("gpu:0(IDX:N/A)"), [])

        scontrol_sample = "\n\n".join(
            [
                "\n".join(
                    [
                        "JobId=9001 JobName=prep_and_train",
                        "   UserId=alice(2001) GroupId=alice(2001)",
                        "   JobState=RUNNING Reason=None",
                        "   Nodes=gpu-node-01 CPU_IDs=0-7 Mem=32768 GRES=gpu:rtx3090:1(IDX:2)",
                    ]
                ),
                "\n".join(
                    [
                        "JobId=9002 JobName=light_infer",
                        "   UserId=bob(2002) GroupId=bob(2002)",
                        "   JobState=RUNNING Reason=None",
                        "   Nodes=gpu-node-01 CPU_IDs=8-15 Mem=32768 GRES=gpu:rtx3090:1(IDX:3)",
                    ]
                ),
                "\n".join(
                    [
                        "JobId=9003 JobName=queued_job",
                        "   UserId=carol(2003) GroupId=carol(2003)",
                        "   JobState=PENDING Reason=Resources",
                        "   Nodes=(null)",
                    ]
                ),
            ]
        )
        slots = contract_v2.parse_scontrol_job_gpu_slots(scontrol_sample)
        self.assertEqual(sorted(slots["gpu-node-01"].keys()), [2, 3])
        self.assertEqual(slots["gpu-node-01"][2][0]["userId"], "alice")
        self.assertEqual(slots["gpu-node-01"][3][0]["userId"], "bob")

        self.assertEqual(
            contract_v2.classify_gpu_slot_state(
                node_ok=True,
                is_resident_service_slot=False,
                util_pct=0.0,
                mem_used_mib=2050.0,
                mem_total_mib=24576.0,
                util_10m_avg_pct=75.0,
                has_active_owner_pid=True,
                is_slurm_reserved_slot=True,
            ),
            "active",
        )
        self.assertEqual(
            contract_v2.classify_gpu_slot_state(
                node_ok=True,
                is_resident_service_slot=False,
                util_pct=0.0,
                mem_used_mib=1.0,
                mem_total_mib=24576.0,
                util_10m_avg_pct=0.0,
                has_active_owner_pid=False,
                is_slurm_reserved_slot=True,
            ),
            "reserved",
        )

        class _DummyCleaner:
            shared_accounts = {"root"}

            def normalize_username(self, u: str) -> str:
                return str(u or "").strip().lower()

            def get_display_name(self, u: str) -> str:
                return {"alice": "Alice Example", "bob": "Bob Sample"}.get(u, u)

            def is_ignored(self, u: str) -> bool:
                return u in {"root", ""}

            def is_retired_excluded(self, u: str) -> bool:
                return False

        vectors = {
            "up": [{"metric": {"node": "gpu-node-01"}, "value": [1700000000, "1"]}],
            "cores": [{"metric": {"node": "gpu-node-01"}, "value": [1700000000, "64"]}],
            "mem_total": [{"metric": {"node": "gpu-node-01"}, "value": [1700000000, str(256 * 1024**3)]}],
            "mem_avail": [{"metric": {"node": "gpu-node-01"}, "value": [1700000000, str(192 * 1024**3)]}],
            "gpu_util": [
                {"metric": {"node": "gpu-node-01", "gpu": str(i)}, "value": [1700000000, "0.0"]}
                for i in range(4)
            ],
            "gpu_util_10m": [
                {"metric": {"node": "gpu-node-01", "gpu": "0"}, "value": [1700000000, "0.0"]},
                {"metric": {"node": "gpu-node-01", "gpu": "1"}, "value": [1700000000, "0.0"]},
                {"metric": {"node": "gpu-node-01", "gpu": "2"}, "value": [1700000000, "0.0"]},
                {"metric": {"node": "gpu-node-01", "gpu": "3"}, "value": [1700000000, "0.80"]},
            ],
            "gpu_mem_used": [
                {"metric": {"node": "gpu-node-01", "gpu": "0"}, "value": [1700000000, str(1 * 1024**2)]},
                {"metric": {"node": "gpu-node-01", "gpu": "1"}, "value": [1700000000, str(1 * 1024**2)]},
                {"metric": {"node": "gpu-node-01", "gpu": "2"}, "value": [1700000000, str(1 * 1024**2)]},
                {"metric": {"node": "gpu-node-01", "gpu": "3"}, "value": [1700000000, str(2060 * 1024**2)]},
            ],
            "gpu_mem_total": [
                {"metric": {"node": "gpu-node-01", "gpu": str(i)}, "value": [1700000000, str(24576 * 1024**2)]}
                for i in range(4)
            ],
            "gpu_proc_mem": [
                {
                    "metric": {"node": "gpu-node-01", "gpu": "3", "kind": "slurm", "jobid": "9002", "uid": "2002"},
                    "value": [1700000000, str(2050 * 1024**2)],
                }
            ],
        }
        slurm_data = {
            "nodes": {"gpu-node-01": {"allocGpus": 2, "totalGpus": 4, "allocCores": 16, "totalCores": 64, "state": "mixed", "partitions": ["gpu"]}},
            "jobOwners": {"9001": "alice", "9002": "bob"},
            "gpuSlotOwners": slots,
        }
        node_res, _, _ = prom_proj.build_nodes_from_prometheus(
            targets=[{"id": "gpu-node-01", "ip": "192.0.2.11", "nodeMode": "interactive", "slurmManaged": True}],
            vectors=vectors,
            cleaner=_DummyCleaner(),
            uid_map={"2001": "alice", "2002": "bob"},
            slurm_data=slurm_data,
            allow_nss_lookup=False,
        )
        gpus = node_res[0]["parsed"]["pveHost"]["gpus"]
        self.assertEqual([g["state"] for g in gpus], ["free", "free", "reserved", "active"])
        self.assertEqual(gpus[2]["ownerDetails"][0]["userId"], "alice")
        self.assertEqual(gpus[2]["ownerDetails"][0]["jobId"], "9001")
        self.assertEqual(gpus[3]["ownerDetails"][0]["userId"], "bob")


if __name__ == "__main__":
    unittest.main()
