"""Comprehensive v0.2 tests for SQLite Control Plane, HDEC, Fencing, DPCE, C++ Worker, and Live REST API."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from urllib.request import Request, urlopen

from rvp_worker.api import PublicApiState, make_handler
from rvp_worker.control_plane import (
    ControlPlane,
    HdecMode,
    InfeasiblePlacementError,
    StaleFencingTokenError,
)
from rvp_worker.crypto import (
    Ed25519Signer,
    HAS_CRYPTOGRAPHY,
    HmacFallbackSigner,
    PreDistributionEncryptor,
    get_default_signer,
)
from rvp_worker.dpce import (
    DPCEClient,
    DPCEPeerServer,
    DPCEPeerStore,
    build_piece_manifest,
    sha256_hex,
)
from rvp_worker.models import PRIVATE_INVENTORY_KEYS
from rvp_worker.storage import SQLiteStore
from http.server import ThreadingHTTPServer


class TestControlPlaneAndDPCE(unittest.TestCase):
    def test_01_sqlite_persistence_across_reopen(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "persist.db"
            store1 = SQLiteStore(db_path)
            cp1 = ControlPlane(store1)
            cp1.register_node(
                node_id="n1",
                agent_id="a1",
                runtime_kind="python",
                capabilities=["research"],
                available_memory_mb=2048,
                available_cpu_cores=2,
                private_inventory={"llm_model": "internal-secret"},
            )
            cp1.submit_task(
                task_id="t-persist",
                correlation_id="c-1",
                task_type="eval",
                memory_category="episodic",
                idempotency_key="idem-persist",
                now_ms=100,
            )
            lease = cp1.acquire_lease("t-persist", now_ms=110)
            cp1.save_checkpoint(
                task_id="t-persist",
                fencing_token=lease["fencing_token"],
                step_index=1,
                step_name="step_one",
                partial_results={"progress": 50},
                now_ms=120,
            )
            store1.close()

            # Reopen fresh SQLiteStore and verify all state survived
            store2 = SQLiteStore(db_path)
            cp2 = ControlPlane(store2)
            node = cp2.get_public_node("n1")
            self.assertIsNotNone(node)
            self.assertNotIn("private_inventory", node)
            task = cp2.get_task("t-persist")
            self.assertIsNotNone(task)
            self.assertEqual(task["memory_category"], "episodic")
            chk = cp2.get_latest_checkpoint("t-persist")
            self.assertIsNotNone(chk)
            self.assertEqual(chk["partial_results"]["progress"], 50)
            store2.close()

    def test_02_hdec_five_tier_precedence_and_pinned_no_silent_migration(self) -> None:
        self.assertEqual(
            ControlPlane.resolve_hdec_precedence([HdecMode.AUTOMATIC, HdecMode.TASK_POLICY, HdecMode.PREFERRED]),
            HdecMode.PREFERRED,
        )
        self.assertEqual(
            ControlPlane.resolve_hdec_precedence([HdecMode.PINNED, HdecMode.PREFERRED, HdecMode.AUTOMATIC]),
            HdecMode.PINNED,
        )
        self.assertEqual(
            ControlPlane.resolve_hdec_precedence([HdecMode.PINNED, HdecMode.EMERGENCY]),
            HdecMode.EMERGENCY,
        )

        store = SQLiteStore(":memory:")
        cp = ControlPlane(store)
        cp.register_node(
            node_id="pin-node",
            agent_id="a-pin",
            runtime_kind="python",
            capabilities=["gpu"],
            available_memory_mb=1024,
            available_cpu_cores=2,
            healthy=True,
        )
        cp.register_node(
            node_id="backup-node",
            agent_id="a-backup",
            runtime_kind="python",
            capabilities=["gpu"],
            available_memory_mb=8192,
            available_cpu_cores=8,
            healthy=True,
        )
        cp.submit_task(
            task_id="t-pin",
            correlation_id="c-pin",
            task_type="pinned",
            required_capabilities=["gpu"],
            budget={"max_memory_mb": 4096},
            hdec_mode=HdecMode.PINNED,
            target_node_id="pin-node",
        )
        with self.assertRaises(InfeasiblePlacementError) as ctx:
            cp.acquire_lease("t-pin")
        self.assertIn("pinned_no_silent_migration", str(ctx.exception))
        self.assertEqual(cp.get_task("t-pin")["state"], "infeasible")
        store.close()

    def test_03_idempotency_heartbeat_expiry_stale_fencing_rejection_and_recovery(self) -> None:
        store = SQLiteStore(":memory:")
        cp = ControlPlane(store)
        cp.register_node(
            node_id="n-a",
            agent_id="a-a",
            runtime_kind="python",
            capabilities=["research"],
            available_memory_mb=2048,
            available_cpu_cores=2,
        )
        t1, created1 = cp.submit_task(
            task_id="t-rec",
            correlation_id="c-rec",
            task_type="research",
            memory_category="research",
            idempotency_key="idem-key-1",
            now_ms=1000,
        )
        t2, created2 = cp.submit_task(
            task_id="t-rec-dup",
            correlation_id="c-rec",
            task_type="research",
            idempotency_key="idem-key-1",
            now_ms=1050,
        )
        self.assertTrue(created1)
        self.assertFalse(created2)
        self.assertEqual(t1["task_id"], t2["task_id"])

        lease1 = cp.acquire_lease("t-rec", lease_ttl_ms=1000, now_ms=1000)
        hb = cp.heartbeat("t-rec", fencing_token=lease1["fencing_token"], lease_ttl_ms=1000, now_ms=1500)
        self.assertEqual(hb["expires_at_unix_ms"], 2500)
        cp.save_checkpoint(
            task_id="t-rec",
            fencing_token=lease1["fencing_token"],
            step_index=1,
            step_name="committed_step_1",
            partial_results={"done": ["a", "b"]},
            now_ms=1600,
        )

        # After expiry at t=3000, recover with higher fencing token
        recovery = cp.recover_after_crash("t-rec", lease_ttl_ms=5000, now_ms=3000)
        lease2 = recovery["lease"]
        self.assertEqual(lease2["fencing_token"], lease1["fencing_token"] + 1)
        self.assertEqual(recovery["checkpoint"]["partial_results"]["done"], ["a", "b"])

        # Stale worker attempt MUST be rejected and audited
        with self.assertRaises(StaleFencingTokenError):
            cp.save_checkpoint(
                task_id="t-rec",
                fencing_token=lease1["fencing_token"],
                step_index=2,
                step_name="stale",
                partial_results={"bad": True},
                now_ms=3100,
            )
        with self.assertRaises(StaleFencingTokenError):
            cp.complete_task("t-rec", fencing_token=lease1["fencing_token"], result={"bad": True}, now_ms=3200)

        done = cp.complete_task("t-rec", fencing_token=lease2["fencing_token"], result={"ok": True}, now_ms=3300)
        self.assertEqual(done["state"], "completed")
        audit_events = [a["event_type"] for a in store.get_audit_log()]
        self.assertIn("fencing_token_rejected", audit_events)
        store.close()

    def test_04_dpce_two_node_transfer_tamper_recovery_and_resume(self) -> None:
        payload = b"DPCE-multi-piece-verification-payload-" * 3000
        manifest, pieces = build_piece_manifest(payload, piece_size=16384)
        self.assertGreater(manifest.num_pieces, 3)

        store_a, store_b = DPCEPeerStore("a"), DPCEPeerStore("b")
        store_a.put_artifact(manifest, pieces)
        store_b.put_artifact(manifest, pieces)
        store_a.mark_piece_corrupt_once(manifest.cid, 0)

        srv_a, srv_b = DPCEPeerServer(store_a), DPCEPeerServer(store_b)
        srv_a.start()
        srv_b.start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                stage_dir = Path(tmp) / "stage"
                client = DPCEClient()
                report = client.download_artifact(
                    peer_urls=[srv_a.base_url, srv_b.base_url],
                    cid=manifest.cid,
                    staging_dir=stage_dir,
                    max_workers=4,
                )
                self.assertTrue(report.merkle_verified)
                self.assertEqual(report.output_bytes, payload)
                self.assertGreaterEqual(report.corrupt_rejections, 1)

                # Re-running against same staging dir resumes all verified pieces (0 fetched)
                report_resume = client.download_artifact(
                    peer_urls=[srv_a.base_url, srv_b.base_url],
                    cid=manifest.cid,
                    staging_dir=stage_dir,
                    max_workers=4,
                )
                self.assertEqual(report_resume.resumed_pieces, manifest.num_pieces)
                self.assertEqual(report_resume.fetched_pieces, 0)
                self.assertEqual(sha256_hex(report_resume.output_bytes), sha256_hex(payload))
        finally:
            srv_a.stop()
            srv_b.stop()

    def test_05_crypto_signer_and_pre_distribution_encryption(self) -> None:
        signer = get_default_signer()
        sig = signer.sign("rvp-test-payload")
        self.assertTrue(signer.verify("rvp-test-payload", sig))
        self.assertFalse(signer.verify("rvp-tampered", sig))
        if HAS_CRYPTOGRAPHY:
            self.assertIsInstance(signer, Ed25519Signer)
            enc = PreDistributionEncryptor()
            env = enc.encrypt(b"private-research-data", aad=b"artifact-1")
            self.assertEqual(enc.decrypt(env), b"private-research-data")
        else:
            self.assertIsInstance(signer, HmacFallbackSigner)

    def test_06_cpp_compute_worker_real_subprocess(self) -> None:
        cpp_bin = Path(__file__).resolve().parents[2] / "compute-cpp" / "pap_compute_worker"
        self.assertTrue(cpp_bin.exists(), f"Expected compiled C++ binary at {cpp_bin}")
        stdin_data = "\n".join(
            [
                json.dumps({"op": "health"}),
                json.dumps({"op": "capabilities"}),
                json.dumps({"op": "execute_task", "task_id": "cpp-t1", "fencing_token": 7, "input_payload": "abc"}),
                json.dumps(
                    {
                        "op": "execute_task",
                        "task_id": "cpp-timeout",
                        "fencing_token": 8,
                        "simulated_duration_ms": 5000,
                        "max_wall_time_ms": 100,
                    }
                ),
            ]
        ) + "\n"
        proc = subprocess.run([str(cpp_bin)], input=stdin_data, text=True, capture_output=True, timeout=5, check=True)
        lines = [json.loads(line) for line in proc.stdout.strip().splitlines()]
        self.assertEqual(len(lines), 4)
        self.assertTrue(lines[0]["ok"])
        self.assertTrue(lines[1]["process_isolated"])
        self.assertFalse(lines[1]["custom_gpu_kernels"])
        self.assertTrue(lines[2]["ok"])
        self.assertEqual(lines[2]["fencing_token"], 7)
        self.assertFalse(lines[3]["ok"])
        self.assertEqual(lines[3]["error_code"], "timeout_exceeded")

    def test_07_live_rest_api_smoke_and_redaction(self) -> None:
        state = PublicApiState(db_path=":memory:", seed_demo=True)
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}"
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urlopen(f"{base}/health", timeout=5) as r:
                health = json.loads(r.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")
            with urlopen(f"{base}/nodes", timeout=5) as r:
                nodes_payload = json.loads(r.read().decode("utf-8"))
                raw_nodes = json.dumps(nodes_payload)
                self.assertNotIn("SECRET_INTERNAL_MODEL", raw_nodes)
                self.assertNotIn("SECRET_PROMPT", raw_nodes)
            with urlopen(f"{base}/discovery", timeout=5) as r:
                disc = json.loads(r.read().decode("utf-8"))
                self.assertFalse(disc["payment_or_compute_influenced"])
                for item in disc["items"]:
                    for key in PRIVATE_INVENTORY_KEYS:
                        self.assertNotIn(key, item)

            # POST idempotent task
            req = Request(
                f"{base}/tasks",
                data=json.dumps(
                    {
                        "task_id": "api-task-1",
                        "correlation_id": "api-corr-1",
                        "task_type": "research",
                        "memory_category": "semantic",
                        "idempotency_key": "api-idem-1",
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(req, timeout=5) as r:
                self.assertEqual(r.status, 201)
                body = json.loads(r.read().decode("utf-8"))
                self.assertTrue(body["created"])
            with urlopen(f"{base}/audit", timeout=5) as r:
                audit = json.loads(r.read().decode("utf-8"))
                self.assertGreater(len(audit["audit"]), 0)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)
            state.store.close()


if __name__ == "__main__":
    unittest.main()
