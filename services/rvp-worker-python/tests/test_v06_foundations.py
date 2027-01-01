"""v0.6 tests: Tier Trust Network, machine-default placement,
education artifacts, Plane C capture resistance."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from rvp_worker.api import create_server
from rvp_worker.control_plane import ControlPlane, HdecMode
from rvp_worker.crypto import HAS_CRYPTOGRAPHY
from rvp_worker.storage import SQLiteStore
from rvp_worker.tiers import (
    UnderTierRefusal,
    assert_client_may_send,
    tier_eligible_for_job,
)


def _cp() -> ControlPlane:
    return ControlPlane(SQLiteStore(":memory:"))


def _node(cp, node_id, tier="T3", ltn_ids=None, root_id=None):
    return cp.register_node(
        node_id=node_id, agent_id=f"agent-{node_id}", runtime_kind="python",
        capabilities=["compute"], available_memory_mb=4096,
        available_cpu_cores=4, trust_tier_claim=tier,
        ltn_ids=ltn_ids or [], root_id=root_id)


class TestTierTrust(unittest.TestCase):
    def test_self_asserted_t1_downgraded_no_class_s(self) -> None:
        cp = _cp()
        node = _node(cp, "claimant", tier="T1")
        self.assertEqual(node["granted_tier"], "T3")
        self.assertFalse(tier_eligible_for_job(node["granted_tier"], "S"))

    def test_root_program_grants_t1(self) -> None:
        from rvp_worker.crypto import Ed25519Signer
        from rvp_worker.tiers import make_tier_endorsement
        cp = _cp()
        self.assertEqual(cp.roots.list_roots(), [])  # empty by default
        root_key = Ed25519Signer()
        cp.roots.accept_root(root_id="school-district", tier="T1",
                             name="School District",
                             public_key_hex=root_key.public_key_hex)
        endorsement = make_tier_endorsement(
            root_key, node_id="school-node", tier="T1",
            root_id="school-district")
        node = cp.register_node(
            node_id="school-node", agent_id="a", runtime_kind="python",
            capabilities=["compute"], available_memory_mb=4096,
            available_cpu_cores=4, trust_tier_claim="T1",
            root_id="school-district", tier_endorsement=endorsement)
        self.assertEqual(node["granted_tier"], "T1")
        self.assertTrue(tier_eligible_for_job("T1", "S"))
        cp.roots.revoke_root("school-district")
        node2 = cp.register_node(
            node_id="school-node", agent_id="a", runtime_kind="python",
            capabilities=["compute"], available_memory_mb=4096,
            available_cpu_cores=4, trust_tier_claim="T1",
            root_id="school-district", tier_endorsement=endorsement)
        self.assertEqual(node2["granted_tier"], "T3")

    def test_naming_accepted_root_is_not_evidence(self) -> None:
        # Negative test (v0.6.1): merely naming an accepted root or LTN,
        # or presenting an endorsement signed by the wrong key / for a
        # different node, must NOT grant T1.
        from rvp_worker.crypto import Ed25519Signer
        from rvp_worker.tiers import make_tier_endorsement
        cp = _cp()
        root_key, attacker = Ed25519Signer(), Ed25519Signer()
        cp.roots.accept_root(root_id="school-district", tier="T1",
                             public_key_hex=root_key.public_key_hex)
        named_only = _node(cp, "impostor", tier="T1",
                           root_id="school-district")
        self.assertEqual(named_only["granted_tier"], "T3")
        forged = make_tier_endorsement(
            attacker, node_id="impostor2", tier="T1",
            root_id="school-district")
        node = cp.register_node(
            node_id="impostor2", agent_id="a", runtime_kind="python",
            capabilities=["compute"], available_memory_mb=4096,
            available_cpu_cores=4, trust_tier_claim="T1",
            root_id="school-district", tier_endorsement=forged)
        self.assertEqual(node["granted_tier"], "T3")
        wrong_node = make_tier_endorsement(
            root_key, node_id="someone-else", tier="T1",
            root_id="school-district")
        node = cp.register_node(
            node_id="impostor3", agent_id="a", runtime_kind="python",
            capabilities=["compute"], available_memory_mb=4096,
            available_cpu_cores=4, trust_tier_claim="T1",
            root_id="school-district", tier_endorsement=wrong_node)
        self.assertEqual(node["granted_tier"], "T3")
        self.assertFalse(tier_eligible_for_job(node["granted_tier"], "S"))

    def test_client_refuses_class_s_to_t3(self) -> None:
        with self.assertRaises(UnderTierRefusal):
            assert_client_may_send(job_class="S", node_granted_tier="T3")
        with self.assertRaises(UnderTierRefusal):
            assert_client_may_send(job_class="L", node_granted_tier="T3",
                                   private_learner_data=True)
        # Public learning content to T3 is fine
        assert_client_may_send(job_class="L", node_granted_tier="T3")
        assert_client_may_send(job_class="S", node_granted_tier="T1",
                               private_learner_data=True)


class TestMachineDefaultPlacement(unittest.TestCase):
    def test_default_automatic_and_pinned_no_silent_migration(self) -> None:
        cp = _cp()
        _node(cp, "n1")
        task, _ = cp.submit_task(task_id="t1", correlation_id="c1",
                                 task_type="generic")
        self.assertEqual(task["hdec_mode"], "AUTOMATIC")
        self.assertEqual(task["job_class"], "B")
        # Class S task cannot land on T3 node automatically
        task_s, _ = cp.submit_task(task_id="t-s", correlation_id="c2",
                                   task_type="sensitive", job_class="S")
        decision = cp.evaluate_hdec(task_s)
        self.assertFalse(decision.feasible)
        # Pinned to offline node: Infeasible, never silent migration
        cp.set_node_health("n1", False)
        pinned, _ = cp.submit_task(
            task_id="t-p", correlation_id="c3", task_type="generic",
            hdec_mode=HdecMode.PINNED, target_node_id="n1")
        decision = cp.evaluate_hdec(pinned)
        self.assertFalse(decision.feasible)
        self.assertIn("pinned_no_silent_migration", decision.reason)

    def test_emergency_expiry_recorded(self) -> None:
        cp = _cp()
        _node(cp, "n1")
        task, _ = cp.submit_task(task_id="t1", correlation_id="c1",
                                 task_type="generic")
        updated = cp.apply_hdec_override(
            task_id="t1", new_mode=HdecMode.EMERGENCY, target_node_id="n1",
            reason="lab deadline", approved_by="operator",
            emergency_ttl_ms=60_000, now_ms=1_000_000)
        self.assertEqual(updated["emergency_expires_at_unix_ms"], 1_060_000)


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography required")
class TestApiV06(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        os.environ["RVP_LTN_KEY_DIR"] = self.tmp
        self.server, self.state = create_server(
            "127.0.0.1", 0, ":memory:", auth_token="bootstrap-secret")
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        os.environ.pop("RVP_LTN_KEY_DIR", None)

    def _req(self, method, path, body=None, token=None):
        data = json.dumps(body).encode() if body is not None else None
        hdrs = {"Content-Type": "application/json"}
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data, method=method,
            headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode())

    def test_emergency_requires_scope(self) -> None:
        # Mint a write:tasks-only token (no override:emergency)
        self._req("POST", "/principals",
                  {"principal_id": "sched", "kind": "operator"},
                  token="bootstrap-secret")
        _, tok = self._req("POST", "/tokens",
                           {"principal_id": "sched", "scopes": ["write:tasks"]},
                           token="bootstrap-secret")
        self._req("POST", "/nodes", {"node_id": "n1"}, token="bootstrap-secret")
        self._req("POST", "/tasks", {"task_id": "t1"}, token="bootstrap-secret")
        status, _ = self._req("POST", "/tasks/t1/override",
                              {"mode": "EMERGENCY", "target_node_id": "n1"},
                              token=tok["token"])
        self.assertEqual(status, 403)
        # Root (bootstrap) has * scope and can emergency-override, audited
        status, updated = self._req("POST", "/tasks/t1/override",
                                    {"mode": "EMERGENCY", "target_node_id": "n1",
                                     "reason": "urgent"},
                                    token="bootstrap-secret")
        self.assertEqual(status, 200, updated)
        self.assertIsNotNone(updated["emergency_expires_at_unix_ms"])

    def test_teaching_artifact_discovery_and_learner_isolation(self) -> None:
        artifact = {
            "artifact_id": "lesson-1", "version": "1.0.0",
            "artifact_type": "teaching_material", "access_tier": 1,
            "title": "Photosynthesis lesson", "abstract_text": "lesson",
            "topics": ["biology"], "methods": ["explanation"],
            "domain": "education", "language": "en",
            "submitter_id": "teacher-a",
            "contributions": [{"contributor_id": "teacher-a",
                               "role": "teacher", "share": 1.0}],
            "process_transparency": 0.9,
            # Plane C capture attempt: payment fields must not affect rank
            "internal_metadata": {"payment_amount": 100000, "rent_price": 500},
        }
        status, _ = self._req("POST", "/artifacts", artifact,
                              token="bootstrap-secret")
        self.assertIn(status, (200, 201))
        # Private learner blob as local-only artifact: never in global feed
        private = dict(artifact)
        private.update({"artifact_id": "learner-private",
                        "artifact_type": "tutoring_session_schema",
                        "trust_scope": "local-only"})
        self._req("POST", "/artifacts", private, token="bootstrap-secret")
        status, feed = self._req("GET", "/discovery?scope=global")
        ids = [i["artifact_id"] for i in feed["items"]]
        self.assertIn("lesson-1", ids)
        self.assertNotIn("learner-private", ids)
        lesson = next(i for i in feed["items"] if i["artifact_id"] == "lesson-1")
        self.assertIn("teaching_artifact", lesson["reason_codes"])
        self.assertIn("teacher_authored", lesson["reason_codes"])
        self.assertNotIn("paid_promotion", lesson["reason_codes"])
        self.assertFalse(feed["payment_or_compute_influenced"])


if __name__ == "__main__":
    unittest.main()
