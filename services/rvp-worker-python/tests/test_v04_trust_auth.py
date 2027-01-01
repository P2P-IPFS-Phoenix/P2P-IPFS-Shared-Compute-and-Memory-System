"""v0.4 tests: LTN dual-scope trust, federation, multi-token scopes,
revocation/expiry, MITM-hardened discovery + signed requests + TLS."""

from __future__ import annotations

import base64
import json
import os
import ssl
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

from rvp_worker.api import create_server
from rvp_worker.auth import sign_request_headers
from rvp_worker.crypto import Ed25519Signer, HAS_CRYPTOGRAPHY
from rvp_worker.discovery_announce import (
    IdentityPinStore,
    make_announcement,
    verify_announcement,
)
from rvp_worker.memory_store import MemoryStore
from rvp_worker.storage import SQLiteStore
from rvp_worker.verification import certify_content


def _node() -> MemoryStore:
    return MemoryStore(SQLiteStore(":memory:"))


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography required")
class TestLtnIsolation(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.college = _node()
        self.authority = self.college.create_ltn(
            ltn_id="college", name="College LTN", key_dir=self.tmp
        )
        self.member = Ed25519Signer()
        self.college.add_ltn_member("college", "prof-a", self.member.public_key_hex)
        self.data = b"college research memory"
        self.cert = certify_content(
            self.data, signer=self.member, signer_id="prof-a",
            artifact_id="art-college", trust_scope="ltn", ltn_id="college",
            ltn_certificate_cid=self.authority.certificate_cid,
        )

    def test_member_node_accepts_ltn_content(self) -> None:
        result = self.college.ingest(self.data, self.cert, required_scope="ltn:college")
        self.assertTrue(result.ok, result.reasons)

    def test_node_without_ltn_rejects(self) -> None:
        outsider = _node()
        result = outsider.ingest(self.data, self.cert)
        self.assertFalse(result.ok)
        self.assertIn("missing_ltn_authority", result.reason_codes)
        self.assertEqual(len(outsider.quarantine_log(scope="ltn:college")), 1)

    def test_accepting_authority_enables_verification(self) -> None:
        outsider = _node()
        accept = outsider.accept_ltn_authority(self.authority)
        self.assertTrue(accept.ok, accept.reasons)
        # Member signer must also be known: authority member list is empty
        # here (member added after issuance), so add explicitly.
        outsider.add_ltn_member("college", "prof-a", self.member.public_key_hex)
        result = outsider.ingest(self.data, self.cert, required_scope="ltn:college")
        self.assertTrue(result.ok, result.reasons)

    def test_global_cert_rejected_under_ltn_only_policy_and_vice_versa(self) -> None:
        global_signer = Ed25519Signer()
        self.college.register_signer("global-a", global_signer.public_key_hex)
        gcert = certify_content(
            b"global content", signer=global_signer, signer_id="global-a",
            artifact_id="art-global", trust_scope="global",
        )
        # LTN-only operation refuses global cert without federation link
        denied = self.college.ingest(b"global content", gcert, required_scope="ltn:college")
        self.assertFalse(denied.ok)
        self.assertIn("scope_policy_denied", denied.reason_codes)
        # Global operation refuses LTN cert without federation link
        denied2 = self.college.ingest(self.data, self.cert, required_scope="global")
        self.assertFalse(denied2.ok)
        self.assertIn("scope_policy_denied", denied2.reason_codes)

    def test_federation_link_permits_cross_scope_without_recertifying(self) -> None:
        node_signer = Ed25519Signer()
        self.college.declare_federation_link(
            signer=node_signer, declared_by="operator",
            from_scope="ltn:college", to_scope="global", purposes=("accept",),
        )
        result = self.college.ingest(self.data, self.cert, required_scope="global")
        self.assertTrue(result.ok, result.reasons)
        # Certificate itself is unchanged (still LTN-scoped)
        self.assertEqual(self.cert.trust_scope, "ltn")

    def test_local_only_never_federates(self) -> None:
        signer = Ed25519Signer()
        self.college.register_signer("local-a", signer.public_key_hex)
        cert = certify_content(
            b"local only", signer=signer, signer_id="local-a",
            artifact_id="art-local", trust_scope="local-only",
        )
        with self.assertRaises(ValueError):
            self.college.declare_federation_link(
                signer=signer, declared_by="operator",
                from_scope="local-only", to_scope="global",
            )
        denied = self.college.ingest(b"local only", cert, required_scope="global")
        self.assertFalse(denied.ok)

    def test_revoked_and_expired_quarantined(self) -> None:
        node_signer = Ed25519Signer()
        self.college.revoke(
            signer=node_signer, revoked_by="operator",
            target_cid=self.cert.cid, reason="compromised",
        )
        result = self.college.ingest(self.data, self.cert, required_scope="ltn:college")
        self.assertFalse(result.ok)
        self.assertIn("expired_or_revoked", result.reason_codes)

        expired = certify_content(
            b"old", signer=self.member, signer_id="prof-a", artifact_id="art-old",
            trust_scope="ltn", ltn_id="college",
            expires_at_unix_ms=int(time.time() * 1000) - 1000,
        )
        result2 = self.college.ingest(b"old", expired, required_scope="ltn:college")
        self.assertFalse(result2.ok)
        self.assertIn("expired_or_revoked", result2.reason_codes)


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography required")
class TestMultiTokenApi(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        os.environ["RVP_LTN_KEY_DIR"] = self.tmp
        self.server, self.state = create_server(
            "127.0.0.1", 0, ":memory:", auth_token="bootstrap-secret"
        )
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        os.environ.pop("RVP_LTN_KEY_DIR", None)

    def _req(self, method, path, body=None, token=None, headers=None):
        data = json.dumps(body).encode() if body is not None else None
        hdrs = {"Content-Type": "application/json", **(headers or {})}
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data, method=method, headers=hdrs
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode())

    def test_bootstrap_then_scoped_tokens(self) -> None:
        # Bootstrap token is root
        status, who = self._req("GET", "/whoami", token="bootstrap-secret")
        self.assertEqual(status, 200)
        self.assertEqual(who["principal"]["principal_id"], "root-operator")

        # Create readonly auditor principal + token
        status, _ = self._req("POST", "/principals", {
            "principal_id": "auditor", "kind": "readonly_auditor",
        }, token="bootstrap-secret")
        self.assertEqual(status, 201)
        status, tok = self._req("POST", "/tokens", {
            "principal_id": "auditor", "scopes": ["read:public", "read:operator"],
            "label": "audit",
        }, token="bootstrap-secret")
        self.assertEqual(status, 201)
        readonly = tok["token"]
        # Stored hashed only
        stored = self.state.store.query_one(
            "SELECT token_hash FROM api_tokens WHERE token_id = ?", (tok["token_id"],)
        )
        self.assertNotIn(readonly, stored["token_hash"])

        # Readonly can read operator data but cannot write signers or LTNs
        status, _ = self._req("GET", "/quarantine", token=readonly)
        self.assertEqual(status, 200)
        status, body = self._req("POST", "/signers", {
            "signer_id": "evil", "public_key_hex": "ab" * 32,
        }, token=readonly)
        self.assertEqual(status, 403)
        status, _ = self._req("POST", "/ltns", {"ltn_id": "evil-ltn"}, token=readonly)
        self.assertEqual(status, 403)

        # Revoke readonly token -> 401
        status, _ = self._req("POST", f"/tokens/{tok['token_id']}/revoke", {},
                              token="bootstrap-secret")
        self.assertEqual(status, 200)
        status, _ = self._req("GET", "/quarantine", token=readonly)
        self.assertEqual(status, 401)

    def test_ltn_via_api_and_scoped_certify(self) -> None:
        status, body = self._req("POST", "/ltns", {
            "ltn_id": "lab", "name": "Lab LTN",
        }, token="bootstrap-secret")
        self.assertEqual(status, 201, body)
        authority_cid = body["authority_certificate"]["certificate_cid"]

        member = Ed25519Signer()
        status, _ = self._req("POST", "/ltns/lab/members", {
            "signer_id": "lab-a", "public_key_hex": member.public_key_hex,
        }, token="bootstrap-secret")
        self.assertEqual(status, 200)

        data = b"lab scoped content"
        cert = certify_content(
            data, signer=member, signer_id="lab-a", artifact_id="art-lab",
            trust_scope="ltn", ltn_id="lab", ltn_certificate_cid=authority_cid,
        )
        status, result = self._req("POST", "/memory/ingest", {
            "data_b64": base64.b64encode(data).decode(),
            "certificate": cert.to_dict(),
            "required_scope": "ltn:lab",
        }, token="bootstrap-secret")
        self.assertEqual(status, 201, result)

        status, scopes = self._req("GET", "/scopes", token="bootstrap-secret")
        self.assertIn("ltn:lab", [s["scope"] for s in scopes["scopes"]])

    def test_signed_request_auth_and_replay_rejected(self) -> None:
        signer = Ed25519Signer()
        status, _ = self._req("POST", "/principals", {
            "principal_id": "svc", "kind": "service",
            "public_key_hex": signer.public_key_hex,
        }, token="bootstrap-secret")
        self.assertEqual(status, 201)
        status, tok = self._req("POST", "/tokens", {
            "principal_id": "svc", "scopes": ["read:operator"],
        }, token="bootstrap-secret")
        self.assertEqual(status, 201)

        headers = sign_request_headers(signer, "svc", "GET", "/quarantine")
        status, _ = self._req("GET", "/quarantine", headers=headers)
        self.assertEqual(status, 200)
        # Replay of the exact captured request must fail (MITM capture)
        status, _ = self._req("GET", "/quarantine", headers=headers)
        self.assertEqual(status, 401)

    def test_identity_announcement_signed(self) -> None:
        status, identity = self._req("GET", "/identity")
        self.assertEqual(status, 200)
        from rvp_worker.discovery_announce import ServiceAnnouncement
        ann = ServiceAnnouncement.from_dict(identity)
        self.assertTrue(verify_announcement(ann).ok)


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography required")
class TestMitmDiscovery(unittest.TestCase):
    def test_forged_and_tampered_announcements_rejected(self) -> None:
        node = Ed25519Signer()
        ann = make_announcement(
            signer=node, signer_id="node-a", api_url="http://192.168.1.50:8080"
        )
        self.assertTrue(verify_announcement(ann).ok)
        # MITM alters the URL to point at itself
        forged = ann.to_dict()
        forged["api_url"] = "http://192.168.1.99:8080"
        from rvp_worker.discovery_announce import ServiceAnnouncement
        check = verify_announcement(ServiceAnnouncement.from_dict(forged))
        self.assertFalse(check.ok)
        self.assertIn("bad_signature", check.reason_codes)

    def test_identity_pin_mismatch_is_alarm(self) -> None:
        pins = IdentityPinStore()
        node = Ed25519Signer()
        ann = make_announcement(signer=node, signer_id="node-a", api_url="http://x:8080")
        self.assertTrue(pins.check_and_maybe_pin(ann).ok)
        # MITM generates its own key and claims the same signer ID
        attacker = Ed25519Signer()
        evil = make_announcement(
            signer=attacker, signer_id="node-a", api_url="http://evil:8080"
        )
        check = pins.check_and_maybe_pin(evil)
        self.assertFalse(check.ok)
        self.assertIn("identity_pin_mismatch", check.reason_codes)

    def test_expired_announcement_replay_rejected(self) -> None:
        node = Ed25519Signer()
        ann = make_announcement(
            signer=node, signer_id="node-a", api_url="http://x:8080", ttl_ms=1000
        )
        check = verify_announcement(
            ann, now_unix_ms=ann.expires_at_unix_ms + 1
        )
        self.assertFalse(check.ok)


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "cryptography required")
class TestTlsAndLimits(unittest.TestCase):
    def test_tls_health_and_fingerprint(self) -> None:
        from rvp_worker.tlsutil import generate_self_signed
        tmp = tempfile.mkdtemp()
        cert_path = os.path.join(tmp, "cert.pem")
        key_path = os.path.join(tmp, "key.pem")
        fingerprint = generate_self_signed(cert_path, key_path)
        server, state = create_server(
            "127.0.0.1", 0, ":memory:", auth_token="tls-token",
            tls_cert=cert_path, tls_key=key_path,
        )
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            self.assertEqual(state.tls_fingerprint, fingerprint)
            ctx = ssl._create_unverified_context()
            with urllib.request.urlopen(
                f"https://127.0.0.1:{port}/health", context=ctx, timeout=5
            ) as resp:
                body = json.loads(resp.read().decode())
            self.assertEqual(body["tls_fingerprint"], fingerprint)
        finally:
            server.shutdown()
            server.server_close()

    def test_body_too_large_413(self) -> None:
        os.environ["RVP_MAX_BODY_BYTES"] = "100"
        try:
            server, _state = create_server(
                "127.0.0.1", 0, ":memory:", auth_token="limit-token"
            )
            port = server.server_address[1]
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/cid/compute",
                    data=json.dumps({"data_b64": "A" * 500}).encode(),
                    method="POST",
                    headers={"Content-Type": "application/json"},
                )
                try:
                    urllib.request.urlopen(req, timeout=5)
                    self.fail("expected 413")
                except urllib.error.HTTPError as exc:
                    self.assertEqual(exc.code, 413)
            finally:
                server.shutdown()
                server.server_close()
        finally:
            os.environ.pop("RVP_MAX_BODY_BYTES", None)


if __name__ == "__main__":
    unittest.main()


class TestLtnDiscoveryRouting(unittest.TestCase):
    def _manifest(self, aid, scope="global", ltn_id=None):
        from rvp_worker.models import (
            AccessTier, ArtifactManifest, ArtifactType, ContributionShare,
        )
        return ArtifactManifest(
            artifact_id=aid, version="1", artifact_type=ArtifactType.RESEARCH,
            access_tier=AccessTier.TIER_1_PRO_BONO_OPEN, title=aid,
            abstract_text="x", topics=("ai",), methods=("eval",),
            domain="cs", language="en", submitter_id="s",
            contributions=(ContributionShare("s", "author", 1.0),),
            trust_scope=scope, ltn_id=ltn_id,
        )

    def _snapshot(self, manifest):
        from rvp_worker.scoring import RvpScoringEngine
        return RvpScoringEngine().score_artifact(manifest, events=[])

    def test_ltn_artifact_invisible_globally_visible_in_ltn(self) -> None:
        from rvp_worker.discovery import DiscoveryRouter
        from rvp_worker.models import RecipientProfile
        router = DiscoveryRouter()
        candidates = tuple((m, self._snapshot(m)) for m in [
                self._manifest("g1"),
                self._manifest("l1", "ltn", "college"),
                self._manifest("x1", "local-only"),
            ])
        base = dict(recipient_id="r", opted_in=True, interested_topics=("ai",),
                    languages=("en",), max_items_per_wave=10)
        global_feed = router.route_wave(candidates, RecipientProfile(**base))
        delivered = {d.artifact_id for d in global_feed if d.delivered}
        self.assertEqual(delivered, {"g1"})
        ltn_feed = router.route_wave(
            candidates, RecipientProfile(trust_scopes=("ltn:college",), **base))
        self.assertEqual({d.artifact_id for d in ltn_feed if d.delivered}, {"l1"})
        # Federation discovery link makes LTN artifact visible globally,
        # without changing its score (Wall A: visibility only)
        fed = router.route_wave(
            candidates, RecipientProfile(**base),
            federation_links=[{"from_scope": "ltn:college", "to_scope": "global",
                               "purposes": ["discovery"]}])
        fed_delivered = {d.artifact_id: d for d in fed if d.delivered}
        self.assertIn("l1", fed_delivered)
        self.assertNotIn("x1", fed_delivered)  # local-only never federates
