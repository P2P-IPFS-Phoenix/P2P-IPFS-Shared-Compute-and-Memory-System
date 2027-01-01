"""Runnable REST API server exposing PAP Control Plane + redacted RVP endpoints (v0.6).

Uses Python stdlib `ThreadingHTTPServer` (zero fragile pip dependencies).
Endpoints:
  GET  /health
  GET  /nodes
  POST /nodes
  GET  /tasks
  POST /tasks
  GET  /tasks/{task_id}
  POST /tasks/{task_id}/override
  POST /tasks/{task_id}/lease
  POST /tasks/{task_id}/heartbeat
  POST /tasks/{task_id}/checkpoint
  POST /tasks/{task_id}/complete
  GET  /artifacts
  POST /artifacts
  GET  /artifacts/{artifact_id}
  GET  /artifacts/{artifact_id}/manifest
  GET  /artifacts/{artifact_id}/scores
  GET  /discovery
  GET  /evidence
  POST /evidence
  GET  /appeals
  POST /appeals
  GET  /audit

Backward-compatible v0.1 endpoints retained:
  GET  /v1/scores/{artifact_id}
  GET  /v1/discovery/public-summary

All public responses strictly pass through `redact_public_mapping` (Hard Wall B).

v0.3 security: writes and operator reads require `Authorization: Bearer
<RVP_API_TOKEN>` when a token is configured, and binding a non-localhost
interface without a token is refused. CORS is an explicit allowlist
(RVP_CORS_ORIGINS, default only the Android WebView "null" origin) instead
of v0.2's `Access-Control-Allow-Origin: *`.

v0.3 endpoints: POST /cid/compute, POST /verify, POST /certify,
POST /memory/ingest, GET /memory, GET /memory/{cid}, POST /memory/mount,
GET /quarantine, GET /certificates/{cid}, GET|POST /signers,
GET /artifacts/{id}/integrity, /ipfs/{health,id,peers,connect,add,cat/{cid},
publish-artifact/{id}} (proxy to the Helia/libp2p bridge).
"""

from __future__ import annotations

import argparse
import base64
import time
import hmac
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from typing import Any
from urllib.parse import parse_qs, urlparse

from .control_plane import (
    ControlPlane,
    HdecMode,
    InfeasiblePlacementError,
    StaleFencingTokenError,
)
from .crypto import Signer, get_default_signer
from .discovery import DiscoveryRouter
from .models import (
    AccessTier,
    AppealRecord,
    ArtifactManifest,
    ArtifactType,
    ContributionShare,
    EvidenceEvent,
    EvidenceEventKind,
    ProvenanceEdge,
    RecipientProfile,
    RedactedPublicScoreView,
    redact_public_mapping,
)
from .auth import ANONYMOUS, AuthStore, Principal, verify_token_binding
from .cid import cid_for_bytes, is_valid_cid
from .discovery_announce import identity_fingerprint, make_announcement
from .integrity import analyze_artifact
from .ipfs_adapter import IpfsAdapter, IpfsAdapterError
from .memory_store import MemoryStore
from .scoring import RvpScoringEngine
from .storage import SQLiteStore
from .verification import (
    ContentCertificate,
    LTNAuthorityCertificate,
    certify_content,
    scope_id,
    verify_content,
)


class PublicApiState:
    """Live server state backed by SQLiteStore + ControlPlane + RvpScoringEngine."""

    def __init__(self, db_path: str = ":memory:", signer: Signer | None = None, seed_demo: bool = False) -> None:
        self.signer = signer or get_default_signer()
        self.store = SQLiteStore(db_path)
        self.control_plane = ControlPlane(self.store, signer=self.signer)
        self.engine = RvpScoringEngine()
        self.router = DiscoveryRouter()
        self.memory = MemoryStore(self.store)
        key_dir = None
        if db_path not in (":memory:", ""):
            key_dir = os.path.join(os.path.dirname(os.path.abspath(db_path)), "keys")
        self.auth = AuthStore(self.store, key_dir=key_dir)
        if self.auth.bootstrap_token_active():
            print("WARNING: bootstrap token (RVP_API_TOKEN) is still active. "
                  "Mint scoped tokens, POST /tokens/revoke-bootstrap, unset env.")
        # RVP_API_TOKEN bootstrap/migration aid (ADR-019): creates root
        # operator + bootstrap token on first start; revoke it after
        # minting scoped tokens.
        env_token = os.environ.get("RVP_API_TOKEN")
        if env_token:
            self.auth.bootstrap_from_env_token(env_token)
        self.ipfs = IpfsAdapter()
        self.tls_fingerprint: str | None = None
        self.node_signer_id = os.environ.get("RVP_NODE_SIGNER_ID", "local-node")
        if self.signer.algorithm == "ed25519":
            # The node's own identity is trusted locally by definition.
            try:
                self.memory.register_signer(self.node_signer_id, self.signer.public_key_hex)
            except ValueError:
                pass  # key changed since registration; operator must re-register explicitly
        if seed_demo:
            self._seed_demo_data()

    def _seed_demo_data(self) -> None:
        if not self.control_plane.list_public_nodes():
            self.control_plane.register_node(
                node_id="node-local-01",
                agent_id="agent-py-01",
                runtime_kind="python-rvp-worker",
                capabilities=["rvp_scoring", "dpce_peer", "research"],
                available_memory_mb=4096,
                available_cpu_cores=4,
                tags=["local", "pro_bono"],
                healthy=True,
                private_inventory={"llm_model": "SECRET_INTERNAL_MODEL", "system_prompt": "SECRET_PROMPT"},
            )
            self.control_plane.register_node(
                node_id="node-cpp-02",
                agent_id="agent-cpp-02",
                runtime_kind="cpp17_stub_ready_for_llama_cpp",
                capabilities=["compute", "inference_stub"],
                available_memory_mb=8192,
                available_cpu_cores=8,
                tags=["compute", "local"],
                healthy=True,
                private_inventory={"model_name": "SECRET_GGUF_REF", "prompt_inventory": ["p1"]},
            )
        if not self.control_plane.list_artifact_manifests():
            manifest = ArtifactManifest(
                artifact_id="demo-research-001",
                version="1.0",
                artifact_type=ArtifactType.RESEARCH,
                access_tier=AccessTier.TIER_1_PRO_BONO_OPEN,
                title="Open Climate Replication Study (Demo)",
                abstract_text="Code-free methodological replication study demonstrating zero code penalty.",
                topics=("climate", "replication"),
                methods=("meta_analysis",),
                domain="earth_science",
                language="en",
                submitter_id="researcher-a",
                contributions=(
                    ContributionShare(contributor_id="researcher-a", role="author", share=1.0),
                ),
                content_ref=cid_for_bytes(b"Open Climate Replication Study (Demo)").cid,
                is_newcomer_submission=True,
                internal_metadata={
                    "llm_model": "REDACTED_INTERNAL",
                    "system_prompt": "REDACTED_INTERNAL",
                    "recipient_ids": ["private-rec-1"],
                },
            )
            self.control_plane.save_artifact(manifest)
            snap = self.engine.score_artifact(manifest)
            self.control_plane.save_score_snapshot(snap)

    @property
    def public_scores(self) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for m in self.control_plane.list_artifact_manifests():
            snap = self.control_plane.get_latest_score_snapshot(m.artifact_id)
            if snap is None:
                events = self.control_plane.list_evidence_events(m.artifact_id)
                snap = self.engine.score_artifact(m, events=events)
                self.control_plane.save_score_snapshot(snap)
            out[m.artifact_id] = RedactedPublicScoreView.from_snapshot(snap).to_public_dict()
        return out

    def get_public_score(self, artifact_id: str) -> dict[str, Any] | None:
        manifest = self.control_plane.load_artifact_manifest(artifact_id)
        if manifest is None:
            return None
        snap = self.control_plane.get_latest_score_snapshot(artifact_id)
        if snap is None:
            events = self.control_plane.list_evidence_events(artifact_id)
            snap = self.engine.score_artifact(manifest, events=events)
            self.control_plane.save_score_snapshot(snap)
        return RedactedPublicScoreView.from_snapshot(snap).to_public_dict()

    def build_public_discovery_feed(self, scope: str = "global") -> dict[str, Any]:
        manifests = self.control_plane.list_artifact_manifests()
        scored_pairs = []
        for m in manifests:
            snap = self.control_plane.get_latest_score_snapshot(m.artifact_id)
            if snap is None:
                events = self.control_plane.list_evidence_events(m.artifact_id)
                snap = self.engine.score_artifact(m, events=events)
                self.control_plane.save_score_snapshot(snap)
            scored_pairs.append((m, snap))

        # Generic anonymous discovery profile (never exposes private recipient identities)
        anon_recipient = RecipientProfile(
            recipient_id="public-anonymous-feed",
            opted_in=True,
            interested_topics=tuple({t for m, _ in scored_pairs for t in m.topics}),
            preferred_methods=tuple({mt for m, _ in scored_pairs for mt in m.methods}),
            domains=tuple({m.domain for m, _ in scored_pairs}),
            languages=tuple({m.language for m, _ in scored_pairs}),
            max_items_per_wave=max(10, len(scored_pairs)),
            allow_restricted_tier3=True,
            authorized_artifact_ids=frozenset(m.artifact_id for m, _ in scored_pairs),
            trust_scopes=(scope,),
        )
        decisions = self.router.route_wave(
            scored_pairs, anon_recipient,
            federation_links=self.memory.federation_link_dicts(),
        )
        score_map = {m.artifact_id: RedactedPublicScoreView.from_snapshot(s).to_public_dict() for m, s in scored_pairs}
        manifest_map = {m.artifact_id: m for m, _ in scored_pairs}
        items = []
        for dec in decisions:
            if not dec.delivered:
                continue  # scope-blocked / capped items never enter the feed
            entry = dict(score_map[dec.artifact_id])
            entry["discovery_tier"] = dec.tier.value
            entry["discovery_score"] = round(dec.discovery_score, 6)
            entry["reason_codes"] = list(dec.reason_codes)
            entry["cold_start_novelty_boost"] = dec.cold_start_novelty_boost
            entry["trust_scope"] = manifest_map[dec.artifact_id].trust_scope
            entry["ltn_id"] = manifest_map[dec.artifact_id].ltn_id
            items.append(redact_public_mapping(entry))
        return redact_public_mapping(
            {
                "items": items,
                "payment_or_compute_influenced": False,
                "redaction_enforced": True,
                "config_status": "provisional",
                "scope": scope,
            }
        )


def _manifest_from_json(body: dict[str, Any]) -> ArtifactManifest:
    contribs = tuple(
        ContributionShare(
            contributor_id=c["contributor_id"],
            role=c.get("role", "author"),
            share=float(c["share"]),
        )
        for c in body["contributions"]
    )
    prov = tuple(
        ProvenanceEdge(parent_artifact_id=p["parent_artifact_id"], relation=p["relation"])
        for p in body.get("provenance", [])
    )
    return ArtifactManifest(
        artifact_id=body["artifact_id"],
        version=str(body.get("version", "1.0")),
        artifact_type=ArtifactType(body.get("artifact_type", "research")),
        access_tier=AccessTier(int(body.get("access_tier", 1))),
        title=body.get("title", body["artifact_id"]),
        abstract_text=body.get("abstract_text", ""),
        topics=tuple(body.get("topics", [])),
        methods=tuple(body.get("methods", [])),
        domain=body.get("domain", "general"),
        language=body.get("language", "en"),
        submitter_id=body.get("submitter_id", "unknown"),
        contributions=contribs,
        provenance=prov,
        content_ref=body.get("content_ref", ""),
        is_encrypted=bool(body.get("is_encrypted", False)),
        is_open_access=bool(body.get("is_open_access", True)),
        q_research_inputs=body.get("q_research_inputs", {}),
        q_code_inputs=body.get("q_code_inputs", {}),
        is_newcomer_submission=bool(body.get("is_newcomer_submission", False)),
        internal_metadata=body.get("internal_metadata", {}),
        trust_scope=body.get("trust_scope", "global"),
        ltn_id=body.get("ltn_id"),
    )


class _BodyTooLarge(Exception):
    def __init__(self, length: int) -> None:
        super().__init__(f"request body {length} bytes exceeds limit")
        self.length = length


def make_handler(
    state: PublicApiState,
    auth_token: str | None = None,
    cors_origins: set[str] | None = None,
) -> type[BaseHTTPRequestHandler]:
    if auth_token:
        # Legacy single-token parameter = bootstrap root token (ADR-019).
        state.auth.bootstrap_from_env_token(auth_token)
    rate_limit_per_min = int(os.environ.get("RVP_RATE_LIMIT_PER_MIN", "600"))
    max_body_bytes = int(os.environ.get("RVP_MAX_BODY_BYTES", "10000000"))
    _rate_windows: dict[str, list[float]] = {}
    if cors_origins is None:
        env_origins = os.environ.get("RVP_CORS_ORIGINS", "null")
        cors_origins = {o.strip() for o in env_origins.split(",") if o.strip()}
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, status: int, body: dict[str, Any] | list[Any],
                       redact: bool = True) -> None:
            # Signed objects (envelopes/certificates) in authenticated
            # operator responses must not be redacted: stripping a signed
            # field breaks client-side signature verification.
            if not redact:
                safe_body = body
            elif isinstance(body, dict):
                safe_body = redact_public_mapping(body)
            else:
                safe_body = [
                    redact_public_mapping(x) if isinstance(x, dict) else x for x in body
                ]
            raw = json.dumps(safe_body, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self._cors_headers()
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_raw_body(self) -> bytes:
            if getattr(self, "_raw_body", None) is None:
                length = int(self.headers.get("Content-Length", "0"))
                if length > max_body_bytes:
                    raise _BodyTooLarge(length)
                self._raw_body = self.rfile.read(length) if length > 0 else b""
            return self._raw_body

        def _read_json(self) -> dict[str, Any]:
            raw = self._read_raw_body()
            if not raw:
                return {}
            return json.loads(raw.decode("utf-8"))

        def _cors_headers(self) -> None:
            origin = self.headers.get("Origin", "")
            if origin and origin in cors_origins:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
                self.send_header("Vary", "Origin")

        def _auth_configured(self) -> bool:
            return state.auth.has_any_token()

        def _principal(self, body: bytes = b"") -> Principal:
            # Signed-request auth (MITM hardening): no reusable secret.
            principal_id = self.headers.get("X-RVP-Principal")
            if principal_id:
                try:
                    principal = state.auth.authenticate_signed_request(
                        principal_id=principal_id,
                        timestamp_ms=int(self.headers.get("X-RVP-Timestamp", "0")),
                        nonce=self.headers.get("X-RVP-Nonce", ""),
                        signature_hex=self.headers.get("X-RVP-Signature", ""),
                        method=self.command,
                        path=urlparse(self.path).path.rstrip("/") or "/",
                        body=body,
                    )
                except (ValueError, TypeError):
                    principal = None
                if principal is not None:
                    return principal
                return ANONYMOUS
            header = self.headers.get("Authorization", "")
            if header.startswith("Bearer "):
                token = header[7:]
                binding = self.headers.get("X-RVP-Token-Binding")
                require_binding = os.environ.get("RVP_REQUIRE_TOKEN_BINDING") == "1"
                if binding or require_binding:
                    # Binding is anti-replay for captured requests (ADR-021).
                    if not binding or not verify_token_binding(
                        token, binding, self.command,
                        urlparse(self.path).path.rstrip("/") or "/",
                        int(self.headers.get("X-RVP-Binding-Timestamp", "0") or 0),
                        self.headers.get("X-RVP-Binding-Nonce", ""), body,
                    ):
                        return ANONYMOUS
                principal = state.auth.authenticate_bearer(token)
                if principal is not None:
                    return principal
                return ANONYMOUS
            if not self._auth_configured():
                # Localhost dev mode with no tokens configured (v0.3 compat).
                # create_server refuses non-localhost bind in this state.
                return Principal(
                    principal_id="local-dev", display_name="local dev (no auth configured)",
                    kind="operator", scopes=("*",), auth_method="local_dev",
                )
            return ANONYMOUS

        def _rate_limited(self, principal: Principal) -> bool:
            key = principal.principal_id if principal.principal_id != "anonymous" \
                else f"ip:{self.client_address[0]}"
            return state.auth.check_rate_limit(key, rate_limit_per_min)

        def _require_scope(self, required: str, body: bytes = b"") -> Principal | None:
            principal = self._principal(body)
            if self._rate_limited(principal):
                self._send_json(429, {"error": "rate_limited",
                                      "detail": f"max {rate_limit_per_min} requests/minute"})
                return None
            if principal.has_scope(required):
                self._current_principal = principal
                return principal
            status = 401 if principal.principal_id == "anonymous" else 403
            self._send_json(status, {
                "error": "unauthorized" if status == 401 else "insufficient_scope",
                "detail": f"requires scope {required}",
                "principal": principal.public_dict(),
            })
            return None

        def _authorized(self) -> bool:
            return self._principal().principal_id != "anonymous"

        def _require_auth(self) -> bool:
            return self._require_scope("read:operator") is not None

        def _send_raw(self, status: int, raw: bytes, content_type: str = "application/octet-stream") -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self._cors_headers()
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(204)
            self._cors_headers()
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path == "/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "version": "0.6.1",
                        "config_status": "provisional",
                        "signer_algorithm": state.signer.algorithm,
                        "signer_id": state.node_signer_id,
                        "auth_required_for_writes": state.auth.has_any_token(),
                        "identity_fingerprint": identity_fingerprint(state.signer.public_key_hex) if state.signer.algorithm == "ed25519" else None,
                        "tls_fingerprint": state.tls_fingerprint,
                        "bootstrap_token_active": state.auth.bootstrap_token_active(),
                    },
                )
                return
            # Scope-gated reads (ADR-019). Public reads stay anonymous.
            if path.startswith(("/principals", "/tokens")):
                if self._require_scope("admin:tokens") is None:
                    return
            elif path.startswith(
                ("/tasks", "/nodes", "/audit", "/evidence", "/memory",
                 "/quarantine", "/signers", "/ltns", "/scopes", "/federation", "/roots")
            ):
                if self._require_scope("read:operator") is None:
                    return
            if path == "/identity":
                # Signed service announcement: clients pin this fingerprint.
                host = self.headers.get("Host", "127.0.0.1:8080")
                scheme = "https" if state.tls_fingerprint else "http"
                ann = make_announcement(
                    signer=state.signer, signer_id=state.node_signer_id,
                    api_url=f"{scheme}://{host}",
                    trust_scopes=tuple(
                        sc["scope"] for sc in state.memory.list_scopes()
                    ),
                )
                payload = ann.to_dict()
                payload["tls_fingerprint"] = state.tls_fingerprint
                payload["seal_policy_id"] = "seal-policy/v1"
                self._send_json(200, payload)
                return
            if path == "/whoami":
                self._send_json(200, {"principal": self._principal().public_dict()})
                return
            if path == "/roots":
                self._send_json(200, {"roots": state.control_plane.roots.list_roots(),
                                      "default_public_roots": []})
                return
            if path == "/scopes":
                self._send_json(200, {"scopes": state.memory.list_scopes()})
                return
            if path == "/ltns":
                self._send_json(200, {
                    "ltns": [sc for sc in state.memory.list_scopes() if sc["kind"] == "ltn"],
                    "federation_links": state.memory.federation_link_dicts(),
                    "pending_federation_links": state.memory.pending_federation_links(),
                })
                return
            if path == "/principals":
                self._send_json(200, {"principals": state.auth.list_principals()})
                return
            if path == "/tokens":
                self._send_json(200, {"tokens": state.auth.list_tokens()})
                return
            if path == "/signers":
                self._send_json(200, {"trusted_signers": state.memory.registry.signer_ids()})
                return
            if path == "/quarantine":
                qs = parse_qs(urlparse(self.path).query)
                self._send_json(200, {"quarantine": state.memory.quarantine_log(
                    scope=(qs.get("scope") or [None])[0])})
                return
            if path == "/memory":
                qs = parse_qs(urlparse(self.path).query)
                self._send_json(200, {"objects": state.memory.list_objects(
                    category=(qs.get("category") or [None])[0],
                    collection=(qs.get("collection") or [None])[0],
                )})
                return
            if path.startswith("/memory/"):
                envelope = state.memory.get_verified_envelope(path.split("/memory/", 1)[1])
                if envelope is None:
                    self._send_json(404, {"error": "memory_object_not_found"})
                else:
                    self._send_json(200 if envelope.get("ok") else 409, envelope)
                return
            if path.startswith("/certificates/"):
                cert = state.memory.certificate_for(path.split("/certificates/", 1)[1])
                if cert is None:
                    self._send_json(404, {"error": "certificate_not_found"})
                else:
                    self._send_json(200, {"certificate": cert.to_dict()})
                return
            if path.startswith("/ipfs/"):
                try:
                    if path == "/ipfs/health":
                        self._send_json(200, state.ipfs.health())
                    elif path == "/ipfs/id":
                        self._send_json(200, state.ipfs.identity())
                    elif path == "/ipfs/peers":
                        self._send_json(200, {"peers": state.ipfs.peers()})
                    elif path == "/ipfs/pins":
                        self._send_json(200, {"pins": state.ipfs.pins()})
                    elif path.startswith("/ipfs/cat/"):
                        self._send_raw(200, state.ipfs.cat(path.split("/ipfs/cat/", 1)[1]))
                    elif path.startswith("/ipfs/providers/"):
                        self._send_json(200, {"providers": state.ipfs.find_providers(
                            path.split("/ipfs/providers/", 1)[1])})
                    else:
                        self._send_json(404, {"error": "not_found"})
                except IpfsAdapterError as exc:
                    self._send_json(503, {"error": "ipfs_bridge_unavailable", "detail": str(exc)})
                return
            if path == "/nodes":
                self._send_json(200, {"nodes": state.control_plane.list_public_nodes(), "redaction_enforced": True})
                return
            if path == "/tasks":
                self._send_json(200, {"tasks": state.control_plane.list_tasks()})
                return
            if path.startswith("/tasks/"):
                task_id = path.split("/tasks/", 1)[1]
                task = state.control_plane.get_task(task_id)
                if task is None:
                    self._send_json(404, {"error": "task_not_found"})
                    return
                task["latest_checkpoint"] = state.control_plane.get_latest_checkpoint(task_id)
                self._send_json(200, task)
                return
            if path == "/artifacts":
                arts = [state.control_plane.get_public_artifact(m.artifact_id) for m in state.control_plane.list_artifact_manifests()]
                self._send_json(200, {"artifacts": arts, "redaction_enforced": True})
                return
            if path.startswith("/artifacts/"):
                parts = path.split("/artifacts/", 1)[1].split("/")
                art_id = parts[0]
                if len(parts) == 1 or (len(parts) == 2 and parts[1] == "manifest"):
                    art = state.control_plane.get_public_artifact(art_id)
                    if art is None:
                        self._send_json(404, {"error": "artifact_not_found"})
                    else:
                        self._send_json(200, art)
                    return
                if len(parts) == 2 and parts[1] == "scores":
                    score = state.get_public_score(art_id)
                    if score is None:
                        self._send_json(404, {"error": "artifact_not_found"})
                    else:
                        self._send_json(200, score)
                    return
            if path.startswith("/artifacts/") and path.endswith("/integrity"):
                art_id = path.split("/artifacts/", 1)[1].rsplit("/integrity", 1)[0]
                manifest = state.control_plane.load_artifact_manifest(art_id)
                if manifest is None:
                    self._send_json(404, {"error": "artifact_not_found"})
                    return
                all_manifests = {m.artifact_id: m for m in state.control_plane.list_artifact_manifests()}
                report = analyze_artifact(
                    manifest,
                    state.control_plane.list_evidence_events(art_id),
                    all_manifests=all_manifests,
                    all_events=state.control_plane.list_evidence_events(),
                    multipliers=state.engine.config.substantive_multipliers,
                )
                self._send_json(200, report.to_dict())
                return
            if path == "/discovery" or path == "/v1/discovery/public-summary":
                qs = parse_qs(urlparse(self.path).query)
                scope = (qs.get("scope") or ["global"])[0]
                if scope != "global" and self._require_scope("read:operator") is None:
                    return
                self._send_json(200, state.build_public_discovery_feed(scope))
                return
            if path.startswith("/v1/scores/"):
                artifact_id = path.split("/v1/scores/", 1)[1]
                record = state.get_public_score(artifact_id)
                if record is None:
                    self._send_json(404, {"error": "artifact_not_found"})
                else:
                    self._send_json(200, record)
                return
            if path == "/evidence":
                events = state.control_plane.list_evidence_events()
                self._send_json(
                    200,
                    {
                        "events": [
                            {
                                "event_id": e.event_id,
                                "artifact_id": e.artifact_id,
                                "actor_id": e.actor_id,
                                "kind": e.kind.value,
                                "quality_score": e.quality_score,
                                "weight": e.weight,
                                "signature_algorithm": e.signature_algorithm,
                                "timestamp_unix_ms": e.timestamp_unix_ms,
                            }
                            for e in events
                        ]
                    },
                )
                return
            if path == "/appeals":
                self._send_json(200, {"appeals": state.control_plane.list_appeals()})
                return
            if path == "/audit":
                self._send_json(200, {"audit": state.store.get_audit_log()})
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urlparse(self.path).path.rstrip("/")
            try:
                raw_body = self._read_raw_body()
            except _BodyTooLarge as exc:
                self._send_json(413, {"error": "body_too_large", "detail": str(exc)})
                return
            # Route -> required scope (ADR-019). /cid/compute and /verify
            # are pure, side-effect-free checks (read:public).
            if path in ("/cid/compute", "/verify"):
                required = "read:public"
            elif path.startswith(("/principals", "/tokens")):
                required = "admin:tokens"
            elif path == "/signers":
                required = "write:signers"
            elif path.startswith("/ltns/") and path.endswith("/members"):
                required = f"write:ltn:{path.split('/')[2]}"
            elif path.startswith("/ltns/") and path.endswith("/keys/rotate"):
                required = f"write:ltn:{path.split('/')[2]}"
            elif path.startswith(("/ltns", "/federation", "/revocations")):
                required = "admin:ltn"
            elif path.startswith("/roots"):
                required = "roots:admin"
            elif path.startswith("/envelopes"):
                required = "write:artifacts"
            elif path.startswith("/ipfs/"):
                required = "ipfs:bridge"
            elif path.startswith(("/evidence", "/appeals")):
                required = "write:evidence"
            elif path.startswith(("/artifacts", "/certify", "/memory")):
                required = "write:artifacts"
            else:
                required = "write:tasks"
            principal = self._require_scope(required, body=raw_body)
            if principal is None:
                return
            actor = principal.principal_id
            try:
                body = self._read_json()
                if path == "/nodes":
                    node = state.control_plane.register_node(
                        node_id=body["node_id"],
                        agent_id=body.get("agent_id", f"agent-{body['node_id']}"),
                        runtime_kind=body.get("runtime_kind", "python"),
                        capabilities=list(body.get("capabilities", [])),
                        available_memory_mb=int(body.get("available_memory_mb", 1024)),
                        available_cpu_cores=int(body.get("available_cpu_cores", 2)),
                        tags=list(body.get("tags", [])),
                        healthy=bool(body.get("healthy", True)),
                        private_inventory=body.get("private_inventory", {}),
                        trust_tier_claim=body.get("trust_tier_claim", "T3"),
                        ltn_ids=list(body.get("ltn_ids", [])),
                        root_id=body.get("root_id"),
                        tier_endorsement=body.get("tier_endorsement"),
                    )
                    self._send_json(201, node)
                    return

                if path == "/tasks":
                    task, created = state.control_plane.submit_task(
                        task_id=body["task_id"],
                        correlation_id=body.get("correlation_id", body["task_id"]),
                        task_type=body.get("task_type", "generic"),
                        memory_category=body.get("memory_category", "working"),
                        input_ref=body.get("input_ref", ""),
                        input_is_encrypted=bool(body.get("input_is_encrypted", False)),
                        required_capabilities=list(body.get("required_capabilities", [])),
                        required_runtime=body.get("required_runtime", ""),
                        depends_on_task_ids=list(body.get("depends_on_task_ids", [])),
                        hdec_mode=body.get("hdec_mode", "AUTOMATIC"),
                        target_node_id=body.get("target_node_id"),
                        allowed_tags=list(body.get("allowed_tags", [])),
                        hdec_reason=body.get("hdec_reason", ""),
                        hdec_approved_by=body.get("hdec_approved_by"),
                        budget=body.get("budget"),
                        idempotency_key=body.get("idempotency_key"),
                        job_class=body.get("job_class", "B"),
                    )
                    self._send_json(201 if created else 200, {"task": task, "created": created})
                    return

                if path.startswith("/tasks/"):
                    parts = path.split("/tasks/", 1)[1].split("/")
                    if len(parts) == 2:
                        task_id, action = parts
                        if action == "override":
                            if body.get("mode", "").upper() == "EMERGENCY" and \
                                    not principal.has_scope("override:emergency"):
                                self._send_json(403, {
                                    "error": "insufficient_scope",
                                    "detail": "emergency override requires override:emergency"})
                                return
                            updated = state.control_plane.apply_hdec_override(
                                task_id=task_id,
                                new_mode=HdecMode(body["mode"].upper()),
                                target_node_id=body.get("target_node_id"),
                                allowed_tags=body.get("allowed_tags"),
                                reason=body.get("reason", "operator_override"),
                                approved_by=body.get("approved_by") or actor,
                                emergency_ttl_ms=int(body.get("emergency_ttl_ms", 3_600_000)),
                            )
                            self._send_json(200, updated)
                            return
                        if action == "lease":
                            lease = state.control_plane.acquire_lease(
                                task_id, lease_ttl_ms=int(body.get("lease_ttl_ms", 30_000))
                            )
                            self._send_json(200, lease)
                            return
                        if action == "heartbeat":
                            lease = state.control_plane.heartbeat(
                                task_id,
                                fencing_token=int(body["fencing_token"]),
                                lease_ttl_ms=int(body.get("lease_ttl_ms", 30_000)),
                            )
                            self._send_json(200, lease)
                            return
                        if action == "checkpoint":
                            chk = state.control_plane.save_checkpoint(
                                task_id=task_id,
                                fencing_token=int(body["fencing_token"]),
                                step_index=int(body["step_index"]),
                                step_name=body.get("step_name", "step"),
                                partial_results=body.get("partial_results", {}),
                                dag_state=body.get("dag_state", {}),
                            )
                            self._send_json(201, chk)
                            return
                        if action == "complete":
                            done = state.control_plane.complete_task(
                                task_id=task_id,
                                fencing_token=int(body["fencing_token"]),
                                result=body.get("result", {}),
                            )
                            self._send_json(200, done)
                            return

                if path == "/artifacts":
                    content_ref = body.get("content_ref", "")
                    if content_ref and not is_valid_cid(content_ref):
                        self._send_json(400, {
                            "error": "invalid_content_ref",
                            "detail": "content_ref must be a valid IPFS CID (see POST /cid/compute) or empty",
                        })
                        return
                    manifest = _manifest_from_json(body)
                    saved = state.control_plane.save_artifact(manifest)
                    events = state.control_plane.list_evidence_events(manifest.artifact_id)
                    snap = state.engine.score_artifact(manifest, events=events)
                    state.control_plane.save_score_snapshot(snap)
                    self._send_json(201, {"artifact": saved, "scores": RedactedPublicScoreView.from_snapshot(snap).to_public_dict()})
                    return

                if path == "/evidence":
                    ev = EvidenceEvent(
                        event_id=body["event_id"],
                        artifact_id=body["artifact_id"],
                        actor_id=body["actor_id"],
                        kind=EvidenceEventKind(body["kind"]),
                        quality_score=float(body.get("quality_score", 0.0)),
                        weight=float(body.get("weight", 1.0)),
                        summary=body.get("summary", ""),
                    )
                    state.control_plane.save_evidence_event(ev)
                    manifest = state.control_plane.load_artifact_manifest(ev.artifact_id)
                    if manifest is not None:
                        events = state.control_plane.list_evidence_events(ev.artifact_id)
                        snap = state.engine.score_artifact(manifest, events=events)
                        state.control_plane.save_score_snapshot(snap)
                    self._send_json(201, {"event_id": ev.event_id, "signed_with": state.signer.algorithm})
                    return

                if path == "/appeals":
                    appeal = AppealRecord(
                        appeal_id=body["appeal_id"],
                        artifact_id=body["artifact_id"],
                        appellant_id=body["appellant_id"],
                        reason=body["reason"],
                        disputed_event_ids=tuple(body.get("disputed_event_ids", [])),
                    )
                    state.control_plane.save_appeal(appeal)
                    manifest = state.control_plane.load_artifact_manifest(appeal.artifact_id)
                    recomputed = None
                    if manifest is not None:
                        events = state.control_plane.list_evidence_events(manifest.artifact_id)
                        snap = state.engine.score_artifact(manifest, events=events)
                        state.control_plane.save_score_snapshot(snap)
                        recomputed = RedactedPublicScoreView.from_snapshot(snap).to_public_dict()
                    self._send_json(201, {"appeal_id": appeal.appeal_id, "recomputed_scores": recomputed})
                    return

                if path == "/cid/compute":
                    data = base64.b64decode(body.get("data_b64", ""))
                    self._send_json(200, cid_for_bytes(data).to_dict())
                    return
                if path == "/verify":
                    data = base64.b64decode(body.get("data_b64", ""))
                    cert = ContentCertificate.from_dict(body["certificate"])
                    result = verify_content(
                        data, cert, registry=state.memory.registry,
                        known_certificates=state.memory.known_certificates(),
                        **state.memory._trust_kwargs(body.get("required_scope")),
                    )
                    self._send_json(200 if result.ok else 422, result.to_dict())
                    return
                if path == "/certify":
                    data = base64.b64decode(body.get("data_b64", ""))
                    cert = certify_content(
                        data, signer=state.signer, signer_id=state.node_signer_id,
                        artifact_id=body["artifact_id"],
                        version=str(body.get("version", "1.0")),
                        provenance_parent_cids=tuple(body.get("provenance_parent_cids", [])),
                        memory_category=body.get("memory_category", "research"),
                        collection=body.get("collection", ""),
                        is_encrypted=bool(body.get("is_encrypted", False)),
                        trust_scope=body.get("trust_scope", "global"),
                        ltn_id=body.get("ltn_id"),
                        ltn_certificate_cid=body.get("ltn_certificate_cid"),
                        expires_at_unix_ms=int(body.get("expires_at_unix_ms", 0)),
                    )
                    result = state.memory.ingest(
                        data, cert, actor=actor,
                        required_scope=body.get("required_scope"),
                    )
                    self._send_json(201 if result.ok else 422,
                                    {"certificate": cert.to_dict(), "verification": result.to_dict()})
                    return
                if path == "/memory/ingest":
                    data = base64.b64decode(body.get("data_b64", ""))
                    cert = ContentCertificate.from_dict(body["certificate"])
                    result = state.memory.ingest(
                        data, cert, actor=actor,
                        required_scope=body.get("required_scope"),
                    )
                    self._send_json(201 if result.ok else 422, result.to_dict())
                    return
                if path == "/memory/mount":
                    state.memory.mount(body.get("collection", ""), body["category"],
                                       body.get("mounted_by", "operator"))
                    self._send_json(200, {"mounted": True,
                                          "objects": state.memory.mounted_objects(
                                              body.get("mounted_by", "operator"))})
                    return
                if path == "/signers":
                    state.memory.register_signer(body["signer_id"], body["public_key_hex"], actor=actor)
                    self._send_json(201, {"trusted_signers": state.memory.registry.signer_ids()})
                    return
                if path == "/roots":
                    root = state.control_plane.roots.accept_root(
                        root_id=body["root_id"], tier=body["tier"],
                        name=body.get("name", ""),
                        public_key_hex=body.get("public_key_hex", ""),
                        not_after_unix_ms=int(body.get("not_after_unix_ms", 0)),
                        actor=actor)
                    self._send_json(201, {"root": root})
                    return
                if path.startswith("/roots/") and path.endswith("/revoke"):
                    root_id = path.split("/")[2]
                    self._send_json(200, {"revoked":
                        state.control_plane.roots.revoke_root(root_id, actor=actor)})
                    return
                if path == "/tokens/revoke-bootstrap":
                    self._send_json(200, {
                        "revoked": state.auth.revoke_bootstrap(actor=actor),
                        "bootstrap_token_active": state.auth.bootstrap_token_active(),
                    })
                    return
                if path == "/federation/links":
                    changed = state.memory.set_federation_link_accepted(
                        from_scope=body["from_scope"], to_scope=body["to_scope"],
                        accepted=bool(body.get("accept", True)), actor=actor,
                    )
                    self._send_json(200, {
                        "changed": changed,
                        "accepted_links": state.memory.federation_link_dicts(),
                        "pending_links": state.memory.pending_federation_links(),
                    })
                    return
                if path.startswith("/ltns/") and path.endswith("/keys/rotate"):
                    ltn_id = path.split("/")[2]
                    record = state.memory.rotate_ltn_key(
                        ltn_id, signer=state.signer, actor=actor)
                    self._send_json(200, {"key_rotation": record})
                    return
                if path == "/envelopes/seal":
                    from .sealed import seal_content
                    data = base64.b64decode(body.get("data_b64", ""))
                    recipients = []
                    for r in body.get("recipients", []):
                        entry = dict(r)
                        if entry.get("recipient_type") == "ltn":
                            cek = state.memory.get_ltn_cek(entry["recipient_id"])
                            if cek is None:
                                raise ValueError(f"no CEK held for LTN {entry['recipient_id']}")
                            entry["symmetric_key"] = cek
                        recipients.append(entry)
                    ciphertext, env = seal_content(
                        data, signer=state.signer, signer_id=state.node_signer_id,
                        recipients=recipients,
                        trust_scope=body.get("trust_scope", "global"),
                        ltn_id=body.get("ltn_id"),
                        policy_id=body.get("policy_id", "seal-policy/v1"),
                    )
                    state.store.append_audit(
                        "envelope_sealed", "envelope", env.envelope_cid,
                        {"scope": env.scope}, actor_id=actor)
                    self._send_json(201, {
                        "ciphertext_b64": base64.b64encode(ciphertext).decode(),
                        "envelope": env.to_dict(),
                    }, redact=False)
                    return
                if path == "/envelopes/verify":
                    from .sealed import SealedEnvelope, verify_envelope
                    ciphertext = base64.b64decode(body.get("ciphertext_b64", ""))
                    env = SealedEnvelope.from_dict(body["envelope"])
                    result = verify_envelope(
                        ciphertext, env, registry=state.memory.registry,
                        ltn_registries=state.memory.ltn_registries(),
                        accepted_ltn_authorities=state.memory.accepted_ltn_authorities(),
                        federation_links=state.memory.federation_link_dicts(),
                        revoked_cids=state.memory.revoked_cids(),
                        revoked_key_ids=state.memory.revoked_key_ids(),
                        required_scope=body.get("required_scope"),
                    )
                    self._send_json(200 if result.ok else 422, result.to_dict())
                    return
                if path == "/principals":
                    created = state.auth.create_principal(
                        principal_id=body["principal_id"],
                        display_name=body.get("display_name", ""),
                        kind=body.get("kind", "operator"),
                        public_key_hex=body.get("public_key_hex", ""),
                        ltn_id=body.get("ltn_id"), actor=actor,
                    )
                    self._send_json(201, {"principal": created})
                    return
                if path == "/tokens":
                    created = state.auth.create_token(
                        principal_id=body["principal_id"],
                        scopes=body.get("scopes", ["read:operator"]),
                        label=body.get("label", ""),
                        expires_at_unix_ms=int(body.get("expires_at_unix_ms", 0)),
                        actor=actor,
                    )
                    self._send_json(201, created)
                    return
                if path.startswith("/tokens/") and path.endswith("/revoke"):
                    token_id = path.split("/")[2]
                    self._send_json(200, {"revoked": state.auth.revoke_token(token_id, actor=actor)})
                    return
                if path == "/ltns":
                    authority = state.memory.create_ltn(
                        ltn_id=body["ltn_id"], name=body.get("name", body["ltn_id"]),
                        purpose=body.get("purpose", ""), actor=actor,
                    )
                    if state.signer.algorithm == "ed25519":
                        state.memory.add_ltn_member(
                            body["ltn_id"], state.node_signer_id,
                            state.signer.public_key_hex, actor=actor)
                    self._send_json(201, {"authority_certificate": authority.to_dict()})
                    return
                if path == "/ltns/accept":
                    authority = LTNAuthorityCertificate.from_dict(body["authority_certificate"])
                    result = state.memory.accept_ltn_authority(authority, actor=actor)
                    self._send_json(200 if result.ok else 422, result.to_dict())
                    return
                if path.startswith("/ltns/") and path.endswith("/members"):
                    ltn_id = path.split("/")[2]
                    if body.get("remove"):
                        state.memory.remove_ltn_member(ltn_id, body["signer_id"], actor=actor)
                    else:
                        state.memory.add_ltn_member(
                            ltn_id, body["signer_id"], body["public_key_hex"], actor=actor)
                    self._send_json(200, {"scopes": state.memory.list_scopes()})
                    return
                if path.startswith("/ltns/") and path.endswith("/drop"):
                    ltn_id = path.split("/")[2]
                    self._send_json(200, {"dropped": state.memory.drop_ltn(ltn_id, actor=actor)})
                    return
                if path == "/federation":
                    link = state.memory.declare_federation_link(
                        signer=state.signer, declared_by=actor,
                        from_scope=body["from_scope"], to_scope=body["to_scope"],
                        purposes=tuple(body.get("purposes", ["accept"])),
                    )
                    self._send_json(201, {"federation_link": link.to_dict()})
                    return
                if path == "/revocations":
                    record = state.memory.revoke(
                        signer=state.signer, revoked_by=actor,
                        target_cid=body["target_cid"], reason=body.get("reason", ""),
                    )
                    self._send_json(201, {"revocation": record.to_dict()})
                    return
                if path.startswith("/ipfs/"):
                    try:
                        if path == "/ipfs/connect":
                            self._send_json(200, state.ipfs.connect(body["multiaddr"]))
                        elif path == "/ipfs/add":
                            data = base64.b64decode(body.get("data_b64", ""))
                            self._send_json(201, state.ipfs.add_bytes(
                                data, pin=bool(body.get("pin", True))))
                        elif path == "/ipfs/pin":
                            self._send_json(200, state.ipfs.pin(body["cid"]))
                        elif path == "/ipfs/unpin":
                            self._send_json(200, state.ipfs.unpin(body["cid"]))
                        elif path == "/ipfs/provide":
                            self._send_json(200, state.ipfs.provide(body["cid"]))
                        elif path == "/ipfs/publish":
                            self._send_json(200, state.ipfs.publish(
                                body.get("topic", "rvp/discovery/v1"),
                                base64.b64decode(body.get("data_b64", ""))))
                        elif path.startswith("/ipfs/publish-artifact/"):
                            art_id = path.split("/ipfs/publish-artifact/", 1)[1]
                            public = state.control_plane.get_public_artifact(art_id)
                            if public is None:
                                self._send_json(404, {"error": "artifact_not_found"})
                            else:
                                score = state.get_public_score(art_id) or {}
                                self._send_json(200, state.ipfs.publish_artifact_manifest(
                                    {**public, **score}))
                        else:
                            self._send_json(404, {"error": "not_found"})
                    except IpfsAdapterError as exc:
                        self._send_json(503, {"error": "ipfs_bridge_unavailable",
                                              "detail": str(exc)})
                    return
                self._send_json(404, {"error": "not_found"})
            except StaleFencingTokenError as exc:
                self._send_json(409, {"error": "stale_fencing_token", "detail": str(exc)})
            except InfeasiblePlacementError as exc:
                self._send_json(422, {"error": "infeasible_placement", "detail": str(exc)})
            except KeyError as exc:
                self._send_json(404, {"error": "missing_resource", "detail": str(exc)})
            except Exception as exc:
                self._send_json(400, {"error": "bad_request", "detail": str(exc)})

        def log_message(self, format: str, *args: Any) -> None:
            return

    return Handler


_LOCK_FDS: list[int] = []


def _acquire_single_writer_lock(db_path: str) -> None:
    """One writer process per data dir (SQLite auth/nonce/rate tables)."""
    if db_path in (":memory:", ""):
        return
    import fcntl
    lock_path = os.path.join(os.path.dirname(os.path.abspath(db_path)), ".rvp-node.lock")
    fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        raise ValueError(
            f"another node process already owns {lock_path}; refusing second writer"
        ) from exc
    _LOCK_FDS.append(fd)


def create_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    db_path: str = "rvp_pap_node.db",
    auth_token: str | None = None,
    seed_demo: bool = False,
    tls_cert: str | None = None,
    tls_key: str | None = None,
) -> tuple[ThreadingHTTPServer, PublicApiState]:
    token = auth_token if auth_token is not None else (os.environ.get("RVP_API_TOKEN") or None)
    _acquire_single_writer_lock(db_path)
    state = PublicApiState(db_path=db_path, seed_demo=seed_demo)
    if token:
        state.auth.bootstrap_from_env_token(token)
    if host not in ("127.0.0.1", "localhost", "::1") and not state.auth.has_any_token():
        raise ValueError(
            f"refusing to bind {host} without authentication: set RVP_API_TOKEN "
            "(bootstrap) or create scoped tokens first (ADR-019)"
        )
    server = ThreadingHTTPServer((host, port), make_handler(state, auth_token=token))
    tls_cert = tls_cert or os.environ.get("RVP_TLS_CERT")
    tls_key = tls_key or os.environ.get("RVP_TLS_KEY")
    if tls_cert and tls_key:
        from .tlsutil import cert_fingerprint, server_ssl_context
        ctx = server_ssl_context(tls_cert, tls_key)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        state.tls_fingerprint = cert_fingerprint(tls_cert)
    return server, state


def main() -> None:
    parser = argparse.ArgumentParser(description="RVP/PAP v0.5 local node REST server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--db", default="rvp_pap_node.db")
    parser.add_argument("--seed-demo", action="store_true",
                        help="seed demo node/artifact data (off by default since v0.3)")
    parser.add_argument("--tls-cert", default=None, help="TLS certificate PEM (or RVP_TLS_CERT)")
    parser.add_argument("--tls-key", default=None, help="TLS private key PEM (or RVP_TLS_KEY)")
    parser.add_argument("--broadcast", action="store_true",
                        help="broadcast signed service announcement on LAN (UDP) for discovery")
    parser.add_argument("--advertise-url", default=None,
                        help="API URL to put in the signed announcement (default http(s)://host:port)")
    args = parser.parse_args()
    server, state = create_server(
        args.host, args.port, args.db, seed_demo=args.seed_demo,
        tls_cert=args.tls_cert, tls_key=args.tls_key,
    )
    scheme = "https" if state.tls_fingerprint else "http"
    auth_note = "scoped-token auth on" if state.auth.has_any_token() else "localhost-only, no auth"
    print(f"RVP/PAP v0.5 node API listening on {scheme}://{args.host}:{server.server_address[1]} "
          f"(signer={state.signer.algorithm}/{state.node_signer_id}, {auth_note})")
    if state.signer.algorithm == "ed25519":
        print(f"identity fingerprint: {identity_fingerprint(state.signer.public_key_hex)}")
    broadcaster = None
    if args.broadcast:
        from .discovery_announce import AnnouncementBroadcaster
        advertise = args.advertise_url or f"{scheme}://{args.host}:{server.server_address[1]}"

        def make_ann():
            return make_announcement(
                signer=state.signer, signer_id=state.node_signer_id,
                api_url=advertise,
                trust_scopes=tuple(sc["scope"] for sc in state.memory.list_scopes()),
            )

        broadcaster = AnnouncementBroadcaster(make_ann)
        broadcaster.start()
        print(f"broadcasting signed service announcement for {advertise} (UDP discovery)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        if broadcaster:
            broadcaster.stop()
        server.server_close()
        state.store.close()


if __name__ == "__main__":
    main()
