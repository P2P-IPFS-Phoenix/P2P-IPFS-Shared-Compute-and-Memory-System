# `p2p-ipfs-rvp-pap` (v0.6.1)

Unifies the **P2P-IPFS Shared Compute & Memory System** (Dec 21, 2026 plan),
**Research-First RVP v1.0** (Handoff v2.0 + Tech Spec v1.0), and **PAP v1.0**
polyglot addendum in a single authoritative repository.

**Design intent (Phoenix, 2026-12-30): IPFS is mainly for the CID.**
Content addressing is the identity/provenance layer; Content Address
Verification is the gate — nothing is ingested, mounted, scored, routed or
shown to an agent unless its bytes recompute to the claimed CID and its
Ed25519 certificate verifies against a trusted signer. Verified content is
still only inert data to an agent (`instruction_authority: "none"`), which
is the prompt-injection boundary. libp2p/DPCE move the bytes.

## What this is / is not for education

This is **education-backing infrastructure**: verified knowledge objects,
tiered trust, localized AI learning workloads, and research/teaching-first
discovery that a changing education landscape can run on. It is **not**
the whole education system, does not replace college by fiat, and does not
reform accreditation, law, or culture by itself. AI-driven local learning
is supported (Class L workloads, local-first learner memory); teachers and
science are prioritized over money in discovery; any future capacity
market stays in a separated plane and cannot buy rank.

## What's New in v0.6

- **Plane split R/C/P (ADR-024):** Research & Learning Trust, Policy &
  Placement implemented; Capacity is interfaces only, no score writes.
- **Tier Trust Network (ADR-025):** T0 local / T1 institutional LTN /
  T2 federated mesh / T3 open capacity, capability matrix enforced in
  scheduler + client, root program ships empty, unverified tier claims
  downgrade to T3, clients hard-refuse Class S to under-tier nodes.
- **Machine-default placement (ADR-026):** Automatic/TaskPolicy default,
  job classes S/R/L/B, Preferred/Pinned/Emergency as audited human
  overrides (Emergency needs `override:emergency`, expires; Pinned never
  silent-migrates).
- **Education artifacts (ADR-027):** teaching material, replication
  reports, assessment design, tutoring schemas; teaching/mentorship
  evidence; discovery reason codes without paid promotion; learner data
  local/LTN-sealed by default; local study assistant example.

## What's New in v0.5

- **Token encryption (ADR-021):** peppered HMAC verification (clean break
  from v0.4 bare SHA-256 — re-mint tokens), AES-GCM token seals under a
  Token Master Key with dual-key rotation, token-binding anti-replay
  header, bootstrap warning + `POST /tokens/revoke-bootstrap`, durable
  SQLite nonces/rate limits, single-writer lock. Android tokens+pins only
  in Keystore encrypted prefs, fail-closed.
- **Verifiable sealed envelopes (ADR-022):** AES-256-GCM + X25519/LTN-CEK
  wraps, plaintext+ciphertext CIDs, scope-certified seals verifiable
  without decrypting, LTN CEK rotation, federation = rewrap +
  destination-scope cert. Classical crypto only.
- **Client-side verification / RCE minimization (ADR-023):** identity pin
  before trust, strict response schemas, CID/cert/envelope verification
  before use, executable payloads refused, inert-data-only handoff,
  bridge bytes re-verified client-side, Android CSP + in-browser CID check. Verification is automatic and cached (`VerifiedSession`: identity once per session, content once per CID, zero prompts in normal use — interruptions only on genuine alarms).
- **Federation links** from authority certificates are pending until an
  operator explicitly accepts each one (audited).
- Honesty: **Android device verification pending** until APK field test;
  **multi-node sealed-envelope field test pending**. Python control plane
  remains authoritative; Rust skeleton unchanged.

## What's New in v0.4

- **Dual-scope trust: global mesh + Localized Trust Networks (ADR-018).**
  Colleges/businesses/labs/neighborhoods run their own LTN (own root key,
  authority certificate, member registry) alongside — or instead of — the
  global mesh. Certificates carry `trust_scope`/`ltn_id`/expiry (v0.3 certs
  still verify); cross-scope acceptance needs an explicit signed federation
  link; `local-only` never federates; revocation/expiry checked at the gate
  with distinct quarantine reason codes. A college LTN can run fully private
  while the same node accepts global certificates only if configured.
- **Multi-principal scoped tokens (ADR-019).** Principals + multiple
  hashed, scoped, revocable tokens replace the single shared secret
  (`RVP_API_TOKEN` is now a bootstrap/migration aid — mint scoped tokens,
  revoke it). Rate limits (429) + body bounds (413). Android: multiple
  profiles, Keystore-encrypted token storage.
- **Broadcast discovery with MITM defence (ADR-020).** Signed service
  announcements over UDP LAN broadcast / libp2p mDNS / gossipsub;
  identity-fingerprint pinning (key change = alarm + refuse); optional TLS
  with announced fingerprint; Ed25519 signed requests with anti-replay.
  People can broadcast/find the service; a MITM cannot impersonate it.
- **Python control plane is authoritative for v0.4**; Rust remains a
  future-port skeleton (no dual-write).
- **LTN-aware discovery routing:** artifacts carry a trust scope; LTN
  artifacts are discoverable only inside their LTN (or via a federation
  `discovery` link), `local-only` never leaves the node, and the public
  feed is global-only (`GET /discovery?scope=ltn:<id>` requires operator
  auth). Scope gates visibility only — never scores (Wall A).
- **Two-device LAN field test:** `scripts/lan_field_test.py`
  (`--listen` for broadcast announcements, `--node URL --token …` for the
  full check incl. MITM pin alarm + LTN isolation + tamper quarantine,
  `--self-test` for loopback).

## What's New in v0.3

- **Real IPFS CIDs everywhere** (`rvp_worker/cid.py`): CIDv1 raw blocks,
  piece-manifest roots for large payloads, offline mint/parse/verify.
  v0.2's local `sha256-<merkle>` IDs are gone; DPCE manifests, artifacts
  (`content_ref` must be a valid CID) and certificates are CID-addressed.
- **Content Address Verification** (`verification.py` + `memory_store.py`):
  signed certificates (themselves CID-addressed), trusted-signer registry,
  provenance-chain verification, quarantine + audit on failure,
  re-verification on every memory read, selective collection mounting,
  injection-marker flagging inside an inert-data agent envelope.
- **Real IPFS + libp2p node** (`services/ipfs-libp2p-node`, Helia +
  js-libp2p): peer identity (persistent seed), TCP/Noise/Yamux, Identify,
  Ping, GossipSub discovery announcements, LAN Kad-DHT provider records,
  bitswap block exchange — behind a localhost token-auth bridge. Python
  talks to it via `rvp_worker/ipfs_adapter.py` and `/ipfs/*` API routes.
  Bridge CIDs match Python-minted CIDs byte-for-byte (tested).
- **Security hardening:** API bearer-token auth on writes/operator reads,
  non-localhost bind without token refused, CORS allowlist (no more `*`),
  demo seeding off by default, `/health` no longer leaks the DB path,
  crypto fail-closed (`cryptography` is a declared dependency; HMAC is
  explicit dev-only and never a certificate), persistent Ed25519 node
  identity (`RVP_SIGNER_KEY_PATH`).
- **Scoring aligned to SPEC v1.0** (ADR-017): exact RVP-P/RVP-Q/FIT/
  DISCOVERY equations, lexicographic tier priority, `n_eff` discounting
  for correlated/COI/reciprocal evidence, anti-gaming flags
  (`integrity.py` — flags for human review, never automated punishment).
- **Android operator v0.3:** API-token field, IPFS/peers/quarantine tab,
  onclick-injection fix.

## Status Table (Honest Verification)

| Component | Status | Verification |
|---|---|---|
| `services/rvp-worker-python/` | Implemented & runnable | **70 tests passed** + 1 live bridge integration test (opt-in) |
| `services/ipfs-libp2p-node/` | Implemented (Helia/libp2p) | **Two-node test passed**: add on A, dial, fetch by CID on B via bitswap (small + 700 KB), gossipsub, auth |
| `run_demo.py` | End-to-end demo | Passed incl. CID verification + tamper quarantine |
| `services/compute-cpp/` | Compiled C++17 stub CLI | Verified via subprocess; still a stub ready to wrap `llama.cpp` |
| `services/control-plane-rust/` | Zero-dep Rust skeleton | **Untested** (no `cargo` in build VM); Python is the real control plane |
| `apps/operator-ui-ts/` | TS component wired to REST | **Not a runnable app** (no bundler/entry); typecheck only |
| `apps/android-app/` | Kotlin WebView operator | **APK not built here** (no Java/Gradle in VM); CI builds debug APK |

Not implemented / not claimed: distributed inference across devices,
public-IPFS-network/NAT/relay interop, economics/payments, production
identity binding (SSO/ORCID/DID), calibrated RVP weights (pilot pending),
semantic/vector retrieval over shared memory.

## Quickstart

```bash
# 1. IPFS/libp2p bridge node
cd services/ipfs-libp2p-node && npm install
RVP_IPFS_BRIDGE_TOKEN=bridge-secret RVP_IPFS_DATA_DIR=./data npm start

# 2. Python control plane + RVP + verification gate
cd services/rvp-worker-python && pip install -e .
RVP_IPFS_BRIDGE_TOKEN=bridge-secret RVP_API_TOKEN=operator-secret \
  RVP_SIGNER_KEY_PATH=./node-identity.key \
  python3 run_node.py --host 127.0.0.1 --port 8080

# Tests / demo
python3 -m unittest discover -s tests -v
python3 run_demo.py
cd ../ipfs-libp2p-node && npm test
```

LAN use: bind the Python node to your LAN address **with** authentication
configured (it refuses otherwise), set
`RVP_LIBP2P_LISTEN=/ip4/0.0.0.0/tcp/4001` (+ `RVP_LIBP2P_MDNS=1`) on the
bridge, and run the node with `--broadcast` so people can discover it.
Discovery is safe to broadcast: announcements are signed and clients pin
the identity fingerprint. For LAN deployments prefer `--tls-cert/--tls-key`
(self-signed is fine — the fingerprint is announced in the signed record)
or signed-request auth, so no reusable token crosses the wire in cleartext.

## Non-Negotiable Defaults & Invariants (`docs/ADR_REGISTER.md`)

- **CID verification gate (ADR-015):** unverified content is quarantined,
  never mounted/scored/routed/shown to an agent. Authenticity ≠ authority.
- **CID ≠ encryption ≠ authorization (ADR-012):** encrypt private payloads
  (AES-256-GCM) before certifying/distributing.
- **Economic & Root-Kit air-gap (ADR-005):** payments/compute/telemetry
  never influence RVP-P, RVP-Q, or Tier 1 routing.
- **Redacted public APIs (ADR-009):** private recipient identities and
  LLM/model/agent/prompt inventory are stripped.
- **HDEC & fencing (ADR-003/004):** pinned tasks never silently migrate;
  stale workers are rejected and audited.
- **Provisional parameters (ADR-008/017):** spec equations implemented
  exactly; weights remain uncalibrated pending pilot (OQ-009).
