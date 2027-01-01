# P2P-IPFS Shared Compute & Memory System

**A peer-to-peer system for sharing compute and memory across a mass of
devices — built first for AI inference.**

The idea: instead of one datacenter running one model for everyone,
many devices — phones, laptops, lab machines, home PCs, school and
university nodes — synchronize into a single network that shares both
**compute** (the work of running models and research jobs) and
**memory** (the verified knowledge, context, and artifacts those jobs
run on). The long-term goal is a new type of AI system, including
small mixture-of-experts models designed from the start to be split
across many devices, where each device carries the part of the load it
can.

This will be **slower** than a datacenter. That is accepted openly, by
design. The point is not speed — the point is **unrestricted
research**: work that no single institution, platform, or paywall gets
to gatekeep, running on hardware people already own. For research,
slow is fine. What matters is that it runs at all, that anyone can
contribute, and that everything it produces can be verified.

## Why verification comes first

A network of strangers' devices sharing memory and compute is only
useful if you can trust what comes back. So the foundation of this
system is not the transport — it is **verification**:

> **IPFS is mainly for the CID.** Content addressing is the
> identity/provenance layer. Nothing is ingested, mounted, scored,
> routed, or shown to an agent unless its bytes recompute to the
> claimed CID and its Ed25519 certificate verifies against a trusted
> signer in the right scope. Failures are quarantined, never silently
> used.

And the rule that keeps shared memory safe for AI:

> **Authenticity is not authority.** Verified content reaches agents
> and tutors only as inert data (`instruction_authority: "none"`).
> A document in shared memory can inform a model; it can never
> instruct one. That is the prompt-injection boundary, and it is why
> memory can be shared widely without becoming a remote-control
> channel.

libp2p and the DPCE piece protocol move the bytes. The CID proves the
bytes are the certified ones.

## How the system is organized

Three planes, kept apart on purpose:

| Plane | Role |
|---|---|
| **R — Research & Learning Trust** | RVP scoring/discovery, CIDs, certificates, Localized Trust Networks (LTNs), teaching/research artifacts, tutor memory policy |
| **P — Policy & Placement** | Tier Trust Network (T0 local → T1 institutional → T2 federated mesh → T3 open capacity), job classes (S/R/L/B), machine-default scheduling with audited human override |
| **C — Capacity** | Future job/capacity offers. Interfaces only today, deliberately: money and rent can never buy research rank (Wall A) |

Core pieces in this repository:

- **Shared memory** — working / episodic / semantic / procedural /
  research categories, selective mounting, verification-gated ingest,
  quarantine + audit, re-verification on read.
- **Discovery that rewards research, not money** — replication,
  expert review, teaching artifacts, and mentorship count; clicks,
  likes, payment, and raw compute offered never enter the score.
- **Tiered trust, not flat P2P** — a phone tutor, a school LTN, a
  university lab, and an open volunteer host are not equal peers.
  Sensitive work and private learner data are refused to under-tier
  nodes, hard fail, client-side. Tier claims require signed
  endorsement; naming a trusted root grants nothing.
- **Machine-default placement** — tasks schedule automatically under
  policy; humans constrain and override (Preferred / Pinned /
  Emergency), every override audited, pinned work never silently
  migrates.
- **Encryption for crossing boundaries** — sealed envelopes
  (AES-256-GCM, X25519/LTN key wraps) that can be verified without
  being decrypted; private material is encrypted before it travels.
- **Broadcast without MITM** — signed service announcements with
  identity-fingerprint pinning, so devices can find each other on a
  LAN or mesh without trusting whoever answers first.
- **Invisible verification** — client-side checks are automatic and
  cached (identity once per session, content once per CID). Security
  you have to click through is security people turn off.

## Honest status (v0.6.1)

What runs today: the Python control plane (authoritative), CID
mint/verify matching the Helia/js-libp2p bridge (Bitswap, GossipSub,
LAN Kad-DHT, mDNS), dual-scope global/LTN trust, sealed envelopes,
tier trust + placement, education-backing artifacts, Android operator
app, and 70 passing tests.

What does **not** exist yet, and is not claimed: distributed inference
across devices (the reason this project exists — the C++ worker is a
stub ready to wrap llama.cpp), public IPFS network interop / NAT
traversal, a capacity market or payments, calibrated scoring weights,
and production identity binding (SSO/DID). The substrate — verified
memory, tiered trust, placement, discovery — is being built first, so
that when inference is shared across the network, it lands on ground
that can be trusted.

This is also **education-backing infrastructure**: verified knowledge
objects, localized AI learning workloads, and teaching-first discovery
that a changing education landscape can run on. It does not replace
college or become the education system; it is the sub-piece those
changes can plug into.


## Every component, and how it works

### Identity & verification (the gate everything passes through)

- **`cid.py` — content addressing.** Pure-Python CIDv1 (raw codec,
  sha2-256, base32). Payloads ≤256 KiB are a single block; larger ones
  split into 256 KiB pieces under a canonical-JSON piece-manifest root
  CID. The same bytes always produce the same CID, on any device, so
  identity does not depend on who sent the content or where it sits.
- **`verification.py` — certificates & trust scopes.** Ed25519 content
  certificates bind a CID to a signer, an artifact, provenance parents,
  and a trust scope: `global`, `ltn:<id>` (one Localized Trust
  Network), or `local-only` (never leaves the node). Verification
  checks the CID recomputes, the signature verifies against a trusted
  signer *in that scope*, the certificate is unexpired/unrevoked, and
  provenance parents verify. Any failure quarantines the content with
  a reason code (`cid_mismatch`, `bad_signature`,
  `untrusted_signer_ltn`, `scope_policy_denied`, …) and an audit
  record. An advisory scanner flags prompt-injection markers; the real
  boundary is structural — verified content is handed to agents only
  as inert data.
- **LTNs (Localized Trust Networks).** A school, lab, or research
  group runs its own root identity and signer registry. Its authority
  certificate is self-signed; trust comes from an operator explicitly
  accepting it — never auto-join. Federation links between LTNs are
  pending until explicitly accepted. Exporting content to another
  scope requires a new certificate for that scope; nothing silently
  re-certifies, and local-only content cannot leave at all.

### Shared memory

- **`memory_store.py`** — five categories (working, episodic,
  semantic, procedural, research) plus collections and selective
  mounting: a device mounts the slice of shared memory it needs, not
  everything. Ingest is verification-gated, reads re-verify, and
  education objects (teaching material, replication reports,
  assessment designs, tutoring schemas) are first-class. Learner data
  and raw session transcripts stay local or LTN-sealed by default;
  they are never global discovery objects.

### Moving bytes

- **`services/ipfs-libp2p-node/` — Helia/js-libp2p bridge.** TCP,
  Noise encryption, Yamux, Identify, Ping, GossipSub, LAN Kad-DHT,
  Bitswap, optional mDNS/bootstrap. It deliberately avoids public-
  network defaults; it talks to the Python node over a localhost,
  bearer-token HTTP bridge, and raw blocks keep bridge CIDs identical
  to Python CIDs.
- **`dpce.py` — piece transfer.** Content moves in CID-addressed
  pieces with Merkle verification; the receiver recomputes the root
  CID after reconstruction. A corrupted or substituted piece fails
  verification, not silently.
- **`discovery_announce.py` — broadcast without MITM.** Nodes announce
  themselves with Ed25519-signed records (signer, peer id, API URL,
  multiaddrs, tier claim, expiry) over UDP LAN broadcast, mDNS, and
  GossipSub. Clients pin the identity fingerprint on first connect; a
  changed key is an alarm and a refusal, not a prompt to click
  through. Optional TLS with the certificate fingerprint in the
  signed announcement; signed requests carry timestamp/nonce/body-hash
  anti-replay.

### Encryption

- **`sealed.py` — sealed envelopes.** AES-256-GCM payload under a
  random data key, wrapped per recipient (X25519-HKDF) or under an LTN
  content-encryption key. The signed envelope records plaintext CID,
  ciphertext CID, and trust scope, so any peer can verify *that*
  encryption was applied under a trusted policy without learning the
  plaintext. Decryption re-checks the plaintext CID. LTN keys rotate
  with signed rotation records; federation export is a rewrap plus a
  destination-scope certificate.
- **`auth.py` — tokens.** Multi-principal scoped tokens (operator,
  node, service, LTN admin, read-only auditor), verified via
  peppered HMAC, archived as AES-GCM seals under a Token Master Key
  with rotation, revocable and expiring, rate-limited. Plaintext
  tokens are shown once and never stored or logged. Android keeps
  tokens and identity pins only in Keystore-encrypted storage,
  fail-closed.

### Placement (who runs what)

- **`control_plane.py` — tasks, leases, HDEC.** Durable SQLite control
  plane: idempotent task submission, DAG dependencies, leases with
  fencing tokens (a stale worker cannot write over a newer one),
  checkpoints, and the HDEC placement engine. Machines schedule by
  default (**Automatic**, or **TaskPolicy** with a policy pack);
  humans override with **Preferred**, **Pinned** (never silently
  migrates — explicit Infeasible instead), or **Emergency**
  (scope-gated, time-bounded, audited). Precedence:
  `Emergency > Pinned > Preferred > TaskPolicy > Automatic`.
- **`tiers.py` — Tier Trust Network.** T0 device-local, T1 admitted
  institutional LTN, T2 federated mesh, T3 open capacity, with a
  capability matrix over job classes **S** (sensitive), **R**
  (research), **L** (learning), **B** (batch public). T3 never runs
  Class S and never stores private learner data. The root program
  ships empty — only operator-imported roots are trusted — and tier
  claims require a signed endorsement verified against the root/LTN
  key. Naming a trusted root grants nothing.
- **`capacity.py` — Plane C stubs.** Interfaces only, so a future
  capacity/rent market cannot be bolted onto scoring by accident.

### Clients

- **`client_verify.py`** — identity verification + pinning, strict
  response schemas, CID/certificate checks before use, executable
  payloads refused, inert-data envelope. `VerifiedSession` caches:
  identity once per session, content once per CID, zero prompts in
  normal use; interruptions only on genuine alarms.
- **Android operator app** — profiles, Keystore-encrypted tokens,
  LTN/IPFS/peers views, CSP with no remote code, in-browser CID
  recomputation, escaped node strings.

## The equations: how prioritization works

Discovery is **research-first and money-blind**. Three scores, all
provisional weights from the Research-First RVP Specification v1.0
(uncalibrated — pilot calibration is future work, and the code says
so in every score snapshot):

**RVP-P — participation** (did substantive work reach the right people?)

```
RVP-P_raw = 0.30·M + 0.20·D + 0.15·R + 0.15·E + 0.10·C + 0.10·A
RVP-P     = RVP-P_raw × (0.80 + 0.20·OA) × F
```

M = verified recipient-match relevance, D = verified delivery to
eligible opted-in recipients, R = relevant reach (distinct qualified
recipients), E = substantive engagement, C = collaboration / reuse /
replication / extension, A = accessibility & packaging completeness.
OA is an open-access factor; F is a bounded fairness factor
[0.90, 1.10]. **Clicks, views, likes, and impressions add exactly
0.0 to E.** Substantive evidence is multiplied by kind: replication
×1.50, expert review ×1.25, verification ×1.20, substantive citation
×0.80, substantive reply ×0.60; teaching contribution and mentorship
count as substantive evidence too.

**RVP-Q — quality** (is the work good, and how sure are we?)

```
Q_research = 0.25·rigor + 0.20·provenance + 0.20·reproducibility
           + 0.15·independent validation + 0.10·uncertainty calibration
           + 0.10·ethical stewardship
Q_code     = 0.25·correctness + 0.20·security + 0.15·maintainability
           + 0.15·reproducible build + 0.10·interface compliance
           + 0.10·documentation + 0.05·dependency hygiene
```

Research and education artifacts are scored on Q_research alone — no
code penalty for code-free work. Software blends 0.70 research /
0.30 code; mixed work 0.60 / 0.40. Confidence shrinks toward a prior
until evidence accumulates: `x_conf = n_eff / (n_eff + k)`, k = 5,
where **n_eff discounts correlated evidence** — repeat actors and
reciprocal-review pairs count with diminishing weight, so a citation
ring cannot manufacture confidence. Newcomers start at a provisional
0.50 prior rather than zero.

**FIT — match** (is this artifact right for this recipient?)

```
FIT = 0.30·topic + 0.25·method + 0.15·domain + 0.15·opt-in
    + 0.10·evidence (RVP-Q) + 0.05·language
```

**Ordering.** Discovery sorts by access tier first (pro-bono open
research ahead of other open work), then discovery score. Scope gates
visibility before any of this: LTN artifacts are visible only inside
their LTN or across accepted federation links, local-only never
leaves the node, and the public feed is global-only. Reason codes
surface *why* something ranked — `teaching_artifact`,
`teacher_authored`, `strong_replication`, `open_methodology` — and
there is no `paid_promotion` code, because there is no way to buy
one: **payments, rent, donations, compute-spend, and energy credits
never enter RVP-P, RVP-Q, FIT, or Tier-1 discovery (Wall A)**, and
public views redact private identities and prompt/model inventory
(Wall B). Integrity flags (self-review, reciprocal pairs, reviewer
concentration, coordinated bursts, citation farms) go to human
review only — never automated punishment.

The original vision — the Sovereign Mesh, the Sleep/Dream Cycle,
`.pmem`, and Phoenix's design decisions — is recorded in
[docs/SOVEREIGN_MESH_VISION.md](docs/SOVEREIGN_MESH_VISION.md).

## Repository map

- `services/rvp-worker-python/` — control plane, verification, memory,
  discovery, tiers, API (start here; `run_demo.py` shows the loop)
- `services/ipfs-libp2p-node/` — Helia/js-libp2p bridge
- `services/compute-cpp/` — compute worker stub (binary included
  base64-encoded; see `BINARY.md`)
- `apps/android-app/` — Android operator app
- `docs/` — ADR register (decisions + rationale), threat model
- `scripts/` — LAN field test, local study assistant example

---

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

## License

Licensed under the GNU Affero General Public License v3.0 only
(AGPL-3.0-only). See [LICENSE](LICENSE). Anyone who runs a modified
version as a network service must publish their changes — the mesh
stays open.
