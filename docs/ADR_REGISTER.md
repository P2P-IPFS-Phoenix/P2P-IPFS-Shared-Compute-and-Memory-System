# Architecture Decision Register (ADR)

Every entry uses exactly one status label from:
- `CONFIRMED USER DECISION`
- `USER GOAL/CONSTRAINT`
- `PROPOSED DESIGN`
- `RESEARCH FACT`
- `OPEN QUESTION`
- `UNVERIFIED/REQUIRES VALIDATION`

---

### ADR-001: Multi-Language Polyglot Architecture
- **Label:** `CONFIRMED USER DECISION`
- **Decision:** Adopt the polyglot stack from the PAP v1.0 addendum:
  - **Rust:** Control plane & systems core (orchestration, DAG state machine, scheduling, leases, retries, HDEC policy, authN/authZ, audit events, resource registry).
  - **C++:** Process-isolated compute/inference adapters around mature runtimes (e.g., `llama.cpp`). No custom GPU kernels or unsafe FFI before profiling.
  - **Python:** Isolated AI/research workers, RVP scoring/discovery engine, LLM/model-provider adapters, evaluation harnesses (pinned dependencies).
  - **TypeScript:** Human operator dashboard, task/DAG/HDEC override & approval UI, redacted discovery & audit views.
  - **Go:** Conditional only if existing IPFS/libp2p integration justifies maintaining a Go adapter.
- **IPC & Observability:** gRPC + Protobuf internally, HTTPS/JSON publicly, OpenTelemetry for structured traces/metrics.

---

### ADR-002: Database Strategy Reconciliation (SQLite vs. PostgreSQL)
- **Label:** `PROPOSED DESIGN`
- **Context:** The PAP v1.0 addendum proposes PostgreSQL; parent Dec 21, 2026 infrastructure docs specify SQLite.
- **Decision:** Adopt a **SQLite-first** metadata and checkpoint repository for edge/local nodes and the v0.1 starter prototype, behind a clean Rust `StorageBackend` trait/repository interface. Dedicated multi-operator coordinator deployments may plug in **PostgreSQL** via the same interface without changing control-plane domain logic.
- **Consequences:** Single-node deployments remain zero-dependency and portable; coordinator deployments gain concurrent transactional scaling when needed.

---

### ADR-003: HDEC Five-Tier Precedence
- **Label:** `CONFIRMED USER DECISION`
- **Decision:** Preserve the strict 5-tier HDEC precedence order:
  `Emergency > Pinned > Preferred > TaskPolicy > Automatic`
- **Pinned Invariant:** A `Pinned` task **must never silently migrate** to another node if its target node is unavailable or lacks capability. The scheduler must return an explicit `Infeasible(reason)` outcome for human review or explicit override.

---

### ADR-004: Level 1 Workflow Checkpoints, Leases, Heartbeats & Fencing Tokens
- **Label:** `CONFIRMED USER DECISION`
- **Decision:** Execution workers receive time-bounded leases with periodic heartbeats and a strictly increasing monotonic `fencing_token`. Any checkpoint or completion write presenting a `fencing_token` lower than the current lease token is rejected as a stale-worker write. Level 1 portable workflow checkpoints capture serializable step state independently of runtime internals.

---

### ADR-005: Separate `RVP-P` and `RVP-Q` with Hard Economic & Telemetry Isolation
- **Label:** `USER GOAL/CONSTRAINT`
- **Decision:** Keep participation/process (`RVP-P`) and quality (`RVP-Q`) strictly separate. Exclude Bitcoin Lightning, donations, subscriptions, sponsor payments, compute power, and Root Kit operational telemetry from all RVP scoring, `FIT(a,r)`, `DISCOVERY(a,r)`, and Tier 1 routing.

---

### ADR-006: Zero Engagement Credits for Passive Vanity Metrics
- **Label:** `CONFIRMED USER DECISION`
- **Decision:** Clicks, views, likes, and impressions contribute **0** points to substantive engagement (`E`). Only signed, auditable substantive events (replication, peer review, verification, citation, substantive reply) may contribute.

---

### ADR-007: Artifact-Type Composition & Zero Code Penalty for Research
- **Label:** `CONFIRMED USER DECISION`
- **Decision:** Code-free `research` artifacts are evaluated solely on `Q_research` with zero code penalty. Only `software` and `mixed` artifacts invoke the `Q_code` rubric.

---

### ADR-008: Provisional RVP Quantitative Parameters
- **Label:** `UNVERIFIED/REQUIRES VALIDATION`
- **Decision:** All RVP v1.0 numeric parameters are explicitly marked **provisional pending pilot calibration**:
  - `OA ∈ [0, 1]` (open-access factor)
  - `F ∈ [0.90, 1.10]` (bounded fairness adjustment)
  - `k = 5` (Bayesian shrinkage prior strength for `x_conf`)
  - `RVP-P` and `RVP-Q` component weights, `FIT(a,r)` weights (`TS/ME/AD/IP/EV/LA`), and `mixed` artifact `Q_research`/`Q_code` blend weights.
- **Guardrail:** Rubric and parameter versions are stored alongside every computed score so pilot recalibration triggers deterministic recomputation without overwriting historical snapshots.

---

### ADR-009: Privacy Redaction & Security Boundaries Outside Prompts
- **Label:** `USER GOAL/CONSTRAINT`
- **Decision:**
  - Public APIs strictly redact private recipient identities and all LLM/agent/model/prompt inventory details.
  - IPFS CIDs are content identifiers, never encryption or authorization. Private content must be encrypted before distribution.
  - Wallet seeds, private keys, and credentials never enter LLM prompts.
  - Budgets and policy gates are enforced outside prompts in deterministic Rust code.

---

### ADR-010: Single Authoritative Repository & Multi-Agent Workflow
- **Label:** `CONFIRMED USER DECISION`
- **Decision:** Maintain one authoritative monorepo (`p2p-ipfs-rvp-pap`) using ADRs and explicit task contracts across coding agents:
  - **ChatGPT/Codex:** Architect / integrator
  - **Grok:** Independent reviewer
  - **Muse:** Bounded implementation / prototyping

---

### ADR-011: Event Signing Strategy — Ed25519 with Swappable HMAC Fallback
- **Label:** `PROPOSED DESIGN`
- **Context:** Real asymmetric signatures are required for RVP Artifact Manifests and Evidence Events without making local developer/CI runs brittle if `cryptography` is absent.
- **Decision:** Define a swappable `Signer` interface (`services/rvp-worker-python/rvp_worker/crypto.py`). When Python `cryptography` is installed (verified `38.0.4` in packaging VM), default to real **Ed25519** keypairs & signatures. When unavailable, fall back cleanly to `HmacFallbackSigner` (`prototype-hmac-sha256`).
- **Consequences:** All v0.2 VM verification runs use real Ed25519; environments lacking `cryptography` still execute deterministically behind the same contract.

---

### ADR-012: Pre-Distribution Encryption & Local DPCE Content IDs
- **Label:** `PROPOSED DESIGN`
- **Decision:** Local DPCE manifests identify content via `sha256-<merkle_root>` (explicitly tagged `local_content_id_not_encryption`, NOT an IPFS CID claiming network pinning or access control). Private payloads must be encrypted before chunking via `PreDistributionEncryptor` (AES-256-GCM when `cryptography` is installed; otherwise delegate to an external OpenSSL AEAD wrapper).
- **Consequences:** Enforces the invariant that CIDs/digests never serve as encryption or authorization.

---

### ADR-013: SQLite-First Single-Node Runtime & Stdlib HTTP Control Plane API
- **Label:** `PROPOSED DESIGN`
- **Decision:** v0.2 ships a zero-external-daemon runnable node using stdlib `sqlite3` (WAL mode, foreign keys) and stdlib `ThreadingHTTPServer`. All PAP tasks persist the 5 memory categories (`working`, `episodic`, `semantic`, `procedural`, `research`), `idempotency_key`, DAG `depends_on_task_ids`, monotonic `fencing_token`, HDEC overrides, Level 1 checkpoints, and append-only `audit_log`.
- **Consequences:** Single-command local startup (`python3 run_node.py`) with durable crash recovery; PostgreSQL remains optional for future dedicated coordinator deployments per ADR-002.

---

### ADR-014: C++17 Process-Isolated Worker Protocol (JSON-Lines over stdin/stdout)
- **Label:** `PROPOSED DESIGN`
- **Decision:** `services/compute-cpp/pap_compute_worker` implements a stdlib-only C++17 CLI binary speaking a simple JSON-line protocol (`capabilities`, `health`, `execute_task`) over stdin/stdout with explicit timeout/budget enforcement and zero custom GPU kernels.
- **Consequences:** Ready to wrap `llama.cpp` behind strict process isolation once the target runtime (OQ-005) is finalized.

---

### ADR-015: IPFS Is Mainly for the CID — Content Address Verification (v0.3)
- **Label:** `CONFIRMED USER DECISION` (Phoenix, 2026-12-30: "IPFS is mainly for the CID" / "The Content Address Verification to make sure there is no prompt injection and everything is certified verifiable")
- **Decision:** IPFS content addressing is the identity/provenance layer, not primarily the transport. Every artifact, memory object, DPCE manifest and certificate is addressed by a real CIDv1 (`rvp_worker/cid.py`, raw codec, sha2-256; large payloads use a piece-manifest root CID). Nothing is ingested, mounted, scored, routed or shown to an agent unless (1) bytes recompute to the claimed CID, (2) an Ed25519 certificate binding CID→manifest verifies against the local trusted-signer registry, and (3) provenance parents are themselves certified. Failures are quarantined with reasons + audit (`rvp_worker/verification.py`, `memory_store.py`).
- **Prompt-injection boundary:** Authenticity is not authority. Verified content reaches agents only as an inert-data envelope (`instruction_authority: "none"`); instruction-like markers are flagged for audit, but the defence is structural — only operator-signed, HDEC-audited task contracts direct work. Unverified content never reaches an agent.
- **Supersedes:** ADR-012's local `sha256-<merkle_root>` IDs (removed) and ADR-011's silent HMAC fallback (now fail-closed; `cryptography` is a declared dependency, HMAC is explicit dev-only and never a certificate). CID ≠ encryption ≠ authorization still holds: encrypt private payloads before certifying/distributing.

### ADR-016: libp2p/Helia Bridge as the M13 Transport Adapter (v0.3)
- **Label:** `PROPOSED DESIGN` (resolves OQ-008 for the prototype: no Go adapter needed)
- **Decision:** `services/ipfs-libp2p-node` (Node, Helia + js-libp2p: TCP, Noise, Yamux, Identify, Ping, GossipSub, Kad-DHT) owns peer identity, discovery, bitswap block exchange and pubsub behind a localhost, token-authenticated HTTP bridge. The Python control plane talks to it via `rvp_worker/ipfs_adapter.py`. DPCE remains the piece-scheduling layer for large payloads; libp2p/IPFS provides peer transport, provider records and announcement pubsub (`rvp/discovery/v1`).
- **Consequences / limits:** No NAT traversal/relay or public-bootstrap claim is made until tested on real networks; default listen is localhost/LAN. Android does not embed libp2p — the operator app talks to a node.

### ADR-017: Scoring Equations Aligned to SPEC v1.0 (v0.3)
- **Label:** `PROPOSED DESIGN` (weights still provisional, OQ-009)
- **Decision:** v0.2 code/YAML had silently drifted from Research-First RVP Technical Specification v1.0 (RVP-P components, OA factor, Q blends, FIT weights, tier-as-bonus, no DISCOVERY formula). v0.3 implements the spec equations exactly: RVP-P `0.30M+0.20D+0.15R+0.15E+0.10C+0.10A`, `×(0.80+0.20·OA)×F`; Q_research/Q_code component weights; software `0.70/0.30`, mixed `0.60/0.40`; FIT `0.30/0.25/0.15/0.15/0.10/0.05`; within-tier DISCOVERY `0.45FIT+0.25Q_conf+0.20P_conf+0.10NOV` with lexicographic tier priority. `n_eff` now discounts correlated evidence (repeat actor, COI contributor, reciprocal pair; submitter self-review = 0). Component proxies from available evidence are documented in `scoring.py`; calibration still requires the pilot.

---

### ADR-018: Localized Trust Networks + Dual-Scope Verification (v0.4)
- **Label:** `CONFIRMED USER DIRECTION` (v0.4 implementation contract)
- **Decision:** Two coexisting trust scopes: **global/mesh** registry and **Localized Trust Networks** (college/business/lab/neighborhood), each LTN with its own Ed25519 root identity, authority certificate (`rvp-ltn-authority/v1`, CID-addressed), member signer registry, and explicit federation links. Content certificates gain additive `trust_scope` (`global|ltn|local-only`), `ltn_id`, `ltn_certificate_cid`, `expires_at` — included in the signing payload only when non-default, so v0.3 certificates verify byte-for-byte (compatibility shim; any scope edit breaks the signature). Verification resolves trust in the certificate's scope and enforces the caller's required scope; cross-scope acceptance requires an explicit signed federation link (`accept`/`full` purpose). `local-only` never federates. LTN content is discoverable/routable inside the LTN by default; export is an explicit operator action producing a destination-scope certificate, never silent re-certification. Revocation records + expiry are checked before accept. Quarantine reason codes distinguish `cid_mismatch`, `bad_signature`, `untrusted_signer_global`, `untrusted_signer_ltn`, `missing_ltn_authority`, `expired_or_revoked`, `scope_policy_denied`. Nodes with no LTNs behave exactly as v0.3. Never auto-join any mesh or LTN.
- **Control-plane ownership:** The **Python control plane is authoritative for v0.4**. Rust `control-plane-rust` is a future port/skeleton; no dual-write of HDEC/fencing logic.

### ADR-019: Multi-Principal Scoped Tokens (v0.4)
- **Label:** `CONFIRMED USER DIRECTION`
- **Decision:** Principals (`operator|node|service|ltn_admin|readonly_auditor`) in SQLite; multiple API tokens per deployment, **hash-only at rest**, scoped (`read:public`, `read:operator`, `write:tasks`, `write:evidence`, `write:artifacts`, `write:signers`, `write:ltn:<id>`, `admin:ltn`, `admin:tokens`, `ipfs:bridge`), expiring/revocable, labelled. `Authorization: Bearer` resolves token → principal → scopes; routes reject missing scope (401 anonymous / 403 insufficient). `RVP_API_TOKEN` is a bootstrap/migration aid only: first start creates root operator + bootstrap token; mint scoped tokens, then revoke it. Bridge token is a separate service credential (`ipfs:bridge` only), rotated independently. Trusted-signer/LTN mutations require `write:signers` / `write:ltn:<id>` / `admin:ltn` and are always audited with principal ID. Per-principal/IP rate limits (429) and max body size (413) fail closed. Android stores tokens in Keystore-backed EncryptedSharedPreferences with multiple profiles.

### ADR-020: Broadcast Discovery with MITM Defence (v0.4)
- **Label:** `CONFIRMED USER DIRECTION` (Phoenix: harden against MITM while allowing people to broadcast the service)
- **Decision:** Discovery transport is unauthenticated; identity is cryptographic. Service announcements (`rvp-service-announcement/v1`) are Ed25519-signed records binding signer ID, public key, libp2p peer ID, API URL, multiaddrs, trust scopes, nonce, expiry — broadcast via UDP LAN discovery, libp2p mDNS (bridge, opt-in), and gossipsub `rvp/service/v1`. Anyone may rebroadcast; nobody can forge/alter. Clients verify signature+expiry and **pin the identity fingerprint** (TOFU per profile or operator-supplied); a key change for a known signer ID is rejected as possible MITM until an operator re-pins. libp2p transport is Noise-encrypted/peer-ID-authenticated. HTTP API additionally supports **TLS** (self-signed + fingerprint announced in the signed record for pinning) and **Ed25519 signed requests** (method+path+timestamp+nonce+body-hash; timestamp window + nonce cache anti-replay), so no reusable secret need cross the wire.

---

### ADR-021: Token Encryption & Binding (v0.5)
- **Label:** `CONFIRMED USER DIRECTION` (v0.5 contract)
- **Decision:** Tokens verified via `HMAC-SHA256(server_pepper, token)` (clean break from v0.4 bare SHA-256 — re-mint tokens; documented). Optional AES-256-GCM token seal under a Token Master Key records what was issued without plaintext. Pepper/TMK from env files (`RVP_TOKEN_PEPPER_PATH`, `RVP_TMK_PATH`, 0600, generated on first start beside the DB); dual-TMK window re-seals on touch. Plaintext returned once, never logged/stored. Optional `X-RVP-Token-Binding` MAC (method|path|timestamp|nonce|body-hash) is anti-replay for captured requests, required with `RVP_REQUIRE_TOKEN_BINDING=1`; honest limit: token theft itself is not defeated by binding — TLS pinning + signed-request auth remain preferred. Bootstrap token: loud startup warning, `bootstrap_token_active` in `/health`, `POST /tokens/revoke-bootstrap`. Android: tokens+pins only in Keystore EncryptedSharedPreferences, fail-closed (no plain-prefs fallback). Nonces + rate windows durable in SQLite with TTL; single-writer lock per data dir.

### ADR-022: Verifiable Sealed Envelopes Across LTN/Global Scopes (v0.5)
- **Label:** `CONFIRMED USER DIRECTION`
- **Decision:** `rvp-sealed-envelope/v1`: AES-256-GCM payload under random DEK; DEK wrapped via X25519-HKDF-SHA256+AES-GCM (node/principal) or AES-GCM under LTN CEK / mesh key; envelope Ed25519-signed under declared trust scope recording plaintext CID + ciphertext CID + AAD (scope/policy). Any node verifies ciphertext CID, signature, scope trust, wrap presence, expiry/revocation/rotated-key status **without decrypting**; decrypt only for wrap-key holders, then plaintext CID must match. Reason codes: `seal_cid_mismatch`, `unwrap_failed`, `plaintext_cid_mismatch`, `seal_untrusted_scope`, `seal_expired_or_revoked`. LTN CEKs created at LTN birth (0600 file, never in discovery records), rotated via signed `rvp-ltn-key-rotation/v1`; rotated-away wraps quarantine until rewrapped. Federation export = rewrap + destination-scope certificate; local-only never gains federation wraps. Private payloads must seal before off-node distribution; public research may stay plaintext CID objects with certificates. Classical crypto only — no PQ claim.

### ADR-023: Client-Side Verification / RCE Minimization (v0.5, user direction)
- **Label:** `CONFIRMED USER DIRECTION` (Phoenix: add client side verification to minimize remote code execution)
- **Decision:** Clients treat nodes/peers/bridge as untrusted transport. Before use: verify signed identity announcement + fingerprint pin; strict JSON response schemas (allowlisted keys, size/depth/string limits, no pickle/eval); CID recompute + certificate verification under required scope; envelope verify before decrypt; executable payloads (ELF/Mach-O/PE/shebang/script) refused by default; verified content handed on only as inert data (`instruction_authority: "none"`). Bridge `/cat` bytes re-verified client-side. Android: CSP (`object-src 'none'`, no remote code), response shape checks, in-browser CIDv1 recompute, all node strings escaped. No client path downloads or executes network code or obeys instructions embedded in content. Note: signed-object API responses are exempt from public redaction, since stripping signed fields breaks client verification (found by v0.5 tests).

- **Usability contract (Phoenix, 2026-12-30):** verification must not make the software unusable — no repeated manual verifications per usage. `VerifiedSession` verifies node identity once per session (automatic TOFU pin, no prompt), caches verified content by CID, and runs schema/CID/signature checks automatically in the background. The only interruptions are genuine alarms (pin mismatch, executable payload, unverifiable content), which fail closed with a plain-language error rather than a prompt loop. Tested: 20 connects + 20 content uses = 1 identity verification + 1 content verification, rest cache hits.

---

### ADR-024: Plane Split — R / C / P (v0.6)
- **Label:** `CONFIRMED USER DIRECTION` (v0.6 contract)
- **Decision:** Plane **R** (Research & Learning Trust): RVP, CID, certificates, LTNs, discovery, teaching/research artifacts, tutor memory policy. Plane **P** (Policy & Placement): tier→capability map, job-class eligibility, HDEC, Automatic scheduler inputs. Plane **C** (Capacity): interfaces/stubs only (`capacity.py`); settlement external; **no API adjusts RVP scores from capacity/payment** (Wall A). Teachers/science over money in Plane R.

### ADR-025: Tier Trust Network (v0.6)
- **Label:** `CONFIRMED USER DIRECTION`
- **Decision:** Trust tiers T0 device-local, T1 admitted institutional LTN, T2 federated mesh, T3 open capacity — distinct from discovery rank/access tiers. Capability matrix enforced in scheduler and client (`tiers.py`): T3 never Class S / private learner data; T0 local learning only, no federation; T2 Class S only under bilateral policy (not default). Tier claims are not self-asserted truth: granted only via root program (ships **empty**, operator-imported roots, audited accept/revoke, not-after) or accepted LTN membership; unverified T1/T2 claims downgrade to T3. Clients hard-refuse Class S / private learner payloads to under-tier nodes. Signed announcements may carry tier claim + LTN ids + capability flags; verifiers check evidence before granting capabilities. HTTPS-class direction, prototype honesty: no fake CA empire, no default public roots.

### ADR-026: HDEC Machine-Default, Human Override (v0.6)
- **Label:** `CONFIRMED USER DIRECTION`
- **Decision:** Machines schedule under policy; humans constrain and override; overrides are audited. New tasks default `Automatic` (or `TaskPolicy` with a policy pack). Human modes Preferred/Pinned/Emergency; precedence `Emergency > Pinned > Preferred > TaskPolicy > Automatic` unchanged. Pinned never silent-migrates (explicit Infeasible). Emergency is time-bounded (expiry recorded), audited, requires `override:emergency` scope, and cannot override tier capability ceilings for Class S. Automatic inputs: capabilities, runtime, memory, healthy lease, trust tier + matrix, job class (S/R/L/B), locality, verified success history as operational reliability only. Never rent price/payment/token balance/FLOPs-as-reputation (Wall A).

### ADR-027: Education-Backing Artifacts & Teacher/Science Priority (v0.6)
- **Label:** `CONFIRMED USER DIRECTION`
- **Decision:** First-class artifact kinds `teaching_material`, `replication_report`, `assessment_design` (no student PII), `tutoring_session_schema` (structure only), scored research-family (no code penalty). Teaching/mentorship are substantive evidence kinds; discovery reason codes surface `teaching_artifact`, `teacher_authored`, `strong_replication`, `open_methodology` — never `paid_promotion`. Student data/raw transcripts default T0/T1 local-only or LTN-sealed, never global discovery objects. Class L learning workloads run only on eligible tiers; learner memory local-first, publish only explicitly exported certified artifacts; tutor-retrieved material is inert (`instruction_authority: none`) unless operator-signed curriculum contract. SPEC note: teacher priority is implemented as evidence types + discovery ordering within existing provisional weights; any stronger weight change requires SPEC revision, not pay-adjacent incentives. This is education-**backing** infrastructure, not an LMS/accreditation replacement.

- **Amendment (v0.6.1, 2026-12-31):** independent check found naming an accepted root/LTN id granted T1 without cryptographic evidence. Fixed properly per Phoenix: T1/T2 now require a root/LTN-authority-signed `rvp-tier-endorsement/v1` binding node_id+tier, verified against the stored root/authority public key, or node_id in the accepted LTN authority certificate's signed `member_node_ids`. Naming alone, wrong-key signatures, and endorsements for other nodes downgrade to T3 (negative tests).
