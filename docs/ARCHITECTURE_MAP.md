# Architecture Map — `p2p-ipfs-rvp-pap`

**Status:** Pre-coding baseline v0.1  
**Authoritative inputs:** P2P-IPFS Shared Compute & Memory System (Dec 21, 2026), Research-First RVP v1.0 (Dec 30, 2026 Handoff v2.0 + Tech Spec v1.0), PAP v1.0 polyglot addendum.

This document defines the unified logical architecture: **5 logical planes**, **22 logical modules**, **10 PAP gateway/control-plane boundaries**, **9 Research-First RVP services**, and the **hard isolation walls** that keep operational economics and sensitive infrastructure telemetry out of scientific reputation and discovery routing.

---

## 1. Five Logical Planes

| Plane | Responsibility | Primary Runtime(s) |
|---|---|---|
| **1. Operator UI Plane** | Human operator dashboard, task/DAG inspection, HDEC override approvals, RVP discovery & audit views (redacted). | TypeScript (React) |
| **2. Control Plane** | PAP gateway, orchestration, DAG state machine, HDEC 5-tier policy, scheduling, leases, heartbeats, fencing tokens, authN/authZ, resource registry, audit logging. | Rust (core), gRPC/Protobuf internal |
| **3. Data Plane** | Content-addressed object handling (IPFS/libp2p optional Go adapter), pre-distribution encryption, manifest indexing, opt-in discovery indices, append-only raw evidence log. | Rust + Python (Go conditional) |
| **4. Compute Plane** | Isolated AI/research workers, RVP scoring/routing workers, LLM/model-provider adapters, and process-isolated C++ inference runtime wrappers (e.g., `llama.cpp`). | Python (workers/eval), C++ (inference adapters) |
| **5. Persistence & Recovery Plane** | SQLite-first local/edge metadata & checkpoints, optional PostgreSQL coordinator adapter via repository trait, immutable evidence archive, Level 1/2 checkpoint recovery. | Rust storage trait + Python SQLite/JSONL store |

---

## 2. Hard Isolation Walls (Non-Negotiable)

```
┌─────────────────────────────────────────────────────────────────────────┐
│  WALL A: Economic & Infrastructure Telemetry Isolation                  │
│  [Bitcoin Lightning / Payments / Donations / Subscriptions / Compute]   │
│         │                                                               │
│         X  (STRICTLY BLOCKED — no schema edge, no RPC, no import)       │
│         ▼                                                               │
│  [RVP-P / RVP-Q Scoring]  ──►  [Tier 1 / 2 / 3 Discovery Router]        │
├─────────────────────────────────────────────────────────────────────────┤
│  WALL B: Privacy & Operational Redaction                                │
│  [Private Recipient Identities | LLM / Agent / Prompt Inventory]        │
│         │                                                               │
│         X  (STRIPPED at public API serialization boundary)              │
│         ▼                                                               │
│  [Public Redacted RVP API & Operator Public Views]                      │
├─────────────────────────────────────────────────────────────────────────┤
│  WALL C: Security Boundary Outside Prompts                              │
│  [Untrusted Memory / External Docs / Wallet Seeds / Budgets]            │
│         │                                                               │
│         X  (Prompts are NEVER security boundaries; secrets stripped)    │
│         ▼                                                               │
│  [Rust Control Plane Policy Engine & External Budget Enforcer]          │
└─────────────────────────────────────────────────────────────────────────┘
```

1. **Economic Isolation (Wall A):** Bitcoin Lightning payment status, donations, subscriptions, sponsor funding, and hardware/compute power telemetry are strictly excluded from `RVP-P`, `RVP-Q`, `FIT(a,r)`, `DISCOVERY(a,r)`, and Tier 1 routing. The scoring engine ignores any unexpected economic/compute fields and logs no score deltas from them.
2. **Root Kit / Infra Telemetry Isolation (Wall A):** Operational Root Kit telemetry (host diagnostics, internal node topology, raw hardware metrics) never enters RVP scoring or public discovery metadata.
3. **Privacy & Inventory Redaction (Wall B):** Public API responses (`RedactedPublicScoreView` and discovery explanations) strip private recipient identities, private opt-in profiles, and all LLM/model/agent/prompt inventory details.
4. **Prompt ≠ Security Boundary (Wall C):** Wallet seeds, private keys, and authorization tokens never enter LLM prompts. Untrusted retrieved memory is tagged as inert data. Budgets, rate limits, and HDEC overrides are enforced deterministically by the Rust control plane outside any model prompt.
5. **CID ≠ Access Control:** An IPFS CID identifies content; it never implies encryption or authorization. Private artifacts are encrypted prior to distribution.

---

## 3. Twenty-Two (22) Logical Modules

| # | Module ID | Name | Plane | Language | Responsibility |
|---|---|---|---|---|---|
| 1 | `M01` | Operator Dashboard UI | Operator UI | TypeScript | Task/DAG status, discovery queues, audit views |
| 2 | `M02` | HDEC Override & Approval Console | Operator UI | TypeScript | Human approval of Emergency/Pinned overrides |
| 3 | `M03` | PAP Ingress & Public API Gateway | Control | Rust | HTTPS/JSON public API, request validation, redaction enforcement |
| 4 | `M04` | AuthN / AuthZ & Capability Verifier | Control | Rust | Identity checks, signed requests, scoped capabilities |
| 5 | `M05` | Task & DAG State Machine | Control | Rust | Lifecycle transitions, dependency resolution, retries |
| 6 | `M06` | HDEC Policy Evaluator | Control | Rust | 5-tier precedence (`emergency > pinned > preferred > task_policy > automatic`) |
| 7 | `M07` | Scheduler & Resource Registry | Control | Rust | Node matching, capability-based placement, strict pin enforcement |
| 8 | `M08` | Lease, Heartbeat & Fencing Manager | Control | Rust | Time-bounded leases, heartbeats, monotonic fencing tokens |
| 9 | `M09` | Budget & Quota Enforcer | Control | Rust | Hard external execution/compute budgets outside prompts |
| 10 | `M10` | Immutable Audit Event Logger | Control | Rust | Structured append-only audit trail (OpenTelemetry-compatible) |
| 11 | `M11` | Artifact Manifest & Provenance Store | Data | Python / Rust | Versioned manifests, provenance edges, contribution shares (sum = 1.0) |
| 12 | `M12` | Pre-Distribution Crypto & Key Wrapper | Data | Rust | Envelope encryption before IPFS/P2P publication (no LLM key access) |
| 13 | `M13` | Content-Addressed Transport Adapter | Data | Go (cond.) / Rust | Optional IPFS/libp2p integration behind narrow adapter |
| 14 | `M14` | Opt-In Recipient Profile & Privacy Vault | Data | Python / Rust | Opt-in preferences, topic mutes, frequency caps, opt-outs |
| 15 | `M15` | Signed Evidence Event Log | Data | Python | Append-only raw evidence events with prototype Ed25519/HMAC signing |
| 16 | `M16` | RVP Scoring Engine (`RVP-P` / `RVP-Q`) | Compute | Python | Deterministic `RVP-P`, `Q_research`, `Q_code`, `x_conf` shrinkage |
| 17 | `M17` | Research-First Discovery Router | Compute | Python | `FIT(a,r)`, Tier 1→2→3 routing, `DISCOVERY(a,r)`, cold-start waves |
| 18 | `M18` | Appeals & Rubric Version Manager | Compute | Python | Appeals, disagreements, rubric versioning, deterministic recompute |
| 19 | `M19` | Isolated AI / Research Worker Harness | Compute | Python | Pinned-dependency eval/research workers, prompt-injection isolation |
| 20 | `M20` | C++ Inference Runtime Adapter | Compute | C++ | Process-isolated wrapper for mature runtimes (e.g., `llama.cpp`) |
| 21 | `M21` | Level 1/2 Checkpoint & Recovery Engine | Persistence | Rust | Portable workflow checkpoints, stale-write fencing, replay |
| 22 | `M22` | Metadata Repository Abstraction | Persistence | Rust | SQLite-first edge/local store; optional PostgreSQL coordinator impl |

---

## 4. Ten (10) PAP Gateway & Control-Plane Boundaries

| # | Boundary ID | Name | Direction | Contract / Enforcement |
|---|---|---|---|---|
| 1 | `PAP-B01` | Public Ingress / Redaction Boundary | External → Control | HTTPS/JSON, strips private recipient & LLM/prompt inventory |
| 2 | `PAP-B02` | Operator Override Boundary | Operator UI → Control | Authenticated human HDEC overrides with audit event |
| 3 | `PAP-B03` | AuthN/AuthZ Verification Boundary | Ingress → Policy | Verifies caller identity & scoped capability contract |
| 4 | `PAP-B04` | External Budget Enforcement Boundary | Control → Execution | Enforces step/token/time/cost budgets outside LLM prompts |
| 5 | `PAP-B05` | Task Contract Dispatch Boundary | Control → Worker | Protobuf `TaskContract` + `Lease` + monotonic `fencing_token` |
| 6 | `PAP-B06` | Agent Capability Registration Boundary | Worker → Control | Protobuf `AgentCapabilityContract` into resource registry |
| 7 | `PAP-B07` | Checkpoint & State Commit Boundary | Worker → Persistence | Level 1 checkpoint validated against current `fencing_token` |
| 8 | `PAP-B08` | Data/CID Crypto Boundary | Data ↔ Transport | Encrypts private payloads before CID publication |
| 9 | `PAP-B09` | Economic/Root-Kit Air-Gap Boundary | Infra → RVP | **Hard deny** — no Lightning/payment/Root-Kit fields accepted |
| 10 | `PAP-B10` | Telemetry & Audit Export Boundary | All → Observability | OpenTelemetry traces/metrics with PII & prompt redaction |

---

## 5. Nine (9) Research-First RVP Services

1. **Manifest & Provenance Service** (`M11`): Validates versioned `ArtifactManifest`, artifact type (`research`, `software`, `mixed`), provenance DAG, and contribution shares summing to `1.0`.
2. **Evidence Ingestion & Signature Service** (`M15`): Accepts signed evidence events; rejects clicks/views/likes/impressions from contributing to `E`.
3. **Participation Scoring Service (`RVP-P`)** (`M16`): Computes `RVP-P_raw`, applies `OA ∈ [0,1]` and bounded fairness `F ∈ [0.90, 1.10]`, ignores all economic/compute fields.
4. **Quality Scoring Service (`RVP-Q`)** (`M16`): Computes `Q_research` (always), `Q_code` (only for `software`/`mixed`), and Bayesian shrinkage `x_conf` with `n_eff` and provisional `k=5`.
5. **Cold-Start & Newcomer Status Service** (`M16`/`M17`): Assigns provisional prior (`0.5` when `n_eff=0`), explicit provisional badge, and novelty exposure eligibility.
6. **Recipient Fit & Matching Service (`FIT(a,r)`)** (`M14`/`M17`): Computes fit across `TS`, `ME`, `AD`, `IP`, `EV`, `LA` using opt-in profiles only.
7. **Tiered Discovery Router (`DISCOVERY(a,r)`)** (`M17`): Routes Tier 1 (pro bono/open) → Tier 2 (other open) → Tier 3 (authorized restricted/private) with frequency caps, topic mutes, and opt-out enforcement.
8. **Appeals & Deterministic Recomputation Service** (`M18`): Tracks appeals/disagreements and rubric version changes; deterministically recomputes historical states from raw evidence without mutating prior records.
9. **Redacted Public Projection Service** (`M03`/`M14`): Emits public `RedactedPublicScoreView` and non-leaking explainable reason codes.
