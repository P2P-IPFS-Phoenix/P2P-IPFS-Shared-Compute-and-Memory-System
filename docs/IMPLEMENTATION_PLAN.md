# Implementation Plan & Multi-Agent Task Contracts

Sequenced vertical slices for moving `p2p-ipfs-rvp-pap` from this v0.1 starter monorepo to a pilot-ready system, paired with bounded task contracts for **ChatGPT/Codex**, **Grok**, and **Muse**.

---

## Sequenced Vertical Slices

| Slice | Goal | Primary Components | Exit Criteria |
|---|---|---|---|
| **Slice 0 (Current v0.1)** | Pre-code docs, Protobuf contracts, verified Python RVP core (all 10 MVP tests), Rust/C++/TS skeletons. | `docs/`, `contracts/`, `services/rvp-worker-python/`, skeletons | Python 10/10 acceptance tests pass; repo packaged cleanly. |
| **Slice 1: Control Plane Core** | Compile & verify Rust workspace locally; add SQLite-backed `StorageBackend` (`rusqlite`); implement real gRPC server using `pap_control.proto`. | `services/control-plane-rust/` | `cargo test` green; pinned infeasibility, fencing tokens, and SQLite recovery verified. |
| **Slice 2: RVP Persistence & Real Ed25519** | Replace prototype signing stub with real `Ed25519` (`cryptography` / `ed25519-dalek`); persist immutable raw evidence log in SQLite/JSONL; add `gRPC` worker bridge. | `services/rvp-worker-python/`, `contracts/` | Real signature verification rejects tampered events; deterministic replay matches across restarts. |
| **Slice 3: Security & Encrypted Data Plane** | Implement envelope encryption prior to CID publication (`M12`), external budget enforcement (`M09`), and optional Go IPFS/libp2p adapter (`M13`) if needed. | `services/control-plane-rust/`, optional Go adapter | Encrypted round-trip test; budget overrun halts task outside prompts. |
| **Slice 4: First C++ Inference Runtime** | Select first C++ runtime (e.g., `llama.cpp`) after answering `OQ-005`, wrap as process-isolated worker under `pap_compute_adapter.hpp`. | `services/compute-cpp/` | Subprocess invocation under lease + heartbeat + timeout verified. |
| **Slice 5: Operator UI Integration** | Connect `apps/operator-ui-ts/` to live redacted HTTPS/JSON endpoints for HDEC override workflows, DAG status, and Tier 1/2/3 discovery inspection. | `apps/operator-ui-ts/` | Live UI tests confirm zero leakage of private recipients or LLM inventory. |
| **Slice 6: Pilot Calibration** | Run bounded research pilot; calibrate provisional RVP weights, `OA`, `F` bounds, and `k=5`; publish rubric v1.1 with deterministic recomputation audit. | `contracts/config/`, `docs/ADR_REGISTER.md` | Pilot report signed off; ADR-008 updated from provisional to calibrated. |

---

## Coding-Agent Task Contracts

### 1. ChatGPT / Codex — Architect & Integrator
- **Scope:** Cross-language contract integrity (`contracts/proto/*.proto`), ADR updates, vertical-slice integration, PR merging into the single authoritative repo.
- **Inputs:** `docs/ADR_REGISTER.md`, `contracts/`, test logs from Muse, review notes from Grok.
- **Deliverables:** Schema evolutions (backward-compatible Protobuf field numbers), integration glue, version tags.
- **Prohibitions:** Must not alter HDEC 5-tier precedence, remove economic isolation walls, or mark provisional weights as calibrated without pilot evidence.

### 2. Grok — Independent Reviewer
- **Scope:** Adversarial review of security invariants, scoring math, redaction completeness, and test coverage gaps.
- **Checklist:**
  - Verify `RVP-P` / `RVP-Q` remain strictly separated and ignore economic/Root-Kit fields.
  - Verify public API outputs strip private recipient IDs and LLM/agent/prompt inventory.
  - Verify `Pinned` tasks never silently migrate in `scheduler.rs` and `hdec.rs`.
  - Verify fencing token checks cannot be bypassed in `checkpoint.rs`.
  - Flag any fake/placeholder tests or unverified claims.
- **Deliverables:** Written review findings with severity (`blocker`, `major`, `minor`) and exact file/line references.

### 3. Muse — Bounded Implementation & Prototyping
- **Scope:** Self-contained module implementations strictly bounded to one vertical slice and one service directory per task.
- **Inputs:** Explicit task contract naming target files, required unit tests, and exact verification commands.
- **Deliverables:** Clean typed code + passing automated tests + honest command output report (explicitly noting any toolchain unavailable in the environment).
- **Prohibitions:** Must not modify `docs/ADR_REGISTER.md` decisions unilaterally, invent missing domain specifications, or introduce unpinned/bloated dependencies.
