# Module and Interface Inventory

Maps all **22 logical modules**, **10 PAP boundaries**, and **9 RVP services** to implementation languages and v0.3 status.

| ID | Component | Language | Repo Path | Protocol / Interface | v0.1 Status |
|---|---|---|---|---|---|
| `M01` | Operator Dashboard UI | TypeScript | `apps/operator-ui-ts/src/App.tsx` | HTTPS/JSON (redacted) | Skeleton |
| `M02` | HDEC Override & Approval Console | TypeScript | `apps/operator-ui-ts/src/App.tsx` | HTTPS/JSON (`PAP-B02`) | Skeleton |
| `M03` | PAP Ingress & Public API Gateway | Rust | `services/control-plane-rust/` | HTTPS/JSON (`PAP-B01`) | Planned (Python demo API exists) |
| `M04` | AuthN / AuthZ & Capability Verifier | Rust | `services/control-plane-rust/src/models.rs` | Protobuf `AgentCapabilityContract` | Contract + Model Stub |
| `M05` | Task & DAG State Machine | Rust | `services/control-plane-rust/src/models.rs` | Protobuf `TaskContract` | Model + Unit Test Skeleton |
| `M06` | HDEC Policy Evaluator | Rust | `services/control-plane-rust/src/hdec.rs` | Rust crate API | Implemented (Cargo test pending local Rust) |
| `M07` | Scheduler & Resource Registry | Rust | `services/control-plane-rust/src/scheduler.rs` | Rust crate API | Implemented (Cargo test pending local Rust) |
| `M08` | Lease, Heartbeat & Fencing Manager | Rust | `services/control-plane-rust/src/scheduler.rs` | Protobuf `Lease`, `FencingToken` | Implemented (Cargo test pending local Rust) |
| `M09` | Budget & Quota Enforcer | Rust | `services/control-plane-rust/src/models.rs` | External policy struct (`PAP-B04`) | Contract Stub |
| `M10` | Immutable Audit Event Logger | Rust | `services/control-plane-rust/src/storage.rs` | Structured JSON / OpenTelemetry | Storage Stub |
| `M11` | Artifact Manifest & Provenance Store | Python / Rust | `services/rvp-worker-python/rvp_worker/models.py` | Protobuf `ArtifactManifest` | Implemented & Tested (Python) |
| `M12` | Pre-Distribution Crypto & Key Wrapper | Python | `rvp_worker/crypto.py` | AES-256-GCM + Ed25519 certificates (`PAP-B08`) | Implemented & Tested (v0.3) |
| `M13` | Content-Addressed Transport Adapter | Node (Helia/libp2p) + Python | `services/ipfs-libp2p-node/`, `rvp_worker/ipfs_adapter.py`, `rvp_worker/cid.py` | Bitswap, gossipsub, Kad-DHT, CID verification | Implemented & Tested (v0.3, two-node) |
| `M14` | Opt-In Recipient Profile Vault | Python | `services/rvp-worker-python/rvp_worker/models.py` | Protobuf `RecipientProfile` | Implemented & Tested (Python) |
| `M15` | Signed Evidence Event Log | Python | `services/rvp-worker-python/rvp_worker/models.py` | Protobuf `EvidenceEvent` (proto signing) | Implemented & Tested (Python) |
| `M16` | RVP Scoring Engine (`RVP-P` / `RVP-Q`) | Python | `services/rvp-worker-python/rvp_worker/scoring.py` | Python API + YAML provisional config | Implemented & Tested (Python) |
| `M17` | Research-First Discovery Router | Python | `services/rvp-worker-python/rvp_worker/discovery.py` | Protobuf `DiscoveryDecision` | Implemented & Tested (Python) |
| `M18` | Appeals & Rubric Version Manager | Python | `services/rvp-worker-python/rvp_worker/scoring.py` | Python API (`AppealRecord`) | Implemented & Tested (Python) |
| `M19` | Isolated AI / Research Worker Harness | Python | `services/rvp-worker-python/` | Worker gRPC/HTTP contract | Demo API (`api.py`) |
| `M20` | C++ Inference Runtime Adapter | C++ | `services/compute-cpp/` | C++ header + process-isolated CLI/RPC | Skeleton Stub |
| `M21` | Level 1/2 Checkpoint & Recovery Engine | Rust | `services/control-plane-rust/src/checkpoint.rs` | Protobuf `WorkflowCheckpoint` | Implemented (Cargo test pending local Rust) |
| `M22` | Metadata Repository Abstraction | Rust | `services/control-plane-rust/src/storage.rs` | `StorageBackend` trait (SQLite-first) | In-Memory + JSON File Impl |

## PAP Boundaries Coverage

| Boundary | Defined in Proto / Doc | Runtime Enforcement in v0.1 |
|---|---|---|
| `PAP-B01` Public Redaction | `rvp_discovery.proto` (`RedactedPublicScoreView`) | Enforced & tested in Python `models.py` / `api.py` |
| `PAP-B02` Operator Override | `pap_control.proto` (`HdecMode`) | TypeScript UI stub + Rust `hdec.rs` |
| `PAP-B03` AuthN/AuthZ | `pap_control.proto` (`AgentCapabilityContract`) | Struct definition only |
| `PAP-B04` Budget Enforcement | `pap_control.proto` (`BudgetLimit`) | Struct definition only |
| `PAP-B05` Task Dispatch | `pap_control.proto` (`TaskContract`, `Lease`) | Rust `scheduler.rs` |
| `PAP-B06` Capability Registry | `pap_control.proto` (`AgentCapabilityContract`) | Rust `scheduler.rs` |
| `PAP-B07` Checkpoint Commit | `pap_control.proto` (`WorkflowCheckpoint`) | Rust `checkpoint.rs` (fencing checked) |
| `PAP-B08` Crypto Before CID | `THREAT_MODEL.md` | Design only |
| `PAP-B09` Economic/Root-Kit Air-Gap | `rvp_discovery.proto` + `scoring.py` | Enforced & tested in Python `test_mvp_acceptance.py` |
| `PAP-B10` Redacted Telemetry | `ADR_REGISTER.md` | Design only (OpenTelemetry pending) |

## RVP Services Coverage

| # | RVP Service | Python Module | Verified By |
|---|---|---|---|
| 1 | Manifest & Provenance | `rvp_worker/models.py` | Tests 4, 6, 7 |
| 2 | Evidence Ingestion & Signing | `rvp_worker/models.py`, `scoring.py` | Tests 3, 4 |
| 3 | `RVP-P` Participation Scoring | `rvp_worker/scoring.py` | Tests 3, 4, 5 |
| 4 | `RVP-Q` Quality Scoring (`Q_research`/`Q_code`/`x_conf`) | `rvp_worker/scoring.py` | Tests 4, 6, 7, 8 |
| 5 | Cold-Start & Newcomer Status | `rvp_worker/scoring.py`, `discovery.py` | Test 8 |
| 6 | Recipient Fit (`FIT(a,r)`) | `rvp_worker/discovery.py` | Test 2 |
| 7 | Tiered Discovery Router (`DISCOVERY(a,r)`) | `rvp_worker/discovery.py` | Tests 1, 2 |
| 8 | Appeals & Deterministic Recomputation | `rvp_worker/scoring.py` | Test 10 |
| 9 | Redacted Public Projection | `rvp_worker/models.py`, `api.py` | Test 9 |
