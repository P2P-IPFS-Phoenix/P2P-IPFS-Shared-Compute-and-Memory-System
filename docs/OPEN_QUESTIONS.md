# Open Questions

These items are intentionally unresolved and preserved without fabrication until confirmed by the user or pilot validation.

| ID | Topic | Status | Details / Decision Needed |
|---|---|---|---|
| `OQ-001` | **Historical expansion of "PAP"** | `OPEN QUESTION` | Exact historical acronym expansion of PAP as originally used in prior project notes. Treated as the PAP v1.0 gateway/control-plane addendum in this repo without inventing an expansion. |
| `OQ-002` | **Full DACN interface contract** | `OPEN QUESTION` | Exact wire schema, capability flags, and error semantics between the control plane and the DACN compute subsystem. |
| `OQ-003` | **Institutional 20-college data center governance** | `OPEN QUESTION` | Allocation policy, SLA tiers, tenancy isolation, cost/credit accounting (strictly walled off from RVP), and dispute governance for the planned 20-college institutional data center collaboration. |
| `OQ-004` | **Production external identity** | `NARROWED (v0.4)` | Local + LTN + global registries, certificates, revocation and scoped tokens are implemented as the interim model (ADR-018/019). Remaining: external identity binding (ORCID/DID/SSO/hardware keys) and anti-Sybil at federation scale. |
| `OQ-005` | **First C++ inference runtime** | `OPEN QUESTION` | Confirm first target runtime for `services/compute-cpp/` (`llama.cpp`, `vLLM` via IPC, `ONNX Runtime`, etc.) and model quantization baseline. |
| `OQ-006` | **Target OS & hardware baseline** | `OPEN QUESTION` | Baseline OS distributions, CPU architectures (x86_64/arm64), GPU vendors (CUDA/ROCm/Metal/CPU-only), and minimum RAM/disk specs for edge vs. coordinator nodes. |
| `OQ-007` | **Pinned-node failure semantics** | `OPEN QUESTION` | Exact operator escalation SLA, retry backoff, and optional expiry behavior when a `Pinned` node remains offline (never silent migration). |
| `OQ-008` | **Go IPFS/libp2p adapter necessity** | `RESOLVED (v0.3, ADR-016)` | No Go adapter: Helia + js-libp2p bridge (`services/ipfs-libp2p-node`) is the M13 adapter. Revisit only if NAT/relay or performance testing demands Kubo/Go. |
| `OQ-009` | **RVP v1.0 pilot calibration** | `UNVERIFIED/REQUIRES VALIDATION` | Empirical calibration of `OA`, `F ∈ [0.90, 1.10]`, `k = 5`, `RVP-P`/`RVP-Q` weights, `FIT(a,r)` weights, and `mixed` blend ratios. |
