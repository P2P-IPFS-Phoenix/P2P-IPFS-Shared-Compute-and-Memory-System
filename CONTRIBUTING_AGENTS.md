# Contributing Agents Guide (`CONTRIBUTING_AGENTS.md`)

This repository is the **single authoritative monorepo** for **ChatGPT/Codex**, **Grok**, and **Muse**. All agents work strictly from `docs/ADR_REGISTER.md` and bounded task contracts (`docs/IMPLEMENTATION_PLAN.md`).

## Roles
- **ChatGPT / Codex (Architect / Integrator):** Owns cross-language Protobuf compatibility, ADR updates, slice integration, and merge decisions.
- **Grok (Independent Reviewer):** Performs adversarial review on hard isolation walls, redaction, scoring math, fencing tokens, pinned non-migration, and honest test reporting.
- **Muse (Bounded Implementation / Prototyping):** Implements one bounded vertical slice at a time with clean typed code, real tests, and exact command outputs.

## Ground Rules
1. **Never fabricate** unresolved items listed in `docs/OPEN_QUESTIONS.md`, test results, or external tool outputs.
2. **Never weaken Hard Isolation Walls** (`docs/ARCHITECTURE_MAP.md`):
   - Economic/Lightning/compute/Root-Kit telemetry stays out of RVP and Tier 1 routing.
   - Public APIs strip private recipient IDs and LLM/agent/prompt inventory.
   - Wallet seeds, private keys, and credentials never enter LLM prompts.
   - Budgets and HDEC precedence are enforced outside prompts in Rust.
3. **Preserve provisional tags** on RVP weights, `OA`, `F ∈ [0.90, 1.10]`, and `k = 5` until empirical pilot calibration closes `OQ-009`.
4. **Always run available tests** and report exact commands and stdout/exit codes. Clearly label anything skipped because a toolchain is unavailable.
