# `rvp-worker-python` — Research-First RVP v1.0 Prototype Worker

Typed Python 3 package implementing the RVP v1.0 scoring engine (`RVP-P`, `RVP-Q`, `x_conf` shrinkage with provisional `k=5`), `FIT(a,r)` and Tier 1 → Tier 2 → Tier 3 `DISCOVERY(a,r)` router, appeals/rubric versioning with deterministic recomputation, and a strictly redacted public HTTP API demo server (stdlib `http.server`, zero fragile dependencies).

> **Note:** Evidence event signing uses a **prototype-grade HMAC-SHA256 stub** behind an explicit verifier interface. Production requires asymmetric `Ed25519` keys bound to verified identities (`docs/OPEN_QUESTIONS.md`, `OQ-004`). All weights, `OA`, `F ∈ [0.90, 1.10]`, and `k=5` are **provisional** pending pilot calibration.

## Run Tests
```bash
python3 -m unittest discover -s tests -v
```

## Run Demo Redacted API Server
```bash
python3 -m rvp_worker.api --port 8080
```
