# `control-plane-rust` — PAP v1.0 Rust Control Plane Skeleton

Zero-dependency v0.1 skeleton implementing:
- Minimum `TaskContract` and `AgentCapabilityContract` models (`src/models.rs`)
- HDEC 5-tier precedence evaluator (`Emergency > Pinned > Preferred > TaskPolicy > Automatic`) guaranteeing pinned tasks never silently migrate (`src/hdec.rs`)
- Time-bounded leases, heartbeats, and monotonic `FencingToken` guards (`src/scheduler.rs`)
- Level 1 portable workflow checkpoint manager rejecting stale worker writes (`src/checkpoint.rs`)
- `StorageBackend` trait reconciling SQLite-first edge/local nodes vs. optional PostgreSQL coordinator nodes (`src/storage.rs`) with `InMemoryStorage` and zero-dependency `JsonFileStorage` stand-in

## Run Locally
```bash
cargo test
cargo run
```

> **Environment status:** `rustc` / `cargo` are not installed in the build VM where v0.1 was packaged, so Rust unit tests are prepared for local execution via `cargo test`.
