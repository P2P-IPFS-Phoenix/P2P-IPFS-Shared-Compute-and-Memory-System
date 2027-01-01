"""SQLite-backed durable store for PAP control plane and RVP v1.0 registries (v0.2).

Uses Python stdlib `sqlite3` (zero external DB daemon) with WAL mode and foreign keys.
Reconciles SQLite-first local/edge persistence with optional future PostgreSQL backend
(see ADR-002 in docs/ADR_REGISTER.md).

Privacy boundary (Hard Wall B):
- Node `private_inventory_json` and recipient profiles are stored internally and NEVER
  included in public API projections.
"""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any


def now_unix_ms() -> int:
    return int(time.time() * 1000)


SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS nodes (
    node_id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    runtime_kind TEXT NOT NULL,
    capabilities_json TEXT NOT NULL,
    tags_json TEXT NOT NULL,
    available_memory_mb INTEGER NOT NULL,
    available_cpu_cores INTEGER NOT NULL,
    healthy INTEGER NOT NULL DEFAULT 1,
    last_heartbeat_unix_ms INTEGER NOT NULL,
    -- Strictly private: never emitted by public API endpoints (Hard Wall B)
    private_inventory_json TEXT NOT NULL DEFAULT '{}',
    updated_at_unix_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    idempotency_key TEXT UNIQUE,
    correlation_id TEXT NOT NULL,
    task_type TEXT NOT NULL,
    schema_version INTEGER NOT NULL DEFAULT 1,
    memory_category TEXT NOT NULL,
    input_ref TEXT NOT NULL,
    input_is_encrypted INTEGER NOT NULL DEFAULT 0,
    required_capabilities_json TEXT NOT NULL,
    required_runtime TEXT NOT NULL DEFAULT '',
    depends_on_json TEXT NOT NULL DEFAULT '[]',
    hdec_mode TEXT NOT NULL,
    target_node_id TEXT,
    allowed_tags_json TEXT NOT NULL DEFAULT '[]',
    hdec_reason TEXT NOT NULL DEFAULT '',
    hdec_approved_by TEXT,
    budget_json TEXT NOT NULL,
    max_retries INTEGER NOT NULL DEFAULT 3,
    retry_count INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL,
    infeasible_reason TEXT,
    assigned_node_id TEXT,
    assigned_agent_id TEXT,
    current_lease_id TEXT,
    current_fencing_token INTEGER NOT NULL DEFAULT 0,
    checkpoint_id TEXT,
    result_json TEXT,
    created_at_unix_ms INTEGER NOT NULL,
    updated_at_unix_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS hdec_overrides (
    override_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    previous_mode TEXT NOT NULL,
    new_mode TEXT NOT NULL,
    target_node_id TEXT,
    allowed_tags_json TEXT NOT NULL DEFAULT '[]',
    reason TEXT NOT NULL,
    approved_by TEXT,
    outcome_state TEXT NOT NULL,
    outcome_reason TEXT NOT NULL,
    issued_at_unix_ms INTEGER NOT NULL,
    FOREIGN KEY (task_id) REFERENCES tasks(task_id)
);

CREATE TABLE IF NOT EXISTS leases (
    lease_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    fencing_token INTEGER NOT NULL,
    acquired_at_unix_ms INTEGER NOT NULL,
    last_heartbeat_unix_ms INTEGER NOT NULL,
    expires_at_unix_ms INTEGER NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    released_reason TEXT,
    FOREIGN KEY (task_id) REFERENCES tasks(task_id)
);

CREATE TABLE IF NOT EXISTS checkpoints (
    checkpoint_id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    fencing_token INTEGER NOT NULL,
    step_index INTEGER NOT NULL,
    step_name TEXT NOT NULL,
    dag_state_json TEXT NOT NULL,
    partial_results_json TEXT NOT NULL,
    saved_at_unix_ms INTEGER NOT NULL,
    FOREIGN KEY (task_id) REFERENCES tasks(task_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    actor_id TEXT,
    details_json TEXT NOT NULL,
    created_at_unix_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id TEXT PRIMARY KEY,
    version TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    access_tier INTEGER NOT NULL,
    title TEXT NOT NULL,
    abstract_text TEXT NOT NULL,
    topics_json TEXT NOT NULL,
    methods_json TEXT NOT NULL,
    domain TEXT NOT NULL,
    language TEXT NOT NULL,
    submitter_id TEXT NOT NULL,
    content_ref TEXT NOT NULL,
    is_encrypted INTEGER NOT NULL DEFAULT 0,
    is_open_access INTEGER NOT NULL DEFAULT 1,
    open_access_factor REAL,
    process_transparency REAL NOT NULL,
    reproducibility_score REAL NOT NULL,
    q_research_inputs_json TEXT NOT NULL,
    q_code_inputs_json TEXT NOT NULL,
    is_newcomer_submission INTEGER NOT NULL DEFAULT 0,
    signature_algorithm TEXT,
    signature_hex TEXT,
    signer_public_key_hex TEXT,
    -- Strictly private: never emitted by public API endpoints (Hard Wall B)
    internal_metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at_unix_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS provenance_edges (
    edge_id INTEGER PRIMARY KEY AUTOINCREMENT,
    artifact_id TEXT NOT NULL,
    parent_artifact_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    FOREIGN KEY (artifact_id) REFERENCES artifacts(artifact_id)
);

CREATE TABLE IF NOT EXISTS attribution_shares (
    share_id INTEGER PRIMARY KEY AUTOINCREMENT,
    artifact_id TEXT NOT NULL,
    contributor_id TEXT NOT NULL,
    role TEXT NOT NULL,
    share REAL NOT NULL,
    FOREIGN KEY (artifact_id) REFERENCES artifacts(artifact_id)
);

CREATE TABLE IF NOT EXISTS recipient_profiles (
    recipient_id TEXT PRIMARY KEY,
    opted_in INTEGER NOT NULL,
    interested_topics_json TEXT NOT NULL,
    preferred_methods_json TEXT NOT NULL,
    domains_json TEXT NOT NULL,
    languages_json TEXT NOT NULL,
    muted_topics_json TEXT NOT NULL,
    max_items_per_wave INTEGER NOT NULL DEFAULT 5,
    allow_restricted_tier3 INTEGER NOT NULL DEFAULT 0,
    authorized_artifact_ids_json TEXT NOT NULL DEFAULT '[]',
    updated_at_unix_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_events (
    event_id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    quality_score REAL NOT NULL,
    weight REAL NOT NULL,
    summary TEXT NOT NULL,
    rubric_version TEXT NOT NULL,
    signature_algorithm TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    signer_public_key_hex TEXT NOT NULL DEFAULT '',
    timestamp_unix_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS appeals (
    appeal_id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    appellant_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    disputed_event_ids_json TEXT NOT NULL,
    status TEXT NOT NULL,
    resolution_note TEXT NOT NULL,
    created_at_unix_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS score_snapshots (
    snapshot_id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL,
    artifact_version TEXT NOT NULL,
    rubric_version TEXT NOT NULL,
    config_status TEXT NOT NULL,
    artifact_type TEXT NOT NULL,
    access_tier INTEGER NOT NULL,
    rvp_p_raw REAL NOT NULL,
    rvp_p REAL NOT NULL,
    oa_factor REAL NOT NULL,
    fairness_factor REAL NOT NULL,
    q_research REAL NOT NULL,
    q_code_applicable INTEGER NOT NULL,
    q_code REAL NOT NULL,
    rvp_q_raw REAL NOT NULL,
    n_eff REAL NOT NULL,
    x_conf REAL NOT NULL,
    rvp_q REAL NOT NULL,
    is_provisional_newcomer INTEGER NOT NULL,
    attribution_json TEXT NOT NULL,
    ignored_passive_event_count INTEGER NOT NULL,
    ignored_economic_fields_json TEXT NOT NULL,
    explanation_codes_json TEXT NOT NULL,
    computed_at_unix_ms INTEGER NOT NULL
);
-- v0.3 Content Address Verification + shared memory -----------------------
CREATE TABLE IF NOT EXISTS trusted_signers (
    signer_id TEXT PRIMARY KEY,
    public_key_hex TEXT NOT NULL,
    registered_at_unix_ms INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS certificates (
    cid TEXT PRIMARY KEY,
    certificate_cid TEXT NOT NULL,
    artifact_id TEXT NOT NULL,
    version TEXT NOT NULL,
    signer_id TEXT NOT NULL,
    certificate_json TEXT NOT NULL,
    verified_at_unix_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_objects (
    cid TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    collection TEXT NOT NULL DEFAULT '',
    artifact_id TEXT NOT NULL,
    size INTEGER NOT NULL,
    is_encrypted INTEGER NOT NULL DEFAULT 0,
    content BLOB,
    created_at_unix_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS memory_mounts (
    collection TEXT NOT NULL,
    category TEXT NOT NULL,
    mounted_by TEXT NOT NULL,
    mounted_at_unix_ms INTEGER NOT NULL,
    PRIMARY KEY (collection, category, mounted_by)
);

CREATE TABLE IF NOT EXISTS quarantine (
    quarantine_id INTEGER PRIMARY KEY AUTOINCREMENT,
    claimed_cid TEXT NOT NULL,
    artifact_id TEXT NOT NULL DEFAULT '',
    reasons_json TEXT NOT NULL,
    checks_json TEXT NOT NULL,
    quarantined_at_unix_ms INTEGER NOT NULL
);
-- v0.4 dual-scope trust + multi-principal auth ------------------------------
CREATE TABLE IF NOT EXISTS ltns (
    ltn_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    purpose TEXT NOT NULL DEFAULT '',
    authority_certificate_cid TEXT NOT NULL,
    authority_json TEXT NOT NULL,
    accepted INTEGER NOT NULL DEFAULT 1,
    is_local_root INTEGER NOT NULL DEFAULT 0,
    created_at_unix_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ltn_signers (
    ltn_id TEXT NOT NULL,
    signer_id TEXT NOT NULL,
    public_key_hex TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (ltn_id, signer_id)
);

CREATE TABLE IF NOT EXISTS federation_links (
    link_cid TEXT PRIMARY KEY,
    from_scope TEXT NOT NULL,
    to_scope TEXT NOT NULL,
    purposes_json TEXT NOT NULL,
    link_json TEXT NOT NULL,
    declared_by TEXT NOT NULL DEFAULT '',
    created_at_unix_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS revocations (
    target_cid TEXT PRIMARY KEY,
    revocation_cid TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    revoked_by TEXT NOT NULL DEFAULT '',
    record_json TEXT NOT NULL,
    created_at_unix_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS principals (
    principal_id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    public_key_hex TEXT NOT NULL DEFAULT '',
    ltn_id TEXT,
    created_at_unix_ms INTEGER NOT NULL,
    disabled_at_unix_ms INTEGER
);

CREATE TABLE IF NOT EXISTS auth_nonces (
    nonce_key TEXT PRIMARY KEY,
    expires_at_unix_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rate_windows (
    rate_key TEXT NOT NULL,
    ts_unix_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rate_windows_key_ts ON rate_windows(rate_key, ts_unix_ms);

CREATE TABLE IF NOT EXISTS ltn_key_rotations (
    rotation_cid TEXT PRIMARY KEY,
    ltn_id TEXT NOT NULL,
    old_key_id TEXT NOT NULL DEFAULT '',
    new_key_id TEXT NOT NULL,
    record_json TEXT NOT NULL,
    created_at_unix_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS trust_roots (
    root_id TEXT PRIMARY KEY,
    tier TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    public_key_hex TEXT NOT NULL DEFAULT '',
    not_after_unix_ms INTEGER NOT NULL DEFAULT 0,
    revoked INTEGER NOT NULL DEFAULT 0,
    accepted_by TEXT NOT NULL DEFAULT '',
    created_at_unix_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS api_tokens (
    token_id TEXT PRIMARY KEY,
    principal_id TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    scopes_json TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    expires_at_unix_ms INTEGER NOT NULL DEFAULT 0,
    revoked_at_unix_ms INTEGER,
    created_at_unix_ms INTEGER NOT NULL
);
"""


class SQLiteStore:
    """Thread-safe SQLite repository backing control plane & RVP registries."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(SCHEMA_SQL)
            # v0.4 additive columns (existing DBs migrate in place)
            for table, column, ddl in (
                ("certificates", "trust_scope", "TEXT NOT NULL DEFAULT 'global'"),
                ("certificates", "ltn_id", "TEXT"),
                ("memory_objects", "trust_scope", "TEXT NOT NULL DEFAULT 'global'"),
                ("memory_objects", "ltn_id", "TEXT"),
                ("quarantine", "reason_codes_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("quarantine", "trust_scope", "TEXT NOT NULL DEFAULT 'global'"),
                ("quarantine", "ltn_id", "TEXT"),
                ("artifacts", "trust_scope", "TEXT NOT NULL DEFAULT 'global'"),
                ("artifacts", "ltn_id", "TEXT"),
                ("api_tokens", "token_seal", "TEXT"),
                ("federation_links", "accepted", "INTEGER NOT NULL DEFAULT 1"),
                ("nodes", "trust_tier_claim", "TEXT NOT NULL DEFAULT 'T3'"),
                ("nodes", "granted_tier", "TEXT NOT NULL DEFAULT 'T3'"),
                ("nodes", "ltn_ids_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("nodes", "root_id", "TEXT"),
                ("tasks", "job_class", "TEXT NOT NULL DEFAULT 'R'"),
                ("tasks", "emergency_expires_at_unix_ms", "INTEGER"),
            ):
                cols = [r[1] for r in self._conn.execute(f"PRAGMA table_info({table})")]
                if column not in cols:
                    self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Cursor:
        with self._lock:
            cur = self._conn.execute(sql, params)
            self._conn.commit()
            return cur

    def query_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute(sql, params)
            return [dict(row) for row in cur.fetchall()]

    def query_one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        with self._lock:
            cur = self._conn.execute(sql, params)
            row = cur.fetchone()
            return dict(row) if row is not None else None

    def append_audit(
        self,
        event_type: str,
        entity_type: str,
        entity_id: str,
        details: dict[str, Any],
        actor_id: str | None = None,
        created_at_unix_ms: int | None = None,
    ) -> None:
        ts = created_at_unix_ms if created_at_unix_ms is not None else now_unix_ms()
        self.execute(
            """
            INSERT INTO audit_log (event_type, entity_type, entity_id, actor_id, details_json, created_at_unix_ms)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (event_type, entity_type, entity_id, actor_id, json.dumps(details, sort_keys=True), ts),
        )

    def get_audit_log(self, limit: int = 200, entity_id: str | None = None) -> list[dict[str, Any]]:
        if entity_id:
            rows = self.query_all(
                "SELECT * FROM audit_log WHERE entity_id = ? ORDER BY audit_id ASC LIMIT ?",
                (entity_id, limit),
            )
        else:
            rows = self.query_all(
                "SELECT * FROM audit_log ORDER BY audit_id ASC LIMIT ?",
                (limit,),
            )
        for row in rows:
            row["details"] = json.loads(row.pop("details_json"))
        return rows
