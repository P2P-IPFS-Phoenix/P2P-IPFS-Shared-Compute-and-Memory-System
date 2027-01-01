"""Durable PAP Control Plane with HDEC 5-tier precedence, leases, fencing tokens,
and Level 1 portable workflow checkpoints (v0.2).

Backed by SQLiteStore (stdlib sqlite3, zero external DB daemon).
Also wraps RVP artifact/evidence/appeal/snapshot persistence.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import json
from typing import Any
import uuid

from .crypto import Signer, get_default_signer
from .models import (
    AccessTier,
    AppealRecord,
    ArtifactManifest,
    ArtifactType,
    ContributionShare,
    EvidenceEvent,
    EvidenceEventKind,
    ProvenanceEdge,
    RecipientProfile,
    RedactedPublicScoreView,
    ScoreSnapshot,
    redact_public_mapping,
)
from .storage import SQLiteStore, now_unix_ms
from .tiers import JobClass, RootProgram, tier_eligible_for_job, verify_tier_claim

MEMORY_CATEGORIES: frozenset[str] = frozenset(
    {"working", "episodic", "semantic", "procedural", "research"}
)


class HdecMode(str, Enum):
    AUTOMATIC = "AUTOMATIC"
    TASK_POLICY = "TASK_POLICY"
    PREFERRED = "PREFERRED"
    PINNED = "PINNED"
    EMERGENCY = "EMERGENCY"

    @property
    def precedence(self) -> int:
        return {
            HdecMode.AUTOMATIC: 1,
            HdecMode.TASK_POLICY: 2,
            HdecMode.PREFERRED: 3,
            HdecMode.PINNED: 4,
            HdecMode.EMERGENCY: 5,
        }[self]


class StaleFencingTokenError(RuntimeError):
    """Raised when a stale worker tries to write with an outdated fencing token."""


class InfeasiblePlacementError(RuntimeError):
    """Raised when HDEC placement cannot satisfy task constraints (e.g. pinned offline)."""


@dataclass(frozen=True)
class HdecPlacementResult:
    feasible: bool
    node_id: str | None
    agent_id: str | None
    applied_mode: HdecMode
    reason: str


class ControlPlane:
    """SQLite-backed control plane implementing PAP v1.0 & Dec 21 §20 invariants."""

    def __init__(self, store: SQLiteStore, signer: Signer | None = None) -> None:
        self.store = store
        self.signer = signer or get_default_signer()
        self.roots = RootProgram(store)

    # ------------------------------------------------------------------
    # Node Agent Capability Registry (Hard Wall B: private inventory separated)
    # ------------------------------------------------------------------
    def register_node(
        self,
        *,
        node_id: str,
        agent_id: str,
        runtime_kind: str,
        capabilities: list[str],
        available_memory_mb: int,
        available_cpu_cores: int,
        tags: list[str] | None = None,
        healthy: bool = True,
        private_inventory: dict[str, Any] | None = None,
        now_ms: int | None = None,
        trust_tier_claim: str = "T3",
        ltn_ids: list[str] | None = None,
        root_id: str | None = None,
        tier_endorsement: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ts = now_ms if now_ms is not None else now_unix_ms()
        # Tier claim is not self-asserted truth (ADR-025): grant on evidence.
        ltn_rows = self.store.query_all(
            "SELECT ltn_id, authority_json FROM ltns WHERE accepted = 1")
        accepted_ltns = {r["ltn_id"] for r in ltn_rows}
        ltn_authorities = {
            r["ltn_id"]: json.loads(r["authority_json"]) for r in ltn_rows}
        decision = verify_tier_claim(
            claimed_tier=trust_tier_claim, root_id=root_id,
            ltn_ids=ltn_ids or [], root_program=self.roots,
            accepted_ltn_ids=accepted_ltns, now_ms=ts,
            node_id=node_id, endorsement=tier_endorsement,
            ltn_authorities=ltn_authorities,
        )
        self.store.execute(
            """
            INSERT INTO nodes (
                node_id, agent_id, runtime_kind, capabilities_json, tags_json,
                available_memory_mb, available_cpu_cores, healthy,
                last_heartbeat_unix_ms, private_inventory_json, updated_at_unix_ms,
                trust_tier_claim, granted_tier, ltn_ids_json, root_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(node_id) DO UPDATE SET
                agent_id=excluded.agent_id,
                runtime_kind=excluded.runtime_kind,
                capabilities_json=excluded.capabilities_json,
                tags_json=excluded.tags_json,
                available_memory_mb=excluded.available_memory_mb,
                available_cpu_cores=excluded.available_cpu_cores,
                healthy=excluded.healthy,
                last_heartbeat_unix_ms=excluded.last_heartbeat_unix_ms,
                private_inventory_json=excluded.private_inventory_json,
                updated_at_unix_ms=excluded.updated_at_unix_ms,
                trust_tier_claim=excluded.trust_tier_claim,
                granted_tier=excluded.granted_tier,
                ltn_ids_json=excluded.ltn_ids_json,
                root_id=excluded.root_id
            """,
            (
                node_id,
                agent_id,
                runtime_kind,
                json.dumps(capabilities),
                json.dumps(tags or []),
                int(available_memory_mb),
                int(available_cpu_cores),
                1 if healthy else 0,
                ts,
                json.dumps(private_inventory or {}),
                ts,
                decision.claimed_tier,
                decision.granted_tier,
                json.dumps(ltn_ids or []),
                root_id,
            ),
        )
        self.store.append_audit(
            "node_registered",
            "node",
            node_id,
            {"agent_id": agent_id, "runtime_kind": runtime_kind, "healthy": healthy,
             "tier_claim": decision.claimed_tier, "granted_tier": decision.granted_tier,
             "tier_reasons": list(decision.reasons)},
            created_at_unix_ms=ts,
        )
        return self.get_public_node(node_id)  # type: ignore[return-value]

    def set_node_health(self, node_id: str, healthy: bool, now_ms: int | None = None) -> None:
        ts = now_ms if now_ms is not None else now_unix_ms()
        self.store.execute(
            "UPDATE nodes SET healthy = ?, updated_at_unix_ms = ? WHERE node_id = ?",
            (1 if healthy else 0, ts, node_id),
        )
        self.store.append_audit(
            "node_health_changed",
            "node",
            node_id,
            {"healthy": healthy},
            created_at_unix_ms=ts,
        )

    def _hydrate_node(self, row: dict[str, Any], include_private: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "node_id": row["node_id"],
            "agent_id": row["agent_id"],
            "runtime_kind": row["runtime_kind"],
            "capabilities": json.loads(row["capabilities_json"]),
            "tags": json.loads(row["tags_json"]),
            "available_memory_mb": row["available_memory_mb"],
            "available_cpu_cores": row["available_cpu_cores"],
            "healthy": bool(row["healthy"]),
            "last_heartbeat_unix_ms": row["last_heartbeat_unix_ms"],
            "trust_tier_claim": row.get("trust_tier_claim", "T3"),
            "granted_tier": row.get("granted_tier", "T3"),
            "ltn_ids": json.loads(row.get("ltn_ids_json") or "[]"),
        }
        if include_private:
            out["private_inventory"] = json.loads(row["private_inventory_json"])
        return out

    def get_public_node(self, node_id: str) -> dict[str, Any] | None:
        row = self.store.query_one("SELECT * FROM nodes WHERE node_id = ?", (node_id,))
        return self._hydrate_node(row, include_private=False) if row else None

    def list_public_nodes(self) -> list[dict[str, Any]]:
        rows = self.store.query_all("SELECT * FROM nodes ORDER BY node_id ASC")
        return [self._hydrate_node(r, include_private=False) for r in rows]

    # ------------------------------------------------------------------
    # HDEC 5-Tier Precedence Engine (Emergency > Pinned > Preferred > TaskPolicy > Automatic)
    # ------------------------------------------------------------------
    @staticmethod
    def resolve_hdec_precedence(modes: list[HdecMode]) -> HdecMode:
        if not modes:
            return HdecMode.AUTOMATIC
        return max(modes, key=lambda m: m.precedence)

    @staticmethod
    def _node_infeasibility_reason(node: dict[str, Any], task: dict[str, Any]) -> str | None:
        if not node["healthy"]:
            return f"node_offline:{node['node_id']}"
        req_mem = int(task["budget"].get("max_memory_mb", 0))
        if int(node["available_memory_mb"]) < req_mem:
            return f"node_insufficient_ram:{node['node_id']}(avail={node['available_memory_mb']}<req={req_mem})"
        req_runtime = task.get("required_runtime") or ""
        if req_runtime and node["runtime_kind"] != req_runtime:
            return f"node_wrong_runtime:{node['node_id']}(has={node['runtime_kind']}!=req={req_runtime})"
        job_class = task.get("job_class") or "B"
        if not tier_eligible_for_job(node.get("granted_tier", "T3"), job_class):
            return (f"node_under_tier:{node['node_id']}"
                    f"(granted={node.get('granted_tier', 'T3')} job_class={job_class})")
        node_caps = set(node["capabilities"])
        missing = [c for c in task["required_capabilities"] if c not in node_caps]
        if missing:
            return f"node_missing_capabilities:{node['node_id']}:{','.join(missing)}"
        return None

    @staticmethod
    def _matches_tags(node: dict[str, Any], tags: list[str]) -> bool:
        if not tags:
            return True
        node_tags = set(node["tags"])
        return all(t in node_tags for t in tags)

    def evaluate_hdec(self, task: dict[str, Any], override_mode: HdecMode | None = None,
                      override_target: str | None = None, override_tags: list[str] | None = None,
                      override_reason: str | None = None) -> HdecPlacementResult:
        nodes = self.list_public_nodes()
        mode = override_mode if override_mode is not None else HdecMode(task["hdec_mode"])
        target = override_target if override_target is not None else task.get("target_node_id")
        tags = override_tags if override_tags is not None else task.get("allowed_tags", [])
        reason_text = override_reason if override_reason is not None else task.get("hdec_reason", "")

        if mode == HdecMode.EMERGENCY:
            if target:
                match = next((n for n in nodes if n["node_id"] == target), None)
                if match is None:
                    return HdecPlacementResult(False, None, None, mode, f"emergency_node_not_registered:{target}")
                err = self._node_infeasibility_reason(match, task)
                if err:
                    return HdecPlacementResult(False, None, None, mode, f"emergency_{err}")
                return HdecPlacementResult(True, match["node_id"], match["agent_id"], mode, f"emergency_override:{reason_text}")
            for n in nodes:
                if self._node_infeasibility_reason(n, task) is None:
                    return HdecPlacementResult(True, n["node_id"], n["agent_id"], mode, f"emergency_fallback:{reason_text}")
            return HdecPlacementResult(False, None, None, mode, "emergency_no_healthy_capable_node")

        if mode == HdecMode.PINNED:
            # HARD INVARIANT: Pinned tasks NEVER silently migrate.
            if not target:
                return HdecPlacementResult(False, None, None, mode, "pinned_missing_target_node_id")
            match = next((n for n in nodes if n["node_id"] == target), None)
            if match is None:
                return HdecPlacementResult(False, None, None, mode, f"pinned_node_not_registered:{target}")
            err = self._node_infeasibility_reason(match, task)
            if err:
                return HdecPlacementResult(
                    False,
                    None,
                    None,
                    mode,
                    f"pinned_no_silent_migration:{err}",
                )
            return HdecPlacementResult(True, match["node_id"], match["agent_id"], mode, f"pinned_matched:{target}")

        if mode == HdecMode.PREFERRED:
            if target:
                match = next((n for n in nodes if n["node_id"] == target), None)
                if match and self._node_infeasibility_reason(match, task) is None:
                    return HdecPlacementResult(True, match["node_id"], match["agent_id"], mode, f"preferred_matched:{target}")
            for n in nodes:
                if self._node_infeasibility_reason(n, task) is None and self._matches_tags(n, tags):
                    return HdecPlacementResult(True, n["node_id"], n["agent_id"], mode, "preferred_fallback_to_capable_node")
            return HdecPlacementResult(False, None, None, mode, "preferred_no_capable_node")

        if mode == HdecMode.TASK_POLICY:
            for n in nodes:
                if self._node_infeasibility_reason(n, task) is None and self._matches_tags(n, tags):
                    return HdecPlacementResult(True, n["node_id"], n["agent_id"], mode, "task_policy_matched")
            return HdecPlacementResult(False, None, None, mode, "task_policy_no_matching_node")

        # AUTOMATIC
        for n in nodes:
            if self._node_infeasibility_reason(n, task) is None:
                return HdecPlacementResult(True, n["node_id"], n["agent_id"], mode, "automatic_placement")
        return HdecPlacementResult(False, None, None, mode, "automatic_no_capable_node")

    # ------------------------------------------------------------------
    # Tasks, Idempotency, DAG Dependencies & Overrides
    # ------------------------------------------------------------------
    def _hydrate_task(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "task_id": row["task_id"],
            "idempotency_key": row["idempotency_key"],
            "correlation_id": row["correlation_id"],
            "task_type": row["task_type"],
            "schema_version": row["schema_version"],
            "memory_category": row["memory_category"],
            "input_ref": row["input_ref"],
            "input_is_encrypted": bool(row["input_is_encrypted"]),
            "required_capabilities": json.loads(row["required_capabilities_json"]),
            "required_runtime": row["required_runtime"],
            "depends_on_task_ids": json.loads(row["depends_on_json"]),
            "hdec_mode": row["hdec_mode"],
            "job_class": row.get("job_class") or "B",
            "emergency_expires_at_unix_ms": row.get("emergency_expires_at_unix_ms"),
            "target_node_id": row["target_node_id"],
            "allowed_tags": json.loads(row["allowed_tags_json"]),
            "hdec_reason": row["hdec_reason"],
            "hdec_approved_by": row["hdec_approved_by"],
            "budget": json.loads(row["budget_json"]),
            "max_retries": row["max_retries"],
            "retry_count": row["retry_count"],
            "state": row["state"],
            "infeasible_reason": row["infeasible_reason"],
            "assigned_node_id": row["assigned_node_id"],
            "assigned_agent_id": row["assigned_agent_id"],
            "current_lease_id": row["current_lease_id"],
            "current_fencing_token": row["current_fencing_token"],
            "checkpoint_id": row["checkpoint_id"],
            "result": json.loads(row["result_json"]) if row["result_json"] else None,
            "created_at_unix_ms": row["created_at_unix_ms"],
            "updated_at_unix_ms": row["updated_at_unix_ms"],
        }

    def get_task(self, task_id: str) -> dict[str, Any] | None:
        row = self.store.query_one("SELECT * FROM tasks WHERE task_id = ?", (task_id,))
        return self._hydrate_task(row) if row else None

    def list_tasks(self) -> list[dict[str, Any]]:
        rows = self.store.query_all("SELECT * FROM tasks ORDER BY created_at_unix_ms ASC")
        return [self._hydrate_task(r) for r in rows]

    def submit_task(
        self,
        *,
        task_id: str,
        correlation_id: str,
        task_type: str,
        memory_category: str = "working",
        input_ref: str = "",
        input_is_encrypted: bool = False,
        required_capabilities: list[str] | None = None,
        required_runtime: str = "",
        depends_on_task_ids: list[str] | None = None,
        hdec_mode: HdecMode | str = HdecMode.AUTOMATIC,
        target_node_id: str | None = None,
        allowed_tags: list[str] | None = None,
        hdec_reason: str = "",
        hdec_approved_by: str | None = None,
        budget: dict[str, Any] | None = None,
        max_retries: int = 3,
        idempotency_key: str | None = None,
        now_ms: int | None = None,
        job_class: str = "B",  # legacy default: public batch; S/R/L explicit
    ) -> tuple[dict[str, Any], bool]:
        """Submit task idempotently. Returns `(task_dict, created_bool)`."""
        if memory_category not in MEMORY_CATEGORIES:
            raise ValueError(f"Invalid memory_category '{memory_category}'; must be one of {sorted(MEMORY_CATEGORIES)}")

        if idempotency_key:
            existing = self.store.query_one("SELECT * FROM tasks WHERE idempotency_key = ?", (idempotency_key,))
            if existing is not None:
                return self._hydrate_task(existing), False

        ts = now_ms if now_ms is not None else now_unix_ms()
        mode = hdec_mode if isinstance(hdec_mode, HdecMode) else HdecMode(hdec_mode.upper())
        job_class = JobClass(job_class.upper()).value  # validate S/R/L/B
        effective_budget = budget or {
            "max_wall_time_ms": 60_000,
            "max_memory_mb": 512,
            "max_steps": 100,
            "max_output_bytes": 1_048_576,
        }
        self.store.execute(
            """
            INSERT INTO tasks (
                task_id, idempotency_key, correlation_id, task_type, schema_version,
                memory_category, input_ref, input_is_encrypted, required_capabilities_json,
                required_runtime, depends_on_json, hdec_mode, target_node_id, allowed_tags_json,
                hdec_reason, hdec_approved_by, budget_json, max_retries, state,
                created_at_unix_ms, updated_at_unix_ms, job_class
            ) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)
            """,
            (
                task_id,
                idempotency_key,
                correlation_id,
                task_type,
                memory_category,
                input_ref,
                1 if input_is_encrypted else 0,
                json.dumps(required_capabilities or []),
                required_runtime,
                json.dumps(depends_on_task_ids or []),
                mode.value,
                target_node_id,
                json.dumps(allowed_tags or []),
                hdec_reason,
                hdec_approved_by,
                json.dumps(effective_budget),
                int(max_retries),
                ts,
                ts,
                job_class,
            ),
        )
        self.store.append_audit(
            "task_submitted",
            "task",
            task_id,
            {"hdec_mode": mode.value, "job_class": job_class, "memory_category": memory_category, "idempotency_key": idempotency_key},
            actor_id=hdec_approved_by,
            created_at_unix_ms=ts,
        )
        return self.get_task(task_id), True  # type: ignore[return-value]

    def apply_hdec_override(
        self,
        *,
        task_id: str,
        new_mode: HdecMode | str,
        target_node_id: str | None = None,
        allowed_tags: list[str] | None = None,
        reason: str = "",
        approved_by: str | None = None,
        now_ms: int | None = None,
        emergency_ttl_ms: int = 3_600_000,
    ) -> dict[str, Any]:
        task = self.get_task(task_id)
        if task is None:
            raise KeyError(f"Task not found: {task_id}")
        ts = now_ms if now_ms is not None else now_unix_ms()
        mode = new_mode if isinstance(new_mode, HdecMode) else HdecMode(new_mode.upper())
        tags = allowed_tags if allowed_tags is not None else task["allowed_tags"]

        decision = self.evaluate_hdec(
            task,
            override_mode=mode,
            override_target=target_node_id,
            override_tags=tags,
            override_reason=reason,
        )
        new_state = "scheduled" if decision.feasible else "infeasible"
        infeasible_reason = None if decision.feasible else decision.reason

        emergency_expires = (
            ts + emergency_ttl_ms if mode == HdecMode.EMERGENCY else None)
        self.store.execute(
            """
            UPDATE tasks SET
                emergency_expires_at_unix_ms = ?,
                hdec_mode = ?, target_node_id = ?, allowed_tags_json = ?,
                hdec_reason = ?, hdec_approved_by = ?, state = ?,
                infeasible_reason = ?, assigned_node_id = ?, assigned_agent_id = ?,
                updated_at_unix_ms = ?
            WHERE task_id = ?
            """,
            (
                emergency_expires,
                mode.value,
                target_node_id,
                json.dumps(tags),
                reason,
                approved_by,
                new_state,
                infeasible_reason,
                decision.node_id,
                decision.agent_id,
                ts,
                task_id,
            ),
        )
        override_id = f"ovr-{uuid.uuid4().hex[:12]}"
        self.store.execute(
            """
            INSERT INTO hdec_overrides (
                override_id, task_id, previous_mode, new_mode, target_node_id,
                allowed_tags_json, reason, approved_by, outcome_state, outcome_reason, issued_at_unix_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                override_id,
                task_id,
                task["hdec_mode"],
                mode.value,
                target_node_id,
                json.dumps(tags),
                reason,
                approved_by,
                new_state,
                decision.reason,
                ts,
            ),
        )
        self.store.append_audit(
            "hdec_override_applied",
            "task",
            task_id,
            {
                "override_id": override_id,
                "previous_mode": task["hdec_mode"],
                "new_mode": mode.value,
                "target_node_id": target_node_id,
                "feasible": decision.feasible,
                "outcome_reason": decision.reason,
            },
            actor_id=approved_by,
            created_at_unix_ms=ts,
        )
        return self.get_task(task_id)  # type: ignore[return-value]

    def dependencies_satisfied(self, task: dict[str, Any]) -> bool:
        for dep_id in task["depends_on_task_ids"]:
            dep = self.get_task(dep_id)
            if dep is None or dep["state"] != "completed":
                return False
        return True

    # ------------------------------------------------------------------
    # Leases, Heartbeats, Fencing Tokens & Level 1 Checkpoints
    # ------------------------------------------------------------------
    def acquire_lease(
        self,
        task_id: str,
        lease_ttl_ms: int = 30_000,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        task = self.get_task(task_id)
        if task is None:
            raise KeyError(f"Task not found: {task_id}")
        if not self.dependencies_satisfied(task):
            raise RuntimeError(f"Task dependencies not yet completed for {task_id}")

        ts = now_ms if now_ms is not None else now_unix_ms()
        self.expire_stale_leases(now_ms=ts)

        decision = self.evaluate_hdec(task)
        if not decision.feasible:
            self.store.execute(
                "UPDATE tasks SET state = 'infeasible', infeasible_reason = ?, updated_at_unix_ms = ? WHERE task_id = ?",
                (decision.reason, ts, task_id),
            )
            self.store.append_audit(
                "lease_infeasible",
                "task",
                task_id,
                {"hdec_mode": decision.applied_mode.value, "reason": decision.reason},
                created_at_unix_ms=ts,
            )
            raise InfeasiblePlacementError(decision.reason)

        # Deactivate any prior active leases for this task
        self.store.execute(
            "UPDATE leases SET active = 0, released_reason = 'superseded' WHERE task_id = ? AND active = 1",
            (task_id,),
        )
        row = self.store.query_one("SELECT COALESCE(MAX(fencing_token), 0) AS max_tok FROM leases WHERE task_id = ?", (task_id,))
        next_token = int(row["max_tok"]) + 1 if row else 1
        lease_id = f"lease-{task_id}-{next_token}"
        expires_at = ts + int(lease_ttl_ms)

        self.store.execute(
            """
            INSERT INTO leases (
                lease_id, task_id, agent_id, node_id, fencing_token,
                acquired_at_unix_ms, last_heartbeat_unix_ms, expires_at_unix_ms, active
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
            """,
            (lease_id, task_id, decision.agent_id, decision.node_id, next_token, ts, ts, expires_at),
        )
        self.store.execute(
            """
            UPDATE tasks SET
                state = 'running', infeasible_reason = NULL,
                assigned_node_id = ?, assigned_agent_id = ?,
                current_lease_id = ?, current_fencing_token = ?,
                updated_at_unix_ms = ?
            WHERE task_id = ?
            """,
            (decision.node_id, decision.agent_id, lease_id, next_token, ts, task_id),
        )
        self.store.append_audit(
            "lease_granted",
            "task",
            task_id,
            {
                "lease_id": lease_id,
                "node_id": decision.node_id,
                "agent_id": decision.agent_id,
                "fencing_token": next_token,
                "expires_at_unix_ms": expires_at,
                "hdec_reason": decision.reason,
            },
            created_at_unix_ms=ts,
        )
        return self.store.query_one("SELECT * FROM leases WHERE lease_id = ?", (lease_id,))  # type: ignore[return-value]

    def heartbeat(
        self,
        task_id: str,
        fencing_token: int,
        lease_ttl_ms: int = 30_000,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        ts = now_ms if now_ms is not None else now_unix_ms()
        task = self.get_task(task_id)
        if task is None:
            raise KeyError(f"Task not found: {task_id}")
        if fencing_token != task["current_fencing_token"] or not task["current_lease_id"]:
            self.store.append_audit(
                "fencing_token_rejected",
                "task",
                task_id,
                {"op": "heartbeat", "presented": fencing_token, "current": task["current_fencing_token"]},
                created_at_unix_ms=ts,
            )
            raise StaleFencingTokenError(
                f"Stale fencing token {fencing_token} for task {task_id} (current={task['current_fencing_token']})"
            )
        new_expiry = ts + int(lease_ttl_ms)
        self.store.execute(
            "UPDATE leases SET last_heartbeat_unix_ms = ?, expires_at_unix_ms = ? WHERE lease_id = ? AND active = 1",
            (ts, new_expiry, task["current_lease_id"]),
        )
        return self.store.query_one("SELECT * FROM leases WHERE lease_id = ?", (task["current_lease_id"],))  # type: ignore[return-value]

    def expire_stale_leases(self, now_ms: int | None = None) -> list[str]:
        ts = now_ms if now_ms is not None else now_unix_ms()
        expired = self.store.query_all(
            "SELECT lease_id, task_id, fencing_token FROM leases WHERE active = 1 AND expires_at_unix_ms <= ?",
            (ts,),
        )
        expired_task_ids: list[str] = []
        for row in expired:
            self.store.execute(
                "UPDATE leases SET active = 0, released_reason = 'expired' WHERE lease_id = ?",
                (row["lease_id"],),
            )
            self.store.execute(
                """
                UPDATE tasks SET
                    state = CASE WHEN state = 'running' THEN 'pending' ELSE state END,
                    current_lease_id = NULL,
                    updated_at_unix_ms = ?
                WHERE task_id = ? AND current_lease_id = ?
                """,
                (ts, row["task_id"], row["lease_id"]),
            )
            self.store.append_audit(
                "lease_expired",
                "task",
                row["task_id"],
                {"lease_id": row["lease_id"], "fencing_token": row["fencing_token"]},
                created_at_unix_ms=ts,
            )
            expired_task_ids.append(row["task_id"])
        return expired_task_ids

    def _validate_fencing_token(self, task_id: str, fencing_token: int, op: str, ts: int) -> dict[str, Any]:
        task = self.get_task(task_id)
        if task is None:
            raise KeyError(f"Task not found: {task_id}")
        current_token = int(task["current_fencing_token"])
        lease_id = task["current_lease_id"]
        lease = self.store.query_one("SELECT * FROM leases WHERE lease_id = ?", (lease_id,)) if lease_id else None
        if lease is None or not lease["active"] or fencing_token != current_token:
            self.store.append_audit(
                "fencing_token_rejected",
                "task",
                task_id,
                {"op": op, "presented": fencing_token, "current": current_token, "lease_active": bool(lease and lease["active"])},
                created_at_unix_ms=ts,
            )
            raise StaleFencingTokenError(
                f"Rejected stale worker write for {task_id}: token {fencing_token} != active {current_token}"
            )
        return task

    def save_checkpoint(
        self,
        *,
        task_id: str,
        fencing_token: int,
        step_index: int,
        step_name: str,
        partial_results: dict[str, Any],
        dag_state: dict[str, Any] | None = None,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        ts = now_ms if now_ms is not None else now_unix_ms()
        self._validate_fencing_token(task_id, fencing_token, "checkpoint", ts)
        checkpoint_id = f"chk-{task_id}-s{step_index}-t{fencing_token}"
        self.store.execute(
            """
            INSERT INTO checkpoints (
                checkpoint_id, task_id, fencing_token, step_index, step_name,
                dag_state_json, partial_results_json, saved_at_unix_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                checkpoint_id,
                task_id,
                int(fencing_token),
                int(step_index),
                step_name,
                json.dumps(dag_state or {}),
                json.dumps(partial_results),
                ts,
            ),
        )
        self.store.execute(
            "UPDATE tasks SET checkpoint_id = ?, updated_at_unix_ms = ? WHERE task_id = ?",
            (checkpoint_id, ts, task_id),
        )
        self.store.append_audit(
            "checkpoint_saved",
            "checkpoint",
            checkpoint_id,
            {"task_id": task_id, "step_index": step_index, "step_name": step_name, "fencing_token": fencing_token},
            created_at_unix_ms=ts,
        )
        return self.get_latest_checkpoint(task_id)  # type: ignore[return-value]

    def get_latest_checkpoint(self, task_id: str) -> dict[str, Any] | None:
        row = self.store.query_one(
            "SELECT * FROM checkpoints WHERE task_id = ? ORDER BY saved_at_unix_ms DESC, step_index DESC LIMIT 1",
            (task_id,),
        )
        if row is None:
            return None
        return {
            "checkpoint_id": row["checkpoint_id"],
            "task_id": row["task_id"],
            "fencing_token": row["fencing_token"],
            "step_index": row["step_index"],
            "step_name": row["step_name"],
            "dag_state": json.loads(row["dag_state_json"]),
            "partial_results": json.loads(row["partial_results_json"]),
            "saved_at_unix_ms": row["saved_at_unix_ms"],
        }

    def complete_task(
        self,
        task_id: str,
        *,
        fencing_token: int,
        result: dict[str, Any],
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        ts = now_ms if now_ms is not None else now_unix_ms()
        task = self._validate_fencing_token(task_id, fencing_token, "complete", ts)
        self.store.execute(
            "UPDATE leases SET active = 0, released_reason = 'completed' WHERE lease_id = ?",
            (task["current_lease_id"],),
        )
        self.store.execute(
            """
            UPDATE tasks SET state = 'completed', result_json = ?, current_lease_id = NULL, updated_at_unix_ms = ?
            WHERE task_id = ?
            """,
            (json.dumps(result), ts, task_id),
        )
        self.store.append_audit(
            "task_completed",
            "task",
            task_id,
            {"fencing_token": fencing_token},
            created_at_unix_ms=ts,
        )
        return self.get_task(task_id)  # type: ignore[return-value]

    def recover_after_crash(
        self,
        task_id: str,
        lease_ttl_ms: int = 30_000,
        now_ms: int | None = None,
    ) -> dict[str, Any]:
        """Expire stale lease, reassign compatible worker (respecting HDEC), return checkpoint."""
        ts = now_ms if now_ms is not None else now_unix_ms()
        self.expire_stale_leases(now_ms=ts)
        task = self.get_task(task_id)
        if task is None:
            raise KeyError(f"Task not found: {task_id}")
        self.store.execute(
            "UPDATE tasks SET retry_count = retry_count + 1, updated_at_unix_ms = ? WHERE task_id = ?",
            (ts, task_id),
        )
        lease = self.acquire_lease(task_id, lease_ttl_ms=lease_ttl_ms, now_ms=ts)
        checkpoint = self.get_latest_checkpoint(task_id)
        self.store.append_audit(
            "task_recovered_from_checkpoint",
            "task",
            task_id,
            {
                "new_lease_id": lease["lease_id"],
                "new_fencing_token": lease["fencing_token"],
                "new_node_id": lease["node_id"],
                "checkpoint_id": checkpoint["checkpoint_id"] if checkpoint else None,
            },
            created_at_unix_ms=ts,
        )
        return {"lease": lease, "checkpoint": checkpoint}

    # ------------------------------------------------------------------
    # RVP Persistence (Artifacts, Recipients, Signed Evidence, Appeals, Snapshots)
    # ------------------------------------------------------------------
    def save_artifact(self, manifest: ArtifactManifest) -> dict[str, Any]:
        canonical = f"{manifest.artifact_id}|{manifest.version}|{manifest.artifact_type.value}|{manifest.access_tier.value}|{manifest.content_ref}"
        sig_hex = self.signer.sign(canonical)
        self.store.execute(
            """
            INSERT OR REPLACE INTO artifacts (
                artifact_id, version, artifact_type, access_tier, title, abstract_text,
                topics_json, methods_json, domain, language, submitter_id, content_ref,
                is_encrypted, is_open_access, open_access_factor, process_transparency,
                reproducibility_score, q_research_inputs_json, q_code_inputs_json,
                is_newcomer_submission, signature_algorithm, signature_hex,
                signer_public_key_hex, internal_metadata_json, created_at_unix_ms, trust_scope, ltn_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                manifest.artifact_id,
                manifest.version,
                manifest.artifact_type.value,
                manifest.access_tier.value,
                manifest.title,
                manifest.abstract_text,
                json.dumps(list(manifest.topics)),
                json.dumps(list(manifest.methods)),
                manifest.domain,
                manifest.language,
                manifest.submitter_id,
                manifest.content_ref,
                1 if manifest.is_encrypted else 0,
                1 if manifest.is_open_access else 0,
                manifest.open_access_factor,
                manifest.process_transparency,
                manifest.reproducibility_score,
                json.dumps(dict(manifest.q_research_inputs)),
                json.dumps(dict(manifest.q_code_inputs)),
                1 if manifest.is_newcomer_submission else 0,
                self.signer.algorithm,
                sig_hex,
                self.signer.public_key_hex,
                json.dumps(dict(manifest.internal_metadata)),
                manifest.created_at_unix_ms or now_unix_ms(),
                manifest.trust_scope, manifest.ltn_id,
            ),
        )
        self.store.execute("DELETE FROM provenance_edges WHERE artifact_id = ?", (manifest.artifact_id,))
        for edge in manifest.provenance:
            self.store.execute(
                "INSERT INTO provenance_edges (artifact_id, parent_artifact_id, relation) VALUES (?, ?, ?)",
                (manifest.artifact_id, edge.parent_artifact_id, edge.relation),
            )
        self.store.execute("DELETE FROM attribution_shares WHERE artifact_id = ?", (manifest.artifact_id,))
        for share in manifest.contributions:
            self.store.execute(
                "INSERT INTO attribution_shares (artifact_id, contributor_id, role, share) VALUES (?, ?, ?, ?)",
                (manifest.artifact_id, share.contributor_id, share.role, share.share),
            )
        self.store.append_audit(
            "artifact_registered",
            "artifact",
            manifest.artifact_id,
            {"version": manifest.version, "access_tier": manifest.access_tier.value, "sig_alg": self.signer.algorithm},
        )
        return self.get_public_artifact(manifest.artifact_id)  # type: ignore[return-value]

    def load_artifact_manifest(self, artifact_id: str) -> ArtifactManifest | None:
        row = self.store.query_one("SELECT * FROM artifacts WHERE artifact_id = ?", (artifact_id,))
        if row is None:
            return None
        edges = self.store.query_all("SELECT parent_artifact_id, relation FROM provenance_edges WHERE artifact_id = ?", (artifact_id,))
        shares = self.store.query_all("SELECT contributor_id, role, share FROM attribution_shares WHERE artifact_id = ?", (artifact_id,))
        return ArtifactManifest(
            artifact_id=row["artifact_id"],
            version=row["version"],
            artifact_type=ArtifactType(row["artifact_type"]),
            access_tier=AccessTier(row["access_tier"]),
            title=row["title"],
            abstract_text=row["abstract_text"],
            topics=tuple(json.loads(row["topics_json"])),
            methods=tuple(json.loads(row["methods_json"])),
            domain=row["domain"],
            language=row["language"],
            submitter_id=row["submitter_id"],
            contributions=tuple(ContributionShare(s["contributor_id"], s["role"], float(s["share"])) for s in shares),
            provenance=tuple(ProvenanceEdge(e["parent_artifact_id"], e["relation"]) for e in edges),
            content_ref=row["content_ref"],
            is_encrypted=bool(row["is_encrypted"]),
            is_open_access=bool(row["is_open_access"]),
            open_access_factor=row["open_access_factor"],
            process_transparency=float(row["process_transparency"]),
            reproducibility_score=float(row["reproducibility_score"]),
            q_research_inputs=json.loads(row["q_research_inputs_json"]),
            q_code_inputs=json.loads(row["q_code_inputs_json"]),
            is_newcomer_submission=bool(row["is_newcomer_submission"]),
            created_at_unix_ms=row["created_at_unix_ms"],
            internal_metadata=json.loads(row["internal_metadata_json"]),
            trust_scope=row.get("trust_scope") or "global",
            ltn_id=row.get("ltn_id"),
        )

    def list_artifact_manifests(self) -> list[ArtifactManifest]:
        rows = self.store.query_all("SELECT artifact_id FROM artifacts ORDER BY created_at_unix_ms ASC")
        out: list[ArtifactManifest] = []
        for r in rows:
            m = self.load_artifact_manifest(r["artifact_id"])
            if m is not None:
                out.append(m)
        return out

    def get_public_artifact(self, artifact_id: str) -> dict[str, Any] | None:
        row = self.store.query_one("SELECT * FROM artifacts WHERE artifact_id = ?", (artifact_id,))
        if row is None:
            return None
        edges = self.store.query_all("SELECT parent_artifact_id, relation FROM provenance_edges WHERE artifact_id = ?", (artifact_id,))
        shares = self.store.query_all("SELECT contributor_id, role, share FROM attribution_shares WHERE artifact_id = ?", (artifact_id,))
        return redact_public_mapping(
            {
                "artifact_id": row["artifact_id"],
                "version": row["version"],
                "artifact_type": row["artifact_type"],
                "access_tier": row["access_tier"],
                "title": row["title"],
                "abstract_text": row["abstract_text"],
                "topics": json.loads(row["topics_json"]),
                "methods": json.loads(row["methods_json"]),
                "domain": row["domain"],
                "language": row["language"],
                "submitter_id": row["submitter_id"],
                "content_ref": row["content_ref"],
                "is_encrypted": bool(row["is_encrypted"]),
                "is_open_access": bool(row["is_open_access"]),
                "is_newcomer_submission": bool(row["is_newcomer_submission"]),
                "provenance": edges,
                "contributions": shares,
                "signature_algorithm": row["signature_algorithm"],
                "signature_hex": row["signature_hex"],
                "signer_public_key_hex": row["signer_public_key_hex"],
                "created_at_unix_ms": row["created_at_unix_ms"],
            }
        )

    def save_recipient_profile(self, profile: RecipientProfile) -> None:
        self.store.execute(
            """
            INSERT OR REPLACE INTO recipient_profiles (
                recipient_id, opted_in, interested_topics_json, preferred_methods_json,
                domains_json, languages_json, muted_topics_json, max_items_per_wave,
                allow_restricted_tier3, authorized_artifact_ids_json, updated_at_unix_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                profile.recipient_id,
                1 if profile.opted_in else 0,
                json.dumps(list(profile.interested_topics)),
                json.dumps(list(profile.preferred_methods)),
                json.dumps(list(profile.domains)),
                json.dumps(list(profile.languages)),
                json.dumps(list(profile.muted_topics)),
                int(profile.max_items_per_wave),
                1 if profile.allow_restricted_tier3 else 0,
                json.dumps(sorted(profile.authorized_artifact_ids)),
                now_unix_ms(),
            ),
        )

    def save_evidence_event(self, event: EvidenceEvent, signer_public_key_hex: str = "") -> None:
        sig_alg = event.signature_algorithm
        sig_hex = event.signature_hex
        pub_hex = signer_public_key_hex
        if not sig_hex:
            sig_alg = self.signer.algorithm
            sig_hex = self.signer.sign(event.canonical_payload())
            pub_hex = self.signer.public_key_hex
        self.store.execute(
            """
            INSERT OR REPLACE INTO evidence_events (
                event_id, artifact_id, actor_id, kind, quality_score, weight, summary,
                rubric_version, signature_algorithm, signature_hex, signer_public_key_hex, timestamp_unix_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.event_id,
                event.artifact_id,
                event.actor_id,
                event.kind.value,
                event.quality_score,
                event.weight,
                event.summary,
                event.rubric_version,
                sig_alg,
                sig_hex,
                pub_hex,
                event.timestamp_unix_ms or now_unix_ms(),
            ),
        )
        self.store.append_audit(
            "evidence_event_recorded",
            "evidence",
            event.event_id,
            {"artifact_id": event.artifact_id, "kind": event.kind.value, "sig_alg": sig_alg},
            actor_id=event.actor_id,
        )

    def list_evidence_events(self, artifact_id: str | None = None) -> list[EvidenceEvent]:
        if artifact_id:
            rows = self.store.query_all(
                "SELECT * FROM evidence_events WHERE artifact_id = ? ORDER BY timestamp_unix_ms ASC",
                (artifact_id,),
            )
        else:
            rows = self.store.query_all("SELECT * FROM evidence_events ORDER BY timestamp_unix_ms ASC")
        return [
            EvidenceEvent(
                event_id=r["event_id"],
                artifact_id=r["artifact_id"],
                actor_id=r["actor_id"],
                kind=EvidenceEventKind(r["kind"]),
                quality_score=float(r["quality_score"]),
                weight=float(r["weight"]),
                summary=r["summary"],
                rubric_version=r["rubric_version"],
                signature_algorithm=r["signature_algorithm"],
                signature_hex=r["signature_hex"],
                timestamp_unix_ms=int(r["timestamp_unix_ms"]),
            )
            for r in rows
        ]

    def save_appeal(self, appeal: AppealRecord) -> None:
        self.store.execute(
            """
            INSERT OR REPLACE INTO appeals (
                appeal_id, artifact_id, appellant_id, reason, disputed_event_ids_json,
                status, resolution_note, created_at_unix_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                appeal.appeal_id,
                appeal.artifact_id,
                appeal.appellant_id,
                appeal.reason,
                json.dumps(list(appeal.disputed_event_ids)),
                appeal.status,
                appeal.resolution_note,
                appeal.created_at_unix_ms or now_unix_ms(),
            ),
        )
        self.store.append_audit(
            "appeal_recorded",
            "appeal",
            appeal.appeal_id,
            {"artifact_id": appeal.artifact_id, "status": appeal.status},
            actor_id=appeal.appellant_id,
        )

    def list_appeals(self, artifact_id: str | None = None) -> list[dict[str, Any]]:
        if artifact_id:
            rows = self.store.query_all("SELECT * FROM appeals WHERE artifact_id = ? ORDER BY created_at_unix_ms ASC", (artifact_id,))
        else:
            rows = self.store.query_all("SELECT * FROM appeals ORDER BY created_at_unix_ms ASC")
        for r in rows:
            r["disputed_event_ids"] = json.loads(r.pop("disputed_event_ids_json"))
        return rows

    def save_score_snapshot(self, snap: ScoreSnapshot) -> None:
        self.store.execute(
            """
            INSERT OR REPLACE INTO score_snapshots (
                snapshot_id, artifact_id, artifact_version, rubric_version, config_status,
                artifact_type, access_tier, rvp_p_raw, rvp_p, oa_factor, fairness_factor,
                q_research, q_code_applicable, q_code, rvp_q_raw, n_eff, x_conf, rvp_q,
                is_provisional_newcomer, attribution_json, ignored_passive_event_count,
                ignored_economic_fields_json, explanation_codes_json, computed_at_unix_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                snap.snapshot_id,
                snap.artifact_id,
                snap.artifact_version,
                snap.rubric_version,
                snap.config_status,
                snap.artifact_type.value,
                snap.access_tier.value,
                snap.rvp_p_raw,
                snap.rvp_p,
                snap.oa_factor,
                snap.fairness_factor,
                snap.q_research,
                1 if snap.q_code_applicable else 0,
                snap.q_code,
                snap.rvp_q_raw,
                snap.n_eff,
                snap.x_conf,
                snap.rvp_q,
                1 if snap.is_provisional_newcomer else 0,
                json.dumps(dict(snap.attribution)),
                snap.ignored_passive_event_count,
                json.dumps(list(snap.ignored_economic_fields)),
                json.dumps(list(snap.explanation_codes)),
                snap.computed_at_unix_ms or now_unix_ms(),
            ),
        )

    def get_latest_score_snapshot(self, artifact_id: str) -> ScoreSnapshot | None:
        row = self.store.query_one(
            "SELECT * FROM score_snapshots WHERE artifact_id = ? ORDER BY computed_at_unix_ms DESC LIMIT 1",
            (artifact_id,),
        )
        if row is None:
            return None
        return ScoreSnapshot(
            snapshot_id=row["snapshot_id"],
            artifact_id=row["artifact_id"],
            artifact_version=row["artifact_version"],
            rubric_version=row["rubric_version"],
            config_status=row["config_status"],
            artifact_type=ArtifactType(row["artifact_type"]),
            access_tier=AccessTier(row["access_tier"]),
            rvp_p_raw=float(row["rvp_p_raw"]),
            rvp_p=float(row["rvp_p"]),
            oa_factor=float(row["oa_factor"]),
            fairness_factor=float(row["fairness_factor"]),
            q_research=float(row["q_research"]),
            q_code_applicable=bool(row["q_code_applicable"]),
            q_code=float(row["q_code"]),
            rvp_q_raw=float(row["rvp_q_raw"]),
            n_eff=float(row["n_eff"]),
            x_conf=float(row["x_conf"]),
            rvp_q=float(row["rvp_q"]),
            is_provisional_newcomer=bool(row["is_provisional_newcomer"]),
            attribution=json.loads(row["attribution_json"]),
            ignored_passive_event_count=int(row["ignored_passive_event_count"]),
            ignored_economic_fields=tuple(json.loads(row["ignored_economic_fields_json"])),
            explanation_codes=tuple(json.loads(row["explanation_codes_json"])),
            computed_at_unix_ms=int(row["computed_at_unix_ms"]),
        )
