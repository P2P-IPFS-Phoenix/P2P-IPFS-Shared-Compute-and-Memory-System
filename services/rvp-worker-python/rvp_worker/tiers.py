"""Tier Trust Network + plane split (v0.6, ADR-024/025).

Trust tier (where code may run / data may sit) is NOT discovery rank
(RVP access tiers / scores). A tier claim is never self-asserted truth:
capabilities are granted only after checking the root program and/or
accepted LTN membership. Default root program is EMPTY (fail-safe):
production-like profiles trust only operator-imported roots.

Planes: R = Research & Learning Trust (this module's consumers),
P = Policy & Placement (capability matrix, HDEC), C = Capacity
(interfaces only in capacity.py; no writes into RVP scores — Wall A).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping, Sequence

from .storage import SQLiteStore, now_unix_ms


class TrustTier(str, Enum):
    T0 = "T0"  # device-local
    T1 = "T1"  # admitted institutional / high-assurance LTN
    T2 = "T2"  # federated research/education mesh
    T3 = "T3"  # open capacity / public mesh


class JobClass(str, Enum):
    S = "S"  # sensitive
    R = "R"  # research
    L = "L"  # learning (tutoring / local AI learning apps)
    B = "B"  # batch public


# Capability matrix (ADR-025). Enforced in scheduler + client.
CAPABILITY_MATRIX: dict[TrustTier, frozenset[str]] = {
    TrustTier.T0: frozenset({
        "run_class_l_learning",
    }),
    TrustTier.T1: frozenset({
        "run_class_s_sensitive", "run_class_r_research", "run_class_l_learning",
        "run_class_b_batch_public", "store_private_learner_data",
        "store_unpublished_research", "federate_out",
    }),
    TrustTier.T2: frozenset({
        "run_class_r_research", "run_class_l_learning",
        "run_class_b_batch_public", "store_unpublished_research",
        "federate_out",
        # Class S only if both ends allow: represented by explicit
        # bilateral policy, not a default capability.
    }),
    TrustTier.T3: frozenset({
        "run_class_b_batch_public", "run_class_l_learning",
        "accept_open_market_jobs",
        # never Class S, never private learner data
    }),
}

JOB_CLASS_CAPABILITY = {
    JobClass.S: "run_class_s_sensitive",
    JobClass.R: "run_class_r_research",
    JobClass.L: "run_class_l_learning",
    JobClass.B: "run_class_b_batch_public",
}


def tier_allows(tier: TrustTier | str, capability: str) -> bool:
    return capability in CAPABILITY_MATRIX[TrustTier(tier)]


def tier_eligible_for_job(tier: TrustTier | str, job_class: JobClass | str) -> bool:
    return tier_allows(tier, JOB_CLASS_CAPABILITY[JobClass(job_class)])


class UnderTierRefusal(ValueError):
    """Client-side hard refusal: payload must not go to an under-tier node."""


def assert_client_may_send(
    *, job_class: JobClass | str, node_granted_tier: TrustTier | str,
    private_learner_data: bool = False, unpublished_research: bool = False,
) -> None:
    """Hard fail (not a warning) before sending sensitive payloads."""
    tier = TrustTier(node_granted_tier)
    if not tier_eligible_for_job(tier, job_class):
        raise UnderTierRefusal(
            f"refusing to send Class {JobClass(job_class).value} payload to "
            f"{tier.value} node (capability ceiling)")
    if private_learner_data and not tier_allows(tier, "store_private_learner_data"):
        raise UnderTierRefusal(
            f"refusing to send private learner data to {tier.value} node")
    if unpublished_research and not tier_allows(tier, "store_unpublished_research"):
        raise UnderTierRefusal(
            f"refusing to send unpublished research to {tier.value} node")


@dataclass(frozen=True)
class TierDecision:
    claimed_tier: str
    granted_tier: str
    reasons: tuple[str, ...]


class RootProgram:
    """Accepted mesh/institutional roots. Ships EMPTY by default."""

    def __init__(self, store: SQLiteStore) -> None:
        self.store = store

    def accept_root(
        self, *, root_id: str, tier: TrustTier | str, name: str = "",
        public_key_hex: str = "", not_after_unix_ms: int = 0,
        actor: str = "operator",
    ) -> dict[str, Any]:
        self.store.execute(
            "INSERT INTO trust_roots (root_id, tier, name, public_key_hex,"
            " not_after_unix_ms, revoked, accepted_by, created_at_unix_ms)"
            " VALUES (?, ?, ?, ?, ?, 0, ?, ?)"
            " ON CONFLICT(root_id) DO UPDATE SET tier=excluded.tier,"
            " name=excluded.name, public_key_hex=excluded.public_key_hex,"
            " not_after_unix_ms=excluded.not_after_unix_ms, revoked=0",
            (root_id, TrustTier(tier).value, name, public_key_hex,
             not_after_unix_ms, actor, now_unix_ms()),
        )
        self.store.append_audit(
            "trust_root_accepted", "root", root_id,
            {"tier": TrustTier(tier).value, "name": name}, actor_id=actor)
        return self.get_root(root_id)  # type: ignore[return-value]

    def revoke_root(self, root_id: str, actor: str = "operator") -> bool:
        cur = self.store.execute(
            "UPDATE trust_roots SET revoked = 1 WHERE root_id = ?", (root_id,))
        self.store.append_audit(
            "trust_root_revoked", "root", root_id, {}, actor_id=actor)
        return cur.rowcount > 0

    def get_root(self, root_id: str) -> dict[str, Any] | None:
        row = self.store.query_one(
            "SELECT * FROM trust_roots WHERE root_id = ?", (root_id,))
        if row is None:
            return None
        return {**row, "revoked": bool(row["revoked"])}

    def list_roots(self) -> list[dict[str, Any]]:
        return [{**r, "revoked": bool(r["revoked"])}
                for r in self.store.query_all(
                    "SELECT * FROM trust_roots ORDER BY root_id")]

    def root_grants_tier(self, root_id: str | None, tier: TrustTier,
                         now_ms: int | None = None) -> bool:
        if not root_id:
            return False
        root = self.get_root(root_id)
        if root is None or root["revoked"]:
            return False
        now = now_ms if now_ms is not None else now_unix_ms()
        if root["not_after_unix_ms"] and now > root["not_after_unix_ms"]:
            return False
        return root["tier"] == tier.value


def verify_tier_claim(
    *,
    claimed_tier: TrustTier | str,
    root_id: str | None = None,
    ltn_ids: Sequence[str] = (),
    root_program: RootProgram,
    accepted_ltn_ids: set[str] | frozenset[str] = frozenset(),
    now_ms: int | None = None,
    node_id: str = "",
    endorsement: Mapping[str, Any] | None = None,
    ltn_authorities: Mapping[str, Mapping[str, Any]] | None = None,
) -> TierDecision:
    """Grant capabilities only on cryptographic evidence. Naming an
    accepted root or LTN id is NOT evidence (v0.6.1): T1/T2 require a
    root/LTN-authority-signed endorsement for this node_id, or the
    node_id in the accepted LTN authority certificate's signed
    member_node_ids. Otherwise downgrade to T3, never Class S."""
    claimed = TrustTier(claimed_tier)
    reasons: list[str] = []
    if claimed == TrustTier.T0:
        return TierDecision(claimed.value, "T0", ("device_local",))
    if claimed == TrustTier.T3:
        return TierDecision(claimed.value, "T3", ("open_capacity",))
    # T1/T2 require cryptographic evidence, not naming.
    if root_id and root_program.root_grants_tier(root_id, claimed, now_ms):
        root = root_program.get_root(root_id) or {}
        if verify_tier_endorsement(
                endorsement, public_key_hex=root.get("public_key_hex", ""),
                node_id=node_id, tier=claimed, root_id=root_id,
                now_ms=now_ms):
            reasons.append(f"root_endorsement:{root_id}")
            return TierDecision(claimed.value, claimed.value, tuple(reasons))
        reasons.append("root_named_without_valid_endorsement")
    for ltn_id in ltn_ids:
        if ltn_id not in accepted_ltn_ids:
            continue
        authority = (ltn_authorities or {}).get(ltn_id, {})
        if node_id and node_id in (authority.get("member_node_ids") or ()):
            reasons.append(f"ltn_signed_membership:{ltn_id}")
            return TierDecision(claimed.value, claimed.value, tuple(reasons))
        if verify_tier_endorsement(
                endorsement,
                public_key_hex=authority.get("root_public_key_hex", ""),
                node_id=node_id, tier=claimed, ltn_id=ltn_id,
                now_ms=now_ms):
            reasons.append(f"ltn_endorsement:{ltn_id}")
            return TierDecision(claimed.value, claimed.value, tuple(reasons))
        reasons.append("ltn_named_without_valid_endorsement")
    reasons.append("tier_claim_unverified_downgraded_to_T3")
    return TierDecision(claimed.value, "T3", tuple(reasons))


# ---------------------------------------------------------------------------
# Tier endorsements (v0.6.1 fix): naming a root/LTN is NOT evidence.
# T1/T2 require a signature from the root key or LTN authority key binding
# this node_id to the tier, verified against the stored public key — or
# the node_id listed in the accepted LTN authority certificate's signed
# member_node_ids.
# ---------------------------------------------------------------------------

ENDORSEMENT_KIND = "rvp-tier-endorsement/v1"


def _endorsement_payload(e: Mapping[str, Any]) -> bytes:
    body = {k: e[k] for k in sorted(e) if k != "signature_hex"}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def make_tier_endorsement(
    signer: Any, *, node_id: str, tier: TrustTier | str,
    root_id: str = "", ltn_id: str = "", expires_at_unix_ms: int = 0,
) -> dict[str, Any]:
    """Signed by the root/LTN authority key holder."""
    e: dict[str, Any] = {
        "kind": ENDORSEMENT_KIND,
        "node_id": node_id,
        "tier": TrustTier(tier).value,
        "root_id": root_id,
        "ltn_id": ltn_id,
        "issued_at_unix_ms": now_unix_ms(),
        "expires_at_unix_ms": expires_at_unix_ms,
    }
    e["signature_hex"] = signer.sign(_endorsement_payload(e))
    return e


def verify_tier_endorsement(
    endorsement: Mapping[str, Any] | None, *, public_key_hex: str,
    node_id: str, tier: TrustTier | str, root_id: str = "", ltn_id: str = "",
    now_ms: int | None = None,
) -> bool:
    if not endorsement or not public_key_hex:
        return False
    if endorsement.get("kind") != ENDORSEMENT_KIND:
        return False
    if endorsement.get("node_id") != node_id:
        return False
    if endorsement.get("tier") != TrustTier(tier).value:
        return False
    if root_id and endorsement.get("root_id") != root_id:
        return False
    if ltn_id and endorsement.get("ltn_id") != ltn_id:
        return False
    now = now_ms if now_ms is not None else now_unix_ms()
    exp = int(endorsement.get("expires_at_unix_ms") or 0)
    if exp and now > exp:
        return False
    from .crypto import verify_with_public_key
    return verify_with_public_key(
        "ed25519", _endorsement_payload(endorsement),
        str(endorsement.get("signature_hex", "")), public_key_hex)
