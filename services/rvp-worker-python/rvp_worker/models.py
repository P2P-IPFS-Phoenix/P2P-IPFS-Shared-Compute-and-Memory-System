"""Versioned data models for Research-First RVP v1.0.

Enforces:
- Contribution shares on an artifact sum strictly to 1.0.
- Hard Wall A: no economic, Lightning, donation, subscription, or compute fields exist on RVP models.
- Hard Wall B: RedactedPublicScoreView strips private recipient identities and LLM/model/agent/prompt inventory.
- Prototype signing stub is explicitly labeled prototype-grade (replace with Ed25519 in Slice 2).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import hmac
import math
from typing import Any, Mapping, Sequence


class ArtifactType(str, Enum):
    RESEARCH = "research"  # Code-free research: zero code penalty
    SOFTWARE = "software"  # Code-bearing software: invokes Q_code
    MIXED = "mixed"        # Combines Q_research and Q_code
    # Education-backing kinds (v0.6, ADR-027): research-family scoring,
    # no code penalty, no vanity metrics.
    TEACHING_MATERIAL = "teaching_material"
    REPLICATION_REPORT = "replication_report"
    ASSESSMENT_DESIGN = "assessment_design"  # design only, never student PII
    TUTORING_SESSION_SCHEMA = "tutoring_session_schema"  # structure only


class AccessTier(int, Enum):
    TIER_1_PRO_BONO_OPEN = 1
    TIER_2_OTHER_OPEN = 2
    TIER_3_RESTRICTED = 3


class EvidenceEventKind(str, Enum):
    REPLICATION = "replication"
    EXPERT_REVIEW = "expert_review"
    VERIFICATION = "verification"
    SUBSTANTIVE_CITATION = "substantive_citation"
    SUBSTANTIVE_REPLY = "substantive_reply"
    TEACHING_CONTRIBUTION = "teaching_contribution"
    MENTORSHIP = "mentorship"
    # Passive vanity metrics: explicitly 0.0 weight in engagement E
    CLICK = "click"
    VIEW = "view"
    LIKE = "like"
    IMPRESSION = "impression"


SUBSTANTIVE_EVENT_KINDS: frozenset[EvidenceEventKind] = frozenset(
    {
        EvidenceEventKind.REPLICATION,
        EvidenceEventKind.EXPERT_REVIEW,
        EvidenceEventKind.VERIFICATION,
        EvidenceEventKind.SUBSTANTIVE_CITATION,
        EvidenceEventKind.SUBSTANTIVE_REPLY,
        EvidenceEventKind.TEACHING_CONTRIBUTION,
        EvidenceEventKind.MENTORSHIP,
    }
)

PASSIVE_EVENT_KINDS: frozenset[EvidenceEventKind] = frozenset(
    {
        EvidenceEventKind.CLICK,
        EvidenceEventKind.VIEW,
        EvidenceEventKind.LIKE,
        EvidenceEventKind.IMPRESSION,
    }
)

# Forbidden keys stripped from any public projection (Hard Wall B).
PRIVATE_INVENTORY_KEYS: frozenset[str] = frozenset(
    {
        "llm_model",
        "model_name",
        "agent_id",
        "agent_stack",
        "prompt",
        "system_prompt",
        "prompt_template",
        "prompt_inventory",
        "recipient_id",
        "recipient_ids",
        "private_recipients",
        "email",
        "wallet_seed",
        "private_key",
    }
)

# Economic/infrastructure fields ignored at scoring boundaries (Hard Wall A).
FORBIDDEN_ECONOMIC_KEYS: frozenset[str] = frozenset(
    {
        "payment_amount",
        "lightning_sats",
        "donation",
        "donations",
        "subscription",
        "subscription_tier",
        "sponsor_usd",
        "compute_power",
        "gpu_count",
        "gpu_hours",
        "root_kit_telemetry",
    }
)


@dataclass(frozen=True)
class ProvenanceEdge:
    parent_artifact_id: str
    relation: str  # e.g. "derived_from", "replicates", "reviews", "cites"


@dataclass(frozen=True)
class ContributionShare:
    contributor_id: str
    role: str
    share: float

    def __post_init__(self) -> None:
        if not self.contributor_id:
            raise ValueError("contributor_id must be non-empty")
        if not (0.0 <= self.share <= 1.0):
            raise ValueError(f"Contribution share must be in [0, 1], got {self.share}")


@dataclass(frozen=True)
class ArtifactManifest:
    """Versioned RVP artifact manifest.

    Note: Does NOT include any payment/donation/subscription/compute telemetry fields.
    """

    artifact_id: str
    version: str
    artifact_type: ArtifactType
    access_tier: AccessTier
    title: str
    abstract_text: str
    topics: tuple[str, ...]
    methods: tuple[str, ...]
    domain: str
    language: str
    submitter_id: str
    contributions: tuple[ContributionShare, ...]
    provenance: tuple[ProvenanceEdge, ...] = ()
    content_ref: str = ""
    is_encrypted: bool = False
    is_open_access: bool = True
    open_access_factor: float | None = None
    process_transparency: float = 0.7
    reproducibility_score: float = 0.7
    q_research_inputs: Mapping[str, float] = field(default_factory=dict)
    # v0.4 dual-scope trust: where this artifact is discoverable/routable.
    # Scope gates visibility only; it never enters RVP-P/Q/FIT (Wall A).
    trust_scope: str = "global"  # global | ltn | local-only
    ltn_id: str | None = None

    @property
    def scope(self) -> str:
        return f"ltn:{self.ltn_id}" if self.trust_scope == "ltn" else self.trust_scope
    q_code_inputs: Mapping[str, float] = field(default_factory=dict)
    is_newcomer_submission: bool = False
    created_at_unix_ms: int = 0
    # Internal metadata never leaked publicly (Hard Wall B).
    internal_metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.artifact_id:
            raise ValueError("artifact_id must be non-empty")
        if not self.contributions:
            raise ValueError("ArtifactManifest must declare at least one ContributionShare")
        total = sum(c.share for c in self.contributions)
        if not math.isclose(total, 1.0, abs_tol=1e-6):
            raise ValueError(
                f"ContributionShare values for artifact '{self.artifact_id}' must sum to 1.0, got {total:.6f}"
            )
        if self.open_access_factor is not None and not (0.0 <= self.open_access_factor <= 1.0):
            raise ValueError(f"open_access_factor OA must be in [0, 1], got {self.open_access_factor}")


@dataclass(frozen=True)
class RecipientProfile:
    """Private opt-in recipient profile. Never emitted directly on public APIs."""

    recipient_id: str
    opted_in: bool
    interested_topics: tuple[str, ...] = ()
    preferred_methods: tuple[str, ...] = ()
    domains: tuple[str, ...] = ()
    languages: tuple[str, ...] = ()
    muted_topics: tuple[str, ...] = ()
    max_items_per_wave: int = 5
    allow_restricted_tier3: bool = False
    authorized_artifact_ids: frozenset[str] = field(default_factory=frozenset)
    # Scopes this recipient may discover in (default: global mesh only).
    trust_scopes: tuple[str, ...] = ("global",)


def prototype_sign_payload(secret_key: str, payload: str) -> str:
    """PROTOTYPE-GRADE HMAC-SHA256 signing stub.

    Replace with asymmetric Ed25519 signing/verification in Slice 2.
    """
    return hmac.new(secret_key.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def prototype_verify_payload(secret_key: str, payload: str, signature_hex: str) -> bool:
    """PROTOTYPE-GRADE HMAC-SHA256 verification stub."""
    expected = prototype_sign_payload(secret_key, payload)
    return hmac.compare_digest(expected, signature_hex)


@dataclass(frozen=True)
class EvidenceEvent:
    """Immutable signed evidence event."""

    event_id: str
    artifact_id: str
    actor_id: str
    kind: EvidenceEventKind
    quality_score: float = 0.0
    weight: float = 1.0
    summary: str = ""
    rubric_version: str = "rvp-rubric-1.0-provisional"
    signature_algorithm: str = "prototype-hmac-sha256"
    signature_hex: str = ""
    timestamp_unix_ms: int = 0

    def __post_init__(self) -> None:
        if not (0.0 <= self.quality_score <= 1.0):
            raise ValueError(f"quality_score must be in [0, 1], got {self.quality_score}")
        if self.weight < 0.0:
            raise ValueError(f"weight must be >= 0, got {self.weight}")

    def canonical_payload(self) -> str:
        return (
            f"{self.event_id}|{self.artifact_id}|{self.actor_id}|{self.kind.value}|"
            f"{self.quality_score:.6f}|{self.weight:.6f}|{self.rubric_version}|{self.timestamp_unix_ms}"
        )

    def sign_prototype(self, secret_key: str) -> "EvidenceEvent":
        sig = prototype_sign_payload(secret_key, self.canonical_payload())
        return EvidenceEvent(
            event_id=self.event_id,
            artifact_id=self.artifact_id,
            actor_id=self.actor_id,
            kind=self.kind,
            quality_score=self.quality_score,
            weight=self.weight,
            summary=self.summary,
            rubric_version=self.rubric_version,
            signature_algorithm="prototype-hmac-sha256",
            signature_hex=sig,
            timestamp_unix_ms=self.timestamp_unix_ms,
        )

    def verify_prototype(self, secret_key: str) -> bool:
        if not self.signature_hex:
            return False
        return prototype_verify_payload(secret_key, self.canonical_payload(), self.signature_hex)


@dataclass(frozen=True)
class AppealRecord:
    appeal_id: str
    artifact_id: str
    appellant_id: str
    reason: str
    disputed_event_ids: tuple[str, ...] = ()
    status: str = "open"  # "open", "upheld", "dismissed"
    resolution_note: str = ""
    created_at_unix_ms: int = 0


@dataclass(frozen=True)
class ScoreSnapshot:
    """Immutable historical snapshot preserved across appeals and rubric version changes."""

    snapshot_id: str
    artifact_id: str
    artifact_version: str
    rubric_version: str
    config_status: str
    artifact_type: ArtifactType
    access_tier: AccessTier
    rvp_p_raw: float
    rvp_p: float
    oa_factor: float
    fairness_factor: float
    q_research: float
    q_code_applicable: bool
    q_code: float
    rvp_q_raw: float
    n_eff: float
    x_conf: float
    rvp_q: float
    is_provisional_newcomer: bool
    attribution: Mapping[str, float]
    ignored_passive_event_count: int
    ignored_economic_fields: tuple[str, ...]
    explanation_codes: tuple[str, ...]
    computed_at_unix_ms: int = 0


@dataclass(frozen=True)
class RedactedPublicScoreView:
    """Strictly redacted public API view (Hard Wall B).

    Never exposes private recipient identities or LLM/model/agent/prompt inventory.
    """

    artifact_id: str
    artifact_version: str
    rubric_version: str
    config_status: str
    artifact_type: str
    access_tier: int
    rvp_p_raw: float
    rvp_p: float
    oa_factor: float
    fairness_factor: float
    q_research: float
    q_code_applicable: bool
    q_code: float
    rvp_q_raw: float
    n_eff: float
    x_conf: float
    rvp_q: float
    is_provisional_newcomer: bool
    attribution: dict[str, float]
    explanation_codes: list[str]
    payment_or_compute_influenced: bool = False

    @classmethod
    def from_snapshot(cls, snapshot: ScoreSnapshot) -> "RedactedPublicScoreView":
        return cls(
            artifact_id=snapshot.artifact_id,
            artifact_version=snapshot.artifact_version,
            rubric_version=snapshot.rubric_version,
            config_status=snapshot.config_status,
            artifact_type=snapshot.artifact_type.value,
            access_tier=snapshot.access_tier.value,
            rvp_p_raw=round(snapshot.rvp_p_raw, 6),
            rvp_p=round(snapshot.rvp_p, 6),
            oa_factor=round(snapshot.oa_factor, 6),
            fairness_factor=round(snapshot.fairness_factor, 6),
            q_research=round(snapshot.q_research, 6),
            q_code_applicable=snapshot.q_code_applicable,
            q_code=round(snapshot.q_code, 6),
            rvp_q_raw=round(snapshot.rvp_q_raw, 6),
            n_eff=round(snapshot.n_eff, 6),
            x_conf=round(snapshot.x_conf, 6),
            rvp_q=round(snapshot.rvp_q, 6),
            is_provisional_newcomer=snapshot.is_provisional_newcomer,
            attribution={k: round(v, 6) for k, v in snapshot.attribution.items()},
            explanation_codes=list(snapshot.explanation_codes),
            payment_or_compute_influenced=False,
        )

    def to_public_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "artifact_id": self.artifact_id,
            "artifact_version": self.artifact_version,
            "rubric_version": self.rubric_version,
            "config_status": self.config_status,
            "artifact_type": self.artifact_type,
            "access_tier": self.access_tier,
            "rvp_p_raw": self.rvp_p_raw,
            "rvp_p": self.rvp_p,
            "oa_factor": self.oa_factor,
            "fairness_factor": self.fairness_factor,
            "q_research": self.q_research,
            "q_code_applicable": self.q_code_applicable,
            "q_code": self.q_code,
            "rvp_q_raw": self.rvp_q_raw,
            "n_eff": self.n_eff,
            "x_conf": self.x_conf,
            "rvp_q": self.rvp_q,
            "is_provisional_newcomer": self.is_provisional_newcomer,
            "attribution": self.attribution,
            "explanation_codes": self.explanation_codes,
            "payment_or_compute_influenced": False,
        }
        return redact_public_mapping(payload)


def redact_public_mapping(data: Mapping[str, Any]) -> dict[str, Any]:
    """Recursively strips private recipient and LLM/agent/prompt inventory fields."""
    cleaned: dict[str, Any] = {}
    for key, value in data.items():
        if key.lower() in PRIVATE_INVENTORY_KEYS:
            continue
        if isinstance(value, Mapping):
            cleaned[key] = redact_public_mapping(value)
        elif isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
            cleaned[key] = [
                redact_public_mapping(item) if isinstance(item, Mapping) else item
                for item in value
            ]
        else:
            cleaned[key] = value
    return cleaned
