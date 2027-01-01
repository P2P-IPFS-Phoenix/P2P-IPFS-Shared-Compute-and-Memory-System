"""Deterministic Research-First RVP v1.0 scoring engine.

All numeric weights, OA bounds, F bounds [0.90, 1.10], and shrinkage k=5 are
PROVISIONAL pending pilot calibration (ADR-008).

Hard isolation invariants enforced here:
- Passive vanity metrics (click, view, like, impression) add 0.0 to E.
- Economic, donation, subscription, compute, and Root Kit fields are strictly ignored.
- Code-free research artifacts receive zero code penalty (q_code_applicable=False).
- New contributors with n_eff=0 receive prior 0.50 and provisional status.
- Appeals and rubric version changes preserve prior ScoreSnapshot records and raw events.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from pathlib import Path
from typing import Any, Mapping, Sequence

from .models import (
    AppealRecord,
    ArtifactManifest,
    ArtifactType,
    EvidenceEvent,
    EvidenceEventKind,
    FORBIDDEN_ECONOMIC_KEYS,
    PASSIVE_EVENT_KINDS,
    SUBSTANTIVE_EVENT_KINDS,
    ScoreSnapshot,
)


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


@dataclass(frozen=True)
class RvpConfig:
    rubric_version: str = "rvp-rubric-1.0-provisional"
    calibration_status: str = "provisional"
    # RVP-P weights — SPEC v1.0 section 3 (v0.3 aligned; v0.2 had drifted
    # to C/E/R/P/I components not in the spec, see docs/ADR_REGISTER.md):
    # RVP-P_raw = 0.30M + 0.20D + 0.15R + 0.15E + 0.10C + 0.10A
    w_m: float = 0.30  # verified recipient-match relevance
    w_d: float = 0.20  # verified delivery to eligible opted-in recipients
    w_r: float = 0.15  # relevant reach, distinct qualified recipients
    w_e: float = 0.15  # substantive engagement (passive metrics = 0)
    w_c: float = 0.10  # collaboration / reuse / replication / extension
    w_a: float = 0.10  # accessibility & packaging completeness
    oa_default_open: float = 1.00
    oa_default_restricted: float = 0.50
    f_min: float = 0.90
    f_max: float = 1.10
    f_default: float = 1.00
    # RVP-Q provisional shrinkage
    k_prior_strength: float = 5.0
    prior_mean: float = 0.50
    software_alpha_research: float = 0.70  # SPEC s.4
    software_alpha_code: float = 0.30
    mixed_alpha_research: float = 0.60  # SPEC s.4
    mixed_alpha_code: float = 0.40
    # Q_research = 0.25MR + 0.20EP + 0.20RP + 0.15IV + 0.10UC + 0.10ES (SPEC s.4)
    q_research_weights: Mapping[str, float] = field(
        default_factory=lambda: {
            "methodological_rigor": 0.25,
            "evidence_provenance": 0.20,
            "reproducibility": 0.20,
            "independent_validation": 0.15,
            "uncertainty_calibration": 0.10,
            "ethical_stewardship": 0.10,
        }
    )
    # Q_code = 0.25FC + 0.20SEC + 0.15MA + 0.15RB + 0.10IC + 0.10DOC + 0.05DS (SPEC s.4)
    q_code_weights: Mapping[str, float] = field(
        default_factory=lambda: {
            "functional_correctness": 0.25,
            "security": 0.20,
            "maintainability": 0.15,
            "reproducible_build": 0.15,
            "interface_compliance": 0.10,
            "documentation": 0.10,
            "dependency_hygiene": 0.05,
        }
    )
    substantive_multipliers: Mapping[str, float] = field(
        default_factory=lambda: {
            "replication": 1.50,
            "expert_review": 1.25,
            "verification": 1.20,
            "substantive_citation": 0.80,
            "substantive_reply": 0.60,
        }
    )


DEFAULT_PROVISIONAL_CONFIG = RvpConfig()


def load_config_from_yaml(path: str | Path) -> RvpConfig:
    """Loads provisional RVP config from YAML when PyYAML is available."""
    import yaml  # type: ignore

    data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    rvp_p = data.get("rvp_p", {})
    weights = rvp_p.get("weights", {})
    oa_cfg = rvp_p.get("oa_factor", {})
    f_cfg = rvp_p.get("fairness_factor_F", {})
    rvp_q = data.get("rvp_q", {})
    shrink = rvp_q.get("shrinkage", {})
    mixed = rvp_q.get("artifact_composition", {}).get("mixed", {})
    ev = data.get("evidence_events", {})
    return RvpConfig(
        rubric_version=data.get("rubric_version", DEFAULT_PROVISIONAL_CONFIG.rubric_version),
        calibration_status=data.get("calibration_status", "provisional"),
        w_m=float(weights.get("w_M", 0.30)),
        w_d=float(weights.get("w_D", 0.20)),
        w_r=float(weights.get("w_R", 0.15)),
        w_e=float(weights.get("w_E", 0.15)),
        w_c=float(weights.get("w_C", 0.10)),
        w_a=float(weights.get("w_A", 0.10)),
        oa_default_open=float(oa_cfg.get("default_open_access", 1.00)),
        oa_default_restricted=float(oa_cfg.get("default_restricted", 0.50)),
        f_min=float(f_cfg.get("min", 0.90)),
        f_max=float(f_cfg.get("max", 1.10)),
        f_default=float(f_cfg.get("default", 1.00)),
        k_prior_strength=float(shrink.get("k_prior_strength", 5.0)),
        prior_mean=float(shrink.get("prior_mean", 0.50)),
        mixed_alpha_research=float(mixed.get("alpha_research", 0.60)),
        mixed_alpha_code=float(mixed.get("alpha_code", 0.40)),
        q_research_weights=rvp_q.get("q_research_weights", DEFAULT_PROVISIONAL_CONFIG.q_research_weights),
        q_code_weights=rvp_q.get("q_code_weights", DEFAULT_PROVISIONAL_CONFIG.q_code_weights),
        substantive_multipliers=ev.get("substantive_multipliers", DEFAULT_PROVISIONAL_CONFIG.substantive_multipliers),
    )


_INPUT_ALIASES = {
    # v0.2 input keys -> SPEC v1.0 component keys
    "methodology_rigor": "methodological_rigor",
    "replication_strength": "independent_validation",
    "evidence_alignment": "evidence_provenance",
    "clarity_limits": "uncertainty_calibration",
    "test_verification": "functional_correctness",
    "security_hygiene": "security",
    "reproducibility": "reproducible_build",  # only ambiguous in q_code; q_research has its own key
}


def _weighted_average(values: Mapping[str, float], weights: Mapping[str, float], default: float) -> float:
    if not values:
        return default
    # Normalize legacy keys when the canonical key is not already present.
    normalized = dict(values)
    for legacy, canonical in _INPUT_ALIASES.items():
        if legacy in normalized and canonical in weights and canonical not in normalized:
            # q_research keeps "reproducibility" as its own component
            if not (legacy == "reproducibility" and "reproducibility" in weights):
                normalized[canonical] = normalized[legacy]
    values = normalized
    total_w = 0.0
    total_v = 0.0
    for key, w in weights.items():
        if key in values:
            total_v += _clamp(float(values[key]), 0.0, 1.0) * float(w)
            total_w += float(w)
    if total_w <= 0.0:
        return default
    return _clamp(total_v / total_w, 0.0, 1.0)


class RvpScoringEngine:
    """Deterministic RVP-P / RVP-Q scoring engine with immutable history preservation."""

    def __init__(self, config: RvpConfig = DEFAULT_PROVISIONAL_CONFIG) -> None:
        self.config = config
        self._raw_events: list[EvidenceEvent] = []
        self._appeals: list[AppealRecord] = []
        self._snapshot_history: list[ScoreSnapshot] = []

    @property
    def raw_events(self) -> tuple[EvidenceEvent, ...]:
        return tuple(self._raw_events)

    @property
    def appeals(self) -> tuple[AppealRecord, ...]:
        return tuple(self._appeals)

    @property
    def snapshot_history(self) -> tuple[ScoreSnapshot, ...]:
        return tuple(self._snapshot_history)

    def record_event(self, event: EvidenceEvent) -> None:
        """Appends a raw evidence event without mutating prior history."""
        self._raw_events.append(event)

    def record_appeal(self, appeal: AppealRecord) -> None:
        """Appends an appeal/disagreement record without mutating prior evidence."""
        self._appeals.append(appeal)

    def score_artifact(
        self,
        manifest: ArtifactManifest,
        events: Sequence[EvidenceEvent] | None = None,
        *,
        fairness_factor: float | None = None,
        extra_context: Mapping[str, Any] | None = None,
        signing_secret: str | None = None,
        computed_at_unix_ms: int = 0,
    ) -> ScoreSnapshot:
        """Deterministically computes a ScoreSnapshot for `manifest`.

        - If `signing_secret` is provided, only events passing prototype signature
          verification are counted.
        - Any keys in `extra_context` matching FORBIDDEN_ECONOMIC_KEYS are recorded
          only in `ignored_economic_fields` and have ZERO effect on scores.
        - Historical snapshots are appended and never overwritten.
        """
        cfg = self.config
        source_events = list(events) if events is not None else [
            e for e in self._raw_events if e.artifact_id == manifest.artifact_id
        ]

        # Detect & explicitly ignore economic / payment / compute / Root Kit telemetry fields.
        ignored_economic: list[str] = []
        if extra_context:
            for k in sorted(extra_context.keys()):
                if k.lower() in FORBIDDEN_ECONOMIC_KEYS:
                    ignored_economic.append(k)

        substantive_events: list[EvidenceEvent] = []
        passive_ignored = 0
        unsigned_ignored = 0
        unique_actors: set[str] = set()
        replication_points = 0.0
        engagement_points = 0.0
        ev_quality_weighted_sum = 0.0
        ev_weight_sum = 0.0

        # Deterministic ordering by (timestamp, event_id)
        for ev in sorted(source_events, key=lambda e: (e.timestamp_unix_ms, e.event_id)):
            if ev.artifact_id != manifest.artifact_id:
                continue
            if ev.kind in PASSIVE_EVENT_KINDS:
                passive_ignored += 1
                continue
            if ev.kind not in SUBSTANTIVE_EVENT_KINDS:
                continue
            if signing_secret is not None and not ev.verify_prototype(signing_secret):
                unsigned_ignored += 1
                continue

            substantive_events.append(ev)
            unique_actors.add(ev.actor_id)
            mult = float(cfg.substantive_multipliers.get(ev.kind.value, 1.0))
            eff_w = ev.weight * mult
            engagement_points += eff_w * max(0.25, ev.quality_score)
            if ev.kind in (EvidenceEventKind.REPLICATION, EvidenceEventKind.VERIFICATION):
                replication_points += eff_w * max(0.25, ev.quality_score)
            ev_quality_weighted_sum += ev.quality_score * eff_w
            ev_weight_sum += eff_w

        # RVP-P components M/D/R/E/C/A in [0, 1] (SPEC s.3). Component
        # proxies from available evidence are documented in ADR_REGISTER;
        # diminishing saturation so raw volume cannot explode unboundedly.
        independent_actors = {a for a in unique_actors if a != manifest.submitter_id}
        ev_quality = (
            _clamp(ev_quality_weighted_sum / ev_weight_sum, 0.0, 1.0)
            if ev_weight_sum > 0.0 else 0.0
        )
        m_score = ev_quality  # match relevance as evidenced by substantive responders
        d_score = _clamp(len(independent_actors) / (len(independent_actors) + 2.0), 0.0, 1.0)
        r_score = _clamp(len(independent_actors) / 3.0, 0.0, 1.0)
        e_score = _clamp(engagement_points / (engagement_points + 2.0), 0.0, 1.0)
        c_score = _clamp(replication_points / (replication_points + 1.5), 0.0, 1.0)
        a_score = _clamp(
            0.5 * manifest.process_transparency + 0.5 * manifest.reproducibility_score,
            0.0, 1.0,
        )
        # CID-addressed, certified packaging is more complete/accessible.
        from .cid import is_valid_cid as _is_cid
        if manifest.content_ref and _is_cid(manifest.content_ref):
            a_score = max(a_score, 0.8)

        rvp_p_raw = _clamp(
            cfg.w_m * m_score + cfg.w_d * d_score + cfg.w_r * r_score
            + cfg.w_e * e_score + cfg.w_c * c_score + cfg.w_a * a_score,
            0.0, 1.0,
        )

        # Open-access factor OA in [0, 1]
        if manifest.open_access_factor is not None:
            oa_factor = _clamp(manifest.open_access_factor, 0.0, 1.0)
        else:
            oa_factor = cfg.oa_default_open if manifest.is_open_access else cfg.oa_default_restricted

        # Bounded fairness factor F in [0.90, 1.10] (provisional)
        f_raw = cfg.f_default if fairness_factor is None else fairness_factor
        fairness = _clamp(f_raw, cfg.f_min, cfg.f_max)
        # SPEC s.3: RVP-P = min(100, RVP-P_raw x (0.80 + 0.20*OA) x F)  [0..1 scale here]
        rvp_p = _clamp(rvp_p_raw * (0.80 + 0.20 * oa_factor) * fairness, 0.0, 1.0)

        # RVP-Q computation with zero code penalty for research-only artifacts
        base_q_research = _weighted_average(
            manifest.q_research_inputs, cfg.q_research_weights, default=cfg.prior_mean
        )
        if ev_weight_sum > 0.0:
            ev_q = _clamp(ev_quality_weighted_sum / ev_weight_sum, 0.0, 1.0)
            q_research = _clamp(0.5 * base_q_research + 0.5 * ev_q, 0.0, 1.0)
        else:
            q_research = base_q_research

        # Education kinds are research-family: no code penalty (ADR-027).
        if manifest.artifact_type not in (ArtifactType.SOFTWARE, ArtifactType.MIXED):
            q_code_applicable = False
            q_code = 0.0
            rvp_q_raw = q_research
        elif manifest.artifact_type == ArtifactType.SOFTWARE:
            q_code_applicable = True
            q_code = _weighted_average(
                manifest.q_code_inputs, cfg.q_code_weights, default=cfg.prior_mean
            )
            # SPEC s.4: software RVP-Q_raw = 0.70*Q_research + 0.30*Q_code
            rvp_q_raw = _clamp(
                cfg.software_alpha_research * q_research + cfg.software_alpha_code * q_code,
                0.0, 1.0,
            )
        else:  # ArtifactType.MIXED
            q_code_applicable = True
            q_code = _weighted_average(
                manifest.q_code_inputs, cfg.q_code_weights, default=cfg.prior_mean
            )
            rvp_q_raw = _clamp(
                cfg.mixed_alpha_research * q_research + cfg.mixed_alpha_code * q_code,
                0.0,
                1.0,
            )

        # Bayesian confidence shrinkage: x_conf = n_eff / (n_eff + k).
        # n_eff discounts correlated evidence (SPEC s.6): repeat-actor and
        # COI-contributor evidence counts less, submitter self-review zero.
        from .integrity import discounted_n_eff as _discounted_n_eff
        _raw_n, n_eff = _discounted_n_eff(
            manifest, substantive_events, multipliers=cfg.substantive_multipliers
        )
        x_conf = n_eff / (n_eff + cfg.k_prior_strength) if (n_eff + cfg.k_prior_strength) > 0.0 else 0.0
        rvp_q = _clamp(x_conf * rvp_q_raw + (1.0 - x_conf) * cfg.prior_mean, 0.0, 1.0)

        is_provisional_newcomer = manifest.is_newcomer_submission or n_eff == 0.0

        # Strict attribution: shares come strictly from declared ContributionShare (sum = 1.0).
        # Submitter receives zero automatic bonus for other actors' contributions.
        attribution: dict[str, float] = {}
        for c in manifest.contributions:
            attribution[c.contributor_id] = attribution.get(c.contributor_id, 0.0) + c.share

        explanation_codes: list[str] = [
            f"rubric:{cfg.rubric_version}",
            f"status:{cfg.calibration_status}",
            "isolation:no_economic_or_compute_influence",
        ]
        if manifest.artifact_type not in (ArtifactType.SOFTWARE, ArtifactType.MIXED):
            explanation_codes.append("q_composition:research_only_no_code_penalty")
        else:
            explanation_codes.append(f"q_composition:{manifest.artifact_type.value}_with_q_code")
        if is_provisional_newcomer:
            explanation_codes.append("newcomer:provisional_prior_applied")
        if passive_ignored > 0:
            explanation_codes.append(f"passive_events_ignored:{passive_ignored}")
        if unsigned_ignored > 0:
            explanation_codes.append(f"unsigned_events_ignored:{unsigned_ignored}")
        if ignored_economic:
            explanation_codes.append("economic_fields_explicitly_ignored")

        snap_seed = (
            f"{manifest.artifact_id}|{manifest.version}|{cfg.rubric_version}|"
            f"{rvp_p:.6f}|{rvp_q:.6f}|{n_eff:.6f}|{len(self._snapshot_history)}"
        )
        snapshot_id = hashlib.sha256(snap_seed.encode("utf-8")).hexdigest()[:16]

        snapshot = ScoreSnapshot(
            snapshot_id=snapshot_id,
            artifact_id=manifest.artifact_id,
            artifact_version=manifest.version,
            rubric_version=cfg.rubric_version,
            config_status=cfg.calibration_status,
            artifact_type=manifest.artifact_type,
            access_tier=manifest.access_tier,
            rvp_p_raw=rvp_p_raw,
            rvp_p=rvp_p,
            oa_factor=oa_factor,
            fairness_factor=fairness,
            q_research=q_research,
            q_code_applicable=q_code_applicable,
            q_code=q_code,
            rvp_q_raw=rvp_q_raw,
            n_eff=n_eff,
            x_conf=x_conf,
            rvp_q=rvp_q,
            is_provisional_newcomer=is_provisional_newcomer,
            attribution=attribution,
            ignored_passive_event_count=passive_ignored,
            ignored_economic_fields=tuple(ignored_economic),
            explanation_codes=tuple(explanation_codes),
            computed_at_unix_ms=computed_at_unix_ms,
        )
        self._snapshot_history.append(snapshot)
        return snapshot

    def recompute_with_rubric(
        self,
        manifest: ArtifactManifest,
        new_config: RvpConfig,
        *,
        computed_at_unix_ms: int = 0,
    ) -> ScoreSnapshot:
        """Deterministically recomputes from immutable raw events under a new rubric version.

        Preserves all prior ScoreSnapshot records and raw evidence events untouched.
        """
        recompute_engine = RvpScoringEngine(config=new_config)
        recompute_engine._raw_events = list(self._raw_events)
        new_snapshot = recompute_engine.score_artifact(
            manifest,
            events=self._raw_events,
            computed_at_unix_ms=computed_at_unix_ms,
        )
        self._snapshot_history.append(new_snapshot)
        return new_snapshot
