"""Anti-gaming / independence analysis (v0.3, backlog R5/R6).

Deterministic, explainable flags — never irreversible automated punishment
(SPEC s.7: human appeal required). Used to discount correlated evidence in
n_eff and to surface review rings / COI for moderator review.

Checks:
- self-review: actor is a contributor/submitter of the artifact they rate
- reciprocal pairs: A substantively rates B's work and B rates A's
- reviewer concentration: one actor supplies most evidence for an artifact
- coordinated burst: many substantive events in a short window from
  distinct actors with near-identical quality scores
- citation farm shape: substantive citations form a dense clique with no
  replication/verification events

n_eff discounting: evidence from the same actor, and evidence inside a
reciprocal pair, counts with diminishing weight instead of linearly.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Mapping, Sequence

from .models import ArtifactManifest, EvidenceEvent, SUBSTANTIVE_EVENT_KINDS


@dataclass
class IntegrityReport:
    artifact_id: str
    flags: list[str] = field(default_factory=list)
    self_review_event_ids: list[str] = field(default_factory=list)
    reciprocal_pairs: list[tuple[str, str]] = field(default_factory=list)
    reviewer_concentration: float = 0.0
    n_eff_raw: float = 0.0
    n_eff_discounted: float = 0.0

    def to_dict(self) -> dict:
        return {
            "artifact_id": self.artifact_id,
            "flags": self.flags,
            "self_review_event_ids": self.self_review_event_ids,
            "reciprocal_pairs": [list(p) for p in self.reciprocal_pairs],
            "reviewer_concentration": round(self.reviewer_concentration, 6),
            "n_eff_raw": round(self.n_eff_raw, 6),
            "n_eff_discounted": round(self.n_eff_discounted, 6),
            "automated_penalty": "none_flags_for_human_review_only",
        }


def _substantive(events: Sequence[EvidenceEvent]) -> list[EvidenceEvent]:
    return [e for e in events if e.kind in SUBSTANTIVE_EVENT_KINDS]


def find_reciprocal_pairs(
    manifests_by_id: Mapping[str, ArtifactManifest],
    events: Sequence[EvidenceEvent],
) -> list[tuple[str, str]]:
    """Pairs (a, b) where a rated b-submitted work and b rated a-submitted work."""
    rated: set[tuple[str, str]] = set()  # (actor, submitter)
    for ev in _substantive(events):
        manifest = manifests_by_id.get(ev.artifact_id)
        if manifest and ev.actor_id != manifest.submitter_id:
            rated.add((ev.actor_id, manifest.submitter_id))
    pairs = {
        tuple(sorted((a, b))) for (a, b) in rated if (b, a) in rated and a != b
    }
    return sorted(pairs)  # type: ignore[return-value]


def discounted_n_eff(
    manifest: ArtifactManifest,
    events: Sequence[EvidenceEvent],
    reciprocal_pairs: Sequence[tuple[str, str]] = (),
    multipliers: Mapping[str, float] | None = None,
) -> tuple[float, float]:
    """Return (raw, discounted) effective evidence weight.

    Discounts: repeat evidence from the same actor counts 1, 1/2, 1/3...;
    evidence from an actor in a reciprocal pair with the submitter counts
    half; self-review counts zero.
    """
    contributors = {c.contributor_id for c in manifest.contributions}
    reciprocal_actors = {
        a if b == manifest.submitter_id else b
        for (a, b) in reciprocal_pairs
        if manifest.submitter_id in (a, b)
    }
    raw = 0.0
    discounted = 0.0
    per_actor_count: Counter[str] = Counter()
    for ev in sorted(_substantive(events), key=lambda e: (e.timestamp_unix_ms, e.event_id)):
        if ev.artifact_id != manifest.artifact_id:
            continue
        mult = float((multipliers or {}).get(ev.kind.value, 1.0))
        w = ev.weight * mult
        raw += w
        if ev.actor_id == manifest.submitter_id:
            continue  # self-review by submitter: zero effective weight
        per_actor_count[ev.actor_id] += 1
        factor = 1.0 / per_actor_count[ev.actor_id]
        if ev.actor_id in contributors:
            factor *= 0.5  # COI: credited contributor evidence counts half
        if ev.actor_id in reciprocal_actors:
            factor *= 0.5
        discounted += w * factor
    return raw, discounted


def analyze_artifact(
    manifest: ArtifactManifest,
    events: Sequence[EvidenceEvent],
    *,
    all_manifests: Mapping[str, ArtifactManifest] | None = None,
    all_events: Sequence[EvidenceEvent] | None = None,
    multipliers: Mapping[str, float] | None = None,
) -> IntegrityReport:
    report = IntegrityReport(artifact_id=manifest.artifact_id)
    substantive = [e for e in _substantive(events) if e.artifact_id == manifest.artifact_id]
    contributors = {c.contributor_id for c in manifest.contributions}

    report.self_review_event_ids = [
        e.event_id for e in substantive if e.actor_id == manifest.submitter_id
    ]
    if report.self_review_event_ids:
        report.flags.append("self_review_excluded_from_n_eff")
    if any(e.actor_id in contributors and e.actor_id != manifest.submitter_id for e in substantive):
        report.flags.append("coi_contributor_evidence_discounted")

    if all_manifests is not None and all_events is not None:
        pairs = find_reciprocal_pairs(all_manifests, all_events)
        report.reciprocal_pairs = [
            p for p in pairs if manifest.submitter_id in p
        ]
        if report.reciprocal_pairs:
            report.flags.append("reciprocal_review_pair_discounted")

    if substantive:
        counts = Counter(e.actor_id for e in substantive)
        report.reviewer_concentration = max(counts.values()) / len(substantive)
        if len(substantive) >= 4 and report.reviewer_concentration > 0.5:
            report.flags.append("reviewer_concentration_high")

        # Coordinated burst: >=4 events within 60s, near-identical quality.
        ordered = sorted(substantive, key=lambda e: e.timestamp_unix_ms)
        for i in range(len(ordered)):
            window = [e for e in ordered[i:] if e.timestamp_unix_ms - ordered[i].timestamp_unix_ms <= 60_000]
            if len(window) >= 4:
                qualities = [e.quality_score for e in window]
                if max(qualities) - min(qualities) <= 0.02 and len({e.actor_id for e in window}) >= 4:
                    report.flags.append("coordinated_burst_suspected")
                    break

        kinds = {e.kind.value for e in substantive}
        if kinds == {"substantive_citation"} and len(substantive) >= 4:
            report.flags.append("citation_only_no_replication_or_verification")

    report.n_eff_raw, report.n_eff_discounted = discounted_n_eff(
        manifest, events, report.reciprocal_pairs, multipliers
    )
    return report
