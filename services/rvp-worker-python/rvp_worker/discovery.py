"""Research-First Discovery Router implementing FIT(a,r) and Tier 1 -> 2 -> 3 DISCOVERY(a,r).

Enforces:
- Tier 1 (pro bono/open) routed ahead of comparable Tier 2 (other open) and Tier 3 (restricted).
- High-fit opt-in recipient outranks irrelevant high-volume audiences.
- Opt-out, topic mute, and per-wave frequency caps are strictly respected.
- Cold-start novelty exposure for newcomer/provisional artifacts.
- Zero payment, donation, subscription, or compute influence.
- Scope-gated visibility (v0.4): LTN artifacts are discoverable only inside
  their LTN (or via explicit federation link); local-only never leaves the
  node. Scope gates visibility only — it never alters scores (Wall A).
- Public reason codes never leak private recipient identities.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Mapping, Sequence

from .models import AccessTier, ArtifactManifest, RecipientProfile, ScoreSnapshot


@dataclass(frozen=True)
class FitBreakdown:
    ts_topic_similarity: float
    me_method_match: float
    ad_audience_domain: float
    ip_interest_priority: float
    ev_evidence_readiness: float
    la_language_match: float
    total_fit: float


@dataclass(frozen=True)
class DiscoveryDecision:
    artifact_id: str
    recipient_hash: str
    tier: AccessTier
    fit_score: float
    discovery_score: float
    delivered: bool
    cold_start_novelty_boost: bool
    reason_codes: tuple[str, ...]


def _overlap_ratio(a: Sequence[str], b: Sequence[str]) -> float:
    sa = {x.lower().strip() for x in a if x.strip()}
    sb = {x.lower().strip() for x in b if x.strip()}
    if not sa or not sb:
        return 0.0
    return len(sa & sb) / len(sa)


def _opaque_recipient_hash(recipient_id: str) -> str:
    return hashlib.sha256(f"rvp-recipient:{recipient_id}".encode("utf-8")).hexdigest()[:12]


class DiscoveryRouter:
    """Routes artifacts to opt-in recipients using FIT(a,r) and Tier 1 -> 2 -> 3 priority."""

    def __init__(
        self,
        *,
        tier_1_bonus: float = 0.25,
        tier_2_bonus: float = 0.10,
        tier_3_bonus: float = 0.00,
        cold_start_boost: float = 0.08,
    ) -> None:
        self.tier_bonuses: dict[AccessTier, float] = {
            AccessTier.TIER_1_PRO_BONO_OPEN: tier_1_bonus,
            AccessTier.TIER_2_OTHER_OPEN: tier_2_bonus,
            AccessTier.TIER_3_RESTRICTED: tier_3_bonus,
        }
        self.cold_start_boost = cold_start_boost

    def compute_fit(
        self,
        manifest: ArtifactManifest,
        recipient: RecipientProfile,
        snapshot: ScoreSnapshot | None = None,
    ) -> FitBreakdown:
        ts = _overlap_ratio(manifest.topics, recipient.interested_topics)
        me = _overlap_ratio(manifest.methods, recipient.preferred_methods)
        ad = 1.0 if manifest.domain.lower() in {d.lower() for d in recipient.domains} else 0.0
        ip = 1.0 if (recipient.opted_in and ts > 0.0) else (0.5 if recipient.opted_in else 0.0)
        ev = snapshot.rvp_q if snapshot is not None else 0.50
        la = 1.0 if manifest.language.lower() in {l.lower() for l in recipient.languages} else 0.0

        # SPEC s.5: FIT = 0.30TS + 0.25ME + 0.15AD + 0.15IP + 0.10EV + 0.05LA
        total = (
            0.30 * ts
            + 0.25 * me
            + 0.15 * ad
            + 0.15 * ip
            + 0.10 * ev
            + 0.05 * la
        )
        return FitBreakdown(
            ts_topic_similarity=ts,
            me_method_match=me,
            ad_audience_domain=ad,
            ip_interest_priority=ip,
            ev_evidence_readiness=ev,
            la_language_match=la,
            total_fit=total,
        )

    def route_wave(
        self,
        candidates: Sequence[tuple[ArtifactManifest, ScoreSnapshot]],
        recipient: RecipientProfile,
        *,
        extra_context_by_artifact: Mapping[str, Mapping[str, object]] | None = None,
        federation_links: Sequence[Mapping[str, object]] | None = None,
    ) -> list[DiscoveryDecision]:
        """Ranks candidate artifacts for a single opt-in recipient's first-wave delivery.

        `extra_context_by_artifact` is accepted only to confirm economic/compute fields
        are ignored.
        """
        _ = extra_context_by_artifact  # Hard Wall A: never consulted for routing
        rec_hash = _opaque_recipient_hash(recipient.recipient_id)

        if not recipient.opted_in:
            return [
                DiscoveryDecision(
                    artifact_id=manifest.artifact_id,
                    recipient_hash=rec_hash,
                    tier=manifest.access_tier,
                    fit_score=0.0,
                    discovery_score=0.0,
                    delivered=False,
                    cold_start_novelty_boost=False,
                    reason_codes=("blocked:recipient_opted_out",),
                )
                for manifest, _ in candidates
            ]

        muted = {t.lower().strip() for t in recipient.muted_topics}
        recipient_scopes = set(recipient.trust_scopes or ("global",))

        def scope_visible(manifest: ArtifactManifest) -> bool:
            if manifest.scope in recipient_scopes:
                return True
            if manifest.trust_scope == "local-only":
                return False
            for link in federation_links or ():
                if link.get("from_scope") != manifest.scope:
                    continue
                if link.get("to_scope") not in recipient_scopes:
                    continue
                purposes = link.get("purposes") or ["accept"]
                if any(p in purposes for p in ("discovery", "accept", "full", "*")):
                    return True
            return False
        scored: list[tuple[tuple[float, int, str], DiscoveryDecision]] = []

        for manifest, snapshot in candidates:
            reasons: list[str] = []
            art_topics = {t.lower().strip() for t in manifest.topics}

            if not scope_visible(manifest):
                decision = DiscoveryDecision(
                    artifact_id=manifest.artifact_id,
                    recipient_hash=rec_hash,
                    tier=manifest.access_tier,
                    fit_score=0.0,
                    discovery_score=0.0,
                    delivered=False,
                    cold_start_novelty_boost=False,
                    reason_codes=(f"blocked:scope_not_visible:{manifest.scope}",),
                )
                scored.append(((-99, -1.0, manifest.artifact_id), decision))
                continue

            if art_topics & muted:
                decision = DiscoveryDecision(
                    artifact_id=manifest.artifact_id,
                    recipient_hash=rec_hash,
                    tier=manifest.access_tier,
                    fit_score=0.0,
                    discovery_score=0.0,
                    delivered=False,
                    cold_start_novelty_boost=False,
                    reason_codes=("blocked:topic_muted",),
                )
                scored.append(((-99, -1.0, manifest.artifact_id), decision))
                continue

            if manifest.access_tier == AccessTier.TIER_3_RESTRICTED:
                if not recipient.allow_restricted_tier3 or (
                    manifest.artifact_id not in recipient.authorized_artifact_ids
                ):
                    decision = DiscoveryDecision(
                        artifact_id=manifest.artifact_id,
                        recipient_hash=rec_hash,
                        tier=manifest.access_tier,
                        fit_score=0.0,
                        discovery_score=0.0,
                        delivered=False,
                        cold_start_novelty_boost=False,
                        reason_codes=("blocked:tier3_unauthorized",),
                    )
                    scored.append(((-99, -1.0, manifest.artifact_id), decision))
                    continue

            fit = self.compute_fit(manifest, recipient, snapshot)
            cold_boost_applied = snapshot.is_provisional_newcomer
            # SPEC s.5 within-tier: DISCOVERY = 0.45FIT + 0.25Q_conf + 0.20P_conf + 0.10NOV
            # Tier priority is lexicographic (Tier 1 wave before Tier 2 before
            # Tier 3), not a bonus that a high FIT could outrun (v0.2 drift).
            nov = 1.0 if cold_boost_applied else 0.0
            discovery_score = (
                0.45 * fit.total_fit + 0.25 * snapshot.rvp_q
                + 0.20 * snapshot.rvp_p + 0.10 * nov
            )

            reasons.append(f"tier:{manifest.access_tier.value}")
            reasons.append(f"fit:{fit.total_fit:.3f}")
            if manifest.access_tier == AccessTier.TIER_1_PRO_BONO_OPEN:
                reasons.append("priority:pro_bono_open_tier1")
            if cold_boost_applied:
                reasons.append("exposure:cold_start_novelty")
            reasons.append("isolation:no_payment_or_compute_boost")
            reasons.append(f"scope:{manifest.scope}")
            # Education-backing reason codes (ADR-027): evidence types only,
            # never paid_promotion.
            from .models import ArtifactType as _AT
            if manifest.artifact_type == _AT.TEACHING_MATERIAL:
                reasons.append("teaching_artifact")
            if manifest.artifact_type == _AT.REPLICATION_REPORT:
                reasons.append("strong_replication")
            if any(c.role.lower() in ("teacher", "mentor", "educator")
                   for c in manifest.contributions):
                reasons.append("teacher_authored")
            if manifest.process_transparency >= 0.8:
                reasons.append("open_methodology")

            decision = DiscoveryDecision(
                artifact_id=manifest.artifact_id,
                recipient_hash=rec_hash,
                tier=manifest.access_tier,
                fit_score=round(fit.total_fit, 6),
                discovery_score=round(discovery_score, 6),
                delivered=False,  # Marked True below within frequency cap
                cold_start_novelty_boost=cold_boost_applied,
                reason_codes=tuple(reasons),
            )
            # sort key: tier first (ascending), then DISCOVERY descending
            scored.append(((-manifest.access_tier.value, discovery_score, manifest.artifact_id), decision))

        scored.sort(key=lambda item: (item[0][0], item[0][1]), reverse=True)

        results: list[DiscoveryDecision] = []
        delivered_count = 0
        for _, d in scored:
            if d.reason_codes[0].startswith("blocked:"):
                results.append(d)
                continue
            if delivered_count < recipient.max_items_per_wave:
                delivered_count += 1
                results.append(
                    DiscoveryDecision(
                        artifact_id=d.artifact_id,
                        recipient_hash=d.recipient_hash,
                        tier=d.tier,
                        fit_score=d.fit_score,
                        discovery_score=d.discovery_score,
                        delivered=True,
                        cold_start_novelty_boost=d.cold_start_novelty_boost,
                        reason_codes=d.reason_codes + ("delivered:first_wave",),
                    )
                )
            else:
                results.append(
                    DiscoveryDecision(
                        artifact_id=d.artifact_id,
                        recipient_hash=d.recipient_hash,
                        tier=d.tier,
                        fit_score=d.fit_score,
                        discovery_score=d.discovery_score,
                        delivered=False,
                        cold_start_novelty_boost=d.cold_start_novelty_boost,
                        reason_codes=d.reason_codes + ("deferred:frequency_cap",),
                    )
                )
        return results
