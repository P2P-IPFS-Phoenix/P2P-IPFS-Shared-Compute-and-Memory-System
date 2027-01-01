"""Executable unittest suite verifying all 10 Research-First RVP v1.0 MVP acceptance tests."""

from __future__ import annotations

from pathlib import Path
import unittest

from rvp_worker.api import PublicApiState
from rvp_worker.discovery import DiscoveryRouter
from rvp_worker.models import (
    AccessTier,
    AppealRecord,
    ArtifactManifest,
    ArtifactType,
    ContributionShare,
    EvidenceEvent,
    EvidenceEventKind,
    PRIVATE_INVENTORY_KEYS,
    RecipientProfile,
    RedactedPublicScoreView,
    redact_public_mapping,
)
from rvp_worker.scoring import (
    DEFAULT_PROVISIONAL_CONFIG,
    RvpConfig,
    RvpScoringEngine,
    load_config_from_yaml,
)


def _make_manifest(
    artifact_id: str,
    *,
    tier: AccessTier = AccessTier.TIER_1_PRO_BONO_OPEN,
    artifact_type: ArtifactType = ArtifactType.RESEARCH,
    topics: tuple[str, ...] = ("climate", "replication"),
    methods: tuple[str, ...] = ("meta_analysis",),
    domain: str = "earth_science",
    language: str = "en",
    submitter_id: str = "alice",
    contributions: tuple[ContributionShare, ...] | None = None,
    q_research_inputs: dict[str, float] | None = None,
    q_code_inputs: dict[str, float] | None = None,
    is_newcomer_submission: bool = False,
    internal_metadata: dict[str, object] | None = None,
) -> ArtifactManifest:
    if contributions is None:
        contributions = (ContributionShare(contributor_id=submitter_id, role="author", share=1.0),)
    return ArtifactManifest(
        artifact_id=artifact_id,
        version="1.0",
        artifact_type=artifact_type,
        access_tier=tier,
        title=f"Artifact {artifact_id}",
        abstract_text="Test abstract",
        topics=topics,
        methods=methods,
        domain=domain,
        language=language,
        submitter_id=submitter_id,
        contributions=contributions,
        is_open_access=(tier != AccessTier.TIER_3_RESTRICTED),
        q_research_inputs=q_research_inputs
        or {
            "methodology_rigor": 0.9,
            "replication_strength": 0.85,
            "evidence_alignment": 0.9,
            "clarity_limits": 0.85,
        },
        q_code_inputs=q_code_inputs or {},
        is_newcomer_submission=is_newcomer_submission,
        internal_metadata=internal_metadata or {},
    )


class TestMvpAcceptance(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = "prototype-test-signing-key"
        self.engine = RvpScoringEngine()
        self.router = DiscoveryRouter()

    def test_01_tier1_pro_bono_routed_ahead_of_tier2_and_tier3(self) -> None:
        t1 = _make_manifest("art-t1", tier=AccessTier.TIER_1_PRO_BONO_OPEN)
        t2 = _make_manifest("art-t2", tier=AccessTier.TIER_2_OTHER_OPEN)
        t3 = _make_manifest("art-t3", tier=AccessTier.TIER_3_RESTRICTED)
        s1 = self.engine.score_artifact(t1)
        s2 = self.engine.score_artifact(t2)
        s3 = self.engine.score_artifact(t3)

        recipient = RecipientProfile(
            recipient_id="rec-1",
            opted_in=True,
            interested_topics=("climate", "replication"),
            preferred_methods=("meta_analysis",),
            domains=("earth_science",),
            languages=("en",),
            max_items_per_wave=3,
            allow_restricted_tier3=True,
            authorized_artifact_ids=frozenset({"art-t3"}),
        )
        decisions = self.router.route_wave([(t3, s3), (t2, s2), (t1, s1)], recipient)
        self.assertEqual([d.artifact_id for d in decisions], ["art-t1", "art-t2", "art-t3"])
        self.assertIn("priority:pro_bono_open_tier1", decisions[0].reason_codes)

    def test_02_high_fit_recipient_outranks_irrelevant_audience(self) -> None:
        art = _make_manifest(
            "art-climate",
            topics=("climate", "replication"),
            methods=("meta_analysis",),
            domain="earth_science",
            language="en",
        )
        snap = self.engine.score_artifact(art)

        high_fit = RecipientProfile(
            recipient_id="rec-high",
            opted_in=True,
            interested_topics=("climate", "replication"),
            preferred_methods=("meta_analysis",),
            domains=("earth_science",),
            languages=("en",),
        )
        low_fit = RecipientProfile(
            recipient_id="rec-low",
            opted_in=True,
            interested_topics=("medieval_poetry",),
            preferred_methods=("archival_scan",),
            domains=("literature",),
            languages=("la",),
        )
        fit_high = self.router.compute_fit(art, high_fit, snap)
        fit_low = self.router.compute_fit(art, low_fit, snap)
        self.assertGreater(fit_high.total_fit, fit_low.total_fit)

        # Opt-out and topic-mute strictly block delivery
        opted_out = RecipientProfile(recipient_id="rec-out", opted_in=False)
        self.assertFalse(self.router.route_wave([(art, snap)], opted_out)[0].delivered)

        muted = RecipientProfile(
            recipient_id="rec-mute",
            opted_in=True,
            interested_topics=("climate",),
            muted_topics=("climate",),
        )
        mute_dec = self.router.route_wave([(art, snap)], muted)[0]
        self.assertFalse(mute_dec.delivered)
        self.assertIn("blocked:topic_muted", mute_dec.reason_codes)

    def test_03_clicks_views_likes_impressions_add_zero_engagement(self) -> None:
        art = _make_manifest("art-vanity")
        baseline = self.engine.score_artifact(art, events=[])
        passive_events = [
            EvidenceEvent(
                event_id=f"ev-{i}",
                artifact_id="art-vanity",
                actor_id=f"bot-{i}",
                kind=kind,
                quality_score=1.0,
                weight=10.0,
                timestamp_unix_ms=i,
            ).sign_prototype(self.secret)
            for i, kind in enumerate(
                [
                    EvidenceEventKind.CLICK,
                    EvidenceEventKind.VIEW,
                    EvidenceEventKind.LIKE,
                    EvidenceEventKind.IMPRESSION,
                ]
            )
        ]
        after = self.engine.score_artifact(art, events=passive_events, signing_secret=self.secret)
        self.assertEqual(baseline.rvp_p_raw, after.rvp_p_raw)
        self.assertEqual(baseline.rvp_p, after.rvp_p)
        self.assertEqual(baseline.n_eff, after.n_eff)
        self.assertEqual(after.ignored_passive_event_count, 4)

    def test_04_signed_replication_and_review_improve_scores_with_attribution(self) -> None:
        # Submitter is alice (0.5), bob replicated (0.3), carol reviewed (0.2). Sum = 1.0.
        art = _make_manifest(
            "art-collab",
            submitter_id="alice",
            contributions=(
                ContributionShare(contributor_id="alice", role="author", share=0.5),
                ContributionShare(contributor_id="bob", role="replicator", share=0.3),
                ContributionShare(contributor_id="carol", role="reviewer", share=0.2),
            ),
        )
        base = self.engine.score_artifact(art, events=[], signing_secret=self.secret)

        signed_events = [
            EvidenceEvent(
                event_id="ev-rep-1",
                artifact_id="art-collab",
                actor_id="bob",
                kind=EvidenceEventKind.REPLICATION,
                quality_score=0.95,
                weight=1.0,
                timestamp_unix_ms=10,
            ).sign_prototype(self.secret),
            EvidenceEvent(
                event_id="ev-rev-1",
                artifact_id="art-collab",
                actor_id="carol",
                kind=EvidenceEventKind.EXPERT_REVIEW,
                quality_score=0.90,
                weight=1.0,
                timestamp_unix_ms=20,
            ).sign_prototype(self.secret),
        ]
        after = self.engine.score_artifact(art, events=signed_events, signing_secret=self.secret)
        self.assertGreater(after.rvp_p, base.rvp_p)
        self.assertGreater(after.rvp_q, base.rvp_q)
        self.assertAlmostEqual(sum(after.attribution.values()), 1.0, places=6)
        # Submitter does NOT receive credit for others' shares
        self.assertAlmostEqual(after.attribution["alice"], 0.5, places=6)
        self.assertAlmostEqual(after.attribution["bob"], 0.3, places=6)
        self.assertAlmostEqual(after.attribution["carol"], 0.2, places=6)

        # Invalid contribution sum must be rejected
        with self.assertRaises(ValueError):
            _make_manifest(
                "art-bad-share",
                contributions=(
                    ContributionShare(contributor_id="alice", role="author", share=0.7),
                    ContributionShare(contributor_id="bob", role="reviewer", share=0.5),
                ),
            )

    def test_05_money_donation_subscription_compute_have_zero_effect(self) -> None:
        art = _make_manifest("art-econ")
        clean = self.engine.score_artifact(art, events=[])
        with_econ = self.engine.score_artifact(
            art,
            events=[],
            extra_context={
                "payment_amount": 999999,
                "lightning_sats": 50_000_000,
                "donation": 10000,
                "subscription_tier": "enterprise",
                "compute_power": 1024,
                "root_kit_telemetry": {"cpu_temp": 70},
            },
        )
        self.assertEqual(clean.rvp_p, with_econ.rvp_p)
        self.assertEqual(clean.rvp_q, with_econ.rvp_q)
        self.assertGreater(len(with_econ.ignored_economic_fields), 0)

        rec = RecipientProfile(
            recipient_id="rec-econ",
            opted_in=True,
            interested_topics=("climate",),
            domains=("earth_science",),
            languages=("en",),
        )
        d1 = self.router.route_wave([(art, clean)], rec)
        d2 = self.router.route_wave(
            [(art, with_econ)],
            rec,
            extra_context_by_artifact={"art-econ": {"lightning_sats": 99_999_999}},
        )
        self.assertEqual(d1[0].discovery_score, d2[0].discovery_score)
        self.assertEqual(d1[0].tier, d2[0].tier)

    def test_06_code_free_research_gets_full_rvp_q_without_code_penalty(self) -> None:
        research = _make_manifest(
            "art-research-only",
            artifact_type=ArtifactType.RESEARCH,
            q_research_inputs={
                "methodology_rigor": 0.95,
                "replication_strength": 0.90,
                "evidence_alignment": 0.95,
                "clarity_limits": 0.90,
            },
            q_code_inputs={},  # No code at all
        )
        ev = EvidenceEvent(
            event_id="ev-r1",
            artifact_id="art-research-only",
            actor_id="reviewer-1",
            kind=EvidenceEventKind.EXPERT_REVIEW,
            quality_score=0.95,
            weight=2.0,
        )
        snap = self.engine.score_artifact(research, events=[ev])
        self.assertFalse(snap.q_code_applicable)
        self.assertAlmostEqual(snap.rvp_q_raw, snap.q_research, places=6)
        self.assertIn("q_composition:research_only_no_code_penalty", snap.explanation_codes)

    def test_07_code_bearing_artifact_evaluates_q_code(self) -> None:
        sw = _make_manifest(
            "art-software",
            artifact_type=ArtifactType.SOFTWARE,
            q_code_inputs={
                "reproducibility": 0.90,
                "test_verification": 0.95,
                "security_hygiene": 0.85,
                "maintainability": 0.80,
            },
        )
        mixed = _make_manifest(
            "art-mixed",
            artifact_type=ArtifactType.MIXED,
            q_research_inputs={
                "methodology_rigor": 0.90,
                "replication_strength": 0.90,
                "evidence_alignment": 0.90,
                "clarity_limits": 0.90,
            },
            q_code_inputs={
                "reproducibility": 0.50,
                "test_verification": 0.50,
                "security_hygiene": 0.50,
                "maintainability": 0.50,
            },
        )
        sw_snap = self.engine.score_artifact(sw, events=[])
        mixed_snap = self.engine.score_artifact(mixed, events=[])
        self.assertTrue(sw_snap.q_code_applicable)
        self.assertGreater(sw_snap.q_code, 0.80)
        self.assertTrue(mixed_snap.q_code_applicable)
        self.assertLess(mixed_snap.rvp_q_raw, mixed_snap.q_research)

    def test_08_new_contributor_gets_provisional_prior_and_cold_start_exposure(self) -> None:
        new_art = _make_manifest("art-newcomer", is_newcomer_submission=True)
        snap = self.engine.score_artifact(new_art, events=[])
        self.assertEqual(snap.n_eff, 0.0)
        self.assertEqual(snap.x_conf, 0.0)
        self.assertAlmostEqual(snap.rvp_q, 0.50, places=6)
        self.assertTrue(snap.is_provisional_newcomer)
        self.assertIn("newcomer:provisional_prior_applied", snap.explanation_codes)

        rec = RecipientProfile(
            recipient_id="rec-cs",
            opted_in=True,
            interested_topics=("climate",),
            domains=("earth_science",),
            languages=("en",),
        )
        decision = self.router.route_wave([(new_art, snap)], rec)[0]
        self.assertTrue(decision.cold_start_novelty_boost)
        self.assertIn("exposure:cold_start_novelty", decision.reason_codes)

    def test_09_public_api_strictly_redacts_recipients_and_llm_prompt_inventory(self) -> None:
        art = _make_manifest(
            "art-private-meta",
            internal_metadata={
                "llm_model": "secret-model-v9",
                "agent_stack": "internal-agent",
                "system_prompt": "do not expose",
                "recipient_ids": ["alice@example.org"],
            },
        )
        snap = self.engine.score_artifact(art, events=[])
        public_dict = RedactedPublicScoreView.from_snapshot(snap).to_public_dict()
        for key in PRIVATE_INVENTORY_KEYS:
            self.assertNotIn(key, public_dict)
        self.assertFalse(public_dict["payment_or_compute_influenced"])

        # Also verify recursive redaction helper and demo API state
        leaked = {
            "artifact_id": "x",
            "llm_model": "gpt-internal",
            "system_prompt": "secret",
            "nested": {"recipient_id": "private-user", "prompt_inventory": ["p1"], "ok": 1},
        }
        redacted = redact_public_mapping(leaked)
        self.assertNotIn("llm_model", redacted)
        self.assertNotIn("system_prompt", redacted)
        self.assertNotIn("recipient_id", redacted["nested"])
        self.assertNotIn("prompt_inventory", redacted["nested"])
        self.assertEqual(redacted["nested"]["ok"], 1)

        api_state = PublicApiState(seed_demo=True)  # v0.3: demo seeding is opt-in
        demo = api_state.get_public_score("demo-research-001")
        self.assertIsNotNone(demo)
        assert demo is not None
        for key in PRIVATE_INVENTORY_KEYS:
            self.assertNotIn(key, demo)

    def test_10_appeals_rubric_versioning_and_recomputation_preserve_history(self) -> None:
        art = _make_manifest("art-hist")
        ev = EvidenceEvent(
            event_id="ev-h1",
            artifact_id="art-hist",
            actor_id="peer-1",
            kind=EvidenceEventKind.REPLICATION,
            quality_score=0.90,
            weight=2.0,
            timestamp_unix_ms=100,
        )
        self.engine.record_event(ev)
        snap_v1 = self.engine.score_artifact(art)
        self.engine.record_appeal(
            AppealRecord(
                appeal_id="app-1",
                artifact_id="art-hist",
                appellant_id="author-a",
                reason="Request rubric sensitivity review",
                disputed_event_ids=("ev-h1",),
            )
        )

        # New rubric version with different k prior strength
        v1_1_config = RvpConfig(
            rubric_version="rvp-rubric-1.1-pilot",
            calibration_status="provisional",
            k_prior_strength=2.0,
            prior_mean=DEFAULT_PROVISIONAL_CONFIG.prior_mean,
        )
        snap_v1_1 = self.engine.recompute_with_rubric(art, v1_1_config, computed_at_unix_ms=200)

        self.assertEqual(len(self.engine.snapshot_history), 2)
        self.assertEqual(len(self.engine.raw_events), 1)
        self.assertEqual(len(self.engine.appeals), 1)
        self.assertEqual(snap_v1.rubric_version, "rvp-rubric-1.0-provisional")
        self.assertEqual(snap_v1_1.rubric_version, "rvp-rubric-1.1-pilot")
        self.assertGreater(snap_v1_1.x_conf, snap_v1.x_conf)
        # Re-running same rubric yields deterministic result
        snap_v1_1_repeat = self.engine.recompute_with_rubric(art, v1_1_config, computed_at_unix_ms=200)
        self.assertEqual(snap_v1_1.rvp_q, snap_v1_1_repeat.rvp_q)
        self.assertEqual(snap_v1_1.rvp_p, snap_v1_1_repeat.rvp_p)

    def test_load_provisional_yaml_config(self) -> None:
        yaml_path = Path(__file__).resolve().parents[3] / "contracts" / "config" / "rvp_v1_0_provisional.yaml"
        cfg = load_config_from_yaml(yaml_path)
        self.assertEqual(cfg.calibration_status, "provisional")
        self.assertAlmostEqual(cfg.k_prior_strength, 5.0)
        self.assertAlmostEqual(cfg.f_min, 0.90)
        self.assertAlmostEqual(cfg.f_max, 1.10)


if __name__ == "__main__":
    unittest.main()
