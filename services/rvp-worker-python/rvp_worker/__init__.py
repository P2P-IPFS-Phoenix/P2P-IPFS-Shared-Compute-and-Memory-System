"""Research-First RVP worker package (v0.3: CID verification, IPFS/libp2p adapter, provisional scoring)."""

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
    PASSIVE_EVENT_KINDS,
    SUBSTANTIVE_EVENT_KINDS,
)
from .scoring import (
    DEFAULT_PROVISIONAL_CONFIG,
    RvpConfig,
    RvpScoringEngine,
    load_config_from_yaml,
)
from .cid import cid_for_bytes, is_valid_cid, parse_cid
from .verification import ContentCertificate, TrustedSignerRegistry, certify_content, verify_content
from .discovery import (
    DiscoveryDecision,
    DiscoveryRouter,
    FitBreakdown,
)

__all__ = [
    "cid_for_bytes", "is_valid_cid", "parse_cid",
    "ContentCertificate", "TrustedSignerRegistry", "certify_content", "verify_content",
    "AccessTier",
    "AppealRecord",
    "ArtifactManifest",
    "ArtifactType",
    "ContributionShare",
    "DiscoveryDecision",
    "DiscoveryRouter",
    "EvidenceEvent",
    "EvidenceEventKind",
    "FitBreakdown",
    "PASSIVE_EVENT_KINDS",
    "ProvenanceEdge",
    "RecipientProfile",
    "RedactedPublicScoreView",
    "RvpConfig",
    "RvpScoringEngine",
    "SUBSTANTIVE_EVENT_KINDS",
    "ScoreSnapshot",
    "DEFAULT_PROVISIONAL_CONFIG",
    "load_config_from_yaml",
]
