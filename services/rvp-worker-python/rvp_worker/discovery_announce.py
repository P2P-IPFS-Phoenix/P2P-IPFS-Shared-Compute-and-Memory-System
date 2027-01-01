"""Broadcast service discovery with MITM defence (v0.4, ADR-020).

People must be able to *find* the service (LAN broadcast, mDNS via the
libp2p bridge, gossipsub announcements) without a man-in-the-middle being
able to impersonate it. The rule: discovery is unauthenticated transport,
identity is cryptographic.

- A service announcement is a signed record binding node signer ID +
  Ed25519 public key + libp2p peer ID + API URL + multiaddrs + scopes
  offered, with issued/expiry and a nonce. Anyone may rebroadcast it;
  nobody can forge or alter it.
- Clients verify the signature and expiry before connecting, then pin the
  node identity fingerprint (TOFU or operator-supplied). A later
  announcement with the same signer ID but a different key is rejected
  and surfaced — that is the MITM/key-substitution alarm.
- The libp2p transport itself is Noise-encrypted and authenticated by
  peer ID; the HTTP API additionally supports TLS and signed requests
  (auth.py), so a discovered endpoint still has to prove itself.
"""

from __future__ import annotations

import hashlib
import json
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .cid import cid_for_bytes
from .crypto import Signer, verify_with_public_key
from .verification import _canonical

ANNOUNCEMENT_KIND = "rvp-service-announcement/v1"
DISCOVERY_TOPIC = "rvp/service/v1"
DEFAULT_BROADCAST_PORT = 40199


def identity_fingerprint(public_key_hex: str) -> str:
    digest = hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()
    return ":".join(digest[i : i + 4] for i in range(0, 32, 4))


@dataclass(frozen=True)
class ServiceAnnouncement:
    signer_id: str
    public_key_hex: str
    api_url: str
    peer_id: str = ""
    multiaddrs: tuple[str, ...] = ()
    trust_scopes: tuple[str, ...] = ("global",)
    tier_claim: str = "T3"
    ltn_ids: tuple[str, ...] = ()
    capability_flags: tuple[str, ...] = ()
    service_name: str = "p2p-ipfs-rvp-pap"
    version: str = "0.4.0"
    nonce: str = ""
    issued_at_unix_ms: int = 0
    expires_at_unix_ms: int = 0
    signature_algorithm: str = "ed25519"
    signature_hex: str = ""
    kind: str = ANNOUNCEMENT_KIND

    @property
    def fingerprint(self) -> str:
        return identity_fingerprint(self.public_key_hex)

    def unsigned_dict(self) -> dict[str, Any]:
        # Tier fields enter the signing payload only when non-default, so
        # v0.5 announcements keep verifying (same shim as certificates).
        extra: dict[str, Any] = {}
        if self.tier_claim != "T3":
            extra["tier_claim"] = self.tier_claim
        if self.ltn_ids:
            extra["ltn_ids"] = list(self.ltn_ids)
        if self.capability_flags:
            extra["capability_flags"] = list(self.capability_flags)
        return {**extra,
            "kind": self.kind,
            "signer_id": self.signer_id,
            "public_key_hex": self.public_key_hex,
            "api_url": self.api_url,
            "peer_id": self.peer_id,
            "multiaddrs": list(self.multiaddrs),
            "trust_scopes": list(self.trust_scopes),
            "service_name": self.service_name,
            "version": self.version,
            "nonce": self.nonce,
            "issued_at_unix_ms": self.issued_at_unix_ms,
            "expires_at_unix_ms": self.expires_at_unix_ms,
        }

    def signing_payload(self) -> bytes:
        return _canonical(self.unsigned_dict())

    @property
    def announcement_cid(self) -> str:
        return cid_for_bytes(self.signing_payload()).cid

    def to_dict(self) -> dict[str, Any]:
        d = self.unsigned_dict()
        d.update({
            "tier_claim": self.tier_claim,
            "ltn_ids": list(self.ltn_ids),
            "capability_flags": list(self.capability_flags),
            "signature_algorithm": self.signature_algorithm,
            "signature_hex": self.signature_hex,
            "announcement_cid": self.announcement_cid,
            "fingerprint": self.fingerprint,
        })
        return d

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "ServiceAnnouncement":
        return cls(
            signer_id=str(d["signer_id"]),
            public_key_hex=str(d["public_key_hex"]),
            api_url=str(d["api_url"]),
            peer_id=str(d.get("peer_id", "")),
            multiaddrs=tuple(d.get("multiaddrs", ())),
            trust_scopes=tuple(d.get("trust_scopes", ("global",))),
            tier_claim=str(d.get("tier_claim", "T3")),
            ltn_ids=tuple(d.get("ltn_ids", ())),
            capability_flags=tuple(d.get("capability_flags", ())),
            service_name=str(d.get("service_name", "p2p-ipfs-rvp-pap")),
            version=str(d.get("version", "")),
            nonce=str(d.get("nonce", "")),
            issued_at_unix_ms=int(d.get("issued_at_unix_ms", 0)),
            expires_at_unix_ms=int(d.get("expires_at_unix_ms", 0)),
            signature_algorithm=str(d.get("signature_algorithm", "ed25519")),
            signature_hex=str(d.get("signature_hex", "")),
            kind=str(d.get("kind", ANNOUNCEMENT_KIND)),
        )


def make_announcement(
    *, signer: Signer, signer_id: str, api_url: str, peer_id: str = "",
    multiaddrs: Sequence[str] = (), trust_scopes: Sequence[str] = ("global",),
    tier_claim: str = "T3", ltn_ids: Sequence[str] = (),
    capability_flags: Sequence[str] = (),
    ttl_ms: int = 10 * 60 * 1000, nonce: str = "",
) -> ServiceAnnouncement:
    if signer.algorithm != "ed25519":
        raise ValueError("service announcements require Ed25519")
    now = int(time.time() * 1000)
    ann = ServiceAnnouncement(
        signer_id=signer_id, public_key_hex=signer.public_key_hex,
        api_url=api_url, peer_id=peer_id, multiaddrs=tuple(multiaddrs),
        trust_scopes=tuple(trust_scopes), tier_claim=tier_claim,
        ltn_ids=tuple(ltn_ids), capability_flags=tuple(capability_flags),
        nonce=nonce or hashlib.sha256(
            f"{signer_id}:{now}".encode()
        ).hexdigest()[:16],
        issued_at_unix_ms=now, expires_at_unix_ms=now + ttl_ms,
    )
    return ServiceAnnouncement(
        **{**ann.__dict__, "signature_hex": signer.sign(ann.signing_payload())}
    )


@dataclass
class AnnouncementCheck:
    ok: bool
    reasons: list[str] = field(default_factory=list)
    reason_codes: list[str] = field(default_factory=list)


def verify_announcement(
    ann: ServiceAnnouncement,
    *,
    pinned_fingerprints: Mapping[str, str] | None = None,
    now_unix_ms: int | None = None,
) -> AnnouncementCheck:
    """Signature + expiry + identity pinning. A valid signature from an
    unpinned key is *discoverable* but not yet *trusted* — the caller
    decides TOFU vs operator-supplied pin; a pin mismatch always fails."""
    now = now_unix_ms if now_unix_ms is not None else int(time.time() * 1000)
    check = AnnouncementCheck(ok=True)
    if ann.signature_algorithm != "ed25519" or not verify_with_public_key(
        ann.signature_algorithm, ann.signing_payload(),
        ann.signature_hex, ann.public_key_hex,
    ):
        check.ok = False
        check.reasons.append("announcement signature does not verify (possible MITM/forgery)")
        check.reason_codes.append("bad_signature")
    if ann.expires_at_unix_ms and now > ann.expires_at_unix_ms:
        check.ok = False
        check.reasons.append("announcement has expired (possible replay)")
        check.reason_codes.append("expired_or_revoked")
    pinned = (pinned_fingerprints or {}).get(ann.signer_id)
    if pinned and pinned != ann.fingerprint:
        check.ok = False
        check.reasons.append(
            f"identity pin mismatch for {ann.signer_id!r}: pinned {pinned}, "
            f"announced {ann.fingerprint} — possible MITM or key rotation; "
            "operator must re-pin explicitly"
        )
        check.reason_codes.append("identity_pin_mismatch")
    return check


class IdentityPinStore:
    """TOFU pinning: first verified announcement pins the fingerprint;
    later key changes are rejected until an operator re-pins."""

    def __init__(self) -> None:
        self._pins: dict[str, str] = {}

    def pins(self) -> dict[str, str]:
        return dict(self._pins)

    def pin(self, signer_id: str, fingerprint: str) -> None:
        self._pins[signer_id] = fingerprint

    def check_and_maybe_pin(
        self, ann: ServiceAnnouncement, *, tofu: bool = True
    ) -> AnnouncementCheck:
        check = verify_announcement(ann, pinned_fingerprints=self._pins)
        if check.ok and tofu and ann.signer_id not in self._pins:
            self._pins[ann.signer_id] = ann.fingerprint
        return check


# ---------------------------------------------------------------------------
# UDP broadcast transport (stdlib; LAN discovery without extra deps)
# ---------------------------------------------------------------------------

def broadcast_announcement(
    ann: ServiceAnnouncement,
    *,
    port: int = DEFAULT_BROADCAST_PORT,
    broadcast_addr: str = "255.255.255.255",
) -> None:
    payload = json.dumps(ann.to_dict()).encode("utf-8")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(payload, (broadcast_addr, port))


def listen_for_announcements(
    *,
    port: int = DEFAULT_BROADCAST_PORT,
    timeout_s: float = 5.0,
    pin_store: IdentityPinStore | None = None,
) -> list[tuple[ServiceAnnouncement, AnnouncementCheck]]:
    """Collect announcements for `timeout_s`; each is verified (and
    pin-checked) before being returned. Forged/expired/mismatched
    announcements are returned with ok=False so callers can alarm, never
    silently trusted."""
    results: list[tuple[ServiceAnnouncement, AnnouncementCheck]] = []
    deadline = time.time() + timeout_s
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", port))
        while time.time() < deadline:
            sock.settimeout(max(0.1, deadline - time.time()))
            try:
                data, _addr = sock.recvfrom(65535)
            except socket.timeout:
                break
            try:
                ann = ServiceAnnouncement.from_dict(json.loads(data.decode("utf-8")))
            except Exception:
                continue
            if pin_store is not None:
                check = pin_store.check_and_maybe_pin(ann)
            else:
                check = verify_announcement(ann)
            results.append((ann, check))
    return results


class AnnouncementBroadcaster:
    """Periodically re-broadcast a fresh signed announcement (short TTL,
    so captured announcements expire quickly)."""

    def __init__(self, make_ann, *, interval_s: float = 30.0,
                 port: int = DEFAULT_BROADCAST_PORT) -> None:
        self._make_ann = make_ann
        self._interval = interval_s
        self._port = port
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        def run() -> None:
            while not self._stop.is_set():
                try:
                    broadcast_announcement(self._make_ann(), port=self._port)
                except OSError:
                    pass
                self._stop.wait(self._interval)
        self._thread = threading.Thread(target=run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
