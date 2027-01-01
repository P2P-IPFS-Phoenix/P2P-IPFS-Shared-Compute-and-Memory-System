"""Client-side verification to minimize remote code execution (v0.5).

Threat: a malicious or compromised node/peer/MITM feeds a client data that
the client then executes, renders unsafely, or obeys as instructions.
Defence in depth on the client, before anything is used:

1. **Identity first** — verify the signed service announcement and pin the
   fingerprint before sending tokens or trusting responses.
2. **Strict schemas** — API responses are validated against allowlisted
   keys/types/size/depth. Unexpected fields, oversized payloads, or wrong
   types are rejected, not coerced. JSON only; never pickle/eval.
3. **Content verification** — bytes are used only after CID recompute +
   certificate verification under the required trust scope (ADR-015/018);
   sealed envelopes verify before decrypt (ADR-022).
4. **No execution of network content** — executable payloads (ELF/Mach-O/
   PE/shebang/script) are refused by default; verified content is handed
   to agents/UI only as inert data with instruction_authority "none".
5. **No remote code paths** — this client never downloads or runs code,
   never follows instructions embedded in content, and treats URLs in
   content as data, not commands.
"""

from __future__ import annotations

import json
from typing import Any, Mapping, Sequence

from .cid import cid_for_bytes, is_valid_cid
from .discovery_announce import (
    IdentityPinStore,
    ServiceAnnouncement,
    verify_announcement,
)
from .verification import (
    ContentCertificate,
    TrustedSignerRegistry,
    VerificationResult,
    scan_for_injection_markers,
    verify_content,
    wrap_for_agent,
)

MAX_RESPONSE_BYTES = 2_000_000
MAX_DEPTH = 12
MAX_STRING = 100_000

_EXECUTABLE_MAGICS = (
    b"\x7fELF",          # ELF
    b"MZ",               # PE/DOS
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",  # Mach-O
    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
    b"#!",               # shebang script
)


class ClientVerificationError(ValueError):
    def __init__(self, message: str, reason_codes: Sequence[str] = ()) -> None:
        super().__init__(message)
        self.reason_codes = list(reason_codes)


def looks_executable(data: bytes) -> bool:
    head = data[:512].lstrip()
    if any(head.startswith(magic) for magic in _EXECUTABLE_MAGICS):
        return True
    lowered = head.lower()
    return lowered.startswith((b"<script", b"<?php", b"javascript:"))


def verify_node_identity(
    announcement: Mapping[str, Any],
    *,
    pin_store: IdentityPinStore,
    expected_fingerprint: str | None = None,
) -> ServiceAnnouncement:
    """Verify + pin a node's signed announcement before trusting it.
    Raises on forgery, expiry, or pin mismatch (possible MITM)."""
    try:
        ann = ServiceAnnouncement.from_dict(announcement)
    except Exception as exc:
        raise ClientVerificationError(
            f"malformed service announcement: {exc}", ["bad_announcement"]) from exc
    if expected_fingerprint and ann.fingerprint != expected_fingerprint:
        raise ClientVerificationError(
            "node fingerprint does not match operator-supplied pin",
            ["identity_pin_mismatch"])
    check = pin_store.check_and_maybe_pin(ann)
    if not check.ok:
        raise ClientVerificationError(
            "; ".join(check.reasons), check.reason_codes)
    return ann


def validate_response_schema(
    payload: bytes | str | Mapping[str, Any],
    *,
    allowed_keys: set[str] | None = None,
    required_keys: set[str] | None = None,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> dict[str, Any]:
    """Strict JSON response validation: size, depth, string length,
    allowlisted top-level keys. Returns the parsed dict or raises."""
    if isinstance(payload, (bytes, str)):
        raw = payload.encode() if isinstance(payload, str) else payload
        if len(raw) > max_bytes:
            raise ClientVerificationError(
                f"response {len(raw)} bytes exceeds limit {max_bytes}",
                ["response_too_large"])
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ClientVerificationError(
                f"response is not valid JSON: {exc}", ["bad_json"]) from exc
    else:
        parsed = dict(payload)
    if not isinstance(parsed, dict):
        raise ClientVerificationError("response must be a JSON object", ["bad_schema"])

    def walk(value: Any, depth: int) -> None:
        if depth > MAX_DEPTH:
            raise ClientVerificationError("response nesting too deep", ["bad_schema"])
        if isinstance(value, str) and len(value) > MAX_STRING:
            raise ClientVerificationError("response string too long", ["bad_schema"])
        if isinstance(value, Mapping):
            for v in value.values():
                walk(v, depth + 1)
        elif isinstance(value, list):
            if len(value) > 10_000:
                raise ClientVerificationError("response list too long", ["bad_schema"])
            for v in value:
                walk(v, depth + 1)

    walk(parsed, 0)
    if allowed_keys is not None:
        unexpected = set(parsed) - allowed_keys
        if unexpected:
            raise ClientVerificationError(
                f"unexpected response fields: {sorted(unexpected)}", ["bad_schema"])
    if required_keys is not None:
        missing = required_keys - set(parsed)
        if missing:
            raise ClientVerificationError(
                f"missing response fields: {sorted(missing)}", ["bad_schema"])
    return parsed


def verify_content_for_use(
    data: bytes,
    certificate: Mapping[str, Any] | ContentCertificate,
    *,
    registry: TrustedSignerRegistry,
    required_scope: str | None = None,
    allow_executable: bool = False,
    **trust_kwargs: Any,
) -> dict[str, Any]:
    """Verify content client-side and return an inert-data envelope.

    Raises ClientVerificationError on any failure — unverified or
    executable content never reaches the caller as usable data."""
    cert = (certificate if isinstance(certificate, ContentCertificate)
            else ContentCertificate.from_dict(certificate))
    result: VerificationResult = verify_content(
        data, cert, registry=registry, required_scope=required_scope,
        **trust_kwargs)
    if not result.ok:
        raise ClientVerificationError(
            f"content verification failed: {result.reasons}", result.reason_codes)
    if not allow_executable and looks_executable(data):
        raise ClientVerificationError(
            "verified content is executable; refused by client policy "
            "(pass allow_executable only for explicit operator-approved use)",
            ["executable_refused"])
    envelope = wrap_for_agent(data, cert, result)
    envelope["injection_markers"] = scan_for_injection_markers(data.decode("utf-8", "replace"))
    return envelope


def verify_cid_bytes(data: bytes, claimed_cid: str) -> bool:
    """Client-side CID recompute (e.g. after bridge/IPFS fetch)."""
    return is_valid_cid(claimed_cid) and cid_for_bytes(data).cid == claimed_cid


class VerifiedSession:
    """Usable client verification: automatic, cached, zero prompts.

    UX contract (Phoenix, 2026-12-30): people must not perform 20
    verifications per usage. So:
    - Node identity is verified ONCE per session (first connect pins the
      fingerprint automatically — TOFU — with no prompt).
    - Every verified CID/certificate/envelope is cached by its CID; repeat
      use of the same content costs no re-verification.
    - Schema/CID/signature checks run automatically in the background on
      every response — the user never sees or approves them.
    - The ONLY interruptions are genuine alarms: identity pin mismatch
      (possible MITM), executable payload, or unverifiable content.
      Those fail closed with a plain-language error, not a prompt loop.
    """

    def __init__(self, *, registry: TrustedSignerRegistry,
                 pin_store: IdentityPinStore | None = None) -> None:
        self.registry = registry
        self.pin_store = pin_store or IdentityPinStore()
        self._verified_nodes: dict[str, ServiceAnnouncement] = {}
        self._verified_content: dict[str, dict[str, Any]] = {}
        self.stats = {"identity_verifications": 0, "content_verifications": 0,
                      "cache_hits": 0}

    def connect(self, announcement: Mapping[str, Any]) -> ServiceAnnouncement:
        """Verify node identity once; repeat connects to the same pinned
        node are instant cache hits."""
        signer_id = str(announcement.get("signer_id", ""))
        cached = self._verified_nodes.get(signer_id)
        if cached is not None and cached.fingerprint == announcement.get("fingerprint"):
            self.stats["cache_hits"] += 1
            return cached
        ann = verify_node_identity(announcement, pin_store=self.pin_store)
        self._verified_nodes[ann.signer_id] = ann
        self.stats["identity_verifications"] += 1
        return ann

    def use_content(
        self, data: bytes,
        certificate: Mapping[str, Any] | ContentCertificate,
        *, required_scope: str | None = None, **trust_kwargs: Any,
    ) -> dict[str, Any]:
        """Verify content once per CID, then serve from cache. The caller
        just uses the returned inert envelope — no per-item approval."""
        cert = (certificate if isinstance(certificate, ContentCertificate)
                else ContentCertificate.from_dict(certificate))
        cache_key = f"{cert.cid}:{cert.certificate_cid}:{required_scope}"
        if cache_key in self._verified_content:
            # Still confirm the bytes are the verified bytes (cheap hash
            # via CID recompute is the cache key itself).
            if cid_for_bytes(data).cid != cert.cid:
                raise ClientVerificationError(
                    "bytes do not match previously verified CID", ["cid_mismatch"])
            self.stats["cache_hits"] += 1
            return self._verified_content[cache_key]
        envelope = verify_content_for_use(
            data, cert, registry=self.registry,
            required_scope=required_scope, **trust_kwargs)
        self._verified_content[cache_key] = envelope
        self.stats["content_verifications"] += 1
        return envelope

    def validate(self, payload: bytes | str | Mapping[str, Any], **kwargs: Any) -> dict[str, Any]:
        """Automatic background schema validation — never user-facing
        unless it fails."""
        return validate_response_schema(payload, **kwargs)
