"""Verifiable sealed envelopes across LTN/global scopes (v0.5, ADR-022).

CID identifies bytes; encryption protects confidentiality; certificates
prove which key/policy sealed the bytes under which trust scope.

- Payload: AES-256-GCM under a random DEK.
- DEK wraps: X25519-HKDF-SHA256+AES-GCM to node/principal public keys, or
  AES-GCM under an LTN CEK / global-mesh distribution key.
- Envelope is Ed25519-signed under a declared trust scope and records both
  plaintext CID and ciphertext CID. Any node can verify ciphertext
  integrity + signature + scope + wrap presence without decrypting.
- Federation export = rewrap DEK to destination recipients + destination
  scope certificate. local-only never gains federation wraps.
- Classical crypto only; no post-quantum claim.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from .cid import cid_for_bytes
from .crypto import Signer, verify_with_public_key
from .verification import VerificationResult, _canonical, _federation_permits

ENVELOPE_KIND = "rvp-sealed-envelope/v1"
ROTATION_KIND = "rvp-ltn-key-rotation/v1"


def _aesgcm(key: bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    return AESGCM(key)


def generate_x25519_keypair() -> tuple[str, str]:
    """(private_hex, public_hex) raw X25519."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    priv = X25519PrivateKey.generate()
    priv_hex = priv.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    ).hex()
    pub_hex = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()
    return priv_hex, pub_hex


def key_id_for(key_bytes: bytes) -> str:
    return "key-" + hashlib.sha256(key_bytes).hexdigest()[:16]


def _wrap_dek_x25519(dek: bytes, recipient_public_hex: str) -> dict[str, Any]:
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey, X25519PublicKey,
    )
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    eph = X25519PrivateKey.generate()
    shared = eph.exchange(X25519PublicKey.from_public_bytes(bytes.fromhex(recipient_public_hex)))
    kek = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
               info=b"rvp-sealed-envelope/v1").derive(shared)
    nonce = secrets.token_bytes(12)
    ct = _aesgcm(kek).encrypt(nonce, dek, None)
    return {
        "wrap": "X25519-HKDF-SHA256+AES-GCM",
        "ephemeral_public_hex": eph.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex(),
        "nonce": base64.b64encode(nonce).decode(),
        "ciphertext": base64.b64encode(ct).decode(),
    }


def _unwrap_dek_x25519(wrap: Mapping[str, Any], private_hex: str) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.x25519 import (
        X25519PrivateKey, X25519PublicKey,
    )
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    priv = X25519PrivateKey.from_private_bytes(bytes.fromhex(private_hex))
    shared = priv.exchange(
        X25519PublicKey.from_public_bytes(bytes.fromhex(wrap["ephemeral_public_hex"])))
    kek = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
               info=b"rvp-sealed-envelope/v1").derive(shared)
    return _aesgcm(kek).decrypt(
        base64.b64decode(wrap["nonce"]), base64.b64decode(wrap["ciphertext"]), None)


def _wrap_dek_symmetric(dek: bytes, kek: bytes, wrap_name: str) -> dict[str, Any]:
    nonce = secrets.token_bytes(12)
    ct = _aesgcm(kek).encrypt(nonce, dek, None)
    return {"wrap": wrap_name, "key_id": key_id_for(kek),
            "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(ct).decode()}


def _unwrap_dek_symmetric(wrap: Mapping[str, Any], kek: bytes) -> bytes:
    return _aesgcm(kek).decrypt(
        base64.b64decode(wrap["nonce"]), base64.b64decode(wrap["ciphertext"]), None)


@dataclass(frozen=True)
class SealedEnvelope:
    content_cid: str
    ciphertext_cid: str
    wrapped_keys: tuple[dict[str, Any], ...]
    aad: dict[str, Any]  # trust_scope, ltn_id?, policy_id, issued_at
    nonce: str  # base64 payload nonce
    signer_id: str
    signer_public_key_hex: str
    expires_at_unix_ms: int = 0
    cipher: str = "AES-256-GCM"
    version: int = 1
    signature_algorithm: str = "ed25519"
    signature_hex: str = ""
    kind: str = ENVELOPE_KIND

    @property
    def trust_scope(self) -> str:
        return str(self.aad.get("trust_scope", "global"))

    @property
    def ltn_id(self) -> str | None:
        return self.aad.get("ltn_id")

    @property
    def scope(self) -> str:
        return f"ltn:{self.ltn_id}" if self.trust_scope == "ltn" else self.trust_scope

    def unsigned_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind, "content_cid": self.content_cid,
            "ciphertext_cid": self.ciphertext_cid, "cipher": self.cipher,
            "wrapped_keys": [dict(w) for w in self.wrapped_keys],
            "aad": dict(self.aad), "nonce": self.nonce,
            "signer_id": self.signer_id,
            "signer_public_key_hex": self.signer_public_key_hex,
            "expires_at_unix_ms": self.expires_at_unix_ms,
            "version": self.version,
        }

    def signing_payload(self) -> bytes:
        return _canonical(self.unsigned_dict())

    @property
    def envelope_cid(self) -> str:
        return cid_for_bytes(self.signing_payload()).cid

    def to_dict(self) -> dict[str, Any]:
        d = self.unsigned_dict()
        d.update({"signature_algorithm": self.signature_algorithm,
                  "signature_hex": self.signature_hex,
                  "envelope_cid": self.envelope_cid})
        return d

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "SealedEnvelope":
        return cls(
            content_cid=str(d["content_cid"]),
            ciphertext_cid=str(d["ciphertext_cid"]),
            wrapped_keys=tuple(dict(w) for w in d.get("wrapped_keys", ())),
            aad=dict(d.get("aad", {})), nonce=str(d["nonce"]),
            signer_id=str(d["signer_id"]),
            signer_public_key_hex=str(d["signer_public_key_hex"]),
            expires_at_unix_ms=int(d.get("expires_at_unix_ms", 0)),
            cipher=str(d.get("cipher", "AES-256-GCM")),
            version=int(d.get("version", 1)),
            signature_algorithm=str(d.get("signature_algorithm", "ed25519")),
            signature_hex=str(d.get("signature_hex", "")),
            kind=str(d.get("kind", ENVELOPE_KIND)),
        )


def seal_content(
    data: bytes,
    *,
    signer: Signer,
    signer_id: str,
    recipients: Sequence[Mapping[str, Any]],
    trust_scope: str = "global",
    ltn_id: str | None = None,
    policy_id: str = "seal-policy/v1",
    expires_at_unix_ms: int = 0,
) -> tuple[bytes, SealedEnvelope]:
    """Encrypt `data`; recipients entries:
    {recipient_type: node|principal, recipient_id, x25519_public_hex} or
    {recipient_type: ltn|global-mesh|local-only, recipient_id, symmetric_key: bytes}
    Returns (ciphertext, signed envelope)."""
    if signer.algorithm != "ed25519":
        raise ValueError("sealed envelopes require Ed25519 signer")
    if trust_scope == "ltn" and not ltn_id:
        raise ValueError("ltn_id required for ltn scope")
    if not recipients:
        raise ValueError("at least one recipient wrap is required")
    dek = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)
    aad = {"trust_scope": trust_scope, "policy_id": policy_id,
           "issued_at": int(time.time() * 1000)}
    if ltn_id:
        aad["ltn_id"] = ltn_id
    ciphertext = _aesgcm(dek).encrypt(nonce, data, _canonical(aad))
    wraps: list[dict[str, Any]] = []
    for r in recipients:
        entry = {"recipient_type": r["recipient_type"], "recipient_id": r["recipient_id"]}
        if r.get("x25519_public_hex"):
            entry.update(_wrap_dek_x25519(dek, r["x25519_public_hex"]))
        elif r.get("symmetric_key"):
            name = "LTN-key-wrap" if r["recipient_type"] == "ltn" else "AES-GCM-key-wrap"
            entry.update(_wrap_dek_symmetric(dek, r["symmetric_key"], name))
        else:
            raise ValueError("recipient needs x25519_public_hex or symmetric_key")
        wraps.append(entry)
    env = SealedEnvelope(
        content_cid=cid_for_bytes(data).cid,
        ciphertext_cid=cid_for_bytes(ciphertext).cid,
        wrapped_keys=tuple(wraps), aad=aad,
        nonce=base64.b64encode(nonce).decode(),
        signer_id=signer_id, signer_public_key_hex=signer.public_key_hex,
        expires_at_unix_ms=expires_at_unix_ms,
    )
    env = SealedEnvelope(**{**env.__dict__,
                            "signature_hex": signer.sign(env.signing_payload())})
    return ciphertext, env


def verify_envelope(
    ciphertext: bytes,
    env: SealedEnvelope,
    *,
    registry: Any,
    ltn_registries: Mapping[str, Any] | None = None,
    accepted_ltn_authorities: Mapping[str, Any] | None = None,
    federation_links: Sequence[Mapping[str, Any]] | None = None,
    revoked_cids: set[str] | frozenset[str] | None = None,
    revoked_key_ids: set[str] | frozenset[str] | None = None,
    required_scope: str | None = None,
    now_unix_ms: int | None = None,
) -> VerificationResult:
    """Verify without decrypting: ciphertext CID, signature, scope trust,
    wrap presence for policy, expiry/revocation (incl. rotated-away CEKs)."""
    checks: dict[str, bool] = {}
    reasons: list[str] = []
    codes: list[str] = []
    now = now_unix_ms if now_unix_ms is not None else int(time.time() * 1000)
    revoked = revoked_cids or frozenset()

    checks["ciphertext_cid"] = cid_for_bytes(ciphertext).cid == env.ciphertext_cid
    if not checks["ciphertext_cid"]:
        reasons.append("ciphertext does not recompute to ciphertext_cid")
        codes.append("seal_cid_mismatch")
    checks["signature_valid"] = bool(
        env.signature_algorithm == "ed25519" and verify_with_public_key(
            env.signature_algorithm, env.signing_payload(),
            env.signature_hex, env.signer_public_key_hex))
    if not checks["signature_valid"]:
        reasons.append("envelope signature does not verify")
        codes.append("bad_signature")
    checks["not_expired"] = not (env.expires_at_unix_ms and now > env.expires_at_unix_ms)
    checks["not_revoked"] = env.envelope_cid not in revoked and env.ciphertext_cid not in revoked
    if not checks["not_expired"] or not checks["not_revoked"]:
        reasons.append("envelope expired or revoked")
        codes.append("seal_expired_or_revoked")
    rotated = [w for w in env.wrapped_keys
               if w.get("key_id") in (revoked_key_ids or frozenset())]
    checks["wrap_keys_current"] = not rotated
    if rotated:
        reasons.append("envelope wrapped under a rotated-away/revoked key")
        codes.append("seal_expired_or_revoked")
    checks["wraps_present"] = len(env.wrapped_keys) > 0
    if not checks["wraps_present"]:
        reasons.append("no recipient wrap entries for claimed policy")
        codes.append("seal_untrusted_scope")

    if required_scope is None or required_scope == env.scope:
        checks["scope_policy"] = True
    elif _federation_permits(env.scope, required_scope, federation_links):
        checks["scope_policy"] = True
    else:
        checks["scope_policy"] = False
        reasons.append(f"seal scope {env.scope!r} not accepted for {required_scope!r}")
        codes.append("seal_untrusted_scope")

    # Signer trust in envelope scope (mirrors ADR-018 resolution)
    trusted_key: str | None = None
    if env.trust_scope == "ltn":
        authority = (accepted_ltn_authorities or {}).get(env.ltn_id or "")
        ltn_registry = (ltn_registries or {}).get(env.ltn_id or "")
        if authority is not None:
            for member in authority.member_signers:
                if member.get("signer_id") == env.signer_id:
                    trusted_key = member.get("public_key_hex")
        if trusted_key is None and ltn_registry is not None:
            trusted_key = ltn_registry.key_for(env.signer_id)
        if authority is None and ltn_registry is None:
            reasons.append(f"LTN {env.ltn_id!r} not accepted on this node")
            codes.append("seal_untrusted_scope")
    else:
        trusted_key = registry.key_for(env.signer_id)
    checks["signer_trusted"] = trusted_key is not None and trusted_key == env.signer_public_key_hex
    if not checks["signer_trusted"]:
        reasons.append(f"envelope signer {env.signer_id!r} not trusted in scope {env.scope}")
        codes.append("seal_untrusted_scope")

    return VerificationResult(
        ok=all(checks.values()), cid=env.ciphertext_cid, checks=checks,
        reasons=reasons, reason_codes=sorted(set(codes)),
    )


def open_envelope(
    ciphertext: bytes,
    env: SealedEnvelope,
    *,
    x25519_private_hex: str | None = None,
    symmetric_keys: Sequence[bytes] = (),
) -> tuple[bytes | None, VerificationResult]:
    """Unwrap + decrypt + plaintext CID check. Returns (plaintext|None, result)."""
    checks: dict[str, bool] = {}
    reasons: list[str] = []
    codes: list[str] = []
    dek: bytes | None = None
    for wrap in env.wrapped_keys:
        try:
            if wrap.get("wrap") == "X25519-HKDF-SHA256+AES-GCM" and x25519_private_hex:
                dek = _unwrap_dek_x25519(wrap, x25519_private_hex)
            elif wrap.get("wrap") in ("LTN-key-wrap", "AES-GCM-key-wrap"):
                for kek in symmetric_keys:
                    if wrap.get("key_id") == key_id_for(kek):
                        dek = _unwrap_dek_symmetric(wrap, kek)
            if dek is not None:
                break
        except Exception:
            continue
    checks["unwrap"] = dek is not None
    if dek is None:
        reasons.append("no wrap entry could be unwrapped with supplied keys")
        codes.append("unwrap_failed")
        return None, VerificationResult(
            ok=False, cid=env.ciphertext_cid, checks=checks,
            reasons=reasons, reason_codes=codes)
    try:
        plaintext = _aesgcm(dek).decrypt(
            base64.b64decode(env.nonce), ciphertext, _canonical(env.aad))
    except Exception:
        checks["decrypt"] = False
        reasons.append("AES-GCM decryption failed (tampered ciphertext/AAD)")
        codes.append("seal_cid_mismatch")
        return None, VerificationResult(
            ok=False, cid=env.ciphertext_cid, checks=checks,
            reasons=reasons, reason_codes=codes)
    checks["decrypt"] = True
    checks["plaintext_cid"] = cid_for_bytes(plaintext).cid == env.content_cid
    if not checks["plaintext_cid"]:
        reasons.append("plaintext does not recompute to content_cid")
        codes.append("plaintext_cid_mismatch")
        return None, VerificationResult(
            ok=False, cid=env.content_cid, checks=checks,
            reasons=reasons, reason_codes=codes)
    return plaintext, VerificationResult(
        ok=True, cid=env.content_cid, checks=checks, reasons=reasons, reason_codes=codes)


def rewrap_envelope(
    ciphertext: bytes,
    env: SealedEnvelope,
    *,
    signer: Signer,
    signer_id: str,
    destination_recipients: Sequence[Mapping[str, Any]],
    destination_scope: str,
    destination_ltn_id: str | None = None,
    x25519_private_hex: str | None = None,
    symmetric_keys: Sequence[bytes] = (),
) -> tuple[bytes, SealedEnvelope]:
    """Federation export: decrypt under current wraps, re-seal to destination
    recipients under destination scope. Never silent re-scope; local-only
    envelopes cannot be rewrapped out."""
    if env.trust_scope == "local-only":
        raise ValueError("local-only sealed objects never gain federation wraps")
    plaintext, result = open_envelope(
        ciphertext, env, x25519_private_hex=x25519_private_hex,
        symmetric_keys=symmetric_keys)
    if plaintext is None:
        raise ValueError(f"cannot rewrap: {result.reasons}")
    return seal_content(
        plaintext, signer=signer, signer_id=signer_id,
        recipients=destination_recipients, trust_scope=destination_scope,
        ltn_id=destination_ltn_id,
        policy_id=str(env.aad.get("policy_id", "seal-policy/v1")),
    )
