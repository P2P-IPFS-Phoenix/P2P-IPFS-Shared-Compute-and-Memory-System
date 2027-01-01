"""Cryptographic signing and pre-distribution authenticated encryption helpers (v0.2).

Real Ed25519 signatures via the `cryptography` package (a declared dependency
since v0.3). FAIL-CLOSED: if `cryptography` is unavailable this module refuses
to mint a default signer instead of silently downgrading to HMAC with a known
secret. The HMAC fallback exists only for explicit local development
(RVP_ALLOW_HMAC_FALLBACK=1) and its signatures are never accepted as
certificates by verification.py.

Note: Content IDs (CIDs / sha256 digests) are NOT encryption or authorization.
Private payloads MUST be encrypted prior to P2P/DPCE distribution.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
import base64
import hashlib
import hmac
import os
from typing import Any

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    HAS_CRYPTOGRAPHY = True
except ImportError:  # pragma: no cover
    HAS_CRYPTOGRAPHY = False


class Signer(ABC):
    """Swappable signing interface for RVP Artifact Manifests and Evidence Events."""

    @property
    @abstractmethod
    def algorithm(self) -> str:
        """Identifier stored alongside signatures."""

    @property
    @abstractmethod
    def public_key_hex(self) -> str:
        """Public key hex (or key fingerprint for symmetric fallback)."""

    @abstractmethod
    def sign(self, payload: str | bytes) -> str:
        """Return lowercase hex signature for payload."""

    @abstractmethod
    def verify(self, payload: str | bytes, signature_hex: str, public_key_hex: str | None = None) -> bool:
        """Verify lowercase hex signature against payload."""


def _to_bytes(payload: str | bytes) -> bytes:
    return payload if isinstance(payload, bytes) else payload.encode("utf-8")


class Ed25519Signer(Signer):
    """Real asymmetric Ed25519 signer backed by `cryptography`."""

    def __init__(self, private_key: Any | None = None) -> None:
        if not HAS_CRYPTOGRAPHY:
            raise RuntimeError("cryptography package is not installed; cannot use Ed25519Signer")
        self._private_key = private_key if private_key is not None else Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()

    @classmethod
    def from_private_bytes(cls, raw_bytes: bytes) -> "Ed25519Signer":
        if not HAS_CRYPTOGRAPHY:
            raise RuntimeError("cryptography package is not installed; cannot use Ed25519Signer")
        return cls(Ed25519PrivateKey.from_private_bytes(raw_bytes))

    def private_bytes(self) -> bytes:
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )

    @property
    def algorithm(self) -> str:
        return "ed25519"

    @property
    def public_key_hex(self) -> str:
        return self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()

    def sign(self, payload: str | bytes) -> str:
        return self._private_key.sign(_to_bytes(payload)).hex()

    def verify(self, payload: str | bytes, signature_hex: str, public_key_hex: str | None = None) -> bool:
        try:
            pub = (
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
                if public_key_hex
                else self._public_key
            )
            pub.verify(bytes.fromhex(signature_hex), _to_bytes(payload))
            return True
        except Exception:
            return False


class HmacFallbackSigner(Signer):
    """Symmetric HMAC-SHA256 fallback signer when `cryptography` is not installed."""

    def __init__(self, secret_key: str | bytes = "local-dev-hmac-fallback-key") -> None:
        self._secret = _to_bytes(secret_key)

    @property
    def algorithm(self) -> str:
        return "prototype-hmac-sha256"

    @property
    def public_key_hex(self) -> str:
        return hashlib.sha256(self._secret).hexdigest()

    def sign(self, payload: str | bytes) -> str:
        return hmac.new(self._secret, _to_bytes(payload), hashlib.sha256).hexdigest()

    def verify(self, payload: str | bytes, signature_hex: str, public_key_hex: str | None = None) -> bool:
        if public_key_hex and not hmac.compare_digest(public_key_hex, self.public_key_hex):
            return False
        expected = self.sign(payload)
        return hmac.compare_digest(expected, signature_hex)


def load_or_create_persistent_signer(key_path: str) -> "Ed25519Signer":
    """Load the node's Ed25519 identity from `key_path`, creating it (0600) if absent.

    A persistent identity is what makes signatures/certificates verifiable
    across restarts and by other peers (v0.2 generated an ephemeral key per
    process, so nothing it signed could be verified later).
    """
    path = os.path.expanduser(key_path)
    if os.path.exists(path):
        with open(path, "rb") as fh:
            raw = fh.read().strip()
        return Ed25519Signer.from_private_bytes(bytes.fromhex(raw.decode("ascii")))
    signer = Ed25519Signer()
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(signer.private_bytes().hex())
    return signer


def get_default_signer(hmac_secret: str | bytes | None = None) -> Signer:
    """Return the node signer. Fail-closed (v0.3).

    - RVP_SIGNER_KEY_PATH set  -> persistent Ed25519 identity at that path.
    - cryptography installed   -> Ed25519 (ephemeral unless key path set).
    - cryptography missing     -> raise, unless RVP_ALLOW_HMAC_FALLBACK=1
      (explicit dev-only opt-in; never accepted for certificates).
    """
    if HAS_CRYPTOGRAPHY:
        key_path = os.environ.get("RVP_SIGNER_KEY_PATH")
        if key_path:
            return load_or_create_persistent_signer(key_path)
        return Ed25519Signer()
    if os.environ.get("RVP_ALLOW_HMAC_FALLBACK") == "1":
        secret = hmac_secret or os.environ.get("RVP_HMAC_SECRET")
        if not secret:
            raise RuntimeError(
                "RVP_ALLOW_HMAC_FALLBACK=1 requires RVP_HMAC_SECRET to be set explicitly; "
                "refusing the old known-default secret."
            )
        return HmacFallbackSigner(secret)
    raise RuntimeError(
        "cryptography package is required for Ed25519 signing / AES-256-GCM and is a "
        "declared dependency: pip install -e .  (Dev-only escape hatch: "
        "RVP_ALLOW_HMAC_FALLBACK=1 with RVP_HMAC_SECRET set; HMAC signatures are "
        "never accepted as certificates.)"
    )


def verify_with_public_key(
    algorithm: str,
    payload: str | bytes,
    signature_hex: str,
    public_key_hex: str,
    hmac_secret: str | bytes | None = None,
) -> bool:
    """Verify a signature using the declared algorithm and public key/fingerprint."""
    if not signature_hex:
        return False
    if algorithm == "ed25519":
        if not HAS_CRYPTOGRAPHY:
            return False
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
            pub.verify(bytes.fromhex(signature_hex), _to_bytes(payload))
            return True
        except Exception:
            return False
    if algorithm == "prototype-hmac-sha256":
        if hmac_secret is None:
            return False
        signer = HmacFallbackSigner(hmac_secret)
        return signer.verify(payload, signature_hex, public_key_hex=public_key_hex)
    return False


class PreDistributionEncryptor:
    """Authenticated encryption helper for private artifacts BEFORE DPCE/IPFS distribution.

    Never treat a CID or content digest as encryption or access control.
    Uses AES-256-GCM when `cryptography` is installed.
    """

    def __init__(self, key: bytes | None = None) -> None:
        if not HAS_CRYPTOGRAPHY:
            raise RuntimeError(
                "PreDistributionEncryptor requires `cryptography` (AES-256-GCM). "
                "Install `cryptography` or invoke an external OpenSSL AEAD wrapper."
            )
        if key is None:
            key = AESGCM.generate_key(bit_length=256)
        if len(key) != 32:
            raise ValueError(f"AES-256-GCM key must be 32 bytes, got {len(key)}")
        self._key = key
        self._aead = AESGCM(key)

    @property
    def key_b64(self) -> str:
        return base64.b64encode(self._key).decode("ascii")

    def encrypt(self, plaintext: bytes, aad: bytes = b"") -> dict[str, str]:
        nonce = os.urandom(12)
        ciphertext = self._aead.encrypt(nonce, plaintext, aad or None)
        return {
            "scheme": "aes-256-gcm",
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "aad_b64": base64.b64encode(aad).decode("ascii") if aad else "",
            "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        }

    def decrypt(self, envelope: dict[str, str]) -> bytes:
        if envelope.get("scheme") != "aes-256-gcm":
            raise ValueError(f"Unsupported encryption scheme: {envelope.get('scheme')}")
        nonce = base64.b64decode(envelope["nonce_b64"])
        aad = base64.b64decode(envelope["aad_b64"]) if envelope.get("aad_b64") else None
        ciphertext = base64.b64decode(envelope["ciphertext_b64"])
        return self._aead.decrypt(nonce, ciphertext, aad)
