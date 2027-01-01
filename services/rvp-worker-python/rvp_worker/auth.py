"""Multi-principal, scoped token auth with peppered HMAC + TMK seals (v0.5, ADR-021).

Replaces the single shared RVP_API_TOKEN with principals + multiple
revocable, scoped tokens. Only token hashes are stored. RVP_API_TOKEN
remains as a first-start bootstrap/migration aid: it creates a root
operator principal + bootstrap token once; operators then mint scoped
tokens and revoke the bootstrap token.

Also supports Ed25519 signed requests (MITM hardening, ADR-020): a
principal with a registered public key can authenticate each request with
a signature over method+path+timestamp+nonce+body-hash. No reusable
secret crosses the wire, and captured requests cannot be replayed
(timestamp window + nonce cache).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import json
import secrets
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Sequence

from .crypto import verify_with_public_key
from .storage import SQLiteStore, now_unix_ms

PRINCIPAL_KINDS = ("operator", "node", "service", "ltn_admin", "readonly_auditor")
ROOT_SCOPES = ("*",)
READONLY_SCOPES = ("read:public", "read:operator")


def hash_token(token: str, pepper: bytes = b"") -> str:
    """HMAC-SHA256(pepper, token). Bare SHA-256 (v0.4) is a clean break:
    v0.5 tokens must be re-minted; documented in README/ADR-021."""
    return hmac.new(pepper, token.encode("utf-8"), hashlib.sha256).hexdigest()


def load_or_create_key_file(path: str) -> bytes:
    """32-byte key file, mode 0600, generated on first use. Never commit."""
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            return bytes.fromhex(fh.read().strip())
    key = secrets.token_bytes(32)
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(key.hex())
    return key


def _aesgcm(key: bytes):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if len(key) != 32:
        raise ValueError("TMK must be 32 bytes")
    return AESGCM(key)


def seal_envelope(tmk: bytes, payload: dict[str, Any]) -> str:
    nonce = secrets.token_bytes(12)
    ct = _aesgcm(tmk).encrypt(nonce, json.dumps(payload, sort_keys=True).encode(), None)
    return base64.b64encode(nonce + ct).decode()


def open_seal(tmk: bytes, seal: str) -> dict[str, Any]:
    raw = base64.b64decode(seal)
    pt = _aesgcm(tmk).decrypt(raw[:12], raw[12:], None)
    return json.loads(pt.decode())


def scope_grants(granted: Sequence[str], required: str) -> bool:
    """True if any granted scope covers `required`.

    Supports '*' (root), exact match, and prefix wildcards like
    'write:ltn:*'. LTN admin scopes are exact: write:ltn:<ltn_id>.
    """
    for scope in granted:
        if scope == "*" or scope == required:
            return True
        if scope.endswith(":*") and required.startswith(scope[:-1]):
            return True
        if scope == "admin:ltn" and required.startswith("write:ltn:"):
            return True
    return False


@dataclass
class Principal:
    principal_id: str
    display_name: str
    kind: str
    scopes: tuple[str, ...] = ()
    public_key_hex: str = ""
    ltn_id: str | None = None
    token_id: str | None = None
    auth_method: str = "token"  # token | signed_request | bootstrap | anonymous

    def has_scope(self, required: str) -> bool:
        return scope_grants(self.scopes, required)

    def public_dict(self) -> dict[str, Any]:
        return {
            "principal_id": self.principal_id,
            "display_name": self.display_name,
            "kind": self.kind,
            "scopes": list(self.scopes),
            "ltn_id": self.ltn_id,
            "auth_method": self.auth_method,
        }


ANONYMOUS = Principal(
    principal_id="anonymous", display_name="anonymous", kind="readonly_auditor",
    scopes=("read:public",), auth_method="anonymous",
)


class AuthStore:
    def __init__(
        self, store: SQLiteStore, *, pepper: bytes | None = None,
        tmk: bytes | None = None, previous_tmk: bytes | None = None,
        key_dir: str | None = None,
    ) -> None:
        self.store = store
        # Pepper + TMK from env files (0600) or key_dir; ephemeral only when
        # neither is configured (in-memory/dev) — tokens then do not survive
        # restart, which is documented rather than silent.
        pepper_path = os.environ.get("RVP_TOKEN_PEPPER_PATH") or (
            os.path.join(key_dir, "token-pepper.key") if key_dir else None)
        tmk_path = os.environ.get("RVP_TMK_PATH") or (
            os.path.join(key_dir, "token-master.key") if key_dir else None)
        prev_path = os.environ.get("RVP_TMK_PREVIOUS_PATH")
        self.pepper = pepper or (load_or_create_key_file(pepper_path) if pepper_path else secrets.token_bytes(32))
        self.tmk = tmk or (load_or_create_key_file(tmk_path) if tmk_path else secrets.token_bytes(32))
        self.previous_tmk = previous_tmk or (
            load_or_create_key_file(prev_path) if prev_path and os.path.exists(prev_path) else None)
        self._nonce_cache: dict[str, int] = {}  # fallback mirror; SQLite is authoritative

    # -- principals ---------------------------------------------------------
    def create_principal(
        self, *, principal_id: str, display_name: str = "", kind: str = "operator",
        public_key_hex: str = "", ltn_id: str | None = None, actor: str = "operator",
    ) -> dict[str, Any]:
        if kind not in PRINCIPAL_KINDS:
            raise ValueError(f"kind must be one of {PRINCIPAL_KINDS}")
        self.store.execute(
            "INSERT INTO principals (principal_id, display_name, kind, public_key_hex,"
            " ltn_id, created_at_unix_ms) VALUES (?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(principal_id) DO UPDATE SET display_name=excluded.display_name,"
            " kind=excluded.kind, public_key_hex=excluded.public_key_hex, ltn_id=excluded.ltn_id",
            (principal_id, display_name, kind, public_key_hex, ltn_id, now_unix_ms()),
        )
        self.store.append_audit(
            "principal_created", "principal", principal_id,
            {"kind": kind, "ltn_id": ltn_id}, actor_id=actor,
        )
        return self.get_principal(principal_id)  # type: ignore[return-value]

    def get_principal(self, principal_id: str) -> dict[str, Any] | None:
        row = self.store.query_one(
            "SELECT * FROM principals WHERE principal_id = ?", (principal_id,)
        )
        if row is None:
            return None
        return {
            "principal_id": row["principal_id"],
            "display_name": row["display_name"],
            "kind": row["kind"],
            "public_key_hex": row["public_key_hex"],
            "ltn_id": row["ltn_id"],
            "created_at_unix_ms": row["created_at_unix_ms"],
            "disabled_at_unix_ms": row["disabled_at_unix_ms"],
        }

    def list_principals(self) -> list[dict[str, Any]]:
        return [
            self.get_principal(r["principal_id"])  # type: ignore[misc]
            for r in self.store.query_all("SELECT principal_id FROM principals ORDER BY principal_id")
        ]

    def disable_principal(self, principal_id: str, actor: str = "operator") -> None:
        self.store.execute(
            "UPDATE principals SET disabled_at_unix_ms = ? WHERE principal_id = ?",
            (now_unix_ms(), principal_id),
        )
        self.store.append_audit(
            "principal_disabled", "principal", principal_id, {}, actor_id=actor
        )

    # -- tokens ---------------------------------------------------------------
    def create_token(
        self, *, principal_id: str, scopes: Sequence[str], label: str = "",
        expires_at_unix_ms: int = 0, actor: str = "operator",
        token_value: str | None = None,
    ) -> dict[str, Any]:
        """Mint a token. Plaintext is returned exactly once; only its hash
        is stored."""
        if self.get_principal(principal_id) is None:
            raise ValueError(f"unknown principal {principal_id!r}")
        token = token_value or f"rvp_{secrets.token_urlsafe(32)}"  # >=256 bits
        token_id = f"tok-{uuid.uuid4().hex[:12]}"
        seal = seal_envelope(self.tmk, {
            "token_id": token_id, "principal_id": principal_id,
            "scopes": list(scopes), "label": label, "issued_at": now_unix_ms(),
        })
        self.store.execute(
            "INSERT INTO api_tokens (token_id, principal_id, token_hash, scopes_json,"
            " label, expires_at_unix_ms, created_at_unix_ms, token_seal)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (token_id, principal_id, hash_token(token, self.pepper),
             json.dumps(list(scopes)), label, expires_at_unix_ms, now_unix_ms(), seal),
        )
        self.store.append_audit(
            "api_token_created", "principal", principal_id,
            {"token_id": token_id, "scopes": list(scopes), "label": label},
            actor_id=actor,
        )
        return {"token_id": token_id, "principal_id": principal_id,
                "scopes": list(scopes), "label": label, "token": token,
                "expires_at_unix_ms": expires_at_unix_ms}

    def revoke_token(self, token_id: str, actor: str = "operator") -> bool:
        cur = self.store.execute(
            "UPDATE api_tokens SET revoked_at_unix_ms = ? WHERE token_id = ?"
            " AND revoked_at_unix_ms IS NULL",
            (now_unix_ms(), token_id),
        )
        self.store.append_audit(
            "api_token_revoked", "token", token_id, {}, actor_id=actor
        )
        return cur.rowcount > 0

    def list_tokens(self) -> list[dict[str, Any]]:
        rows = self.store.query_all(
            "SELECT token_id, principal_id, scopes_json, label, expires_at_unix_ms,"
            " revoked_at_unix_ms, created_at_unix_ms FROM api_tokens ORDER BY created_at_unix_ms"
        )
        return [{
            "token_id": r["token_id"], "principal_id": r["principal_id"],
            "scopes": json.loads(r["scopes_json"]), "label": r["label"],
            "expires_at_unix_ms": r["expires_at_unix_ms"],
            "revoked_at_unix_ms": r["revoked_at_unix_ms"],
            "created_at_unix_ms": r["created_at_unix_ms"],
        } for r in rows]

    def has_any_token(self) -> bool:
        row = self.store.query_one(
            "SELECT COUNT(*) AS n FROM api_tokens WHERE revoked_at_unix_ms IS NULL"
        )
        return bool(row and row["n"])

    def bootstrap_from_env_token(self, env_token: str) -> bool:
        """Migration aid: RVP_API_TOKEN creates root operator + bootstrap
        token on first start (idempotent by token hash)."""
        if not env_token:
            return False
        existing = self.store.query_one(
            "SELECT token_id FROM api_tokens WHERE token_hash = ?",
            (hash_token(env_token, self.pepper),)
        )
        if existing:
            return False
        if self.get_principal("root-operator") is None:
            self.create_principal(
                principal_id="root-operator", display_name="Root operator (bootstrap)",
                kind="operator", actor="bootstrap",
            )
        self.create_token(
            principal_id="root-operator", scopes=ROOT_SCOPES,
            label="bootstrap (revoke after minting scoped tokens)",
            actor="bootstrap", token_value=env_token,
        )
        return True

    def bootstrap_token_active(self) -> bool:
        row = self.store.query_one(
            "SELECT COUNT(*) AS n FROM api_tokens WHERE label LIKE 'bootstrap%'"
            " AND revoked_at_unix_ms IS NULL"
        )
        return bool(row and row["n"])

    def revoke_bootstrap(self, actor: str = "operator") -> int:
        cur = self.store.execute(
            "UPDATE api_tokens SET revoked_at_unix_ms = ? WHERE label LIKE 'bootstrap%'"
            " AND revoked_at_unix_ms IS NULL",
            (now_unix_ms(),),
        )
        self.store.append_audit(
            "bootstrap_token_revoked", "token", "bootstrap",
            {"revoked": cur.rowcount}, actor_id=actor,
        )
        return cur.rowcount

    def verify_token_seal(self, token_id: str) -> dict[str, Any] | None:
        """Open a token seal; dual-TMK window: previous TMK accepted and
        re-sealed under current TMK on touch."""
        row = self.store.query_one(
            "SELECT token_seal FROM api_tokens WHERE token_id = ?", (token_id,)
        )
        if row is None or not row.get("token_seal"):
            return None
        try:
            return open_seal(self.tmk, row["token_seal"])
        except Exception:
            if self.previous_tmk is None:
                raise
            payload = open_seal(self.previous_tmk, row["token_seal"])
            self.store.execute(
                "UPDATE api_tokens SET token_seal = ? WHERE token_id = ?",
                (seal_envelope(self.tmk, payload), token_id),
            )
            return payload

    def check_rate_limit(self, key: str, limit_per_min: int) -> bool:
        """Durable SQLite rate window (survives restart). True = limited."""
        if limit_per_min <= 0:
            return False
        now = now_unix_ms()
        self.store.execute(
            "DELETE FROM rate_windows WHERE ts_unix_ms < ?", (now - 60_000,)
        )
        self.store.execute(
            "INSERT INTO rate_windows (rate_key, ts_unix_ms) VALUES (?, ?)", (key, now)
        )
        row = self.store.query_one(
            "SELECT COUNT(*) AS n FROM rate_windows WHERE rate_key = ?", (key,)
        )
        return bool(row and row["n"] > limit_per_min)

    # -- authentication ---------------------------------------------------------
    def authenticate_bearer(self, token: str) -> Principal | None:
        if not token:
            return None
        row = self.store.query_one(
            "SELECT t.*, p.display_name, p.kind, p.public_key_hex, p.ltn_id,"
            " p.disabled_at_unix_ms FROM api_tokens t"
            " JOIN principals p ON p.principal_id = t.principal_id"
            " WHERE t.token_hash = ?",
            (hash_token(token, self.pepper),),
        )
        if row is None or row["revoked_at_unix_ms"] or row["disabled_at_unix_ms"]:
            return None
        if row["expires_at_unix_ms"] and now_unix_ms() > row["expires_at_unix_ms"]:
            return None
        return Principal(
            principal_id=row["principal_id"], display_name=row["display_name"],
            kind=row["kind"], scopes=tuple(json.loads(row["scopes_json"])),
            public_key_hex=row["public_key_hex"], ltn_id=row["ltn_id"],
            token_id=row["token_id"], auth_method="token",
        )

    def authenticate_signed_request(
        self, *, principal_id: str, timestamp_ms: int, nonce: str,
        signature_hex: str, method: str, path: str, body: bytes,
        scopes: Sequence[str] = (),
        max_skew_ms: int = 120_000,
    ) -> Principal | None:
        """Ed25519 signed-request auth with anti-replay (ADR-020).

        Signature covers: METHOD\\nPATH\\nTIMESTAMP\\nNONCE\\nSHA256(body).
        Scopes come from the principal's tokens if `scopes` not supplied:
        the union of scopes of the principal's active tokens, or operator
        defaults for a key-only principal. (Key possession is the credential;
        scope assignment remains an operator decision recorded in tokens,
        or '*' only for root-operator.)
        """
        record = self.get_principal(principal_id)
        if record is None or record["disabled_at_unix_ms"] or not record["public_key_hex"]:
            return None
        now = now_unix_ms()
        if abs(now - timestamp_ms) > max_skew_ms:
            return None
        # Durable replay check (SQLite TTL): restart does not reset it.
        cache_key = f"{principal_id}:{nonce}"
        self.store.execute(
            "DELETE FROM auth_nonces WHERE expires_at_unix_ms < ?", (now,)
        )
        existing = self.store.query_one(
            "SELECT nonce_key FROM auth_nonces WHERE nonce_key = ?", (cache_key,)
        )
        if existing is not None:
            return None
        payload = signed_request_payload(method, path, timestamp_ms, nonce, body)
        if not verify_with_public_key(
            "ed25519", payload, signature_hex, record["public_key_hex"]
        ):
            return None
        self.store.execute(
            "INSERT OR IGNORE INTO auth_nonces (nonce_key, expires_at_unix_ms)"
            " VALUES (?, ?)",
            (cache_key, now + max_skew_ms),
        )
        if not scopes:
            rows = self.store.query_all(
                "SELECT scopes_json FROM api_tokens WHERE principal_id = ?"
                " AND revoked_at_unix_ms IS NULL",
                (principal_id,),
            )
            merged: list[str] = []
            for r in rows:
                merged.extend(json.loads(r["scopes_json"]))
            scopes = tuple(sorted(set(merged))) or READONLY_SCOPES
        return Principal(
            principal_id=principal_id, display_name=record["display_name"],
            kind=record["kind"], scopes=tuple(scopes),
            public_key_hex=record["public_key_hex"], ltn_id=record["ltn_id"],
            auth_method="signed_request",
        )


def signed_request_payload(
    method: str, path: str, timestamp_ms: int, nonce: str, body: bytes
) -> bytes:
    body_hash = hashlib.sha256(body).hexdigest()
    return f"{method.upper()}\n{path}\n{timestamp_ms}\n{nonce}\n{body_hash}".encode("utf-8")


def sign_request_headers(
    signer: Any, principal_id: str, method: str, path: str, body: bytes = b""
) -> dict[str, str]:
    """Client helper: headers for a signed request."""
    timestamp_ms = int(time.time() * 1000)
    nonce = secrets.token_hex(16)
    payload = signed_request_payload(method, path, timestamp_ms, nonce, body)
    return {
        "X-RVP-Principal": principal_id,
        "X-RVP-Timestamp": str(timestamp_ms),
        "X-RVP-Nonce": nonce,
        "X-RVP-Signature": signer.sign(payload),
    }


def token_binding_value(
    token: str, method: str, path: str, timestamp_ms: int, nonce: str, body: bytes
) -> str:
    """X-RVP-Token-Binding: HMAC-SHA256(token, method|path|ts|nonce|body_hash).

    Prevents replay of a captured request. Honest limit: an attacker who
    steals the token itself can compute bindings — binding is anti-replay,
    not a substitute for TLS / signed-request auth."""
    body_hash = hashlib.sha256(body).hexdigest()
    msg = f"{method.upper()}|{path}|{timestamp_ms}|{nonce}|{body_hash}".encode()
    return hmac.new(token.encode(), msg, hashlib.sha256).hexdigest()


def token_binding_headers(
    token: str, method: str, path: str, body: bytes = b""
) -> dict[str, str]:
    timestamp_ms = int(time.time() * 1000)
    nonce = secrets.token_hex(16)
    return {
        "X-RVP-Token-Binding": token_binding_value(
            token, method, path, timestamp_ms, nonce, body),
        "X-RVP-Binding-Timestamp": str(timestamp_ms),
        "X-RVP-Binding-Nonce": nonce,
    }


def verify_token_binding(
    token: str, binding: str, method: str, path: str,
    timestamp_ms: int, nonce: str, body: bytes, max_skew_ms: int = 120_000,
) -> bool:
    if abs(now_unix_ms() - timestamp_ms) > max_skew_ms:
        return False
    expected = token_binding_value(token, method, path, timestamp_ms, nonce, body)
    return hmac.compare_digest(expected, binding)
