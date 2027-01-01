"""Shared memory store gated by Content Address Verification (v0.3).

Pillar A (shared memory): versioned, CID-addressed memory objects in the
five categories (working/episodic/semantic/procedural/research), grouped in
collections that an agent/operator selectively mounts. The gate is
verification.py: an object enters the store only if its bytes recompute to
its CID and its certificate verifies against the trusted-signer registry
(including provenance parents). Failures go to quarantine with reasons and
an audit event — they are never mounted or handed to an agent.
"""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Any

from .storage import SQLiteStore, now_unix_ms
from .crypto import Ed25519Signer
from .verification import (
    ContentCertificate,
    FederationLink,
    LTNAuthorityCertificate,
    RevocationRecord,
    TrustedSignerRegistry,
    VerificationResult,
    issue_federation_link,
    issue_ltn_authority,
    issue_revocation,
    scope_id,
    verify_content,
    verify_ltn_authority,
    wrap_for_agent,
)


class MemoryStore:
    def __init__(self, store: SQLiteStore) -> None:
        self.store = store
        self.registry = TrustedSignerRegistry()
        for row in store.query_all(
            "SELECT signer_id, public_key_hex FROM trusted_signers WHERE revoked = 0"
        ):
            self.registry.register(row["signer_id"], row["public_key_hex"])

    # -- dual-scope trust context (v0.4) ------------------------------------
    def ltn_registries(self) -> dict[str, TrustedSignerRegistry]:
        out: dict[str, TrustedSignerRegistry] = {}
        for row in self.store.query_all(
            "SELECT ltn_id, signer_id, public_key_hex FROM ltn_signers WHERE revoked = 0"
        ):
            out.setdefault(row["ltn_id"], TrustedSignerRegistry()).register(
                row["signer_id"], row["public_key_hex"]
            )
        return out

    def accepted_ltn_authorities(self) -> dict[str, LTNAuthorityCertificate]:
        out: dict[str, LTNAuthorityCertificate] = {}
        for row in self.store.query_all(
            "SELECT ltn_id, authority_json FROM ltns WHERE accepted = 1"
        ):
            out[row["ltn_id"]] = LTNAuthorityCertificate.from_dict(
                json.loads(row["authority_json"])
            )
        return out

    def federation_link_dicts(self, *, accepted_only: bool = True) -> list[dict[str, Any]]:
        """Only explicitly accepted links count for verification/discovery
        (v0.5 audit fix: accepting an LTN authority must not auto-enable
        every federation link inside it)."""
        sql = "SELECT link_json, accepted FROM federation_links"
        if accepted_only:
            sql += " WHERE accepted = 1"
        links = []
        for row in self.store.query_all(sql):
            link = FederationLink.from_dict(json.loads(row["link_json"]))
            links.append({
                "from_scope": link.from_scope, "to_scope": link.to_scope,
                "purposes": list(link.purposes),
                "accepted": bool(row.get("accepted", 1)),
                "link_cid": link.certificate_cid,
            })
        return links

    def pending_federation_links(self) -> list[dict[str, Any]]:
        return [l for l in self.federation_link_dicts(accepted_only=False)
                if not l["accepted"]]

    def set_federation_link_accepted(
        self, *, from_scope: str, to_scope: str, accepted: bool,
        actor: str = "operator",
    ) -> int:
        cur = self.store.execute(
            "UPDATE federation_links SET accepted = ? WHERE from_scope = ? AND to_scope = ?",
            (1 if accepted else 0, from_scope, to_scope),
        )
        self.store.append_audit(
            "federation_link_accepted" if accepted else "federation_link_rejected",
            "federation", f"{from_scope}->{to_scope}", {}, actor_id=actor,
        )
        return cur.rowcount

    def revoked_cids(self) -> set[str]:
        return {
            row["target_cid"]
            for row in self.store.query_all("SELECT target_cid FROM revocations")
        }

    def _trust_kwargs(self, required_scope: str | None = None) -> dict[str, Any]:
        return {
            "ltn_registries": self.ltn_registries(),
            "accepted_ltn_authorities": self.accepted_ltn_authorities(),
            "federation_links": self.federation_link_dicts(),
            "revoked_cids": self.revoked_cids(),
            "required_scope": required_scope,
        }

    def list_scopes(self) -> list[dict[str, Any]]:
        scopes = [{
            "scope": "global", "kind": "global",
            "trusted_signers": self.registry.signer_ids(),
        }]
        for row in self.store.query_all(
            "SELECT ltn_id, name, purpose, authority_certificate_cid, accepted,"
            " is_local_root FROM ltns ORDER BY ltn_id"
        ):
            members = self.store.query_all(
                "SELECT signer_id FROM ltn_signers WHERE ltn_id = ? AND revoked = 0",
                (row["ltn_id"],),
            )
            scopes.append({
                "scope": scope_id("ltn", row["ltn_id"]), "kind": "ltn",
                "ltn_id": row["ltn_id"], "name": row["name"],
                "purpose": row["purpose"],
                "authority_certificate_cid": row["authority_certificate_cid"],
                "accepted": bool(row["accepted"]),
                "is_local_root": bool(row["is_local_root"]),
                "trusted_signers": [m["signer_id"] for m in members],
            })
        return scopes

    def create_ltn(
        self, *, ltn_id: str, name: str, purpose: str = "",
        actor: str = "operator", key_dir: str | None = None,
    ) -> LTNAuthorityCertificate:
        """Create an LTN: fresh root keypair (0600 file), authority cert,
        empty member list. The creating node accepts its own LTN."""
        root = Ed25519Signer()
        directory = Path(key_dir or os.environ.get("RVP_LTN_KEY_DIR", "ltn-keys"))
        directory.mkdir(parents=True, exist_ok=True)
        key_path = directory / f"{ltn_id}.key"
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(root.private_bytes().hex())
        # LTN content-encryption key (CEK), 0600 file beside root key.
        # Raw CEKs never enter discovery records (ADR-022).
        cek = secrets.token_bytes(32)
        cek_path = directory / f"{ltn_id}.cek"
        fd = os.open(cek_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(cek.hex())
        authority = issue_ltn_authority(
            root_signer=root, root_signer_id=f"ltn-root:{ltn_id}",
            ltn_id=ltn_id, name=name, purpose=purpose,
        )
        self._store_authority(authority, accepted=True, is_local_root=True)
        self.store.append_audit(
            "ltn_created", "ltn", ltn_id,
            {"name": name, "authority_certificate_cid": authority.certificate_cid},
            actor_id=actor,
        )
        return authority

    def _ltn_key_dir(self, key_dir: str | None = None) -> Path:
        return Path(key_dir or os.environ.get("RVP_LTN_KEY_DIR", "ltn-keys"))

    def get_ltn_cek(self, ltn_id: str, key_dir: str | None = None) -> bytes | None:
        path = self._ltn_key_dir(key_dir) / f"{ltn_id}.cek"
        if not path.exists():
            return None
        return bytes.fromhex(path.read_text().strip())

    def revoked_key_ids(self) -> set[str]:
        return {
            row["old_key_id"]
            for row in self.store.query_all(
                "SELECT old_key_id FROM ltn_key_rotations WHERE old_key_id != ''")
        }

    def rotate_ltn_key(
        self, ltn_id: str, *, signer: Any, actor: str = "operator",
        key_dir: str | None = None,
    ) -> dict[str, Any]:
        """Rotate LTN CEK; signed CID-addressed rotation object, audited.
        Envelopes wrapped under the old CEK verify as seal_expired_or_revoked
        until rewrapped."""
        from .sealed import ROTATION_KIND, key_id_for
        from .verification import _canonical
        from .cid import cid_for_bytes
        old_cek = self.get_ltn_cek(ltn_id, key_dir)
        old_key_id = key_id_for(old_cek) if old_cek else ""
        new_cek = secrets.token_bytes(32)
        directory = self._ltn_key_dir(key_dir)
        directory.mkdir(parents=True, exist_ok=True)
        cek_path = directory / f"{ltn_id}.cek"
        fd = os.open(cek_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(new_cek.hex())
        record = {
            "kind": ROTATION_KIND, "ltn_id": ltn_id,
            "old_key_id": old_key_id, "new_key_id": key_id_for(new_cek),
            "issued_at_unix_ms": now_unix_ms(), "rotated_by": actor,
        }
        payload = _canonical(record)
        record["signature_algorithm"] = signer.algorithm
        record["signature_hex"] = signer.sign(payload)
        record["rotation_cid"] = cid_for_bytes(payload).cid
        self.store.execute(
            "INSERT OR REPLACE INTO ltn_key_rotations (rotation_cid, ltn_id,"
            " old_key_id, new_key_id, record_json, created_at_unix_ms)"
            " VALUES (?, ?, ?, ?, ?, ?)",
            (record["rotation_cid"], ltn_id, old_key_id, record["new_key_id"],
             json.dumps(record), now_unix_ms()),
        )
        self.store.append_audit(
            "ltn_key_rotated", "ltn", ltn_id,
            {"old_key_id": old_key_id, "new_key_id": record["new_key_id"],
             "rotation_cid": record["rotation_cid"]}, actor_id=actor,
        )
        return record

    def _store_authority(
        self, authority: LTNAuthorityCertificate, *, accepted: bool, is_local_root: bool
    ) -> None:
        self.store.execute(
            "INSERT INTO ltns (ltn_id, name, purpose, authority_certificate_cid,"
            " authority_json, accepted, is_local_root, created_at_unix_ms)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(ltn_id) DO UPDATE SET authority_json=excluded.authority_json,"
            " authority_certificate_cid=excluded.authority_certificate_cid,"
            " accepted=excluded.accepted, name=excluded.name, purpose=excluded.purpose",
            (authority.ltn_id, authority.name, authority.purpose,
             authority.certificate_cid, json.dumps(authority.to_dict()),
             1 if accepted else 0, 1 if is_local_root else 0, now_unix_ms()),
        )
        for member in authority.member_signers:
            self.store.execute(
                "INSERT INTO ltn_signers (ltn_id, signer_id, public_key_hex, revoked)"
                " VALUES (?, ?, ?, 0) ON CONFLICT(ltn_id, signer_id)"
                " DO UPDATE SET public_key_hex=excluded.public_key_hex, revoked=0",
                (authority.ltn_id, member["signer_id"], member["public_key_hex"]),
            )

    def accept_ltn_authority(
        self, authority: LTNAuthorityCertificate, actor: str = "operator"
    ) -> VerificationResult:
        """Explicit operator acceptance of an LTN authority certificate."""
        result = verify_ltn_authority(authority, revoked_cids=self.revoked_cids())
        if not result.ok:
            return result
        self._store_authority(authority, accepted=True, is_local_root=False)
        # Declared federation links are recorded as PENDING, never auto-enabled.
        for declared in authority.federation_links:
            link = FederationLink(
                from_scope=str(declared.get("from_scope", "")),
                to_scope=str(declared.get("to_scope", "")),
                purposes=tuple(declared.get("purposes", ("accept",))),
                declared_by=f"ltn-authority:{authority.ltn_id}",
            )
            self.store.execute(
                "INSERT OR IGNORE INTO federation_links (link_cid, from_scope, to_scope,"
                " purposes_json, link_json, declared_by, created_at_unix_ms, accepted)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
                (link.certificate_cid, link.from_scope, link.to_scope,
                 json.dumps(list(link.purposes)), json.dumps(link.to_dict()),
                 link.declared_by, now_unix_ms()),
            )
        self.store.append_audit(
            "ltn_authority_accepted", "ltn", authority.ltn_id,
            {"authority_certificate_cid": authority.certificate_cid}, actor_id=actor,
        )
        return result

    def drop_ltn(self, ltn_id: str, actor: str = "operator") -> bool:
        cur = self.store.execute(
            "UPDATE ltns SET accepted = 0 WHERE ltn_id = ?", (ltn_id,)
        )
        self.store.append_audit("ltn_dropped", "ltn", ltn_id, {}, actor_id=actor)
        return cur.rowcount > 0

    def add_ltn_member(
        self, ltn_id: str, signer_id: str, public_key_hex: str, actor: str = "operator"
    ) -> None:
        self.store.execute(
            "INSERT INTO ltn_signers (ltn_id, signer_id, public_key_hex, revoked)"
            " VALUES (?, ?, ?, 0) ON CONFLICT(ltn_id, signer_id)"
            " DO UPDATE SET public_key_hex=excluded.public_key_hex, revoked=0",
            (ltn_id, signer_id, public_key_hex),
        )
        self.store.append_audit(
            "ltn_member_added", "ltn", ltn_id,
            {"signer_id": signer_id, "public_key_hex": public_key_hex}, actor_id=actor,
        )

    def remove_ltn_member(self, ltn_id: str, signer_id: str, actor: str = "operator") -> None:
        self.store.execute(
            "UPDATE ltn_signers SET revoked = 1 WHERE ltn_id = ? AND signer_id = ?",
            (ltn_id, signer_id),
        )
        self.store.append_audit(
            "ltn_member_removed", "ltn", ltn_id, {"signer_id": signer_id}, actor_id=actor
        )

    def declare_federation_link(
        self, *, signer: Any, declared_by: str, from_scope: str, to_scope: str,
        purposes: tuple[str, ...] = ("accept",),
    ) -> FederationLink:
        link = issue_federation_link(
            signer=signer, declared_by=declared_by,
            from_scope=from_scope, to_scope=to_scope, purposes=purposes,
        )
        self.store.execute(
            "INSERT OR REPLACE INTO federation_links (link_cid, from_scope, to_scope,"
            " purposes_json, link_json, declared_by, created_at_unix_ms, accepted)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, 1)",
            (link.certificate_cid, from_scope, to_scope, json.dumps(list(purposes)),
             json.dumps(link.to_dict()), declared_by, now_unix_ms()),
        )
        self.store.append_audit(
            "federation_link_declared", "federation", link.certificate_cid,
            {"from_scope": from_scope, "to_scope": to_scope,
             "purposes": list(purposes)}, actor_id=declared_by,
        )
        return link

    def revoke(self, *, signer: Any, revoked_by: str, target_cid: str,
               reason: str = "") -> RevocationRecord:
        record = issue_revocation(
            signer=signer, revoked_by=revoked_by, target_cid=target_cid, reason=reason
        )
        self.store.execute(
            "INSERT OR REPLACE INTO revocations (target_cid, revocation_cid, reason,"
            " revoked_by, record_json, created_at_unix_ms) VALUES (?, ?, ?, ?, ?, ?)",
            (target_cid, record.certificate_cid, reason, revoked_by,
             json.dumps(record.to_dict()), now_unix_ms()),
        )
        self.store.append_audit(
            "certificate_revoked", "certificate", target_cid,
            {"reason": reason, "revocation_cid": record.certificate_cid},
            actor_id=revoked_by,
        )
        return record

    # -- trusted signers ----------------------------------------------------
    def register_signer(self, signer_id: str, public_key_hex: str, actor: str = "operator") -> None:
        self.registry.register(signer_id, public_key_hex)
        self.store.execute(
            "INSERT INTO trusted_signers (signer_id, public_key_hex, registered_at_unix_ms, revoked)"
            " VALUES (?, ?, ?, 0)"
            " ON CONFLICT(signer_id) DO UPDATE SET public_key_hex=excluded.public_key_hex, revoked=0",
            (signer_id, public_key_hex, now_unix_ms()),
        )
        self.store.append_audit(
            "trusted_signer_registered", "signer", signer_id,
            {"public_key_hex": public_key_hex}, actor_id=actor,
        )

    def revoke_signer(self, signer_id: str, actor: str = "operator") -> bool:
        existed = self.registry.revoke(signer_id)
        self.store.execute(
            "UPDATE trusted_signers SET revoked = 1 WHERE signer_id = ?", (signer_id,)
        )
        self.store.append_audit("trusted_signer_revoked", "signer", signer_id, {}, actor_id=actor)
        return existed

    # -- certificates ---------------------------------------------------------
    def known_certificates(self) -> dict[str, ContentCertificate]:
        out: dict[str, ContentCertificate] = {}
        for row in self.store.query_all("SELECT certificate_json FROM certificates"):
            cert = ContentCertificate.from_dict(json.loads(row["certificate_json"]))
            out[cert.cid] = cert
        return out

    def certificate_for(self, cid: str) -> ContentCertificate | None:
        row = self.store.query_one(
            "SELECT certificate_json FROM certificates WHERE cid = ?", (cid,)
        )
        return ContentCertificate.from_dict(json.loads(row["certificate_json"])) if row else None

    # -- ingest gate ------------------------------------------------------------
    def ingest(
        self, data: bytes, cert: ContentCertificate, actor: str = "operator",
        required_scope: str | None = None,
    ) -> VerificationResult:
        """Verify under the declared scope policy, then store. On any
        failure: quarantine (with reason codes + scope) + audit, store nothing."""
        result = verify_content(
            data, cert, registry=self.registry,
            known_certificates=self.known_certificates(),
            **self._trust_kwargs(required_scope),
        )
        if not result.ok:
            self.store.execute(
                "INSERT INTO quarantine (claimed_cid, artifact_id, reasons_json, checks_json,"
                " quarantined_at_unix_ms, reason_codes_json, trust_scope, ltn_id)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    cert.cid,
                    cert.artifact_id,
                    json.dumps(result.reasons),
                    json.dumps(result.checks),
                    now_unix_ms(),
                    json.dumps(result.reason_codes),
                    cert.trust_scope,
                    cert.ltn_id,
                ),
            )
            self.store.append_audit(
                "content_quarantined", "artifact", cert.artifact_id,
                {"claimed_cid": cert.cid, "reasons": result.reasons,
                 "reason_codes": result.reason_codes, "scope": cert.scope},
                actor_id=actor,
            )
            return result

        ts = now_unix_ms()
        self.store.execute(
            "INSERT INTO certificates (cid, certificate_cid, artifact_id, version, signer_id,"
            " certificate_json, verified_at_unix_ms, trust_scope, ltn_id)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(cid) DO UPDATE SET certificate_json=excluded.certificate_json,"
            " verified_at_unix_ms=excluded.verified_at_unix_ms",
            (
                cert.cid, cert.certificate_cid, cert.artifact_id, cert.version,
                cert.signer_id, json.dumps(cert.to_dict()), ts,
                cert.trust_scope, cert.ltn_id,
            ),
        )
        self.store.execute(
            "INSERT INTO memory_objects (cid, category, collection, artifact_id, size,"
            " is_encrypted, content, created_at_unix_ms, trust_scope, ltn_id)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
            " ON CONFLICT(cid) DO NOTHING",
            (
                cert.cid, cert.memory_category, cert.collection, cert.artifact_id,
                cert.size, 1 if cert.is_encrypted else 0, data, ts,
                cert.trust_scope, cert.ltn_id,
            ),
        )
        self.store.append_audit(
            "content_verified_ingested", "artifact", cert.artifact_id,
            {"cid": cert.cid, "certificate_cid": cert.certificate_cid,
             "signer_id": cert.signer_id, "category": cert.memory_category,
             "collection": cert.collection}, actor_id=actor,
        )
        return result

    # -- retrieval / mounting ---------------------------------------------------
    def get_verified_envelope(self, cid: str) -> dict[str, Any] | None:
        """Re-verify stored bytes against the certificate on every read.

        Storage is not trusted: if the DB row was tampered with, the CID
        recompute fails here and nothing is handed out.
        """
        row = self.store.query_one(
            "SELECT content FROM memory_objects WHERE cid = ?", (cid,)
        )
        cert = self.certificate_for(cid)
        if row is None or cert is None:
            return None
        data = bytes(row["content"])
        result = verify_content(
            data, cert, registry=self.registry,
            known_certificates=self.known_certificates(),
            **self._trust_kwargs(),
        )
        if not result.ok:
            self.store.append_audit(
                "content_reverification_failed", "artifact", cert.artifact_id,
                {"cid": cid, "reasons": result.reasons}, actor_id="memory_store",
            )
            return {"ok": False, "cid": cid, "reasons": result.reasons,
                    "reason_codes": result.reason_codes,
                    "instruction_authority": "none"}
        envelope = wrap_for_agent(data, cert, result)
        envelope["ok"] = True
        return envelope

    def mount(self, collection: str, category: str, mounted_by: str) -> None:
        """Selectively mount a collection/category (never mount-everything by default)."""
        self.store.execute(
            "INSERT INTO memory_mounts (collection, category, mounted_by, mounted_at_unix_ms)"
            " VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
            (collection, category, mounted_by, now_unix_ms()),
        )
        self.store.append_audit(
            "memory_mounted", "collection", collection, {"category": category}, actor_id=mounted_by
        )

    def unmount(self, collection: str, category: str, mounted_by: str) -> None:
        self.store.execute(
            "DELETE FROM memory_mounts WHERE collection=? AND category=? AND mounted_by=?",
            (collection, category, mounted_by),
        )

    def mounted_objects(self, mounted_by: str) -> list[dict[str, Any]]:
        rows = self.store.query_all(
            "SELECT m.cid, m.category, m.collection, m.artifact_id, m.size"
            " FROM memory_objects m JOIN memory_mounts mm"
            "   ON mm.collection = m.collection AND mm.category = m.category"
            " WHERE mm.mounted_by = ? ORDER BY m.created_at_unix_ms",
            (mounted_by,),
        )
        return [dict(r) for r in rows]

    def list_objects(self, category: str | None = None, collection: str | None = None) -> list[dict[str, Any]]:
        sql = "SELECT cid, category, collection, artifact_id, size, is_encrypted, trust_scope, ltn_id FROM memory_objects"
        clauses, params = [], []
        if category:
            clauses.append("category = ?"); params.append(category)
        if collection:
            clauses.append("collection = ?"); params.append(collection)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at_unix_ms"
        return [dict(r) for r in self.store.query_all(sql, tuple(params))]

    def quarantine_log(
        self, limit: int = 100, scope: str | None = None
    ) -> list[dict[str, Any]]:
        sql = (
            "SELECT claimed_cid, artifact_id, reasons_json, checks_json,"
            " quarantined_at_unix_ms, reason_codes_json, trust_scope, ltn_id"
            " FROM quarantine"
        )
        params: tuple[Any, ...] = ()
        if scope:
            if scope.startswith("ltn:"):
                sql += " WHERE trust_scope = 'ltn' AND ltn_id = ?"
                params = (scope[4:],)
            else:
                sql += " WHERE trust_scope = ?"
                params = (scope,)
        sql += " ORDER BY quarantine_id DESC LIMIT ?"
        rows = self.store.query_all(sql, params + (limit,))
        return [
            {
                "claimed_cid": r["claimed_cid"],
                "artifact_id": r["artifact_id"],
                "reasons": json.loads(r["reasons_json"]),
                "reason_codes": json.loads(r.get("reason_codes_json") or "[]"),
                "checks": json.loads(r["checks_json"]),
                "trust_scope": r.get("trust_scope", "global"),
                "ltn_id": r.get("ltn_id"),
                "quarantined_at_unix_ms": r["quarantined_at_unix_ms"],
            }
            for r in rows
        ]
