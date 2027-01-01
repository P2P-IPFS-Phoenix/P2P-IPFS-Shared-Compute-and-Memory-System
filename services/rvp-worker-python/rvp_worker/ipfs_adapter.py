"""IPFS / libp2p adapter (v0.3).

Talks to the local ``services/ipfs-libp2p-node`` bridge (Helia + js-libp2p)
over localhost HTTP, and can alternatively talk to a Kubo (go-ipfs) daemon's
HTTP RPC API. This is the M13 Content-Addressed Transport Adapter from the
architecture map: the Python control plane never speaks libp2p wire protocols
itself, it goes through this narrow boundary.

Bridge contract (see services/ipfs-libp2p-node/README.md):
  GET  /health                     -> {status, peer_id, multiaddrs, ...}
  GET  /id                         -> {peer_id, multiaddrs, protocols}
  GET  /peers                      -> {peers: [{peer_id, multiaddrs, protocols}]}
  POST /connect {multiaddr}        -> {connected, peer_id}
  POST /add {data_b64, pin}        -> {cid, size, pinned}
  GET  /cat/<cid>                  -> raw bytes
  POST /pin {cid} / POST /unpin {cid} / GET /pins
  POST /provide {cid}              -> DHT provide announcement
  GET  /providers/<cid>            -> {providers: [...]}
  POST /pubsub/publish {topic, data_b64}
  POST /pubsub/subscribe {topic}   -> start collecting messages for topic
  GET  /pubsub/messages?topic=...  -> {messages: [{from, data_b64, received_at}]}

Auth: when a token is configured it is sent as ``Authorization: Bearer ...``
to the bridge, and the bridge rejects unauthenticated calls. The bridge must
bind to localhost (or a trusted interface) — see its README.

CID != encryption, CID != authorization (ADR-012). Private payloads must be
encrypted (crypto.PreDistributionEncryptor) before ``add_bytes``.
"""

from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any


class IpfsAdapterError(RuntimeError):
    """Raised when the IPFS/libp2p bridge (or Kubo) is unreachable or errors."""


@dataclass
class IpfsConfig:
    bridge_url: str = field(
        default_factory=lambda: os.environ.get("RVP_IPFS_BRIDGE_URL", "http://127.0.0.1:5002")
    )
    bridge_token: str | None = field(
        default_factory=lambda: os.environ.get("RVP_IPFS_BRIDGE_TOKEN") or None
    )
    kubo_url: str | None = field(
        default_factory=lambda: os.environ.get("RVP_KUBO_API_URL") or None
    )
    timeout_s: float = 30.0


class IpfsAdapter:
    """Client for the Helia/libp2p bridge, with optional Kubo fallback for add/cat/pin."""

    def __init__(self, config: IpfsConfig | None = None) -> None:
        self.config = config or IpfsConfig()
        self.bridge_url = self.config.bridge_url.rstrip("/")

    # -- low level ---------------------------------------------------------
    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        raw: bool = False,
        base: str | None = None,
        auth: bool = True,
    ) -> Any:
        url = f"{(base or self.bridge_url).rstrip('/')}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if auth and self.config.bridge_token:
            req.add_header("Authorization", f"Bearer {self.config.bridge_token}")
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout_s) as resp:
                payload = resp.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            raise IpfsAdapterError(f"{method} {path} -> HTTP {exc.code}: {detail}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise IpfsAdapterError(
                f"IPFS/libp2p bridge unreachable at {self.bridge_url} ({exc}). "
                "Start it with: cd services/ipfs-libp2p-node && npm install && npm start"
            ) from exc
        if raw:
            return payload
        if not payload:
            return {}
        try:
            return json.loads(payload.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise IpfsAdapterError(f"{method} {path}: non-JSON response") from exc

    # -- node / peers ------------------------------------------------------
    def health(self) -> dict[str, Any]:
        return self._request("GET", "/health")

    def identity(self) -> dict[str, Any]:
        return self._request("GET", "/id")

    def peers(self) -> list[dict[str, Any]]:
        return self._request("GET", "/peers").get("peers", [])

    def connect(self, multiaddr: str) -> dict[str, Any]:
        return self._request("POST", "/connect", {"multiaddr": multiaddr})

    # -- content -----------------------------------------------------------
    def add_bytes(self, data: bytes, *, pin: bool = True) -> dict[str, Any]:
        """Add bytes to IPFS (UnixFS via Helia). Returns {cid, size, pinned}."""
        return self._request(
            "POST",
            "/add",
            {"data_b64": base64.b64encode(data).decode("ascii"), "pin": pin},
        )

    def cat(self, cid: str) -> bytes:
        """Fetch bytes by CID (bitswap via connected peers), then re-verify
        the CID client-side: the bridge is untrusted transport (v0.5)."""
        data = self._request("GET", f"/cat/{urllib.parse.quote(cid, safe='')}", raw=True)
        from .client_verify import ClientVerificationError, verify_cid_bytes
        if not verify_cid_bytes(data, cid):
            raise ClientVerificationError(
                f"bridge returned bytes that do not recompute to {cid}",
                ["cid_mismatch"])
        return data

    def pin(self, cid: str) -> dict[str, Any]:
        return self._request("POST", "/pin", {"cid": cid})

    def unpin(self, cid: str) -> dict[str, Any]:
        return self._request("POST", "/unpin", {"cid": cid})

    def pins(self) -> list[str]:
        return self._request("GET", "/pins").get("pins", [])

    # -- DHT ---------------------------------------------------------------
    def provide(self, cid: str) -> dict[str, Any]:
        return self._request("POST", "/provide", {"cid": cid})

    def find_providers(self, cid: str) -> list[dict[str, Any]]:
        return self._request(
            "GET", f"/providers/{urllib.parse.quote(cid, safe='')}"
        ).get("providers", [])

    # -- pubsub (gossipsub) --------------------------------------------------
    def publish(self, topic: str, data: bytes) -> dict[str, Any]:
        return self._request(
            "POST",
            "/pubsub/publish",
            {"topic": topic, "data_b64": base64.b64encode(data).decode("ascii")},
        )

    def subscribe(self, topic: str) -> dict[str, Any]:
        return self._request("POST", "/pubsub/subscribe", {"topic": topic})

    def messages(self, topic: str) -> list[dict[str, Any]]:
        q = urllib.parse.urlencode({"topic": topic})
        return self._request("GET", f"/pubsub/messages?{q}").get("messages", [])

    # -- higher level: RVP artifact / discovery announcements ----------------
    def publish_artifact_manifest(
        self, manifest_public: dict[str, Any], *, topic: str = "rvp/discovery/v1"
    ) -> dict[str, Any]:
        """Store a redacted artifact manifest in IPFS and announce it on gossipsub.

        Only pass the redacted public view here — anything added to IPFS is
        fetchable by anyone who learns the CID.
        """
        payload = json.dumps(manifest_public, sort_keys=True).encode("utf-8")
        added = self.add_bytes(payload, pin=True)
        announcement = {
            "kind": "rvp_artifact_announcement",
            "artifact_id": manifest_public.get("artifact_id"),
            "manifest_cid": added["cid"],
            "discovery_tier": manifest_public.get("discovery_tier"),
        }
        published = self.publish(topic, json.dumps(announcement).encode("utf-8"))
        return {"cid": added["cid"], "size": added.get("size"), "announcement": announcement,
                "pubsub": published}

    def fetch_artifact_manifest(self, cid: str) -> dict[str, Any]:
        raw = self.cat(cid)
        return json.loads(raw.decode("utf-8"))


def adapter_from_env() -> IpfsAdapter:
    return IpfsAdapter()
