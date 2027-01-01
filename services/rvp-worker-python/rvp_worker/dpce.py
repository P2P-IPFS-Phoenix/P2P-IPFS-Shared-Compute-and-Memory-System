"""DPCE Two-Node Piece-Based Distribution (v0.3).

Implements:
- Piece manifest generation: N = ceil(F / P), per-piece SHA-256 + per-piece
  IPFS CIDs, deterministic Merkle root, and a REAL IPFS CID as the content
  identity (cid.py; v0.2 used a local `sha256-<hex>` digest nothing else
  could resolve). CID is NOT encryption or authorization.
- Local HTTP piece peer server (`DPCEPeerServer`) with optional tamper hook for testing.
- Concurrent, resumable `DPCEClient` with per-piece SHA-256 verification, corrupt-piece
  rejection & peer failover, staging resume, and final Merkle root reconstruction check.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
from pathlib import Path
import threading
from typing import Any
from urllib.error import URLError
from urllib.request import urlopen

from .cid import cid_for_block, cid_for_bytes, verify_content as _verify_cid_content, ContentAddress


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_merkle_root(piece_hashes: list[str]) -> str:
    """Deterministic binary SHA-256 Merkle root over piece hex hashes."""
    if not piece_hashes:
        return sha256_hex(b"")
    level = list(piece_hashes)
    while len(level) > 1:
        next_level: list[str] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            combined = hashlib.sha256((left + right).encode("ascii")).hexdigest()
            next_level.append(combined)
        level = next_level
    return level[0]


@dataclass(frozen=True)
class PieceManifest:
    """Piece manifest addressed by a real IPFS CID (root) + piece CIDs.

    SECURITY NOTE: A content ID (CID) is NOT encryption or authorization.
    Encrypt private payloads with `crypto.PreDistributionEncryptor` before chunking.
    """

    cid: str
    file_size: int
    piece_size: int
    num_pieces: int
    piece_hashes: tuple[str, ...]
    merkle_root: str
    is_encrypted: bool = False
    piece_cids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "cid": self.cid,
            "file_size": self.file_size,
            "piece_size": self.piece_size,
            "num_pieces": self.num_pieces,
            "piece_hashes": list(self.piece_hashes),
            "merkle_root": self.merkle_root,
            "is_encrypted": self.is_encrypted,
            "piece_cids": list(self.piece_cids),
            "cid_note": "ipfs_cid_not_encryption_not_authorization",
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PieceManifest":
        return cls(
            cid=data["cid"],
            file_size=int(data["file_size"]),
            piece_size=int(data["piece_size"]),
            num_pieces=int(data["num_pieces"]),
            piece_hashes=tuple(data["piece_hashes"]),
            merkle_root=data["merkle_root"],
            is_encrypted=bool(data.get("is_encrypted", False)),
            piece_cids=tuple(data.get("piece_cids", ())),
        )


def build_piece_manifest(
    payload: bytes,
    piece_size: int = 16384,
    is_encrypted: bool = False,
) -> tuple[PieceManifest, list[bytes]]:
    if piece_size <= 0:
        raise ValueError("piece_size must be positive")
    file_size = len(payload)
    num_pieces = max(1, math.ceil(file_size / piece_size)) if file_size > 0 else 1
    pieces: list[bytes] = []
    if file_size == 0:
        pieces.append(b"")
    else:
        for i in range(num_pieces):
            start = i * piece_size
            pieces.append(payload[start : start + piece_size])
    hashes = [sha256_hex(p) for p in pieces]
    merkle_root = compute_merkle_root(hashes)
    # Real IPFS content identity: single raw-block CID, or piece-manifest
    # root CID whose pieces are exactly these DPCE pieces.
    address = cid_for_bytes(payload, chunk_size=piece_size)
    cid = address.cid
    piece_cids = address.piece_cids or (cid,)
    manifest = PieceManifest(
        cid=cid,
        file_size=file_size,
        piece_size=piece_size,
        num_pieces=num_pieces,
        piece_hashes=tuple(hashes),
        merkle_root=merkle_root,
        is_encrypted=is_encrypted,
        piece_cids=piece_cids,
    )
    return manifest, pieces


class DPCEPeerStore:
    """In-memory piece store served by a DPCEPeerServer node."""

    def __init__(self, node_name: str = "peer") -> None:
        self.node_name = node_name
        self._manifests: dict[str, PieceManifest] = {}
        self._pieces: dict[str, dict[int, bytes]] = {}
        self._corrupt_indices: dict[str, set[int]] = {}
        self._lock = threading.Lock()

    def put_artifact(self, manifest: PieceManifest, pieces: list[bytes]) -> None:
        with self._lock:
            self._manifests[manifest.cid] = manifest
            self._pieces[manifest.cid] = {i: p for i, p in enumerate(pieces)}

    def mark_piece_corrupt_once(self, cid: str, index: int) -> None:
        """Testing hook: serve tampered bytes once for `(cid, index)`."""
        with self._lock:
            self._corrupt_indices.setdefault(cid, set()).add(index)

    def get_manifest(self, cid: str) -> PieceManifest | None:
        with self._lock:
            return self._manifests.get(cid)

    def get_piece(self, cid: str, index: int) -> bytes | None:
        with self._lock:
            piece = self._pieces.get(cid, {}).get(index)
            if piece is None:
                return None
            corrupt_set = self._corrupt_indices.get(cid)
            if corrupt_set and index in corrupt_set:
                corrupt_set.remove(index)
                return bytes([b ^ 0xFF for b in piece[:4]]) + piece[4:] if piece else b"corrupt"
            return piece


class DPCEPeerServer:
    """Threaded HTTP DPCE peer node serving manifests and raw piece bytes."""

    def __init__(self, store: DPCEPeerStore, host: str = "127.0.0.1", port: int = 0) -> None:
        self.store = store
        self.host = host

        def handler_cls() -> type[BaseHTTPRequestHandler]:
            peer_store = self.store

            class Handler(BaseHTTPRequestHandler):
                def do_GET(self) -> None:  # noqa: N802
                    if self.path.startswith("/dpce/v1/manifest/"):
                        cid = self.path.split("/dpce/v1/manifest/", 1)[1].strip("/")
                        manifest = peer_store.get_manifest(cid)
                        if manifest is None:
                            self.send_response(404)
                            self.end_headers()
                            return
                        raw = json.dumps(manifest.to_dict()).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                        return
                    if self.path.startswith("/dpce/v1/piece/"):
                        rest = self.path.split("/dpce/v1/piece/", 1)[1].strip("/")
                        parts = rest.split("/")
                        if len(parts) != 2:
                            self.send_response(400)
                            self.end_headers()
                            return
                        cid, idx_str = parts
                        try:
                            idx = int(idx_str)
                        except ValueError:
                            self.send_response(400)
                            self.end_headers()
                            return
                        piece = peer_store.get_piece(cid, idx)
                        if piece is None:
                            self.send_response(404)
                            self.end_headers()
                            return
                        self.send_response(200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Length", str(len(piece)))
                        self.end_headers()
                        self.wfile.write(piece)
                        return
                    self.send_response(404)
                    self.end_headers()

                def log_message(self, format: str, *args: Any) -> None:
                    return

            return Handler

        self._server = ThreadingHTTPServer((host, port), handler_cls())
        self.port = self._server.server_address[1]
        self.base_url = f"http://{host}:{self.port}"
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)


@dataclass
class TransferReport:
    cid: str
    total_pieces: int
    resumed_pieces: int
    fetched_pieces: int
    corrupt_rejections: int
    merkle_verified: bool
    output_bytes: bytes


class DPCEClient:
    """Concurrent, resumable DPCE downloader with SHA-256 & Merkle verification."""

    def __init__(self, timeout_s: float = 5.0) -> None:
        self.timeout_s = timeout_s

    def fetch_manifest(self, peer_urls: list[str], cid: str) -> PieceManifest:
        last_err: Exception | None = None
        for url in peer_urls:
            try:
                with urlopen(f"{url.rstrip('/')}/dpce/v1/manifest/{cid}", timeout=self.timeout_s) as resp:
                    if resp.status == 200:
                        return PieceManifest.from_dict(json.loads(resp.read().decode("utf-8")))
            except Exception as exc:
                last_err = exc
        raise RuntimeError(f"Failed to fetch manifest for {cid} from {peer_urls}: {last_err}")

    def download_artifact(
        self,
        *,
        peer_urls: list[str],
        cid: str,
        staging_dir: str | Path,
        max_workers: int = 4,
        manifest: PieceManifest | None = None,
    ) -> TransferReport:
        if not peer_urls:
            raise ValueError("peer_urls must be non-empty")
        manifest = manifest or self.fetch_manifest(peer_urls, cid)
        stage_root = Path(staging_dir) / cid
        stage_root.mkdir(parents=True, exist_ok=True)
        state_file = stage_root / "state.json"

        verified_indices: set[int] = set()
        if state_file.exists():
            try:
                saved = json.loads(state_file.read_text(encoding="utf-8"))
                verified_indices = {int(i) for i in saved.get("verified_indices", [])}
            except Exception:
                verified_indices = set()

        # Verify any already-staged pieces so interrupted transfers resume cleanly
        resumed = 0
        still_needed: list[int] = []
        for idx in range(manifest.num_pieces):
            piece_path = stage_root / f"piece_{idx}.bin"
            if idx in verified_indices and piece_path.exists():
                if sha256_hex(piece_path.read_bytes()) == manifest.piece_hashes[idx]:
                    resumed += 1
                    continue
            still_needed.append(idx)

        corrupt_rejections = 0
        fetched = 0
        lock = threading.Lock()

        def _fetch_one(index: int) -> None:
            nonlocal corrupt_rejections, fetched
            expected_hash = manifest.piece_hashes[index]
            ordered_peers = [peer_urls[(index + offset) % len(peer_urls)] for offset in range(len(peer_urls))]
            # Allow a second pass if a peer had transient corruption
            for attempt in range(2):
                for peer_url in ordered_peers:
                    try:
                        with urlopen(
                            f"{peer_url.rstrip('/')}/dpce/v1/piece/{cid}/{index}",
                            timeout=self.timeout_s,
                        ) as resp:
                            if resp.status != 200:
                                continue
                            data = resp.read()
                    except URLError:
                        continue
                    if sha256_hex(data) != expected_hash:
                        with lock:
                            corrupt_rejections += 1
                        continue
                    (stage_root / f"piece_{index}.bin").write_bytes(data)
                    with lock:
                        verified_indices.add(index)
                        fetched += 1
                        state_file.write_text(
                            json.dumps({"cid": cid, "verified_indices": sorted(verified_indices)}),
                            encoding="utf-8",
                        )
                    return
            raise RuntimeError(f"Failed to verify piece {index} for {cid} after peer failover")

        if still_needed:
            with ThreadPoolExecutor(max_workers=min(max_workers, len(still_needed))) as pool:
                futures = [pool.submit(_fetch_one, idx) for idx in still_needed]
                for fut in as_completed(futures):
                    fut.result()

        # Deterministic reconstruction + Merkle root verification
        reconstructed_parts: list[bytes] = []
        actual_hashes: list[str] = []
        for idx in range(manifest.num_pieces):
            chunk = (stage_root / f"piece_{idx}.bin").read_bytes()
            actual_hashes.append(sha256_hex(chunk))
            reconstructed_parts.append(chunk)
        actual_root = compute_merkle_root(actual_hashes)
        if actual_root != manifest.merkle_root:
            raise ValueError(f"Merkle root mismatch: expected {manifest.merkle_root}, got {actual_root}")
        output_bytes = b"".join(reconstructed_parts)
        # Content Address Verification: reconstructed bytes must recompute
        # to the requested CID, not merely match the manifest's own hashes
        # (a malicious peer could serve a self-consistent fake manifest).
        address = ContentAddress(
            cid=cid, size=manifest.file_size,
            piece_cids=manifest.piece_cids if len(manifest.piece_cids) > 1 else (),
            is_manifest_root=len(manifest.piece_cids) > 1,
        )
        if not _verify_cid_content(address, output_bytes, chunk_size=manifest.piece_size):
            raise ValueError(
                f"CID verification failed: reconstructed content does not recompute to {cid}"
            )
        return TransferReport(
            cid=cid,
            total_pieces=manifest.num_pieces,
            resumed_pieces=resumed,
            fetched_pieces=fetched,
            corrupt_rejections=corrupt_rejections,
            merkle_verified=True,
            output_bytes=output_bytes,
        )
