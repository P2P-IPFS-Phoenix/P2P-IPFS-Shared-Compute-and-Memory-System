"""Real IPFS CID minting / parsing / verification in pure Python (v0.3).

Phoenix's design intent: **IPFS is mainly for the CID** — content addressing
as the identity and provenance anchor for artifacts, memory objects,
checkpoints and DPCE manifests. libp2p/DPCE move the bytes; the CID proves
the bytes are the ones that were referenced.

This module mints and verifies CIDs offline (no daemon needed):

- Small payloads (<= CHUNK_SIZE): a single CIDv1, ``raw`` codec (0x55),
  sha2-256 multihash, base32 multibase (``bafkrei...``). This is a valid
  IPFS block CID: Helia/Kubo can store and serve the block, and any peer
  can verify it.
- Larger payloads: split into CHUNK_SIZE raw blocks, each with its own CID,
  plus a root CID over a canonical-JSON manifest listing the piece CIDs
  (kind ``rvp-piece-manifest/v1``). The root CID is the content identity;
  DPCE transfers the pieces, each verified against its piece CID.

CID != encryption and CID != authorization (ADR-012): anyone who learns a
CID can ask the network for that content. Encrypt private payloads before
minting/distributing their CID.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass

RAW_CODEC = 0x55
DAG_PB_CODEC = 0x70
DAG_CBOR_CODEC = 0x71
SHA2_256 = 0x12
CHUNK_SIZE = 262_144  # 256 KiB, IPFS default chunk size
MANIFEST_KIND = "rvp-piece-manifest/v1"

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _varint_encode(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _varint_decode(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    i = offset
    while True:
        if i >= len(data):
            raise ValueError("truncated varint in CID")
        b = data[i]
        i += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, i
        shift += 7
        if shift > 63:
            raise ValueError("varint too long in CID")


def _b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        idx = _B58_ALPHABET.find(ch)
        if idx < 0:
            raise ValueError(f"invalid base58 character: {ch!r}")
        n = n * 58 + idx
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + body


@dataclass(frozen=True)
class Cid:
    version: int
    codec: int
    multihash_code: int
    digest: bytes

    def __str__(self) -> str:
        if self.version == 0:
            # CIDv0 is base58btc of the bare sha2-256 multihash (dag-pb implied)
            raw = _varint_encode(self.multihash_code) + _varint_encode(len(self.digest)) + self.digest
            n = int.from_bytes(raw, "big")
            out = ""
            while n:
                n, r = divmod(n, 58)
                out = _B58_ALPHABET[r] + out
            pad = len(raw) - len(raw.lstrip(b"\x00"))
            return "1" * pad + out
        raw = (
            _varint_encode(self.version)
            + _varint_encode(self.codec)
            + _varint_encode(self.multihash_code)
            + _varint_encode(len(self.digest))
            + self.digest
        )
        return "b" + base64.b32encode(raw).decode("ascii").lower().rstrip("=")


def parse_cid(text: str) -> Cid:
    """Parse a CIDv0 (Qm...) or CIDv1 base32 (baf...) string. Raises ValueError."""
    text = text.strip()
    if not text:
        raise ValueError("empty CID")
    if text.startswith("Qm") and len(text) == 46:
        raw = _b58decode(text)
        code, off = _varint_decode(raw, 0)
        length, off = _varint_decode(raw, off)
        digest = raw[off : off + length]
        if len(digest) != length or off + length != len(raw):
            raise ValueError("malformed CIDv0 multihash")
        return Cid(version=0, codec=DAG_PB_CODEC, multihash_code=code, digest=digest)
    if text[0] == "b":  # multibase base32 lower
        body = text[1:].upper()
        body += "=" * (-len(body) % 8)
        try:
            raw = base64.b32decode(body)
        except Exception as exc:
            raise ValueError(f"invalid base32 CID: {exc}") from exc
        version, off = _varint_decode(raw, 0)
        if version != 1:
            raise ValueError(f"unsupported CID version: {version}")
        codec, off = _varint_decode(raw, off)
        code, off = _varint_decode(raw, off)
        length, off = _varint_decode(raw, off)
        digest = raw[off : off + length]
        if len(digest) != length or off + length != len(raw):
            raise ValueError("malformed CIDv1 multihash")
        return Cid(version=1, codec=codec, multihash_code=code, digest=digest)
    raise ValueError("unrecognized CID format (expected CIDv0 Qm... or CIDv1 baf...)")


def is_valid_cid(text: str) -> bool:
    try:
        parse_cid(text)
        return True
    except (ValueError, AttributeError):
        return False


def cid_for_block(data: bytes, codec: int = RAW_CODEC) -> str:
    """CIDv1 for a single block (the bytes are the block)."""
    digest = hashlib.sha256(data).digest()
    return str(Cid(version=1, codec=codec, multihash_code=SHA2_256, digest=digest))


def verify_block(cid_text: str, data: bytes) -> bool:
    """True iff `data` hashes to the digest inside `cid_text` (sha2-256 CIDs)."""
    try:
        cid = parse_cid(cid_text)
    except ValueError:
        return False
    if cid.multihash_code != SHA2_256:
        return False
    return hashlib.sha256(data).digest() == cid.digest


@dataclass(frozen=True)
class ContentAddress:
    """Root CID plus, for large payloads, the piece CIDs that reconstruct it."""

    cid: str
    size: int
    piece_cids: tuple[str, ...] = ()
    is_manifest_root: bool = False

    def to_dict(self) -> dict:
        return {
            "cid": self.cid,
            "size": self.size,
            "piece_cids": list(self.piece_cids),
            "is_manifest_root": self.is_manifest_root,
        }


def _manifest_bytes(piece_cids: list[str], size: int, chunk_size: int) -> bytes:
    return json.dumps(
        {"kind": MANIFEST_KIND, "size": size, "chunk_size": chunk_size, "pieces": piece_cids},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def cid_for_bytes(data: bytes, chunk_size: int = CHUNK_SIZE) -> ContentAddress:
    """Mint the content identity for `data`.

    <= chunk_size: single raw-block CID. Larger: root CID over a piece
    manifest; pieces are raw blocks of `chunk_size` (last may be shorter).
    """
    if len(data) <= chunk_size:
        return ContentAddress(cid=cid_for_block(data), size=len(data))
    pieces = [data[i : i + chunk_size] for i in range(0, len(data), chunk_size)]
    piece_cids = [cid_for_block(p) for p in pieces]
    root = cid_for_block(_manifest_bytes(piece_cids, len(data), chunk_size))
    return ContentAddress(
        cid=root, size=len(data), piece_cids=tuple(piece_cids), is_manifest_root=True
    )


def split_pieces(data: bytes, chunk_size: int = CHUNK_SIZE) -> list[bytes]:
    if len(data) <= chunk_size:
        return [data]
    return [data[i : i + chunk_size] for i in range(0, len(data), chunk_size)]


def verify_content(address: ContentAddress, data: bytes, chunk_size: int = CHUNK_SIZE) -> bool:
    """Recompute the address for `data` and compare root + pieces."""
    recomputed = cid_for_bytes(data, chunk_size=chunk_size)
    return recomputed.cid == address.cid and recomputed.piece_cids == address.piece_cids


def parse_piece_manifest(manifest_bytes: bytes) -> dict:
    obj = json.loads(manifest_bytes.decode("utf-8"))
    if obj.get("kind") != MANIFEST_KIND:
        raise ValueError("not an rvp-piece-manifest/v1 manifest")
    return obj
