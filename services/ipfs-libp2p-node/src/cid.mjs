/**
 * CID minting that matches rvp_worker/cid.py byte-for-byte.
 *
 * IPFS is mainly for the CID (ADR-015): the same bytes must produce the same
 * CID in Python (offline verification) and here (network storage/serving).
 * Small payloads are a single raw-codec block; larger payloads are 256 KiB
 * raw pieces plus a canonical-JSON piece-manifest root block.
 */
import { createHash } from 'node:crypto'
import { CID } from 'multiformats/cid'
import * as Digest from 'multiformats/hashes/digest'

export const RAW_CODEC = 0x55
export const CHUNK_SIZE = 262144
export const MANIFEST_KIND = 'rvp-piece-manifest/v1'

export function cidForBlock (bytes) {
  const digest = createHash('sha256').update(bytes).digest()
  // sha2-256 multihash code 0x12
  return CID.createV1(RAW_CODEC, Digest.create(0x12, digest))
}

export function splitPieces (bytes, chunkSize = CHUNK_SIZE) {
  if (bytes.length <= chunkSize) return [bytes]
  const pieces = []
  for (let i = 0; i < bytes.length; i += chunkSize) {
    pieces.push(bytes.subarray(i, i + chunkSize))
  }
  return pieces
}

function manifestBytes (pieceCids, size, chunkSize) {
  // Canonical JSON: sorted keys, no spaces — identical to Python json.dumps(
  // sort_keys=True, separators=(",", ":")) for this fixed shape.
  const obj = {
    chunk_size: chunkSize,
    kind: MANIFEST_KIND,
    pieces: pieceCids,
    size
  }
  return new TextEncoder().encode(JSON.stringify(obj))
}

/** Returns { cid: CID, pieceCids: CID[], pieces: Uint8Array[], manifest: Uint8Array|null } */
export function addressBytes (bytes, chunkSize = CHUNK_SIZE) {
  if (bytes.length <= chunkSize) {
    return { cid: cidForBlock(bytes), pieceCids: [], pieces: [bytes], manifest: null }
  }
  const pieces = splitPieces(bytes, chunkSize)
  const pieceCids = pieces.map(cidForBlock)
  const manifest = manifestBytes(pieceCids.map(String), bytes.length, chunkSize)
  return { cid: cidForBlock(manifest), pieceCids, pieces, manifest }
}

export function parsePieceManifest (bytes) {
  const obj = JSON.parse(new TextDecoder().decode(bytes))
  if (obj.kind !== MANIFEST_KIND) throw new Error('not an rvp-piece-manifest/v1 manifest')
  return obj
}
