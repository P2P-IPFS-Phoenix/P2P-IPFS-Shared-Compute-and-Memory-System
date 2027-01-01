#!/usr/bin/env node
/**
 * Localhost HTTP bridge to the Helia/libp2p node.
 *
 * The Python control plane (rvp_worker/ipfs_adapter.py) is the only intended
 * caller. Binds 127.0.0.1 by default; binding anything else without
 * RVP_IPFS_BRIDGE_TOKEN set is refused. When a token is set, every route
 * requires `Authorization: Bearer <token>`.
 *
 * Content is stored as raw blocks addressed by the same CID Python mints
 * (src/cid.mjs). /cat verifies the block against its CID before returning
 * it — a peer serving tampered bytes gets rejected here, and again in
 * Python's Content Address Verification gate.
 */
import { createServer } from 'node:http'
import { CID } from 'multiformats/cid'
import { multiaddr } from '@multiformats/multiaddr'
import { addressBytes, cidForBlock, parsePieceManifest, CHUNK_SIZE } from './cid.mjs'
import { createNode, nodeIdentity, connectedPeers } from './node.mjs'

const HOST = process.env.RVP_IPFS_BRIDGE_HOST || '127.0.0.1'
const PORT = Number(process.env.RVP_IPFS_BRIDGE_PORT || 5002)
const TOKEN = process.env.RVP_IPFS_BRIDGE_TOKEN || null
const DATA_DIR = process.env.RVP_IPFS_DATA_DIR || null
const LISTEN = (process.env.RVP_LIBP2P_LISTEN || '/ip4/127.0.0.1/tcp/0').split(',')
const MDNS = process.env.RVP_LIBP2P_MDNS === '1'
const BOOTSTRAP = (process.env.RVP_LIBP2P_BOOTSTRAP || '').split(',').filter(Boolean)

if (!['127.0.0.1', 'localhost', '::1'].includes(HOST) && !TOKEN) {
  console.error(`refusing to bind bridge to ${HOST} without RVP_IPFS_BRIDGE_TOKEN`)
  process.exit(1)
}

const helia = await createNode({ listen: LISTEN, dataDir: DATA_DIR, mdns: MDNS, bootstrap: BOOTSTRAP })
const pubsub = helia.libp2p.services.pubsub
const subscribed = new Map() // topic -> [{from, data_b64, received_at}]
pubsub.addEventListener('message', (evt) => {
  const { topic, data, from } = evt.detail
  if (!subscribed.has(topic)) return
  const list = subscribed.get(topic)
  list.push({
    from: from?.toString() ?? null,
    data_b64: Buffer.from(data).toString('base64'),
    received_at: Date.now()
  })
  if (list.length > 500) list.splice(0, list.length - 500)
})

function sendJson (res, status, obj) {
  const raw = Buffer.from(JSON.stringify(obj))
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': raw.length })
  res.end(raw)
}

async function readJson (req) {
  const chunks = []
  for await (const chunk of req) chunks.push(chunk)
  if (chunks.length === 0) return {}
  return JSON.parse(Buffer.concat(chunks).toString('utf8'))
}

async function putBlock (cid, bytes) {
  await helia.blockstore.put(cid, bytes)
}

async function getVerifiedBlock (cid, timeoutMs = 30000) {
  // Helia Blocks.get returns an AsyncIterable<Uint8Array> (bitswap fetch on miss)
  const chunks = []
  for await (const chunk of helia.blockstore.get(cid, { signal: AbortSignal.timeout(timeoutMs) })) {
    chunks.push(Buffer.from(chunk))
  }
  const bytes = Buffer.concat(chunks)
  const recomputed = cidForBlock(bytes)
  if (!recomputed.equals(cid)) {
    throw new Error(`block verification failed: peer bytes recompute to ${recomputed}, expected ${cid}`)
  }
  return bytes
}

async function addBytes (bytes, pin) {
  const { cid, pieceCids, pieces, manifest } = addressBytes(bytes)
  if (manifest) {
    for (let i = 0; i < pieces.length; i++) await putBlock(pieceCids[i], pieces[i])
    await putBlock(cid, manifest)
  } else {
    await putBlock(cid, bytes)
  }
  let pinned = false
  if (pin) {
    try {
      for await (const _ of helia.pins.add(cid)) { /* drain */ }
      pinned = true
    } catch (err) {
      pinned = false
    }
  }
  // Announce as provider (best effort; DHT may need peers first)
  helia.routing.provide(cid).catch(() => {})
  return { cid: cid.toString(), size: bytes.length, pinned, piece_cids: pieceCids.map(String) }
}

async function catBytes (cidStr) {
  const cid = CID.parse(cidStr)
  const block = await getVerifiedBlock(cid)
  // Piece-manifest root? Reassemble and verify every piece.
  try {
    const manifest = parsePieceManifest(block)
    const parts = []
    for (const pieceCidStr of manifest.pieces) {
      parts.push(await getVerifiedBlock(CID.parse(pieceCidStr)))
    }
    const out = Buffer.concat(parts.map((p) => Buffer.from(p)))
    if (out.length !== manifest.size) throw new Error('reassembled size mismatch')
    return out
  } catch (err) {
    if (err.message.startsWith('block verification') || err.message.includes('size mismatch')) throw err
    return Buffer.from(block) // plain raw block
  }
}

const server = createServer(async (req, res) => {
  try {
    if (TOKEN) {
      const header = req.headers.authorization || ''
      if (header !== `Bearer ${TOKEN}`) return sendJson(res, 401, { error: 'unauthorized' })
    }
    const url = new URL(req.url, 'http://bridge')
    const path = url.pathname.replace(/\/$/, '') || '/'

    if (req.method === 'GET' && path === '/health') {
      return sendJson(res, 200, { status: 'ok', version: '0.3.0', ...nodeIdentity(helia) })
    }
    if (req.method === 'GET' && path === '/id') return sendJson(res, 200, nodeIdentity(helia))
    if (req.method === 'GET' && path === '/peers') {
      return sendJson(res, 200, { peers: connectedPeers(helia) })
    }
    if (req.method === 'POST' && path === '/connect') {
      const { multiaddr: addr } = await readJson(req)
      const conn = await helia.libp2p.dial(multiaddr(addr))
      return sendJson(res, 200, { connected: true, peer_id: conn.remotePeer.toString() })
    }
    if (req.method === 'POST' && path === '/add') {
      const body = await readJson(req)
      const bytes = Buffer.from(body.data_b64 || '', 'base64')
      return sendJson(res, 201, await addBytes(bytes, body.pin !== false))
    }
    if (req.method === 'GET' && path.startsWith('/cat/')) {
      const bytes = await catBytes(decodeURIComponent(path.slice('/cat/'.length)))
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': bytes.length })
      return res.end(bytes)
    }
    if (req.method === 'POST' && path === '/pin') {
      const { cid } = await readJson(req)
      for await (const _ of helia.pins.add(CID.parse(cid))) { /* drain */ }
      return sendJson(res, 200, { pinned: cid })
    }
    if (req.method === 'POST' && path === '/unpin') {
      const { cid } = await readJson(req)
      for await (const _ of helia.pins.rm(CID.parse(cid))) { /* drain */ }
      return sendJson(res, 200, { unpinned: cid })
    }
    if (req.method === 'GET' && path === '/pins') {
      const pins = []
      for await (const pin of helia.pins.ls()) pins.push(pin.cid.toString())
      return sendJson(res, 200, { pins })
    }
    if (req.method === 'POST' && path === '/provide') {
      const { cid } = await readJson(req)
      await helia.routing.provide(CID.parse(cid))
      return sendJson(res, 200, { provided: cid })
    }
    if (req.method === 'GET' && path.startsWith('/providers/')) {
      const cid = CID.parse(decodeURIComponent(path.slice('/providers/'.length)))
      const providers = []
      for await (const provider of helia.routing.findProviders(cid, { signal: AbortSignal.timeout(15000) })) {
        providers.push({ peer_id: provider.id.toString(), multiaddrs: provider.multiaddrs.map(String) })
        if (providers.length >= 20) break
      }
      return sendJson(res, 200, { providers })
    }
    if (req.method === 'POST' && path === '/pubsub/subscribe') {
      const { topic } = await readJson(req)
      if (!subscribed.has(topic)) subscribed.set(topic, [])
      pubsub.subscribe(topic)
      return sendJson(res, 200, { subscribed: topic })
    }
    if (req.method === 'POST' && path === '/pubsub/publish') {
      const body = await readJson(req)
      const topic = body.topic || 'rvp/discovery/v1'
      pubsub.subscribe(topic)
      if (!subscribed.has(topic)) subscribed.set(topic, [])
      try {
        const result = await pubsub.publish(topic, Buffer.from(body.data_b64 || '', 'base64'))
        return sendJson(res, 200, { published: topic, recipients: result.recipients?.length ?? 0 })
      } catch (err) {
        // Nobody subscribed yet is a normal state for an announcement, not an error.
        if (String(err?.message || err).includes('NoPeersSubscribedToTopic')) {
          return sendJson(res, 200, { published: topic, recipients: 0 })
        }
        throw err
      }
    }
    if (req.method === 'POST' && path === '/announce') {
      // Publish a Python-signed service announcement (ADR-020). The bridge
      // is untrusted transport: receivers verify the Ed25519 signature and
      // identity pin before connecting, so relaying cannot forge identity.
      const body = await readJson(req)
      const topic = 'rvp/service/v1'
      pubsub.subscribe(topic)
      if (!subscribed.has(topic)) subscribed.set(topic, [])
      try {
        const result = await pubsub.publish(topic, Buffer.from(JSON.stringify(body.announcement)))
        return sendJson(res, 200, { announced: topic, recipients: result.recipients?.length ?? 0 })
      } catch (err) {
        if (String(err?.message || err).includes('NoPeersSubscribedToTopic')) {
          return sendJson(res, 200, { announced: topic, recipients: 0 })
        }
        throw err
      }
    }
    if (req.method === 'GET' && path === '/announcements') {
      const topic = 'rvp/service/v1'
      pubsub.subscribe(topic)
      if (!subscribed.has(topic)) subscribed.set(topic, [])
      const announcements = (subscribed.get(topic) || []).map((m) => {
        try { return JSON.parse(Buffer.from(m.data_b64, 'base64').toString()) } catch { return null }
      }).filter(Boolean)
      return sendJson(res, 200, { announcements })
    }
    if (req.method === 'GET' && path === '/pubsub/messages') {
      const topic = url.searchParams.get('topic') || 'rvp/discovery/v1'
      return sendJson(res, 200, { messages: subscribed.get(topic) || [] })
    }
    return sendJson(res, 404, { error: 'not_found', path })
  } catch (err) {
    return sendJson(res, 500, { error: 'bridge_error', detail: String(err?.message || err) })
  }
})

server.listen(PORT, HOST, () => {
  const id = nodeIdentity(helia)
  console.log(`ipfs-libp2p bridge http://${HOST}:${PORT} peer=${id.peer_id}`)
  console.log(`libp2p listen: ${id.multiaddrs.join(' ')}`)
})

for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, async () => {
    server.close()
    await helia.stop().catch(() => {})
    process.exit(0)
  })
}
