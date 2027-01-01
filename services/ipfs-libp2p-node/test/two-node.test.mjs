#!/usr/bin/env node
/**
 * Two-node integration test: spawn two bridge processes, add content on A,
 * connect B to A over libp2p, fetch by CID on B (bitswap), verify the CID
 * matches the Python-minted CID for the same bytes, and exchange a
 * gossipsub announcement. Loopback only.
 */
import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { addressBytes } from '../src/cid.mjs'

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

function startBridge (port, token) {
  const proc = spawn('node', ['src/server.mjs'], {
    env: {
      ...process.env,
      RVP_IPFS_BRIDGE_PORT: String(port),
      RVP_IPFS_BRIDGE_TOKEN: token
    },
    stdio: ['ignore', 'pipe', 'pipe']
  })
  proc.stdout.on('data', (d) => process.stdout.write(`[bridge:${port}] ${d}`))
  proc.stderr.on('data', (d) => process.stderr.write(`[bridge:${port}] ${d}`))
  return proc
}

async function api (port, token, method, path, body) {
  const resp = await fetch(`http://127.0.0.1:${port}${path}`, {
    method,
    headers: {
      'Content-Type': 'application/json',
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    },
    body: body ? JSON.stringify(body) : undefined
  })
  const text = await resp.text()
  let json
  try { json = JSON.parse(text) } catch { json = { raw: text } }
  return { status: resp.status, json, text }
}

async function waitHealth (port, token) {
  for (let i = 0; i < 60; i++) {
    try {
      const { status, json } = await api(port, token, 'GET', '/health')
      if (status === 200) return json
    } catch { /* not up yet */ }
    await sleep(500)
  }
  throw new Error(`bridge on ${port} did not become healthy`)
}

const TOKEN = 'test-bridge-token'
const a = startBridge(15002, TOKEN)
const b = startBridge(15003, TOKEN)
try {
  const healthA = await waitHealth(15002, TOKEN)
  const healthB = await waitHealth(15003, TOKEN)
  console.log(`A peer=${healthA.peer_id}\nB peer=${healthB.peer_id}`)
  if (healthA.peer_id === healthB.peer_id) throw new Error('peer IDs must differ')

  // Auth is enforced
  const unauth = await api(15002, null, 'GET', '/health')
  if (unauth.status !== 401) throw new Error(`expected 401 without token, got ${unauth.status}`)
  console.log('[ok] bridge rejects unauthenticated calls')

  // Small payload: CID must match Python cid_for_bytes(b"hello world")
  const small = Buffer.from('hello world')
  const expectedSmall = addressBytes(small).cid.toString()
  const addSmall = await api(15002, TOKEN, 'POST', '/add', {
    data_b64: small.toString('base64'), pin: true
  })
  if (addSmall.json.cid !== expectedSmall) {
    throw new Error(`CID mismatch: bridge ${addSmall.json.cid} vs local ${expectedSmall}`)
  }
  console.log(`[ok] raw CID matches Python minting: ${expectedSmall}`)

  // Large payload (>256KiB): piece-manifest root CID
  const large = Buffer.alloc(700_000, 0x61)
  const expectedLarge = addressBytes(large).cid.toString()
  const addLarge = await api(15002, TOKEN, 'POST', '/add', {
    data_b64: large.toString('base64'), pin: true
  })
  if (addLarge.json.cid !== expectedLarge) throw new Error('large CID mismatch')
  console.log(`[ok] large content root CID: ${expectedLarge} pieces=${addLarge.json.piece_cids.length}`)

  // B connects to A over libp2p
  const dialAddr = healthA.multiaddrs[0]
  const conn = await api(15003, TOKEN, 'POST', '/connect', { multiaddr: dialAddr })
  if (!conn.json.connected) throw new Error(`connect failed: ${JSON.stringify(conn.json)}`)
  console.log(`[ok] B dialed A: ${dialAddr}`)

  // B fetches both CIDs over bitswap (B never had the bytes)
  for (const [cid, want] of [[expectedSmall, small], [expectedLarge, large]]) {
    const resp = await fetch(`http://127.0.0.1:15003/cat/${cid}`, {
      headers: { Authorization: `Bearer ${TOKEN}` }
    })
    const got = Buffer.from(await resp.arrayBuffer())
    const wantHash = createHash('sha256').update(want).digest('hex')
    const gotHash = createHash('sha256').update(got).digest('hex')
    if (gotHash !== wantHash) throw new Error(`cat ${cid}: bytes mismatch status=${resp.status} body=${got.toString().slice(0,300)}`)
    console.log(`[ok] B fetched ${got.length} bytes by CID ${cid.slice(0, 24)}... via bitswap`)
  }

  // Gossipsub announcement A -> B
  await api(15003, TOKEN, 'POST', '/pubsub/subscribe', { topic: 'rvp/discovery/v1' })
  await api(15002, TOKEN, 'POST', '/pubsub/subscribe', { topic: 'rvp/discovery/v1' })
  await sleep(2000) // mesh formation
  const announcement = Buffer.from(JSON.stringify({ kind: 'rvp_artifact_announcement', manifest_cid: expectedSmall }))
  await api(15002, TOKEN, 'POST', '/pubsub/publish', {
    topic: 'rvp/discovery/v1', data_b64: announcement.toString('base64')
  })
  let received = []
  for (let i = 0; i < 20 && received.length === 0; i++) {
    await sleep(500)
    const res = await api(15003, TOKEN, 'GET', '/pubsub/messages?topic=rvp%2Fdiscovery%2Fv1')
    received = res.json.messages || []
  }
  if (received.length === 0) throw new Error('gossipsub announcement not received by B')
  const decoded = JSON.parse(Buffer.from(received[0].data_b64, 'base64').toString())
  if (decoded.manifest_cid !== expectedSmall) throw new Error('announcement payload mismatch')
  console.log('[ok] gossipsub discovery announcement A -> B received')

  // Peers view
  const peers = await api(15003, TOKEN, 'GET', '/peers')
  if (!peers.json.peers.some((p) => p.peer_id === healthA.peer_id)) {
    throw new Error('A not in B peer list')
  }
  console.log('[ok] peer list shows connected libp2p peer')

  console.log('\nALL TWO-NODE CHECKS PASSED')
} finally {
  a.kill('SIGTERM')
  b.kill('SIGTERM')
  await sleep(500)
}
