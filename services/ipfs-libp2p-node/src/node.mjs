/**
 * Helia + js-libp2p node (M13 transport adapter, ADR-016).
 *
 * Deliberately NOT createHelia() defaults, which join the public IPFS
 * network (bootstrap, Amino DHT, delegated routing, WebRTC/relay, UPnP).
 * This node runs exactly: TCP + Noise + Yamux, Identify, Ping, GossipSub,
 * LAN Kad-DHT (private protocol, server mode), bitswap, and optional mDNS
 * LAN discovery / explicit bootstrap peers when configured. No public
 * network, NAT-traversal or relay claim is made.
 */
import { createHeliaLight } from 'helia/light'
import { withLibp2pLight } from '@helia/libp2p/light'
import { withBitswap } from '@helia/bitswap'
import { tcp } from '@libp2p/tcp'
import { noise } from '@libp2p/noise'
import { yamux } from '@libp2p/yamux'
import { identify } from '@libp2p/identify'
import { ping } from '@libp2p/ping'
import { gossipsub } from '@libp2p/gossipsub'
import { kadDHT, removePublicAddressesMapper } from '@libp2p/kad-dht'
import { generateKeyPairFromSeed } from '@libp2p/crypto/keys'
import { MemoryBlockstore } from 'blockstore-core'
import { MemoryDatastore } from 'datastore-core'
import { FsBlockstore } from 'blockstore-fs'
import { FsDatastore } from 'datastore-fs'
import { randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'

async function loadOrCreateIdentity (dataDir) {
  if (!dataDir) return undefined // ephemeral identity (tests)
  mkdirSync(dataDir, { recursive: true })
  const seedPath = join(dataDir, 'peer-identity.seed')
  let seed
  if (existsSync(seedPath)) {
    seed = Buffer.from(readFileSync(seedPath, 'utf8').trim(), 'hex')
  } else {
    seed = randomBytes(32)
    writeFileSync(seedPath, seed.toString('hex'), { mode: 0o600 })
  }
  return generateKeyPairFromSeed('Ed25519', seed)
}

export async function createNode ({
  listen = ['/ip4/127.0.0.1/tcp/0'],
  dataDir = null,
  mdns = false,
  bootstrap = []
} = {}) {
  const privateKey = await loadOrCreateIdentity(dataDir)
  const blockstore = dataDir
    ? new FsBlockstore(join(dataDir, 'blocks'))
    : new MemoryBlockstore()
  const datastore = dataDir
    ? new FsDatastore(join(dataDir, 'datastore'))
    : new MemoryDatastore()

  const peerDiscovery = []
  if (mdns) {
    const { mdns: mdnsDiscovery } = await import('@libp2p/mdns')
    peerDiscovery.push(mdnsDiscovery())
  }
  if (bootstrap.length > 0) {
    const { bootstrap: bootstrapDiscovery } = await import('@libp2p/bootstrap')
    peerDiscovery.push(bootstrapDiscovery({ list: bootstrap }))
  }

  const helia = withBitswap(
    withLibp2pLight(
      createHeliaLight({ blockstore, datastore }),
      {
        privateKey,
        addresses: { listen },
        transports: [tcp()],
        connectionEncrypters: [noise()],
        streamMuxers: [yamux()],
        peerDiscovery,
        services: {
          identify: identify(),
          ping: ping(),
          pubsub: gossipsub({ emitSelf: false }),
          dht: kadDHT({
            protocol: '/ipfs/lan/kad/1.0.0',
            peerInfoMapper: removePublicAddressesMapper,
            clientMode: false
          })
        }
      }
    )
  )
  await helia.start()
  return helia
}

export function nodeIdentity (helia) {
  return {
    peer_id: helia.libp2p.peerId.toString(),
    multiaddrs: helia.libp2p.getMultiaddrs().map(String),
    protocols: helia.libp2p.getProtocols()
  }
}

export function connectedPeers (helia) {
  return helia.libp2p.getPeers().map((peerId) => {
    const conns = helia.libp2p.getConnections(peerId)
    return {
      peer_id: peerId.toString(),
      multiaddrs: conns.map((c) => c.remoteAddr.toString()),
      protocols: []
    }
  })
}
