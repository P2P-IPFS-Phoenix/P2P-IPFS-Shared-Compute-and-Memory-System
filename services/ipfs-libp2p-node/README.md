# ipfs-libp2p-node (v0.4)

Helia + js-libp2p bridge node: the M13 Content-Addressed Transport Adapter
(ADR-016). IPFS is mainly for the CID (ADR-015) — this service stores and
serves CID-addressed raw blocks over bitswap, provides peer identity /
discovery / gossipsub announcements / LAN Kad-DHT provider records, and
exposes all of it to the Python control plane over a localhost,
token-authenticated HTTP bridge.

## Run

```bash
cd services/ipfs-libp2p-node
npm install
RVP_IPFS_BRIDGE_TOKEN=<secret> RVP_IPFS_DATA_DIR=./data npm start
# bridge: http://127.0.0.1:5002   libp2p listen printed at startup
```

Then run the Python node with the same token:

```bash
cd services/rvp-worker-python
pip install -e .
RVP_IPFS_BRIDGE_TOKEN=<secret> RVP_API_TOKEN=<operator-secret> \
  RVP_SIGNER_KEY_PATH=./node-identity.key python3 run_node.py --host 127.0.0.1 --port 8080
```

## Configuration (env)

| Var | Default | Meaning |
|---|---|---|
| `RVP_IPFS_BRIDGE_HOST` / `RVP_IPFS_BRIDGE_PORT` | `127.0.0.1` / `5002` | Bridge HTTP bind. Non-localhost without token is refused. |
| `RVP_IPFS_BRIDGE_TOKEN` | unset | Bearer token required on every bridge route when set. |
| `RVP_IPFS_DATA_DIR` | unset (memory) | Persistent blocks/datastore + peer identity seed (0600). |
| `RVP_LIBP2P_LISTEN` | `/ip4/127.0.0.1/tcp/0` | Comma-separated libp2p listen multiaddrs. Use `/ip4/0.0.0.0/tcp/4001` for LAN peers. |
| `RVP_LIBP2P_MDNS` | `0` | `1` enables mDNS LAN peer discovery. |
| `RVP_LIBP2P_BOOTSTRAP` | unset | Comma-separated bootstrap multiaddrs (explicit peers). |

## Bridge API

`GET /health /id /peers /pins`, `POST /connect {multiaddr}`,
`POST /add {data_b64, pin}` → `{cid, size, pinned, piece_cids}`,
`GET /cat/<cid>` (verified against CID before returning),
`POST /pin /unpin /provide {cid}`, `GET /providers/<cid>`,
`POST /pubsub/subscribe|publish`, `GET /pubsub/messages?topic=`,
`POST /announce` + `GET /announcements` (signed service announcements over
gossipsub `rvp/service/v1`; bridge is untrusted transport, receivers verify
signature + identity pin — ADR-020).

CIDs minted here match `rvp_worker/cid.py` byte-for-byte (raw codec;
>256 KiB uses a piece-manifest root). `/cat` reassembles piece manifests
and verifies every piece.

## Test

```bash
npm test   # two bridge processes: add on A, dial, fetch by CID on B via
           # bitswap (small + 700KB), gossipsub announcement, auth check
```

## Honest limits

- Stack is exactly TCP/Noise/Yamux/Identify/Ping/GossipSub/LAN-Kad-DHT/bitswap.
  It does **not** join the public IPFS network by default, and no NAT
  traversal, circuit relay, or Kubo/public-network interop has been tested.
- Android does not embed libp2p; the operator app talks to a node over HTTP.
- CID ≠ encryption ≠ authorization. Encrypt private payloads before adding.
