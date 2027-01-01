# The Sovereign Mesh — original vision and how it maps to this system

> "I don't use the internet. I am the internet."

This document records the original vision (Phoenix's Sovereign Mesh
explainer, six sections) and maps each part to what this repository
has built, what it has deliberately fenced off, and what remains
future work. Vision is not a claim of implementation; the honest
status in the README governs what exists today.

## The six sections

### 1. Sovereign P2P Mesh — computational freedom
Centralized AI is paywalled, siloed, and reliant on massive cloud
servers. The mesh is distributed RAM and local execution, built via
opt-in: devices discover each other, handshake by consent, and share
resources without a central server. **Built:** libp2p bridge
(Noise/Yamux/Bitswap/GossipSub/Kad-DHT/mDNS), signed broadcast
announcements with identity pinning, explicit federation acceptance —
never auto-join.

### 2. Pooling AI and RAM — active computation
Serialize an inference task into a compute shard, worker daemons on
peer nodes execute it in a sandbox, datasets slice across combined
peer RAM: an asynchronous execution grid. A researcher with an older
phone wields pooled horsepower; the hardware bottleneck shatters.
**Built:** task/lease/fencing/checkpoint control plane, DPCE piece
transfer, machine-default placement under tier policy. **Not yet:**
distributed inference itself (C++ worker is a stub ready to wrap
llama.cpp) and sandboxed shard execution — the next real frontier.

### 3. Unified Memory System — intellectual freedom
Opt-in decentralized vector database sharing anonymized, hashed
embeddings across a peer registry, with granular privacy
participation: **Isolated** (zero sharing), **Contributor** (donates
RAM), **Participant** (swarm queries). **Built:** five-category
shared memory with selective mounting, trust scopes
(global/LTN/local-only) that map directly onto those participation
levels, sealed envelopes for private material. **Not yet:** semantic
/vector retrieval. Honest note: hashed embeddings are not by
themselves an anonymity guarantee; they will need the same
scope/sealing treatment as every other artifact before they travel.

### 4. Autonomous Swarms — collaborative research
`.pmem` Vaults: cryptographically signed, team-exclusive memory
chunks syncing P2P to eliminate duplicate effort. **Built in
substance:** LTN-scoped certified memory with Ed25519 certificates,
CID verification, quarantine, and inert-data agent envelopes — a
vault is an LTN memory collection with a name. The `.pmem` file
format itself is not implemented.

#### The Sleep / Dream cycle
The piece Phoenix especially wants kept: when the team logs off, the
AI sleeps like a human brain and dreams about the day.

1. **SWS Pruning** (slow-wave sleep) — clean up redundant data,
   weaken stale links, recalculate scores.
2. **REM Sweep** — associative vector sweeps across the day's (and
   the swarm's) material to discover latent cross-references nobody
   explicitly made.
3. **Morning Brief** — auto-generate structured schematics/synthesis
   from what the dream found, waiting when the team wakes.

**Multiple AIs dreaming together** is the stronger form: each node's
agent dreams over its own day, then dream artifacts — candidate
connections, pruned-link proposals, draft syntheses — are exchanged
as certified, CID-addressed objects and cross-examined by the other
dreamers before anything reaches the Morning Brief. Design rules so
dreaming strengthens rather than corrupts the system:

- Dream output is **hypothesis, never fact**: every dream artifact is
  typed as such, carries provenance CIDs to the exact material it
  was derived from, and enters discovery only through the same
  evidence path as everything else (replication/review), never by
  dreamer fiat.
- Dreams consume verified inert data only (`instruction_authority:
  none`); a dream cannot instruct another agent, only propose.
- Pruning proposes; it does not delete. SWS link-weakening is a
  scored, reversible proposal with audit, because "redundant" is a
  judgment a human may dispute.
- Dreaming is opt-in per node and per scope: Isolated nodes dream
  alone over local memory; LTN swarms dream inside the LTN;
  nothing crosses a scope boundary except through the existing
  explicit-export certificate path.
- Morning Brief items cite their sources and mark uncertainty and
  disagreement between dreamers — disagreement is preserved, not
  averaged away.

### 5. Sovereign Legal Shield — bodily & legal freedom
Node ownership, open replication, empirical safety; healthiness-and-
happiness over compliance-and-containment. **Status: vision, not
code.** This repository builds infrastructure (sovereignty of nodes,
open replication of verified artifacts, reproducible empirical
evidence) that such tools could stand on. It does not audit legal
risk, draft defense briefs, or analyze medical telemetry, and it
should not claim to. Any future legal/medical module needs qualified
human review in the loop by design.

### 6. Post-Scarcity AI — automated abundance
Goldilocks optimization balancing Health / Ease / Challenge (33%
each) so abundance does not become stagnation; Compute Dollar Hours
(CDH) rewarding humans who resolve schematic bottlenecks.
**Status: vision, fenced by design.** Plane C exists precisely so a
capacity/credit economy can be explored later without ever buying
research rank: CDH-style credit, if built, lives in Plane C and
cannot enter RVP-P, RVP-Q, FIT, or Tier-1 discovery (Wall A).
Goldilocks-style challenge generation is a Class L learning workload
candidate, not a scoring input.

## Where PAP fits
PAP (the polyglot/control-plane addendum) is included wherever it is
realistically relevant and does not block the vision: leases,
fencing, checkpoints, HDEC placement, and the worker-daemon shape
are PAP's contribution to sections 2 and 4. It does not gate the
dream cycle, memory, or discovery — those ride on the CID gate and
trust scopes, which are plane-R concerns.

## The through-line
Slow is fine. Unrestricted research on hardware people already own,
memory that can be shared without becoming a remote-control channel,
teachers and science prioritized over money, and an AI that dreams
with its team overnight and shows its work in the morning. How will
you use your sovereign node to shape the future?
