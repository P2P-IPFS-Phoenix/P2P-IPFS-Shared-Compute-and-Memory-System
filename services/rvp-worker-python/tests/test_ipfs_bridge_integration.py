"""Live Python <-> Helia/libp2p bridge integration (opt-in).

Requires the bridge running:
  cd services/ipfs-libp2p-node && npm install
  RVP_IPFS_BRIDGE_TOKEN=test-token npm start
Then:
  RVP_TEST_BRIDGE=1 RVP_IPFS_BRIDGE_TOKEN=test-token python3 -m unittest tests.test_ipfs_bridge_integration
"""

from __future__ import annotations

import os
import unittest

from rvp_worker.cid import cid_for_bytes
from rvp_worker.ipfs_adapter import IpfsAdapter


@unittest.skipUnless(os.environ.get("RVP_TEST_BRIDGE") == "1", "bridge integration opt-in")
class TestBridgeIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self.ipfs = IpfsAdapter()

    def test_health_add_cat_publish(self) -> None:
        health = self.ipfs.health()
        self.assertEqual(health["status"], "ok")
        self.assertTrue(health["peer_id"].startswith("12D3KooW"))

        data = b"certified verifiable content " * 100
        added = self.ipfs.add_bytes(data)
        # Bridge CID must equal the CID Python mints offline.
        self.assertEqual(added["cid"], cid_for_bytes(data).cid)
        self.assertEqual(self.ipfs.cat(added["cid"]), data)

        published = self.ipfs.publish_artifact_manifest(
            {"artifact_id": "art-bridge", "discovery_tier": 1}
        )
        self.assertTrue(published["cid"].startswith("bafkrei"))
        manifest = self.ipfs.fetch_artifact_manifest(published["cid"])
        self.assertEqual(manifest["artifact_id"], "art-bridge")


if __name__ == "__main__":
    unittest.main()
