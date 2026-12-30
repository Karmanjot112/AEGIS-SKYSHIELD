import hashlib
import hmac
import os
import tempfile
import unittest
from unittest.mock import patch
from aegis import nodes

class NodeSecurityTests(unittest.TestCase):
    def test_signed_heartbeat_and_replay_rejection(self):
        secret = "x" * 48
        body = b'{"node_id":"slave-a","role":"slave","capabilities":["tcp"]}'
        ts, nonce, node_id = "1000", "nonce-unique", "slave-a"
        msg = ts.encode() + b"\n" + nonce.encode() + b"\n" + node_id.encode() + b"\n" + body
        sig = hmac.new(secret.encode(), msg, hashlib.sha256).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"AEGIS_NODE_SHARED_TOKEN": secret, "AEGIS_STATE_DIR": tmp}):
                self.assertTrue(nodes.verify_signed_heartbeat(node_id, ts, nonce, body, sig, now=1000))
                nodes._nonces.clear()  # Simulate API process restart.
                self.assertFalse(nodes.verify_signed_heartbeat(node_id, ts, nonce, body, sig, now=1000))

    def test_rejects_expired_signature(self):
        with patch.dict(os.environ, {"AEGIS_NODE_SHARED_TOKEN": "x" * 48}):
            self.assertFalse(nodes.verify_signed_heartbeat("n", "1", "nonce", b"{}", "bad", now=1000))

    def test_persistent_registry(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"AEGIS_STATE_DIR": tmp}):
                nodes._nodes.clear()
                item = nodes.heartbeat("node-a", "slave", ["tcp"])
                nodes._nodes.clear()
                self.assertEqual(nodes.list_nodes()[0]["node_id"], item["node_id"])
                nodes._nodes.clear()

if __name__ == "__main__":
    unittest.main()
