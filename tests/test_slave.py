import os
import unittest
from unittest.mock import patch

from aegis.slave import configuration


class SlaveClientTests(unittest.TestCase):
    def test_requires_https_master_url(self):
        env = {
            "AEGIS_MASTER_URL": "http://master.example.test",
            "AEGIS_NODE_ID": "slave-1",
            "AEGIS_NODE_SHARED_TOKEN": "s" * 48,
        }
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaises(RuntimeError):
                configuration()

    def test_returns_signed_heartbeat_endpoint(self):
        env = {
            "AEGIS_MASTER_URL": "https://master.example.test/",
            "AEGIS_NODE_ID": "slave-1",
            "AEGIS_NODE_SHARED_TOKEN": "s" * 48,
        }
        with patch.dict(os.environ, env, clear=True):
            endpoint, node_id, secret = configuration()
        self.assertEqual(endpoint, "https://master.example.test/api/nodes/heartbeat")
        self.assertEqual(node_id, "slave-1")
        self.assertEqual(secret, "s" * 48)


if __name__ == "__main__":
    unittest.main()
