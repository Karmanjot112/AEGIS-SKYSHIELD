import os
import unittest
from unittest.mock import patch
from aegis.upstream import upstream_status

class UpstreamTests(unittest.TestCase):
    def test_unconfigured_is_explicit(self):
        with patch.dict(os.environ, {"AEGIS_UPSTREAM_PROVIDER": "none"}):
            result = upstream_status()
        self.assertFalse(result["configured"])
        self.assertFalse(result["scrubbing_confirmed"])
        self.assertFalse(result["traffic_rerouting_enabled"])

    def test_provider_setting_does_not_claim_scrubbing(self):
        with patch.dict(os.environ, {"AEGIS_UPSTREAM_PROVIDER": "cloudflare"}):
            result = upstream_status()
        self.assertTrue(result["configured"])
        self.assertFalse(result["scrubbing_confirmed"])
        self.assertFalse(result["traffic_rerouting_enabled"])

if __name__ == "__main__":
    unittest.main()
