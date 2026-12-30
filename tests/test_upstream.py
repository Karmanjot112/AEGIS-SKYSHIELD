import os
import unittest
from unittest.mock import patch

from aegis.upstream import upstream_status


class UpstreamTests(unittest.TestCase):
    def test_none_provider_is_explicitly_unprotected_upstream(self):
        with patch.dict(os.environ, {"AEGIS_UPSTREAM_PROVIDER": "none"}):
            result = upstream_status()
        self.assertFalse(result["configured"])
        self.assertEqual(result["state"], "provider_required")
        self.assertFalse(result["scrubbing_confirmed"])
        self.assertFalse(result["traffic_rerouting_enabled"])
        self.assertFalse(result["traffic_path_verified"])
        self.assertFalse(result["provider_telemetry_verified"])
        self.assertTrue(result["blockers"])

    def test_cloudflare_selection_does_not_claim_l3_l4_or_scrubbing(self):
        with patch.dict(os.environ, {"AEGIS_UPSTREAM_PROVIDER": "cloudflare"}):
            result = upstream_status()
        self.assertTrue(result["configured"])
        self.assertEqual(result["supported_protocols"], ["http", "https"])
        self.assertEqual(result["state"], "integration_required")
        self.assertFalse(result["scrubbing_confirmed"])
        self.assertFalse(result["traffic_rerouting_enabled"])

    def test_unknown_provider_falls_back_to_none(self):
        with patch.dict(os.environ, {"AEGIS_UPSTREAM_PROVIDER": "imaginary-provider"}):
            result = upstream_status()
        self.assertEqual(result["provider"], "none")
        self.assertFalse(result["configured"])
        self.assertEqual(result["state"], "provider_required")

    def test_provider_selection_is_not_proof_of_protection(self):
        for provider in ("provider-managed", "custom-scrubber"):
            with self.subTest(provider=provider):
                with patch.dict(os.environ, {"AEGIS_UPSTREAM_PROVIDER": provider}):
                    result = upstream_status()
                self.assertTrue(result["configured"])
                self.assertFalse(result["scrubbing_confirmed"])
                self.assertFalse(result["production_ready"])


if __name__ == "__main__":
    unittest.main()
