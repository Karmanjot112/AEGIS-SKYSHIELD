import os
import unittest
from unittest.mock import patch
from aegis.cloudflare import summarize_dns_records, cloudflare_protection_status

class CloudflareSummaryTests(unittest.TestCase):
    def test_only_web_records_and_no_origin_ip_leak(self):
        result = summarize_dns_records([
            {"name": "www.example.com", "type": "A", "proxied": True, "content": "192.0.2.1"},
            {"name": "game.example.com", "type": "A", "proxied": False},
            {"name": "mail.example.com", "type": "MX", "proxied": False},
            {"name": "alias.example.com", "type": "CNAME", "proxied": True},
        ])
        self.assertEqual(result["web_record_count"], 3)
        self.assertEqual(result["proxied_record_count"], 2)
        self.assertEqual(result["dns_only_record_count"], 1)
        self.assertNotIn("192.0.2.1", str(result))

    def test_dns_only_is_not_proxied(self):
        result = summarize_dns_records([{"name": "game.example.com", "type": "A", "proxied": False}])
        self.assertEqual(result["proxied_record_count"], 0)
        self.assertEqual(result["dns_only_record_count"], 1)

    def test_non_web_records_are_ignored(self):
        result = summarize_dns_records([{"name": "example.com", "type": "MX", "proxied": False}])
        self.assertEqual(result["web_record_count"], 0)

class CloudflareStatusTests(unittest.IsolatedAsyncioTestCase):
    async def test_missing_token(self):
        with patch.dict(os.environ, {"CLOUDFLARE_API_TOKEN": ""}, clear=False):
            result = await cloudflare_protection_status()
        self.assertFalse(result["configured"])
        self.assertEqual(result["state"], "token_required")
        self.assertFalse(result["scrubbing_confirmed"])

if __name__ == "__main__":
    unittest.main()
