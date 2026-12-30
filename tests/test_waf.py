import unittest
from aegis.waf import inspect_request

class WAFTests(unittest.TestCase):
    def test_clean_request_allowed(self):
        self.assertFalse(inspect_request("/health", "check=1").blocked)
    def test_traversal_blocked(self):
        self.assertEqual(inspect_request("/%2e%2e/etc/passwd").rule_id, "L7-TRAVERSAL")
    def test_sqli_blocked(self):
        self.assertEqual(inspect_request("/search", "q=union select").rule_id, "L7-SQLI")
    def test_xss_blocked(self):
        self.assertEqual(inspect_request("/", "q=<script>alert(1)</script>").rule_id, "L7-XSS")
    def test_long_uri_blocked(self):
        self.assertEqual(inspect_request("/" + "a" * 8192).rule_id, "L7-URI-LENGTH")

if __name__ == "__main__":
    unittest.main()
