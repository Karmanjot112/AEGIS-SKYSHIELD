import unittest
from aegis.loadtest import validate_target

class LoadTestSafetyTests(unittest.TestCase):
    def test_accepts_local_health_endpoint(self):
        self.assertEqual(validate_target('http://127.0.0.1:8787/health', 20, 2), 'http://127.0.0.1:8787/health')
    def test_rejects_public_targets(self):
        with self.assertRaises(ValueError): validate_target('https://example.com/health', 20, 2)
    def test_rejects_non_health_paths(self):
        with self.assertRaises(ValueError): validate_target('http://127.0.0.1:8787/api/status', 20, 2)
    def test_bounds_request_volume_and_concurrency(self):
        with self.assertRaises(ValueError): validate_target('http://localhost/health', 10001, 2)
        with self.assertRaises(ValueError): validate_target('http://localhost/health', 10, 51)

if __name__ == '__main__': unittest.main()