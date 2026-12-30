import asyncio
import tempfile
import unittest
from unittest.mock import patch
from aegis import daemon

class DaemonTests(unittest.TestCase):
    def test_daemon_module_imports(self):
        self.assertTrue(callable(daemon.run))

if __name__ == "__main__":
    unittest.main()
