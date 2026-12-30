import os
import unittest
from unittest.mock import patch

from fastapi import HTTPException

from aegis.api import NodeBeat, require_admin


class ApiSecurityTests(unittest.TestCase):
    def test_admin_token_required_when_missing(self):
        with patch.dict(os.environ, {"AEGIS_ADMIN_API_TOKEN": "a" * 64}):
            with self.assertRaises(HTTPException) as ctx:
                require_admin(None)
        self.assertEqual(ctx.exception.status_code, 401)

    def test_admin_token_rejects_short_configured_secret(self):
        with patch.dict(os.environ, {"AEGIS_ADMIN_API_TOKEN": "short"}):
            with self.assertRaises(HTTPException):
                require_admin("short")

    def test_admin_token_accepts_exact_secret(self):
        token = "s" * 64
        with patch.dict(os.environ, {"AEGIS_ADMIN_API_TOKEN": token}):
            require_admin(token)

    def test_node_role_is_restricted(self):
        with self.assertRaises(ValueError):
            NodeBeat(node_id="slave-a", role="superuser")

    def test_node_id_rejects_unexpected_characters(self):
        with self.assertRaises(ValueError):
            NodeBeat(node_id="../bad", role="slave")


if __name__ == "__main__":
    unittest.main()
