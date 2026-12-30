import os, tempfile, unittest, time
from unittest.mock import patch
from passlib.hash import argon2
from aegis.admin_auth import AdminAuth

class AdminAuthTests(unittest.TestCase):
    def test_password_login_then_csrf(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {'AEGIS_ADMIN_USERNAME':'operator','AEGIS_ADMIN_PASSWORD_HASH':argon2.hash('a-very-long-password-123'),'AEGIS_STATE_DIR':tmp}
            with patch.dict(os.environ, env):
                auth = AdminAuth(tmp)
                self.assertIsNone(auth.login('operator','wrong-password','127.0.0.1'))
                session = auth.login('operator','a-very-long-password-123','127.0.0.1')
                self.assertIsNotNone(session)
                self.assertTrue(auth.authenticate(session['token']))
                self.assertFalse(auth.authenticate(session['token'], 'bad', require_csrf=True))
                self.assertTrue(auth.authenticate(session['token'], session['csrf'], require_csrf=True))
                self.assertTrue(auth.revoke(session['token']))
                self.assertFalse(auth.authenticate(session['token']))

    def test_login_throttles_after_five_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            env={'AEGIS_ADMIN_USERNAME':'operator','AEGIS_ADMIN_PASSWORD_HASH':argon2.hash('a-very-long-password-123'),'AEGIS_STATE_DIR':tmp}
            with patch.dict(os.environ, env):
                auth=AdminAuth(tmp)
                for _ in range(5): self.assertIsNone(auth.login('operator','bad','127.0.0.1',now=1000))
                self.assertIsNone(auth.login('operator','a-very-long-password-123','127.0.0.1',now=1001))

if __name__ == '__main__': unittest.main()