import os, tempfile, unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from passlib.hash import argon2
import pyotp
from aegis.api import app
from aegis import nodes

class AdminApiLoginTests(unittest.TestCase):
    def test_totp_login_cookie_csrf_and_logout(self):
        with tempfile.TemporaryDirectory() as tmp:
            secret=pyotp.random_base32()
            env={'AEGIS_STATE_DIR':tmp,'AEGIS_ADMIN_USERNAME':'operator','AEGIS_ADMIN_PASSWORD_HASH':argon2.hash('correct-horse-battery-123'),'AEGIS_ADMIN_TOTP_SECRET':secret,'AEGIS_COOKIE_SECURE':'false','AEGIS_ADMIN_API_TOKEN':''}
            with patch.dict(os.environ, env):
                nodes._nodes.clear()
                with TestClient(app) as client:
                    login=client.post('/api/auth/login',json={'username':'operator','password':'correct-horse-battery-123','totp_code':pyotp.TOTP(secret).now()})
                    self.assertEqual(login.status_code,200)
                    csrf=login.json()['csrf_token']
                    self.assertTrue(client.cookies.get('aegis_session'))
                    self.assertEqual(client.get('/api/nodes').status_code,200)
                    denied=client.post('/api/nodes/enroll',json={'node_id':'admin-test-node','role':'slave'})
                    self.assertEqual(denied.status_code,401)
                    allowed=client.post('/api/nodes/enroll',headers={'X-Aegis-CSRF':csrf},json={'node_id':'admin-test-node','role':'slave'})
                    self.assertEqual(allowed.status_code,200)
                    logout=client.post('/api/auth/logout',headers={'X-Aegis-CSRF':csrf})
                    self.assertEqual(logout.status_code,200)
                    self.assertEqual(client.get('/api/nodes').status_code,401)

if __name__ == '__main__': unittest.main()