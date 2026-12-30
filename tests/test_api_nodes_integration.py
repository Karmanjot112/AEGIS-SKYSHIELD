import os, tempfile, unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from aegis.api import app
from aegis import nodes
from aegis.node_auth import sign_heartbeat

class NodeApiIntegrationTests(unittest.TestCase):
    def test_enroll_heartbeat_role_binding_and_revoke(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {'AEGIS_STATE_DIR': tmp, 'AEGIS_ADMIN_API_TOKEN': 'a' * 64, 'AEGIS_NODE_SHARED_TOKEN': ''}):
            nodes._nodes.clear()
            with TestClient(app) as client:
                headers = {'X-Aegis-Admin': 'a' * 64}
                enrolled = client.post('/api/nodes/enroll', headers=headers, json={'node_id': 'slave-api-01', 'role': 'slave'})
                self.assertEqual(enrolled.status_code, 200)
                secret = enrolled.json()['node_secret']
                body = b'{"node_id":"slave-api-01","role":"slave","capabilities":[]}'
                signed = sign_heartbeat('slave-api-01', body, secret)
                response = client.post('/api/nodes/heartbeat', content=body, headers={**signed, 'Content-Type': 'application/json'})
                self.assertEqual(response.status_code, 200)
                wrong_role = b'{"node_id":"slave-api-01","role":"master","capabilities":[]}'
                signed_wrong = sign_heartbeat('slave-api-01', wrong_role, secret)
                denied = client.post('/api/nodes/heartbeat', content=wrong_role, headers={**signed_wrong, 'Content-Type': 'application/json'})
                self.assertEqual(denied.status_code, 403)
                revoked = client.post('/api/nodes/slave-api-01/revoke', headers=headers)
                self.assertEqual(revoked.status_code, 200)
                signed_again = sign_heartbeat('slave-api-01', body, secret)
                denied_again = client.post('/api/nodes/heartbeat', content=body, headers={**signed_again, 'Content-Type': 'application/json'})
                self.assertEqual(denied_again.status_code, 401)

if __name__ == '__main__': unittest.main()