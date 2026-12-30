import hashlib, hmac, os, tempfile, unittest
from unittest.mock import patch
from aegis import nodes

class NodeEnrollmentTests(unittest.TestCase):
    def test_unique_credentials_and_revocation(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {'AEGIS_STATE_DIR': tmp, 'AEGIS_NODE_SHARED_TOKEN': ''}):
            first = nodes.enroll_node('slave-one', 'slave')
            second = nodes.enroll_node('slave-two', 'slave')
            self.assertNotEqual(first['secret'], second['secret'])
            body = b'{"node_id":"slave-one","role":"slave","capabilities":[]}'
            timestamp, nonce = '1000', 'unique-nonce'
            message = timestamp.encode() + b'\n' + nonce.encode() + b'\nslave-one\n' + body
            signature = hmac.new(first['secret'].encode(), message, hashlib.sha256).hexdigest()
            self.assertTrue(nodes.verify_signed_heartbeat('slave-one', timestamp, nonce, body, signature, now=1000))
            self.assertTrue(nodes.revoke_node('slave-one'))
            nonce2 = 'after-revoke'
            message2 = timestamp.encode() + b'\n' + nonce2.encode() + b'\nslave-one\n' + body
            signature2 = hmac.new(first['secret'].encode(), message2, hashlib.sha256).hexdigest()
            self.assertFalse(nodes.verify_signed_heartbeat('slave-one', timestamp, nonce2, body, signature2, now=1000))
            self.assertFalse(nodes.revoke_node('slave-one'))

    def test_duplicate_and_invalid_enrollment_rejected(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {'AEGIS_STATE_DIR': tmp}):
            nodes.enroll_node('slave-one')
            with self.assertRaises(ValueError): nodes.enroll_node('slave-one')
            with self.assertRaises(ValueError): nodes.enroll_node('../bad')

if __name__ == '__main__': unittest.main()