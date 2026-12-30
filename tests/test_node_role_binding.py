import os, tempfile, unittest
from unittest.mock import patch
from aegis import nodes

class NodeRoleBindingTests(unittest.TestCase):
    def test_enrolled_role_is_enforced(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {'AEGIS_STATE_DIR': tmp}):
            nodes.enroll_node('slave-01', 'slave')
            self.assertTrue(nodes.node_role_allowed('slave-01', 'slave'))
            self.assertFalse(nodes.node_role_allowed('slave-01', 'master'))
            nodes.revoke_node('slave-01')
            self.assertFalse(nodes.node_role_allowed('slave-01', 'slave'))

if __name__ == '__main__': unittest.main()