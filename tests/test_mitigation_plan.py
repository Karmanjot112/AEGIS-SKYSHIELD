import unittest
from aegis.mitigation import plan_nftables_rate_limit

class MitigationPlanTests(unittest.TestCase):
    def test_plan_is_non_executing_and_preserves_management(self):
        plan = plan_nftables_rate_limit(interface="eth0", management_port=22, allowlist=["192.0.2.10/32"])
        self.assertFalse(plan["enforced"])
        self.assertFalse(plan["commands_executed"])
        self.assertTrue(plan["management_port_preserved"])
    def test_invalid_allowlist_rejected(self):
        with self.assertRaises(ValueError):
            plan_nftables_rate_limit(interface="eth0", management_port=22, allowlist=["not-an-ip"])
    def test_invalid_interface_rejected(self):
        with self.assertRaises(ValueError):
            plan_nftables_rate_limit(interface="bad;command", management_port=22, allowlist=[])

if __name__ == "__main__":
    unittest.main()
