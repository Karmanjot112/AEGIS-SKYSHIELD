import unittest
from types import SimpleNamespace
from aegis.defense import HostDefense

class DefenseTests(unittest.TestCase):
    def test_detects_syn_recv_spike(self):
        d = HostDefense(syn_threshold=2, established_threshold=20)
        result = d.sample(
            connections=[SimpleNamespace(status="SYN_RECV"), SimpleNamespace(status="SYN_RECV")],
            net_counters=SimpleNamespace(bytes_recv=100, bytes_sent=50),
            cpu_percent=12,
        )
        self.assertEqual(result["level"], "warning")
        self.assertIn("high_syn_recv", result["signals"])
        self.assertFalse(result["firewall_changed"])

    def test_alert_cooldown(self):
        d = HostDefense(alert_cooldown=30)
        result = {"level": "warning", "signals": ["high_syn_recv"]}
        self.assertTrue(d.should_alert(result, now=100))
        self.assertFalse(d.should_alert(result, now=110))
        self.assertTrue(d.should_alert(result, now=131))

    def test_normal_does_not_alert(self):
        d = HostDefense()
        self.assertFalse(d.should_alert({"level": "normal", "signals": []}, now=100))

if __name__ == "__main__":
    unittest.main()
