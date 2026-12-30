import unittest
from types import SimpleNamespace
from aegis.defense import HostDefense


class DefenseTests(unittest.TestCase):
    def counters(self, rx, tx=50):
        return SimpleNamespace(bytes_recv=rx, bytes_sent=tx)

    def test_detects_syn_recv_spike(self):
        d = HostDefense(syn_threshold=2, established_threshold=20)
        result = d.sample(
            connections=[SimpleNamespace(status="SYN_RECV"), SimpleNamespace(status="SYN_RECV")],
            net_counters=self.counters(100), cpu_percent=12, now=1,
        )
        self.assertEqual(result["level"], "warning")
        self.assertIn("high_syn_recv", result["signals"])
        self.assertFalse(result["firewall_changed"])

    def test_detects_inbound_rate_after_baseline(self):
        d = HostDefense(rx_bps_threshold=800, tx_bps_threshold=100000)
        d.sample(connections=[], net_counters=self.counters(1000), cpu_percent=1, now=1)
        result = d.sample(connections=[], net_counters=self.counters(1200), cpu_percent=1, now=2)
        self.assertEqual(result["inbound_bits_per_second"], 1600)
        self.assertIn("high_inbound_bit_rate", result["signals"])
        self.assertEqual(result["level"], "warning")

    def test_first_sample_has_no_rate(self):
        d = HostDefense()
        result = d.sample(connections=[], net_counters=self.counters(1000), cpu_percent=1, now=1)
        self.assertIsNone(result["inbound_bits_per_second"])

    def test_counter_reset_does_not_report_spike(self):
        d = HostDefense(rx_bps_threshold=1)
        d.sample(connections=[], net_counters=self.counters(2000), cpu_percent=1, now=1)
        result = d.sample(connections=[], net_counters=self.counters(100), cpu_percent=1, now=2)
        self.assertIsNone(result["inbound_bits_per_second"])
        self.assertEqual(result["level"], "normal")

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
