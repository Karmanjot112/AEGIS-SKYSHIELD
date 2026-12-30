import socket
import unittest
from types import SimpleNamespace

from aegis.defense import HostDefense


class DefenseTests(unittest.TestCase):
    def counters(self, rx, tx=50, rx_packets=0, tx_packets=0, errin=0, errout=0, dropin=0, dropout=0):
        return SimpleNamespace(bytes_recv=rx, bytes_sent=tx, packets_recv=rx_packets,
                               packets_sent=tx_packets, errin=errin, errout=errout,
                               dropin=dropin, dropout=dropout)

    def test_confirms_syn_signal_after_consecutive_samples(self):
        d = HostDefense(syn_threshold=2, confirmation_samples=2)
        conns = [SimpleNamespace(status="SYN_RECV", type=socket.SOCK_STREAM)] * 2
        first = d.sample(connections=conns, net_counters=self.counters(100), cpu_percent=12, now=1)
        second = d.sample(connections=conns, net_counters=self.counters(110), cpu_percent=12, now=2)
        self.assertEqual(first["level"], "normal")
        self.assertIn("high_syn_recv", first["pending_signals"])
        self.assertEqual(second["level"], "warning")
        self.assertIn("high_syn_recv", second["signals"])
        self.assertFalse(second["firewall_changed"])

    def test_single_rate_spike_is_pending_then_confirmed(self):
        d = HostDefense(rx_bps_threshold=800, confirmation_samples=2)
        d.sample(connections=[], net_counters=self.counters(1000), cpu_percent=1, now=1)
        first = d.sample(connections=[], net_counters=self.counters(1200), cpu_percent=1, now=2)
        second = d.sample(connections=[], net_counters=self.counters(1400), cpu_percent=1, now=3)
        self.assertEqual(first["level"], "normal")
        self.assertIn("high_inbound_bits_per_second", first["pending_signals"])
        self.assertIn("high_inbound_bits_per_second", second["signals"])

    def test_detects_packet_rate_after_confirmation(self):
        d = HostDefense(rx_pps_threshold=10, confirmation_samples=2)
        d.sample(connections=[], net_counters=self.counters(100, rx_packets=10), cpu_percent=1, now=1)
        first = d.sample(connections=[], net_counters=self.counters(200, rx_packets=30), cpu_percent=1, now=2)
        result = d.sample(connections=[], net_counters=self.counters(300, rx_packets=50), cpu_percent=1, now=3)
        self.assertIn("high_inbound_packets_per_second", first["pending_signals"])
        self.assertEqual(result["inbound_packets_per_second"], 20)
        self.assertIn("high_inbound_packets_per_second", result["signals"])

    def test_detects_udp_socket_pressure_after_confirmation(self):
        d = HostDefense(udp_socket_threshold=2, confirmation_samples=1)
        connections = [SimpleNamespace(status="NONE", type=socket.SOCK_DGRAM)] * 2
        result = d.sample(connections=connections, net_counters=self.counters(100), cpu_percent=1, now=1)
        self.assertIn("high_udp_sockets", result["signals"])
        self.assertEqual(result["udp_sockets"], 2)

    def test_network_error_and_drop_spikes_need_confirmation(self):
        d = HostDefense(error_delta_threshold=2, confirmation_samples=1)
        d.sample(connections=[], net_counters=self.counters(100, errin=1, dropin=1), cpu_percent=1, now=1)
        result = d.sample(connections=[], net_counters=self.counters(100, errin=3, dropin=4), cpu_percent=1, now=2)
        self.assertIn("high_network_error_delta", result["signals"])
        self.assertIn("high_network_drop_delta", result["signals"])

    def test_first_sample_has_no_rate(self):
        result = HostDefense().sample(connections=[], net_counters=self.counters(1000), cpu_percent=1, now=1)
        self.assertIsNone(result["inbound_bits_per_second"])
        self.assertIsNone(result["inbound_packets_per_second"])

    def test_counter_reset_does_not_report_spike(self):
        d = HostDefense(rx_bps_threshold=1, rx_pps_threshold=1)
        d.sample(connections=[], net_counters=self.counters(2000, rx_packets=20), cpu_percent=1, now=1)
        result = d.sample(connections=[], net_counters=self.counters(100, rx_packets=1), cpu_percent=1, now=2)
        self.assertIsNone(result["inbound_bits_per_second"])
        self.assertIsNone(result["inbound_packets_per_second"])
        self.assertEqual(result["level"], "normal")

    def test_baseline_learns_clean_samples_and_raises_noisy_normal_limit(self):
        d = HostDefense(rx_bps_threshold=1000, baseline_samples=5, confirmation_samples=1)
        # Repeated clean traffic at 900 bps establishes a stable busy-host baseline.
        d.sample(connections=[], net_counters=self.counters(0), cpu_percent=1, now=1)
        for index in range(1, 7):
            result = d.sample(connections=[], net_counters=self.counters(index * 112), cpu_percent=1, now=index + 1)
        self.assertEqual(result["baseline"]["state"], "active")
        self.assertGreaterEqual(result["baseline"]["adaptive_limits"]["inbound_bits_per_second"], 1000)

    def test_outlier_does_not_poison_baseline(self):
        d = HostDefense(rx_bps_threshold=1000, baseline_samples=5, confirmation_samples=1)
        d.sample(connections=[], net_counters=self.counters(0), cpu_percent=1, now=1)
        for index in range(1, 7):
            d.sample(connections=[], net_counters=self.counters(index * 10), cpu_percent=1, now=index + 1)
        before = d._baselines["inbound_bits_per_second"].copy()
        d.sample(connections=[], net_counters=self.counters(100000), cpu_percent=1, now=8)
        self.assertEqual(list(before), list(d._baselines["inbound_bits_per_second"]))

    def test_alert_cooldown(self):
        d = HostDefense(alert_cooldown=30)
        result = {"level": "warning", "signals": ["high_syn_recv"]}
        self.assertTrue(d.should_alert(result, now=100))
        self.assertFalse(d.should_alert(result, now=110))
        self.assertTrue(d.should_alert(result, now=131))

    def test_normal_does_not_alert(self):
        self.assertFalse(HostDefense().should_alert({"level": "normal", "signals": []}, now=100))


if __name__ == "__main__":
    unittest.main()
