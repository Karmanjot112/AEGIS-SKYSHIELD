import socket
import unittest
from types import SimpleNamespace

from aegis.defense import HostDefense


class DefenseTests(unittest.TestCase):
    def counters(self, rx, tx=50, rx_packets=0, tx_packets=0, errin=0, errout=0, dropin=0, dropout=0):
        return SimpleNamespace(bytes_recv=rx, bytes_sent=tx, packets_recv=rx_packets,
                               packets_sent=tx_packets, errin=errin, errout=errout,
                               dropin=dropin, dropout=dropout)

    def test_detects_syn_recv_spike(self):
        d = HostDefense(syn_threshold=2, established_threshold=20)
        result = d.sample(connections=[SimpleNamespace(status="SYN_RECV", type=socket.SOCK_STREAM)] * 2,
                          net_counters=self.counters(100), cpu_percent=12, now=1)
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

    def test_detects_packet_rate(self):
        d = HostDefense(rx_pps_threshold=10)
        d.sample(connections=[], net_counters=self.counters(100, rx_packets=10), cpu_percent=1, now=1)
        result = d.sample(connections=[], net_counters=self.counters(200, rx_packets=30), cpu_percent=1, now=2)
        self.assertEqual(result["inbound_packets_per_second"], 20)
        self.assertIn("high_inbound_packet_rate", result["signals"])

    def test_detects_udp_socket_pressure(self):
        d = HostDefense(udp_socket_threshold=2)
        connections = [SimpleNamespace(status="NONE", type=socket.SOCK_DGRAM)] * 2
        result = d.sample(connections=connections, net_counters=self.counters(100), cpu_percent=1, now=1)
        self.assertIn("high_udp_socket_count", result["signals"])
        self.assertEqual(result["udp_sockets"], 2)

    def test_detects_network_error_and_drop_spikes(self):
        d = HostDefense(error_delta_threshold=2)
        d.sample(connections=[], net_counters=self.counters(100, errin=1, dropin=1), cpu_percent=1, now=1)
        result = d.sample(connections=[], net_counters=self.counters(100, errin=3, dropin=4), cpu_percent=1, now=2)
        self.assertIn("network_error_spike", result["signals"])
        self.assertIn("network_drop_spike", result["signals"])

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
