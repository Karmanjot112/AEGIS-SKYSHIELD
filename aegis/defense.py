"""Passive host/network anomaly detection. Advisory only; never changes firewall rules."""
import os
import time
from threading import Lock
import psutil


class HostDefense:
    def __init__(self, *, syn_threshold=None, established_threshold=None,
                 rx_bps_threshold=None, tx_bps_threshold=None, alert_cooldown=60):
        self.syn_threshold = syn_threshold or int(os.getenv("AEGIS_SYN_RECV_THRESHOLD", "80"))
        self.established_threshold = established_threshold or int(os.getenv("AEGIS_ESTABLISHED_THRESHOLD", "2000"))
        self.rx_bps_threshold = rx_bps_threshold or int(os.getenv("AEGIS_RX_BPS_THRESHOLD", "100000000"))
        self.tx_bps_threshold = tx_bps_threshold or int(os.getenv("AEGIS_TX_BPS_THRESHOLD", "100000000"))
        self.alert_cooldown = alert_cooldown
        self._last_alert = {}
        self._last_network = None
        self._lock = Lock()

    def sample(self, connections=None, net_counters=None, cpu_percent=None, now=None):
        """Collect host counters; rate estimates need two samples and are advisory."""
        if connections is None:
            try:
                connections = psutil.net_connections(kind="inet")
            except (psutil.AccessDenied, OSError):
                connections = []
                connection_scan_available = False
            else:
                connection_scan_available = True
        else:
            connection_scan_available = True
        if net_counters is None:
            net_counters = psutil.net_io_counters()
        if cpu_percent is None:
            cpu_percent = psutil.cpu_percent(interval=0.1)
        now = time.monotonic() if now is None else float(now)

        states = {}
        for conn in connections:
            state = getattr(conn, "status", None) or "UNKNOWN"
            states[state] = states.get(state, 0) + 1
        syn_recv = states.get("SYN_RECV", 0)
        established = states.get("ESTABLISHED", 0)
        rx_bytes, tx_bytes = int(net_counters.bytes_recv), int(net_counters.bytes_sent)

        with self._lock:
            previous = self._last_network
            self._last_network = (now, rx_bytes, tx_bytes)
        rx_bps = tx_bps = None
        if previous is not None:
            elapsed = now - previous[0]
            if elapsed > 0 and rx_bytes >= previous[1] and tx_bytes >= previous[2]:
                rx_bps = int((rx_bytes - previous[1]) * 8 / elapsed)
                tx_bps = int((tx_bytes - previous[2]) * 8 / elapsed)

        reasons = []
        if connection_scan_available and syn_recv >= self.syn_threshold:
            reasons.append("high_syn_recv")
        if connection_scan_available and established >= self.established_threshold:
            reasons.append("high_established_connections")
        if rx_bps is not None and rx_bps >= self.rx_bps_threshold:
            reasons.append("high_inbound_bit_rate")
        if tx_bps is not None and tx_bps >= self.tx_bps_threshold:
            reasons.append("high_outbound_bit_rate")
        level = "critical" if len(reasons) >= 2 else "warning" if reasons else "normal"
        return {
            "level": level, "signals": reasons,
            "connection_scan_available": connection_scan_available,
            "tcp_states": states, "syn_recv": syn_recv, "established": established,
            "cpu_percent": float(cpu_percent),
            "network_bytes_received": rx_bytes, "network_bytes_sent": tx_bytes,
            "inbound_bits_per_second": rx_bps, "outbound_bits_per_second": tx_bps,
            "action": "alert_and_operator_review" if reasons else "observe",
            "firewall_changed": False,
        }

    def should_alert(self, result, now=None):
        if result.get("level") == "normal":
            return False
        now = time.monotonic() if now is None else now
        key = ",".join(sorted(result.get("signals", []))) or result["level"]
        with self._lock:
            previous = self._last_alert.get(key, float("-inf"))
            if now - previous < self.alert_cooldown:
                return False
            self._last_alert[key] = now
            return True
