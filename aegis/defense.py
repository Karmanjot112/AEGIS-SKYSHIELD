"""Passive Layer 3/4 host telemetry and anomaly detection.

Uses operating-system counters only. It never captures payloads or changes firewall
rules. Thresholds are environment-configurable and must be tuned per host/provider.
"""
import os
import socket
import time
from threading import Lock

import psutil


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.getenv(name, str(default))))
    except (TypeError, ValueError):
        return default


class HostDefense:
    def __init__(self, *, syn_threshold=None, established_threshold=None,
                 rx_bps_threshold=None, tx_bps_threshold=None,
                 rx_pps_threshold=None, udp_socket_threshold=None,
                 error_delta_threshold=None, alert_cooldown=60):
        self.syn_threshold = syn_threshold or _env_int("AEGIS_SYN_RECV_THRESHOLD", 80)
        self.established_threshold = established_threshold or _env_int("AEGIS_ESTABLISHED_THRESHOLD", 2000)
        self.rx_bps_threshold = rx_bps_threshold or _env_int("AEGIS_RX_BPS_THRESHOLD", 100_000_000)
        self.tx_bps_threshold = tx_bps_threshold or _env_int("AEGIS_TX_BPS_THRESHOLD", 100_000_000)
        self.rx_pps_threshold = rx_pps_threshold or _env_int("AEGIS_RX_PPS_THRESHOLD", 50_000)
        self.udp_socket_threshold = udp_socket_threshold or _env_int("AEGIS_UDP_SOCKET_THRESHOLD", 1500)
        self.error_delta_threshold = error_delta_threshold or _env_int("AEGIS_NET_ERROR_DELTA_THRESHOLD", 100)
        self.alert_cooldown = alert_cooldown
        self._last_alert = {}
        self._last_network = None
        self._lock = Lock()

    def sample(self, connections=None, net_counters=None, cpu_percent=None, now=None):
        """Sample TCP/UDP socket metadata and interface counters; rates need two samples."""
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
        udp_sockets = 0
        tcp_sockets = 0
        for conn in connections:
            state = getattr(conn, "status", None) or "UNKNOWN"
            states[state] = states.get(state, 0) + 1
            sock_type = getattr(conn, "type", None)
            if sock_type == socket.SOCK_DGRAM:
                udp_sockets += 1
            elif sock_type == socket.SOCK_STREAM:
                tcp_sockets += 1
        syn_recv = states.get("SYN_RECV", 0)
        established = states.get("ESTABLISHED", 0)
        rx_bytes = int(net_counters.bytes_recv)
        tx_bytes = int(net_counters.bytes_sent)
        rx_packets = int(getattr(net_counters, "packets_recv", 0))
        tx_packets = int(getattr(net_counters, "packets_sent", 0))
        rx_errors = int(getattr(net_counters, "errin", 0))
        tx_errors = int(getattr(net_counters, "errout", 0))
        rx_drops = int(getattr(net_counters, "dropin", 0))
        tx_drops = int(getattr(net_counters, "dropout", 0))

        current = (now, rx_bytes, tx_bytes, rx_packets, tx_packets,
                   rx_errors, tx_errors, rx_drops, tx_drops)
        with self._lock:
            previous = self._last_network
            self._last_network = current

        rx_bps = tx_bps = rx_pps = tx_pps = None
        error_delta = drop_delta = None
        if previous is not None:
            elapsed = now - previous[0]
            if elapsed > 0:
                if rx_bytes >= previous[1] and tx_bytes >= previous[2]:
                    rx_bps = int((rx_bytes - previous[1]) * 8 / elapsed)
                    tx_bps = int((tx_bytes - previous[2]) * 8 / elapsed)
                if rx_packets >= previous[3] and tx_packets >= previous[4]:
                    rx_pps = int((rx_packets - previous[3]) / elapsed)
                    tx_pps = int((tx_packets - previous[4]) / elapsed)
                if rx_errors >= previous[5] and tx_errors >= previous[6]:
                    error_delta = (rx_errors - previous[5]) + (tx_errors - previous[6])
                if rx_drops >= previous[7] and tx_drops >= previous[8]:
                    drop_delta = (rx_drops - previous[7]) + (tx_drops - previous[8])

        reasons = []
        if connection_scan_available and syn_recv >= self.syn_threshold:
            reasons.append("high_syn_recv")
        if connection_scan_available and established >= self.established_threshold:
            reasons.append("high_established_connections")
        if connection_scan_available and udp_sockets >= self.udp_socket_threshold:
            reasons.append("high_udp_socket_count")
        if rx_bps is not None and rx_bps >= self.rx_bps_threshold:
            reasons.append("high_inbound_bit_rate")
        if tx_bps is not None and tx_bps >= self.tx_bps_threshold:
            reasons.append("high_outbound_bit_rate")
        if rx_pps is not None and rx_pps >= self.rx_pps_threshold:
            reasons.append("high_inbound_packet_rate")
        if error_delta is not None and error_delta >= self.error_delta_threshold:
            reasons.append("network_error_spike")
        if drop_delta is not None and drop_delta >= self.error_delta_threshold:
            reasons.append("network_drop_spike")

        level = "critical" if len(reasons) >= 2 else "warning" if reasons else "normal"
        return {
            "level": level, "signals": reasons,
            "connection_scan_available": connection_scan_available,
            "tcp_states": states, "tcp_sockets": tcp_sockets, "udp_sockets": udp_sockets,
            "syn_recv": syn_recv, "established": established,
            "cpu_percent": float(cpu_percent),
            "network_bytes_received": rx_bytes, "network_bytes_sent": tx_bytes,
            "network_packets_received": rx_packets, "network_packets_sent": tx_packets,
            "network_errors_received": rx_errors, "network_errors_sent": tx_errors,
            "network_drops_received": rx_drops, "network_drops_sent": tx_drops,
            "inbound_bits_per_second": rx_bps, "outbound_bits_per_second": tx_bps,
            "inbound_packets_per_second": rx_pps, "outbound_packets_per_second": tx_pps,
            "network_error_delta": error_delta, "network_drop_delta": drop_delta,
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
