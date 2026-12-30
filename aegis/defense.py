"""Passive host telemetry with rolling baselines and anomaly confirmation."""
import os
import socket
import time
from collections import deque
from statistics import median
from threading import Lock

import psutil


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.getenv(name, str(default))))
    except (TypeError, ValueError):
        return default


class HostDefense:
    """Advisory detector; learns clean samples and never changes firewall rules."""
    METRICS = (
        "syn_recv", "established", "udp_sockets", "inbound_bits_per_second",
        "outbound_bits_per_second", "inbound_packets_per_second",
        "network_error_delta", "network_drop_delta",
    )

    def __init__(self, *, syn_threshold=None, established_threshold=None,
                 rx_bps_threshold=None, tx_bps_threshold=None,
                 rx_pps_threshold=None, udp_socket_threshold=None,
                 error_delta_threshold=None, alert_cooldown=60,
                 baseline_samples=30, confirmation_samples=2,
                 baseline_multiplier=4.0):
        self.thresholds = {
            "syn_recv": syn_threshold or _env_int("AEGIS_SYN_RECV_THRESHOLD", 80),
            "established": established_threshold or _env_int("AEGIS_ESTABLISHED_THRESHOLD", 2000),
            "udp_sockets": udp_socket_threshold or _env_int("AEGIS_UDP_SOCKET_THRESHOLD", 1500),
            "inbound_bits_per_second": rx_bps_threshold or _env_int("AEGIS_RX_BPS_THRESHOLD", 100_000_000),
            "outbound_bits_per_second": tx_bps_threshold or _env_int("AEGIS_TX_BPS_THRESHOLD", 100_000_000),
            "inbound_packets_per_second": rx_pps_threshold or _env_int("AEGIS_RX_PPS_THRESHOLD", 50_000),
            "network_error_delta": error_delta_threshold or _env_int("AEGIS_NET_ERROR_DELTA_THRESHOLD", 100),
            "network_drop_delta": error_delta_threshold or _env_int("AEGIS_NET_ERROR_DELTA_THRESHOLD", 100),
        }
        self.alert_cooldown = max(0, alert_cooldown)
        self.baseline_samples = max(5, int(baseline_samples))
        self.confirmation_samples = max(1, int(confirmation_samples))
        self.baseline_multiplier = max(2.0, float(baseline_multiplier))
        self._baselines = {key: deque(maxlen=300) for key in self.METRICS}
        self._streaks = {key: 0 for key in self.METRICS}
        self._last_alert = {}
        self._last_network = None
        self._lock = Lock()

    def _adaptive_limit(self, metric):
        samples = self._baselines[metric]
        fixed = self.thresholds[metric]
        if len(samples) < self.baseline_samples:
            return fixed
        center = median(samples)
        deviations = [abs(value - center) for value in samples]
        mad = median(deviations)
        learned = center + max(6.0 * mad, center * (self.baseline_multiplier - 1.0), 1.0)
        return max(fixed, int(learned))

    def sample(self, connections=None, net_counters=None, cpu_percent=None, now=None):
        """Sample socket metadata and interface counters; rate metrics need two samples."""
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
        udp_sockets = tcp_sockets = 0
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
        rx_bytes, tx_bytes = int(net_counters.bytes_recv), int(net_counters.bytes_sent)
        rx_packets = int(getattr(net_counters, "packets_recv", 0))
        tx_packets = int(getattr(net_counters, "packets_sent", 0))
        rx_errors, tx_errors = int(getattr(net_counters, "errin", 0)), int(getattr(net_counters, "errout", 0))
        rx_drops, tx_drops = int(getattr(net_counters, "dropin", 0)), int(getattr(net_counters, "dropout", 0))

        current = (now, rx_bytes, tx_bytes, rx_packets, tx_packets, rx_errors, tx_errors, rx_drops, tx_drops)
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

        values = {
            "syn_recv": syn_recv, "established": established, "udp_sockets": udp_sockets,
            "inbound_bits_per_second": rx_bps, "outbound_bits_per_second": tx_bps,
            "inbound_packets_per_second": rx_pps,
            "network_error_delta": error_delta, "network_drop_delta": drop_delta,
        }
        with self._lock:
            adaptive_limits = {metric: self._adaptive_limit(metric) for metric in self.METRICS}
        raw = []
        if connection_scan_available:
            for metric in ("syn_recv", "established", "udp_sockets"):
                if values[metric] >= adaptive_limits[metric]:
                    raw.append(metric)
        for metric in ("inbound_bits_per_second", "outbound_bits_per_second",
                       "inbound_packets_per_second", "network_error_delta", "network_drop_delta"):
            value = values[metric]
            if value is not None and value >= adaptive_limits[metric]:
                raw.append(metric)

        confirmed = []
        pending = []
        with self._lock:
            for metric in self.METRICS:
                if metric in raw:
                    self._streaks[metric] += 1
                    if self._streaks[metric] >= self.confirmation_samples:
                        confirmed.append(metric)
                    else:
                        pending.append(metric)
                else:
                    self._streaks[metric] = 0
            # Learn only samples that are below every fixed threshold. A spike cannot
            # poison the baseline; the rolling median/MAD resists isolated outliers.
            if not raw:
                for metric, value in values.items():
                    if value is not None and value >= 0:
                        self._baselines[metric].append(float(value))
            baseline_counts = {metric: len(samples) for metric, samples in self._baselines.items()}

        signals = [f"high_{metric}" for metric in confirmed]
        level = "critical" if len(confirmed) >= 2 else "warning" if confirmed else "normal"
        return {
            "level": level, "signals": signals, "pending_signals": [f"high_{m}" for m in pending],
            "connection_scan_available": connection_scan_available,
            "tcp_states": states, "tcp_sockets": tcp_sockets, "udp_sockets": udp_sockets,
            "syn_recv": syn_recv, "established": established, "cpu_percent": float(cpu_percent),
            "network_bytes_received": rx_bytes, "network_bytes_sent": tx_bytes,
            "network_packets_received": rx_packets, "network_packets_sent": tx_packets,
            "network_errors_received": rx_errors, "network_errors_sent": tx_errors,
            "network_drops_received": rx_drops, "network_drops_sent": tx_drops,
            "inbound_bits_per_second": rx_bps, "outbound_bits_per_second": tx_bps,
            "inbound_packets_per_second": rx_pps, "outbound_packets_per_second": tx_pps,
            "network_error_delta": error_delta, "network_drop_delta": drop_delta,
            "baseline": {"state": "learning" if min(baseline_counts.values(), default=0) < self.baseline_samples else "active",
                         "samples": baseline_counts, "minimum_samples": self.baseline_samples,
                         "adaptive_limits": adaptive_limits,
                         "confirmation_required": self.confirmation_samples},
            "action": "alert_and_operator_review" if confirmed else "observe",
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
