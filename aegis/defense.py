"""Passive host/network anomaly detection. Advisory only; never changes firewall rules."""
import os
import time
from threading import Lock
import psutil

class HostDefense:
    def __init__(self, *, syn_threshold=None, established_threshold=None, alert_cooldown=60):
        self.syn_threshold = syn_threshold or int(os.getenv("AEGIS_SYN_RECV_THRESHOLD", "80"))
        self.established_threshold = established_threshold or int(os.getenv("AEGIS_ESTABLISHED_THRESHOLD", "2000"))
        self.alert_cooldown = alert_cooldown
        self._last_alert = {}
        self._lock = Lock()

    def sample(self, connections=None, net_counters=None, cpu_percent=None):
        """Collect host counters, or accept injected counters for deterministic tests."""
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

        states = {}
        for conn in connections:
            state = getattr(conn, "status", None) or "UNKNOWN"
            states[state] = states.get(state, 0) + 1
        syn_recv = states.get("SYN_RECV", 0)
        established = states.get("ESTABLISHED", 0)
        reasons = []
        if connection_scan_available and syn_recv >= self.syn_threshold:
            reasons.append("high_syn_recv")
        if connection_scan_available and established >= self.established_threshold:
            reasons.append("high_established_connections")
        level = "critical" if len(reasons) > 1 else "warning" if reasons else "normal"
        return {
            "level": level,
            "signals": reasons,
            "connection_scan_available": connection_scan_available,
            "tcp_states": states,
            "syn_recv": syn_recv,
            "established": established,
            "cpu_percent": float(cpu_percent),
            "network_bytes_received": int(net_counters.bytes_recv),
            "network_bytes_sent": int(net_counters.bytes_sent),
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
