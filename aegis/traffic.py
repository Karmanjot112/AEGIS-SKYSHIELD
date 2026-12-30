from collections import deque
from threading import Lock
from time import monotonic

class RateWindow:
    def __init__(self, window_seconds=10):
        self.window = window_seconds
        self.events = deque()
        self.lock = Lock()
    def add(self, amount=1):
        now = monotonic()
        with self.lock:
            self.events.append((now, amount))
            while self.events and now - self.events[0][0] > self.window: self.events.popleft()
            return sum(n for _, n in self.events)

class Detector:
    """Observe application-provided counters; thresholds are advisory, not auto-block rules."""
    def __init__(self, threshold=500): self.window, self.threshold = RateWindow(), threshold
    def observe(self, count=1):
        rate = self.window.add(count)
        return {'requests_in_window': rate, 'threshold': self.threshold, 'level': 'warning' if rate >= self.threshold else 'normal', 'action': 'alert_only'}
