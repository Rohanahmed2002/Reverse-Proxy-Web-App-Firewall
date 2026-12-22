"""
Active-response layer (the "containment" step, inspired by EDR):
  - strikes -> temporary IP ban
  - per-IP rate limiting (stricter on login POSTs)
  - 404-flood detection (directory/path scanners)
All state is in memory, which is fine for a lab project.
"""
import re
import threading
import time
from collections import defaultdict, deque

LOGIN_RE = re.compile(r"login|signin|sign-in|auth", re.I)


class Defense:
    def __init__(self, rate_limit=120, login_limit=10, ban_strikes=5,
                 strike_window=60, ban_seconds=120, notfound_limit=15):
        self.rate_limit = rate_limit          # requests / minute / IP
        self.login_limit = login_limit        # login POSTs / minute / IP
        self.ban_strikes = ban_strikes        # blocked requests within window -> ban
        self.strike_window = strike_window
        self.ban_seconds = ban_seconds
        self.notfound_limit = notfound_limit  # 404 responses / minute / IP -> ban
        self._lock = threading.Lock()
        self._bans = {}
        self._strikes = defaultdict(deque)
        self._reqs = defaultdict(deque)
        self._login = defaultdict(deque)
        self._404 = defaultdict(deque)

    @staticmethod
    def _hit(dq, now, window):
        dq.append(now)
        while dq and now - dq[0] > window:
            dq.popleft()
        return len(dq)

    # ---- bans
    def ban(self, ip, reason):
        with self._lock:
            self._bans[ip] = (time.time() + self.ban_seconds, reason)
            self._strikes[ip].clear()

    def is_banned(self, ip) -> int:
        """Seconds of ban remaining (0 = not banned)."""
        with self._lock:
            entry = self._bans.get(ip)
            if not entry:
                return 0
            left = entry[0] - time.time()
            if left <= 0:
                del self._bans[ip]
                return 0
            return int(left) + 1

    # ---- detectors that feed the ban logic
    def strike(self, ip) -> bool:
        """Record a blocked request. True if the IP has now earned a ban."""
        with self._lock:
            return self._hit(self._strikes[ip], time.time(), self.strike_window) >= self.ban_strikes

    def not_found(self, ip) -> bool:
        """Record a 404 from upstream. True if it looks like a path scanner."""
        with self._lock:
            return self._hit(self._404[ip], time.time(), 60) >= self.notfound_limit

    def rate_check(self, ip, method, path):
        """Return 'login', 'global' or None."""
        now = time.time()
        with self._lock:
            if method == "POST" and LOGIN_RE.search(path):
                if self._hit(self._login[ip], now, 60) > self.login_limit:
                    return "login"
            if self._hit(self._reqs[ip], now, 60) > self.rate_limit:
                return "global"
        return None
