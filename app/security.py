import secrets
import time
from collections import defaultdict, deque

import bcrypt
from itsdangerous import BadSignature, URLSafeTimedSerializer


def hash_password(pw: str) -> str:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()


def verify_password(pw: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(pw.encode(), hashed.encode())
    except ValueError:
        return False


class RateLimiter:
    """依 key（IP）的滑動視窗限制；行程內記憶體（單一 worker）。"""

    def __init__(self, max_hits: int, window: int):
        self.max, self.window = max_hits, window
        self._hits: dict[str, deque] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        q = self._hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.max:
            return False
        q.append(now)
        return True


class SessionCodec:
    def __init__(self, secret: str, max_age: int):
        self.s = URLSafeTimedSerializer(secret, salt="intake-session")
        self.max_age = max_age

    def encode(self, uid: int) -> tuple[str, str]:
        csrf = secrets.token_urlsafe(24)
        return self.s.dumps({"uid": uid, "csrf": csrf}), csrf

    def decode(self, token: str | None):
        if not token:
            return None
        try:
            return self.s.loads(token, max_age=self.max_age)
        except BadSignature:
            return None
