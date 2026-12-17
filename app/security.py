import hashlib
import secrets
import time
from collections import defaultdict, deque

import bcrypt

_DUMMY = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt()).decode()


def hash_password(pw: str) -> str:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()


def verify_password(pw: str, hashed: str | None) -> bool:
    """hashed 為 None（帳號不存在）時也跑一次 bcrypt，避免用回應時間列舉帳號。"""
    try:
        ok = bcrypt.checkpw(pw.encode(), (hashed or _DUMMY).encode())
    except ValueError:
        return False
    return ok and hashed is not None


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class RateLimiter:
    """依 key（IP）的滑動視窗限制；行程內記憶體（單一 worker）。"""

    def __init__(self, max_hits: int, window: int):
        self.max, self.window = max_hits, window
        self._hits: dict[str, deque] = defaultdict(deque)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        if len(self._hits) > 5000:  # 清掉過期 key，避免記憶體成長
            for k in [k for k, q in self._hits.items() if not q or now - q[-1] > self.window]:
                del self._hits[k]
        q = self._hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.max:
            return False
        q.append(now)
        return True
