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


class FailureLimiter:
    """只計「失敗」的滑動視窗（行程內記憶體，重啟歸零）。

    blocked(key)：目前失敗數是否已達上限（只檢查、不計數）；fail(key)：記一次失敗。
    被封鎖期間的請求不再計數，所以封鎖會在視窗過後自然解除。
    """

    def __init__(self, max_hits: int, window: int):
        self.max, self.window = max_hits, window
        self._hits: dict[str, deque] = defaultdict(deque)

    def _prune(self, key: str, now: float) -> deque:
        q = self._hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        return q

    def blocked(self, key: str) -> bool:
        if self.max <= 0:
            return False
        return len(self._prune(key, time.monotonic())) >= self.max

    def fail(self, key: str) -> None:
        now = time.monotonic()
        if len(self._hits) > 5000:  # 清掉過期 key，避免記憶體成長
            for k in [k for k, q in self._hits.items() if not q or now - q[-1] > self.window]:
                del self._hits[k]
        self._prune(key, now).append(now)
