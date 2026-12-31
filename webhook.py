"""Minimal signed webhook admission policy."""
import hashlib
import hmac
import time


def signature(secret: bytes, timestamp: int, body: bytes) -> str:
    payload = str(timestamp).encode("ascii") + b"." + body
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


def verify(secret: bytes, timestamp: int, body: bytes, supplied: str,
           *, now: int | None = None, window: int = 300) -> bool:
    if window < 0 or not secret:
        return False
    now = int(time.time()) if now is None else now
    if abs(now - timestamp) > window:
        return False
    return hmac.compare_digest(signature(secret, timestamp, body), supplied)


class Inbox:
    """Single-process bounded replay cache; not persistent or thread-safe."""
    def __init__(self, window: int = 300):
        if window <= 0:
            raise ValueError("window must be positive")
        self.window = window
        self.seen: dict[str, int] = {}

    def accept(self, delivery_id: str, secret: bytes, timestamp: int,
               body: bytes, supplied: str, *, now: int | None = None) -> bool:
        now = int(time.time()) if now is None else now
        if not delivery_id or not verify(secret, timestamp, body, supplied,
                                         now=now, window=self.window):
            return False
        self.seen = {k: expiry for k, expiry in self.seen.items() if expiry >= now}
        # Bind the signed content as well as the caller-provided identifier.
        key = signature(secret, timestamp, body)
        if key in self.seen or "id:" + delivery_id in self.seen:
            return False
        self.seen[key] = timestamp + self.window
        self.seen["id:" + delivery_id] = now + 2 * self.window
        return True
