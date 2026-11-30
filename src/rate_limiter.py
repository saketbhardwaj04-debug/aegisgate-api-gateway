import time
import threading
from typing import Dict, Tuple, Optional
from src.config import config

class TokenBucket:
    """
    Thread-safe implementation of the classic Token-Bucket algorithm.
    Allows bursts up to 'capacity', while strictly enforcing average refill 'rate'.
    """
    def __init__(self, rate_per_sec: float, capacity: int):
        self.rate = float(rate_per_sec)
        self.capacity = float(capacity)
        self.tokens = float(capacity)
        self.last_refill = time.time()
        self.lock = threading.Lock()

    def consume(self, tokens_to_consume: float = 1.0) -> Tuple[bool, float, float]:
        """
        Attempts to consume tokens.
        Returns:
            (allowed: bool, remaining_tokens: float, retry_after_sec: float)
        """
        with self.lock:
            now = time.time()
            elapsed = max(0.0, now - self.last_refill)
            self.last_refill = now

            # Mathematical refill: tokens += elapsed * rate
            self.tokens = min(self.capacity, self.tokens + (elapsed * self.rate))

            if self.tokens >= tokens_to_consume:
                self.tokens -= tokens_to_consume
                return True, self.tokens, 0.0
            else:
                deficit = tokens_to_consume - self.tokens
                retry_after = round(deficit / self.rate, 2)
                return False, self.tokens, max(0.1, retry_after)

class RateLimiter:
    """
    Multi-tier distributed-ready Rate Limiter.
    Evaluates:
      1. API Key Quota (Free, Pro, Enterprise tiers)
      2. Client IP Quota (Global anonymous traffic)
    """
    def __init__(self):
        self._buckets: Dict[str, TokenBucket] = {}
        self._lock = threading.Lock()

    def _get_bucket(self, identifier: str, rate: float, capacity: int) -> TokenBucket:
        with self._lock:
            if identifier not in self._buckets:
                self._buckets[identifier] = TokenBucket(rate, capacity)
            return self._buckets[identifier]

    def check_rate_limit(self, client_ip: str, api_key_info: Optional[Dict] = None) -> Tuple[bool, Dict[str, str]]:
        """
        Evaluates rate limits for the request.
        Returns:
            (allowed: bool, headers: Dict[str, str])
        """
        if api_key_info and api_key_info.get("is_active"):
            tier_name = api_key_info.get("tier", "FREE").upper()
            tier_cfg = config.TIERS.get(tier_name, config.TIERS["FREE"])
            rate = tier_cfg["rate"]
            capacity = tier_cfg["capacity"]
            bucket_id = f"key:{api_key_info['key']}"
        else:
            tier_name = "ANONYMOUS_IP"
            rate = config.DEFAULT_RATE_LIMIT_RPS
            capacity = config.DEFAULT_BURST_CAPACITY
            bucket_id = f"ip:{client_ip}"

        bucket = self._get_bucket(bucket_id, rate, capacity)
        allowed, remaining, retry_after = bucket.consume(1.0)

        headers = {
            "X-RateLimit-Tier": tier_name,
            "X-RateLimit-Limit": str(int(capacity)),
            "X-RateLimit-Remaining": str(max(0, int(remaining))),
            "X-RateLimit-Reset": str(retry_after if not allowed else 0)
        }

        if not allowed:
            headers["Retry-After"] = str(int(retry_after) + 1)

        return allowed, headers

    def reset(self):
        with self._lock:
            self._buckets.clear()

rate_limiter = RateLimiter()
