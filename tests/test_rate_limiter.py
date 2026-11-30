import unittest
import time
from src.rate_limiter import TokenBucket, RateLimiter

class TestRateLimiter(unittest.TestCase):
    def test_token_bucket_burst_and_exhaustion(self):
        # 2 tokens per sec, capacity 3
        bucket = TokenBucket(rate_per_sec=2.0, capacity=3)

        # First 3 tokens should succeed (burst)
        self.assertTrue(bucket.consume(1.0)[0])
        self.assertTrue(bucket.consume(1.0)[0])
        self.assertTrue(bucket.consume(1.0)[0])

        # 4th request should fail immediately
        allowed, remaining, retry_after = bucket.consume(1.0)
        self.assertFalse(allowed)
        self.assertGreater(retry_after, 0.0)

    def test_token_bucket_refill(self):
        bucket = TokenBucket(rate_per_sec=10.0, capacity=2)
        bucket.consume(1.0)
        bucket.consume(1.0)
        self.assertFalse(bucket.consume(1.0)[0])

        # Sleep 0.25s -> should refill ~2.5 tokens (capped at capacity 2)
        time.sleep(0.25)
        self.assertTrue(bucket.consume(1.0)[0])

    def test_rate_limiter_anonymous_vs_api_key_tiers(self):
        limiter = RateLimiter()
        client_ip = "192.168.1.100"

        # Anonymous IP
        allowed, headers = limiter.check_rate_limit(client_ip)
        self.assertTrue(allowed)
        self.assertEqual(headers["X-RateLimit-Tier"], "ANONYMOUS_IP")

        # Free API Key Tier (Capacity 5)
        free_key = {"key": "test_free_key", "tier": "FREE", "is_active": 1}
        for _ in range(5):
            allowed, headers = limiter.check_rate_limit(client_ip, api_key_info=free_key)
            self.assertTrue(allowed)
            self.assertEqual(headers["X-RateLimit-Tier"], "FREE")

        # 6th request should be blocked
        allowed, headers = limiter.check_rate_limit(client_ip, api_key_info=free_key)
        self.assertFalse(allowed)
        self.assertIn("Retry-After", headers)

if __name__ == '__main__':
    unittest.main()
