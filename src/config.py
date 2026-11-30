import os
from dataclasses import dataclass

@dataclass
class GatewayConfig:
    GATEWAY_HOST: str = os.getenv("AEGIS_HOST", "127.0.0.1")
    GATEWAY_PORT: int = int(os.getenv("AEGIS_PORT", "8080"))
    DATABASE_PATH: str = os.getenv("AEGIS_DB_PATH", "aegis_gateway.db")

    # Mock Upstream Microservices
    USERS_SERVICE_PORT: int = 8081
    CATALOG_SERVICE_PORT: int = 8082

    # Global Rate Limiting Defaults (Tokens per second & Bucket Capacity)
    DEFAULT_RATE_LIMIT_RPS: float = 5.0      # Refill: 5 tokens/second
    DEFAULT_BURST_CAPACITY: int = 10         # Bucket holds up to 10 tokens

    # API Key Tiers (rate per second, burst capacity)
    TIERS = {
        "FREE": {"rate": 2.0, "capacity": 5},          # 2 req/s, burst 5
        "PRO": {"rate": 20.0, "capacity": 50},        # 20 req/s, burst 50
        "ENTERPRISE": {"rate": 100.0, "capacity": 200} # 100 req/s, burst 200
    }

    # Threat Shield Security Thresholds
    BLOCK_MALICIOUS_PAYLOADS: bool = True
    MAX_ANOMALOUS_BURST_PER_SEC: int = 25     # >25 req/sec from single IP triggers anomaly quarantine
    QUARANTINE_DURATION_SEC: float = 60.0     # 60s temporary IP ban

config = GatewayConfig()
