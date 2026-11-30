# AegisGate: Distributed API Gateway, Token-Bucket Rate Limiter & Threat Shield

AegisGate is a high-throughput Layer 7 API Gateway and Reverse Proxy built for cloud microservices. It combines a mathematically verified Token-Bucket rate limiter, an automated L7 Threat Shield, and a real-time SecOps developer dashboard to protect downstream backends from traffic surges, brute-force attacks, and application-layer exploits.

---

## 🏛️ Architecture & System Design

```
                     Incoming Client Traffic (HTTP Requests)
                                       │
                                       ▼
                     ┌──────────────────────────────────┐
                     │          AegisGate Proxy         │
                     └─────────────────┬────────────────┘
                                       │
            ┌──────────────────────────┴──────────────────────────┐
            ▼                                                     ▼
┌───────────────────────────────┐               ┌───────────────────────────────────┐
│       L7 Threat Shield        │               │     Token-Bucket Rate Limiter     │
│ - SQL Injection (SQLi)        │               │ - Continuous Mathematical Refill  │
│ - Cross-Site Scripting (XSS)  │               │ - Tier Quotas (Free, Pro, Ent)    │
│ - Scanner / Malicious Bots    │               │ - Header: X-RateLimit-Remaining   │
│ - Anomaly Velocity Quarantine │               │ - 429 Too Many Requests Handling  │
└───────────────┬───────────────┘               └─────────────────┬─────────────────┘
                │ (Passed)                                        │ (Allowed)
                └──────────────────────┬──────────────────────────┘
                                       │
                                       ▼
                     ┌──────────────────────────────────┐
                     │       Reverse Proxy Router       │
                     │  - Longest Prefix Matching       │
                     │  - Round-Robin Load Balancing    │
                     │  - Header Enrichment & Latency   │
                     └─────────────────┬────────────────┘
                                       │
                     ┌─────────────────┴─────────────────┐
                     ▼                                   ▼
          ┌─────────────────────┐             ┌─────────────────────┐
          │   Users Service     │             │   Catalog Service   │
          │   (Port 8081)       │             │   (Port 8082)       │
          └─────────────────────┘             └─────────────────────┘
```

---

## ⚡ Core Capabilities

1. **Token-Bucket Concurrency Engine:**
   - Implements thread-safe token consumption with continuous time-based refill:
     $$\text{tokens}(t) = \min(\text{capacity}, \text{tokens}(t_{\text{last}}) + (t - t_{\text{last}}) \times \text{rate})$$
   - Prevents starvation while allowing burst tolerance for traffic spikes.
   - Emits standard rate-limiting headers: `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `Retry-After`.

2. **L7 Threat Shield & Anomaly Defense:**
   - Inspects URL query paths, request bodies, and headers in real time.
   - Intercepts SQL Injection patterns (`UNION SELECT`, `' OR '1'='1`, `DROP TABLE`).
   - Blocks XSS script injections and directory traversal exploits.
   - Detects abnormal velocity spikes and automatically quarantines abusive IPs.

3. **Multi-Tier API Key Management:**
   - Supports tiered consumer quotas:
     - **Anonymous IP:** 5 req/s (burst 10)
     - **Free Tier:** 2 req/s (burst 5)
     - **Pro Tier:** 20 req/s (burst 50)
     - **Enterprise Tier:** 100 req/s (burst 200)

4. **Dynamic Reverse Proxy & Load Balancing:**
   - Longest-prefix route matching with prefix stripping.
   - Round-robin upstream target rotation and header enrichment (`X-Request-ID`, `X-Forwarded-For`, `X-Aegis-Latency-Ms`).

5. **Self-Contained Mock Upstreams & Interactive SecOps UI:**
   - Embedded microservices on ports 8081 and 8082 enable immediate out-of-the-box testing without external dependencies.
   - Interactive developer console to simulate normal requests, burst rate-limit tests, and security attack vectors.

---

## 📁 Repository Structure

```
├── run.py                 # 1-click startup runner
├── Dockerfile             # Container definition
├── docker-compose.yml     # Multi-container orchestration
├── requirements.txt       # Optional development packages
├── src/
│   ├── config.py          # Port configs, tiers, and security thresholds
│   ├── db.py              # SQLite WAL persistent storage for keys & logs
│   ├── rate_limiter.py    # Token-Bucket algorithm & tier validator
│   ├── threat_shield.py   # L7 attack signatures & anomaly quarantine
│   ├── proxy.py           # HTTP reverse proxy & load balancer
│   ├── mock_services.py   # Embedded Users & Catalog microservices
│   ├── server.py          # Gateway server, admin APIs, and request pipeline
│   └── static/            # SecOps dashboard (HTML, CSS, JS)
└── tests/
    ├── test_rate_limiter.py
    ├── test_threat_shield.py
    ├── test_proxy.py
    └── test_api_keys.py
```

---

## 🚀 Running the Project

### 1. Start the Gateway & Mock Microservices
```bash
python run.py
```

Access the interfaces:
- **SecOps & Gateway Dashboard:** http://127.0.0.1:8080/
- **Proxied Users Route:** http://127.0.0.1:8080/api/v1/users
- **Proxied Catalog Route:** http://127.0.0.1:8080/api/v1/catalog

### 2. Run Automated Test Suite
Execute the 12 unit and integration tests:
```bash
python -m unittest discover tests
```

---

## 📤 Pushing to GitHub

```bash
git add .
git commit -m "feat: complete AegisGate distributed API gateway with rate limiting and threat shield"
git branch -M main
git remote add origin https://github.com/<your-username>/<your-repo-name>.git
git push -u origin main
```
