import unittest
from src.threat_shield import ThreatShield

class TestThreatShield(unittest.TestCase):
    def setUp(self):
        self.shield = ThreatShield()
        self.ip = "10.0.0.42"

    def test_benign_requests_pass(self):
        safe, _ = self.shield.inspect_request(
            client_ip=self.ip,
            method="GET",
            path="/api/v1/products?category=electronics&sort=asc",
            headers={"user-agent": "Mozilla/5.0"}
        )
        self.assertTrue(safe)

    def test_sqli_detection(self):
        sqli_paths = [
            "/api/v1/users?id=1' UNION SELECT username, password FROM users --",
            "/api/v1/items?search=' OR '1'='1",
            "/api/v1/orders?ref=10; DROP TABLE orders; --"
        ]
        for p in sqli_paths:
            safe, threat = self.shield.inspect_request(
                client_ip=self.ip,
                method="GET",
                path=p,
                headers={}
            )
            self.assertFalse(safe)
            self.assertEqual(threat["attack_type"], "SQLI")

    def test_xss_detection(self):
        safe, threat = self.shield.inspect_request(
            client_ip=self.ip,
            method="POST",
            path="/api/v1/comments",
            headers={},
            body_text='{"comment": "<script>alert(document.cookie)</script>"}'
        )
        self.assertFalse(safe)
        self.assertEqual(threat["attack_type"], "XSS")

    def test_path_traversal_detection(self):
        safe, threat = self.shield.inspect_request(
            client_ip=self.ip,
            method="GET",
            path="/files?doc=../../../../etc/passwd",
            headers={}
        )
        self.assertFalse(safe)
        self.assertEqual(threat["attack_type"], "PATH_TRAVERSAL")

    def test_scanner_user_agent_block(self):
        safe, threat = self.shield.inspect_request(
            client_ip=self.ip,
            method="GET",
            path="/api/v1/users",
            headers={"user-agent": "sqlmap/1.7#stable"}
        )
        self.assertFalse(safe)
        self.assertEqual(threat["attack_type"], "MALICIOUS_BOT")

    def test_anomaly_velocity_quarantine(self):
        ip = "192.168.10.99"
        # Fire more than MAX_ANOMALOUS_BURST_PER_SEC in 1 second
        for _ in range(25):
            self.shield.inspect_request(client_ip=ip, method="GET", path="/api", headers={})

        # 26th request triggers velocity anomaly and quarantine
        safe, threat = self.shield.inspect_request(client_ip=ip, method="GET", path="/api", headers={})
        self.assertFalse(safe)
        self.assertIn("ANOMALY_BURST", threat["attack_type"])

if __name__ == '__main__':
    unittest.main()
