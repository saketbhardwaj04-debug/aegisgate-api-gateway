import re
import time
import threading
from typing import Dict, Any, Tuple, Optional
from collections import defaultdict
from src.config import config

class ThreatShield:
    """
    L7 Web Application Threat Shield & Anomaly Detection Engine.
    Inspects request URLs, query parameters, headers, and request bodies for:
      - SQL Injection (SQLi)
      - Cross-Site Scripting (XSS)
      - Path Traversal
      - Known Malicious Vulnerability Scanners & Bots
      - Velocity Burst Anomalies (DDoS & Brute Force)
    """

    SQLI_PATTERNS = [
        re.compile(r"(\b(UNION(\s+ALL)?|SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|EXEC|TRUNCATE)\b)", re.IGNORECASE),
        re.compile(r"('|\")?\s*(OR|AND)\s+('?\w+'?|\d+)\s*=\s*('?\w+'?|\d+)", re.IGNORECASE),
        re.compile(r"(--|#|\/\*).*$", re.IGNORECASE | re.MULTILINE),
        re.compile(r"(\bWAITFOR\s+DELAY\b|\bSLEEP\(\d+\)|\bBENCHMARK\b)", re.IGNORECASE)
    ]

    XSS_PATTERNS = [
        re.compile(r"<script.*?>.*?</script>", re.IGNORECASE | re.DOTALL),
        re.compile(r"javascript:\s*", re.IGNORECASE),
        re.compile(r"onload\s*=\s*['\"].*?['\"]", re.IGNORECASE),
        re.compile(r"<img\s+.*?onerror\s*=", re.IGNORECASE),
        re.compile(r"<iframe.*?>", re.IGNORECASE)
    ]

    PATH_TRAVERSAL_PATTERNS = [
        re.compile(r"(\.\./|\.\.\\)", re.IGNORECASE),
        re.compile(r"(/etc/passwd|/windows/win\.ini|/boot\.ini)", re.IGNORECASE)
    ]

    BAD_USER_AGENTS = [
        re.compile(r"(sqlmap|nikto|havij|acunetix|masscan|zgrab|nmap|dirbuster)", re.IGNORECASE)
    ]

    def __init__(self):
        # Sliding window for velocity anomaly detection: ip -> list of timestamps
        self._ip_request_timestamps = defaultdict(list)
        # Quarantined IPs: ip -> ban_expiry_timestamp
        self._quarantined_ips: Dict[str, float] = {}
        self._lock = threading.Lock()

    def inspect_request(self, client_ip: str, method: str, path: str,
                        headers: Dict[str, str], body_text: Optional[str] = None) -> Tuple[bool, Optional[Dict[str, Any]]]:
        """
        Inspects incoming request.
        Returns:
            (is_safe: bool, threat_info: Optional[Dict])
        """
        now = time.time()

        # 1. Check if IP is currently quarantined
        with self._lock:
            if client_ip in self._quarantined_ips:
                if now < self._quarantined_ips[client_ip]:
                    remaining = int(self._quarantined_ips[client_ip] - now)
                    return False, {
                        "attack_type": "IP_QUARANTINE_ACTIVE",
                        "severity": "HIGH",
                        "details": f"Client IP is quarantined due to automated threat shield trigger. Ban expires in {remaining}s."
                    }
                else:
                    del self._quarantined_ips[client_ip]

        # 2. Check Velocity Anomaly (DDoS / Brute Force trigger)
        with self._lock:
            timestamps = self._ip_request_timestamps[client_ip]
            # Keep only timestamps in last 1 second
            self._ip_request_timestamps[client_ip] = [t for t in timestamps if now - t <= 1.0]
            self._ip_request_timestamps[client_ip].append(now)

            if len(self._ip_request_timestamps[client_ip]) > config.MAX_ANOMALOUS_BURST_PER_SEC:
                # Trip quarantine
                self._quarantined_ips[client_ip] = now + config.QUARANTINE_DURATION_SEC
                return False, {
                    "attack_type": "ANOMALY_BURST",
                    "severity": "CRITICAL",
                    "details": f"Anomalous traffic burst detected ({len(self._ip_request_timestamps[client_ip])} req/s). IP placed in {config.QUARANTINE_DURATION_SEC}s quarantine."
                }

        # 3. User-Agent Scanner Inspection
        user_agent = headers.get("user-agent", "")
        for pattern in self.BAD_USER_AGENTS:
            if pattern.search(user_agent):
                return False, {
                    "attack_type": "MALICIOUS_BOT",
                    "severity": "HIGH",
                    "details": f"Identified hostile automated scanner user-agent: {user_agent}"
                }

        # 4. Deep Inspection of Path, Query String, and Body
        target_payload = f"{path} {body_text or ''}"

        # SQL Injection Check
        for pattern in self.SQLI_PATTERNS:
            match = pattern.search(target_payload)
            if match:
                return False, {
                    "attack_type": "SQLI",
                    "severity": "CRITICAL",
                    "details": f"SQL Injection signature detected: '{match.group(0)}'"
                }

        # XSS Check
        for pattern in self.XSS_PATTERNS:
            match = pattern.search(target_payload)
            if match:
                return False, {
                    "attack_type": "XSS",
                    "severity": "HIGH",
                    "details": f"Cross-Site Scripting signature detected: '{match.group(0)}'"
                }

        # Path Traversal Check
        for pattern in self.PATH_TRAVERSAL_PATTERNS:
            match = pattern.search(target_payload)
            if match:
                return False, {
                    "attack_type": "PATH_TRAVERSAL",
                    "severity": "HIGH",
                    "details": f"Directory traversal pattern detected: '{match.group(0)}'"
                }

        return True, None

    def get_quarantined_ips(self) -> Dict[str, float]:
        with self._lock:
            now = time.time()
            return {ip: round(exp - now, 1) for ip, exp in self._quarantined_ips.items() if exp > now}

    def unquarantine_ip(self, ip: str):
        with self._lock:
            if ip in self._quarantined_ips:
                del self._quarantined_ips[ip]

threat_shield = ThreatShield()
