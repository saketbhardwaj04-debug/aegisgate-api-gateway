import sqlite3
import json
import time
import threading
from typing import Dict, List, Optional, Any
from src.config import config

class GatewayDatabase:
    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or config.DATABASE_PATH
        self._local = threading.local()
        self._init_schema()

    def get_connection(self) -> sqlite3.Connection:
        if not hasattr(self._local, "conn") or self._local.conn is None:
            self._local.conn = sqlite3.connect(self.db_path, check_same_thread=False)
            self._local.conn.row_factory = sqlite3.Row
            self._local.conn.execute("PRAGMA journal_mode=WAL;")
        return self._local.conn

    def close(self):
        if hasattr(self._local, "conn") and self._local.conn is not None:
            self._local.conn.close()
            self._local.conn = None

    def _init_schema(self):
        conn = self.get_connection()
        with conn:
            conn.executescript("""
            CREATE TABLE IF NOT EXISTS api_keys (
                key TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                tier TEXT NOT NULL DEFAULT 'FREE', -- FREE, PRO, ENTERPRISE
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS routes (
                id TEXT PRIMARY KEY,
                prefix TEXT UNIQUE NOT NULL,
                targets TEXT NOT NULL, -- JSON array of upstream URLs
                strip_prefix INTEGER NOT NULL DEFAULT 0,
                created_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS threat_logs (
                id TEXT PRIMARY KEY,
                client_ip TEXT NOT NULL,
                attack_type TEXT NOT NULL, -- SQLI, XSS, PATH_TRAVERSAL, ANOMALY_BURST, MALICIOUS_BOT
                severity TEXT NOT NULL,    -- LOW, MEDIUM, HIGH, CRITICAL
                endpoint TEXT NOT NULL,
                details TEXT NOT NULL,
                timestamp REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS traffic_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                total_requests INTEGER NOT NULL,
                rate_limited INTEGER NOT NULL,
                threats_blocked INTEGER NOT NULL,
                avg_latency_ms REAL NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_threat_logs_ts ON threat_logs(timestamp);
            CREATE INDEX IF NOT EXISTS idx_routes_prefix ON routes(prefix);
            """)

    # --- API Keys ---
    def create_api_key(self, key: str, name: str, tier: str) -> Dict[str, Any]:
        conn = self.get_connection()
        now = time.time()
        with conn:
            conn.execute(
                "INSERT INTO api_keys (key, name, tier, is_active, created_at) VALUES (?, ?, ?, 1, ?)",
                (key, name, tier, now)
            )
        return self.get_api_key(key)

    def get_api_key(self, key: str) -> Optional[Dict[str, Any]]:
        conn = self.get_connection()
        cur = conn.execute("SELECT * FROM api_keys WHERE key = ?", (key,))
        row = cur.fetchone()
        return dict(row) if row else None

    def list_api_keys(self) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        cur = conn.execute("SELECT * FROM api_keys ORDER BY created_at DESC")
        return [dict(r) for r in cur.fetchall()]

    def delete_api_key(self, key: str) -> bool:
        conn = self.get_connection()
        with conn:
            cur = conn.execute("DELETE FROM api_keys WHERE key = ?", (key,))
            return cur.rowcount > 0

    # --- Routes ---
    def set_route(self, route_id: str, prefix: str, targets: List[str], strip_prefix: bool = False) -> Dict[str, Any]:
        conn = self.get_connection()
        now = time.time()
        with conn:
            conn.execute("""
                INSERT INTO routes (id, prefix, targets, strip_prefix, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(prefix) DO UPDATE SET targets=excluded.targets, strip_prefix=excluded.strip_prefix
            """, (route_id, prefix, json.dumps(targets), 1 if strip_prefix else 0, now))
        return self.get_route(prefix)

    def get_route(self, prefix: str) -> Optional[Dict[str, Any]]:
        conn = self.get_connection()
        cur = conn.execute("SELECT * FROM routes WHERE prefix = ?", (prefix,))
        row = cur.fetchone()
        if not row:
            return None
        res = dict(row)
        res["targets"] = json.loads(res["targets"])
        res["strip_prefix"] = bool(res["strip_prefix"])
        return res

    def list_routes(self) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        cur = conn.execute("SELECT * FROM routes ORDER BY prefix ASC")
        results = []
        for r in cur.fetchall():
            item = dict(r)
            item["targets"] = json.loads(item["targets"])
            item["strip_prefix"] = bool(item["strip_prefix"])
            results.append(item)
        return results

    # --- Threat Logging ---
    def log_threat(self, log_id: str, client_ip: str, attack_type: str, severity: str, endpoint: str, details: str):
        conn = self.get_connection()
        now = time.time()
        with conn:
            conn.execute("""
                INSERT INTO threat_logs (id, client_ip, attack_type, severity, endpoint, details, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (log_id, client_ip, attack_type, severity, endpoint, details, now))

    def list_threat_logs(self, limit: int = 50) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        cur = conn.execute("SELECT * FROM threat_logs ORDER BY timestamp DESC LIMIT ?", (limit,))
        return [dict(r) for r in cur.fetchall()]

    def get_stats(self) -> Dict[str, Any]:
        conn = self.get_connection()
        threat_count = conn.execute("SELECT COUNT(*) as count FROM threat_logs").fetchone()["count"]
        key_count = conn.execute("SELECT COUNT(*) as count FROM api_keys").fetchone()["count"]
        route_count = conn.execute("SELECT COUNT(*) as count FROM routes").fetchone()["count"]
        return {
            "threats_blocked": threat_count,
            "active_api_keys": key_count,
            "registered_routes": route_count
        }
