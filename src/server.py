import http.server
import socketserver
import json
import urllib.parse
import os
import uuid
import time
from typing import Dict, Any

from src.config import config
from src.db import GatewayDatabase
from src.rate_limiter import rate_limiter
from src.threat_shield import threat_shield
from src.proxy import ReverseProxy
from src.mock_services import mock_services

db = GatewayDatabase()
proxy = ReverseProxy(db)

# Live gateway telemetry state
telemetry = {
    "total_requests": 0,
    "successful_requests": 0,
    "rate_limited_count": 0,
    "threats_blocked_count": 0,
    "total_latency_sum": 0.0
}

class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True

class AegisGatewayHandler(http.server.BaseHTTPRequestHandler):
    def _send_json(self, status: int, data: Any, extra_headers: Dict[str, str] = None):
        body = json.dumps(data, indent=2).encode('utf-8')
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-API-Key, Authorization")
        self.send_header("X-Aegis-Gateway", "AegisGate-L7-v1.0")

        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, str(v))

        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> bytes:
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length) if length > 0 else b""

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-API-Key, Authorization")
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        # 1. Static Dashboard & Assets
        if path == "/" or path == "/index.html":
            self._serve_static("index.html", "text/html")
            return
        elif path.startswith("/static/"):
            filename = path[len("/static/"):]
            ctype = "text/css" if filename.endswith(".css") else "application/javascript" if filename.endswith(".js") else "text/plain"
            self._serve_static(filename, ctype)
            return

        # 2. SecOps Admin APIs
        if path.startswith("/aegis/api/"):
            self._handle_admin_get(path)
            return

        # 3. Proxied Traffic through Rate Limiter & Threat Shield
        self._handle_proxied_request("GET", b"")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        body = self._read_body()

        if path.startswith("/aegis/api/"):
            self._handle_admin_post(path, body)
            return

        self._handle_proxied_request("POST", body)

    def do_DELETE(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path.startswith("/aegis/api/keys/"):
            key = path.split("/")[4]
            success = db.delete_api_key(key)
            self._send_json(200 if success else 404, {"success": success})
            return
        self._send_json(404, {"error": "Route Not Found"})

    # --- Gateway Pipeline: Threat Shield -> Rate Limiter -> Reverse Proxy ---
    def _handle_proxied_request(self, method: str, body_bytes: bytes):
        client_ip = self.client_address[0]
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        body_str = body_bytes.decode('utf-8', errors='ignore') if body_bytes else None

        # Headers dict
        headers_dict = {k.lower(): v for k, v in self.headers.items()}
        telemetry["total_requests"] += 1

        # Phase 1: L7 Threat Shield Inspection
        is_safe, threat_info = threat_shield.inspect_request(
            client_ip=client_ip,
            method=method,
            path=self.path,
            headers=headers_dict,
            body_text=body_str
        )

        if not is_safe:
            telemetry["threats_blocked_count"] += 1
            log_id = f"thr_{uuid.uuid4().hex[:10]}"
            db.log_threat(
                log_id=log_id,
                client_ip=client_ip,
                attack_type=threat_info["attack_type"],
                severity=threat_info["severity"],
                endpoint=self.path,
                details=threat_info["details"]
            )
            self._send_json(403, {
                "error": "Forbidden - Threat Shield Triggered",
                "attack_type": threat_info["attack_type"],
                "severity": threat_info["severity"],
                "incident_id": log_id,
                "message": threat_info["details"]
            })
            return

        # Phase 2: Multi-Tier Token-Bucket Rate Limiter
        api_key = self.headers.get("X-API-Key") or self.headers.get("Authorization", "").replace("Bearer ", "").strip()
        key_info = db.get_api_key(api_key) if api_key else None

        allowed, rl_headers = rate_limiter.check_rate_limit(client_ip=client_ip, api_key_info=key_info)

        if not allowed:
            telemetry["rate_limited_count"] += 1
            self._send_json(429, {
                "error": "Too Many Requests",
                "message": f"Rate limit exceeded for tier '{rl_headers.get('X-RateLimit-Tier')}'. Please throttle requests.",
                "retry_after_seconds": rl_headers.get("Retry-After", "1")
            }, extra_headers=rl_headers)
            return

        # Phase 3: Route Matching & Reverse Proxy Forwarding
        match_res = proxy.match_route(path)
        if not match_res:
            self._send_json(404, {
                "error": "No matching upstream route found in Gateway",
                "path": path,
                "available_routes": [r["prefix"] for r in db.list_routes()]
            }, extra_headers=rl_headers)
            return

        route, sub_path = match_res
        upstream_status, resp_body, resp_headers, latency_ms = proxy.forward_request(
            route=route,
            sub_path=sub_path,
            method=method,
            incoming_headers=self.headers,
            body_bytes=body_bytes,
            client_ip=client_ip
        )

        telemetry["successful_requests"] += 1
        telemetry["total_latency_sum"] += latency_ms

        # Forward response back to client with gateway enrichment headers
        self.send_response(upstream_status)
        for k, v in resp_headers.items():
            if k.lower() not in ("transfer-encoding", "content-length"):
                self.send_header(k, v)

        # Inject Gateway metadata headers
        self.send_header("Content-Length", str(len(resp_body)))
        self.send_header("X-Aegis-Latency-Ms", str(latency_ms))
        for k, v in rl_headers.items():
            self.send_header(k, str(v))
        self.end_headers()
        self.wfile.write(resp_body)

    # --- SecOps Admin APIs ---
    def _handle_admin_get(self, path: str):
        if path == "/aegis/api/stats":
            db_stats = db.get_stats()
            total = telemetry["total_requests"]
            avg_lat = round(telemetry["total_latency_sum"] / max(1, telemetry["successful_requests"]), 2)
            self._send_json(200, {
                "total_requests": total,
                "successful_requests": telemetry["successful_requests"],
                "rate_limited": telemetry["rate_limited_count"],
                "threats_blocked": telemetry["threats_blocked_count"] + db_stats["threats_blocked"],
                "active_api_keys": db_stats["active_api_keys"],
                "registered_routes": db_stats["registered_routes"],
                "avg_latency_ms": avg_lat,
                "quarantined_ips": threat_shield.get_quarantined_ips()
            })
        elif path == "/aegis/api/threats":
            threats = db.list_threat_logs(limit=50)
            self._send_json(200, {"threats": threats})
        elif path == "/aegis/api/keys":
            keys = db.list_api_keys()
            self._send_json(200, {"api_keys": keys})
        elif path == "/aegis/api/routes":
            routes = db.list_routes()
            self._send_json(200, {"routes": routes})
        else:
            self._send_json(404, {"error": "Admin endpoint not found"})

    def _handle_admin_post(self, path: str, body: bytes):
        data = json.loads(body.decode('utf-8')) if body else {}

        if path == "/aegis/api/keys":
            name = data.get("name", "Service Developer")
            tier = data.get("tier", "FREE").upper()
            key = f"aegis_{tier.lower()}_{uuid.uuid4().hex[:16]}"
            new_key = db.create_api_key(key, name, tier)
            self._send_json(201, {"api_key": new_key})

        elif path == "/aegis/api/routes":
            prefix = data.get("prefix")
            targets = data.get("targets", [])
            strip_prefix = bool(data.get("strip_prefix", False))
            if not prefix or not targets:
                self._send_json(400, {"error": "Missing prefix or targets"})
                return
            route_id = f"rt_{uuid.uuid4().hex[:8]}"
            r = db.set_route(route_id, prefix, targets, strip_prefix)
            self._send_json(201, {"route": r})

        elif path == "/aegis/api/unquarantine":
            ip = data.get("ip")
            if ip:
                threat_shield.unquarantine_ip(ip)
                self._send_json(200, {"message": f"IP {ip} removed from quarantine"})
            else:
                self._send_json(400, {"error": "Missing ip"})
        else:
            self._send_json(404, {"error": "Not Found"})

    def _serve_static(self, filename: str, content_type: str):
        filepath = os.path.join(os.path.dirname(__file__), "static", filename)
        if not os.path.exists(filepath):
            self.send_error(404, f"File {filename} not found")
            return
        with open(filepath, "rb") as f:
            content = f.read()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def log_message(self, format, *args):
        pass

def run_gateway(port: int = config.GATEWAY_PORT, host: str = config.GATEWAY_HOST):
    # Start mock microservices (Users: 8081, Catalog: 8082)
    mock_services.start()

    # Pre-seed default routes if empty
    existing_routes = db.list_routes()
    if not existing_routes:
        db.set_route(
            route_id="rt_users",
            prefix="/api/v1/users",
            targets=[f"http://{config.GATEWAY_HOST}:{config.USERS_SERVICE_PORT}/users"],
            strip_prefix=True
        )
        db.set_route(
            route_id="rt_catalog",
            prefix="/api/v1/catalog",
            targets=[f"http://{config.GATEWAY_HOST}:{config.CATALOG_SERVICE_PORT}/products"],
            strip_prefix=True
        )

    # Pre-seed demo API Keys
    existing_keys = db.list_api_keys()
    if not existing_keys:
        db.create_api_key("aegis_free_demo_key123", "Demo Mobile Client", "FREE")
        db.create_api_key("aegis_pro_partner_key456", "E-Commerce Partner Pro", "PRO")
        db.create_api_key("aegis_ent_paypal_key789", "Enterprise Internal Service", "ENTERPRISE")

    # Try requested port, or fallback if port is in use
    httpd = None
    candidate_ports = [port, 8090, 8088, 8888, 5000]
    actual_port = port

    for p in candidate_ports:
        try:
            server_address = (host, p)
            httpd = ReusableTCPServer(server_address, AegisGatewayHandler)
            actual_port = p
            break
        except OSError as e:
            if p == port:
                print(f"⚠️  Port {port} is already in use by another process. Trying fallback port...")
            continue

    if httpd is None:
        raise OSError(f"Unable to bind to any candidate port {candidate_ports}. Please free port {port} or specify another.")

    print("=" * 70)
    print("🛡️  AegisGate: Distributed API Gateway, Rate Limiter & Threat Shield")
    print(f"📡 Gateway Reverse Proxy: http://{host}:{actual_port}/")
    print(f"📊 SecOps Dashboard: http://{host}:{actual_port}/")
    print(f"🔗 Proxied Upstreams: /api/v1/users (8081), /api/v1/catalog (8082)")
    print("=" * 70)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping AegisGate...")
        mock_services.stop()
        httpd.server_close()

if __name__ == "__main__":
    run_gateway()
