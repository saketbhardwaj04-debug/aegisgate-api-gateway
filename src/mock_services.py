import http.server
import socketserver
import json
import threading
from src.config import config

class MockMicroserviceHandler(http.server.BaseHTTPRequestHandler):
    def _send_json(self, status: int, data: dict):
        body = json.dumps(data, indent=2).encode('utf-8')
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # Users Microservice (8081)
        if self.server.server_address[1] == config.USERS_SERVICE_PORT:
            if self.path.startswith("/users"):
                self._send_json(200, {
                    "service": "Users-Microservice-v1",
                    "status": "UP",
                    "users": [
                        {"id": "usr_001", "name": "Sarah Connor", "role": "admin", "email": "sarah@cyberdyne.io"},
                        {"id": "usr_002", "name": "John Doe", "role": "developer", "email": "john@paypal.com"},
                        {"id": "usr_003", "name": "Elena Rostova", "role": "engineer", "email": "elena@enterprise.org"}
                    ]
                })
            else:
                self._send_json(200, {"service": "Users-Microservice", "health": "OK"})

        # Catalog Microservice (8082)
        elif self.server.server_address[1] == config.CATALOG_SERVICE_PORT:
            if self.path.startswith("/products"):
                self._send_json(200, {
                    "service": "Catalog-Microservice-v1",
                    "status": "UP",
                    "products": [
                        {"sku": "SKU-9921", "title": "Developer Cloud Server 16GB", "price": 49.99, "stock": 420},
                        {"sku": "SKU-4412", "title": "Hardware Security Key FIDO2", "price": 25.00, "stock": 1500},
                        {"sku": "SKU-8833", "title": "Managed Redis Cluster Enterprise", "price": 199.00, "stock": 88}
                    ]
                })
            else:
                self._send_json(200, {"service": "Catalog-Microservice", "health": "OK"})
        else:
            self._send_json(404, {"error": "Service route not found"})

    def log_message(self, format, *args):
        pass # Quiet logging

class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True

class MockMicroservices:
    def __init__(self):
        self.servers = []

    def start(self):
        for port in (config.USERS_SERVICE_PORT, config.CATALOG_SERVICE_PORT):
            try:
                server = ReusableTCPServer((config.GATEWAY_HOST, port), MockMicroserviceHandler)
                t = threading.Thread(target=server.serve_forever, daemon=True)
                t.start()
                self.servers.append(server)
            except OSError:
                pass # Port already bound or in use

    def stop(self):
        for s in self.servers:
            try:
                s.shutdown()
                s.server_close()
            except Exception:
                pass

mock_services = MockMicroservices()
