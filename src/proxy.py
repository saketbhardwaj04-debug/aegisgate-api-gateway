import urllib.request
import urllib.error
import urllib.parse
import time
import uuid
from typing import Dict, Any, Tuple, Optional
from src.db import GatewayDatabase

class ReverseProxy:
    """
    HTTP Reverse Proxy with route prefix matching,
    Round-Robin load balancing, and header enrichment.
    """

    def __init__(self, db: GatewayDatabase):
        self.db = db
        self._round_robin_indices: Dict[str, int] = {}

    def match_route(self, request_path: str) -> Optional[Tuple[Dict[str, Any], str]]:
        """
        Finds the longest matching route prefix.
        Returns:
            (route_dict, stripped_path)
        """
        routes = self.db.list_routes()
        # Sort routes by prefix length descending (most specific first)
        routes.sort(key=lambda r: len(r["prefix"]), reverse=True)

        for route in routes:
            prefix = route["prefix"].rstrip("/")
            if request_path == prefix or request_path.startswith(prefix + "/"):
                if route.get("strip_prefix"):
                    sub_path = request_path[len(prefix):]
                    if not sub_path.startswith("/"):
                        sub_path = "/" + sub_path
                else:
                    sub_path = request_path
                return route, sub_path

        return None

    def forward_request(self, route: Dict[str, Any], sub_path: str, method: str,
                        incoming_headers: Dict[str, str], body_bytes: bytes,
                        client_ip: str) -> Tuple[int, bytes, Dict[str, str], float]:
        """
        Forwards the request to an upstream target and returns:
            (status_code, response_body_bytes, response_headers, latency_ms)
        """
        targets = route.get("targets", [])
        if not targets:
            return 502, b'{"error": "No upstream targets configured for this route"}', {"Content-Type": "application/json"}, 0.0

        # Round-robin selection
        route_id = route["id"]
        idx = self._round_robin_indices.get(route_id, 0)
        target_base = targets[idx % len(targets)]
        self._round_robin_indices[route_id] = (idx + 1) % len(targets)

        target_url = target_base.rstrip("/") + sub_path

        # Prepare headers
        req_id = f"req_{uuid.uuid4().hex[:12]}"
        forward_headers = {
            "User-Agent": "AegisGate-Reverse-Proxy/1.0",
            "X-Request-ID": req_id,
            "X-Forwarded-For": client_ip,
            "X-Forwarded-Proto": "http"
        }
        for k, v in incoming_headers.items():
            if k.lower() in ("content-type", "accept", "authorization"):
                forward_headers[k] = v

        req = urllib.request.Request(target_url, data=body_bytes if body_bytes else None, headers=forward_headers, method=method)
        start_time = time.time()

        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                resp_body = resp.read()
                resp_headers = {k: v for k, v in resp.getheaders()}
                latency_ms = round((time.time() - start_time) * 1000, 2)
                return resp.getcode(), resp_body, resp_headers, latency_ms
        except urllib.error.HTTPError as e:
            latency_ms = round((time.time() - start_time) * 1000, 2)
            resp_body = e.read()
            return e.code, resp_body, {"Content-Type": "application/json"}, latency_ms
        except Exception as e:
            latency_ms = round((time.time() - start_time) * 1000, 2)
            err_json = f'{{"error": "Upstream service error", "target": "{target_url}", "details": "{str(e)}"}}'.encode('utf-8')
            return 503, err_json, {"Content-Type": "application/json"}, latency_ms
