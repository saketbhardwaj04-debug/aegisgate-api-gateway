import unittest
import os
import uuid
import time
from src.db import GatewayDatabase
from src.proxy import ReverseProxy

class TestProxy(unittest.TestCase):
    def setUp(self):
        self.db_path = f"test_proxy_{uuid.uuid4().hex[:8]}.db"
        self.db = GatewayDatabase(self.db_path)
        self.proxy = ReverseProxy(self.db)

    def tearDown(self):
        self.db.close()
        time.sleep(0.05)
        if os.path.exists(self.db_path):
            try:
                os.remove(self.db_path)
            except Exception:
                pass

    def test_route_prefix_matching_and_strip_prefix(self):
        self.db.set_route("r1", "/api/v1/users", ["http://127.0.0.1:8081/users"], strip_prefix=True)
        self.db.set_route("r2", "/api/v1", ["http://127.0.0.1:8000"], strip_prefix=False)

        # /api/v1/users/profile should match /api/v1/users (longest prefix) and strip prefix
        route, sub_path = self.proxy.match_route("/api/v1/users/profile")
        self.assertEqual(route["id"], "r1")
        self.assertEqual(sub_path, "/profile")

        # /api/v1/orders should match /api/v1 and not strip prefix
        route2, sub_path2 = self.proxy.match_route("/api/v1/orders")
        self.assertEqual(route2["id"], "r2")
        self.assertEqual(sub_path2, "/api/v1/orders")

    def test_no_matching_route(self):
        self.assertIsNone(self.proxy.match_route("/unknown/path"))

if __name__ == '__main__':
    unittest.main()
