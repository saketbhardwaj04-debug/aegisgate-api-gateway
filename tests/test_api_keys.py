import unittest
import os
import uuid
import time
from src.db import GatewayDatabase

class TestApiKeys(unittest.TestCase):
    def setUp(self):
        self.db_path = f"test_keys_{uuid.uuid4().hex[:8]}.db"
        self.db = GatewayDatabase(self.db_path)

    def tearDown(self):
        self.db.close()
        time.sleep(0.05)
        if os.path.exists(self.db_path):
            try:
                os.remove(self.db_path)
            except Exception:
                pass

    def test_crud_api_keys(self):
        key_id = "test_ent_key_777"
        created = self.db.create_api_key(key_id, "Enterprise Merchant", "ENTERPRISE")
        self.assertEqual(created["key"], key_id)
        self.assertEqual(created["tier"], "ENTERPRISE")

        fetched = self.db.get_api_key(key_id)
        self.assertIsNotNone(fetched)
        self.assertEqual(fetched["name"], "Enterprise Merchant")

        deleted = self.db.delete_api_key(key_id)
        self.assertTrue(deleted)
        self.assertIsNone(self.db.get_api_key(key_id))

if __name__ == '__main__':
    unittest.main()
