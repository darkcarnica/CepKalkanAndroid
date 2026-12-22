import json
import os
import unittest
from unittest.mock import patch

from scripts.build_android_apk_hash_feed import fetch_apk_hashes


class MalwareBazaarFeedTest(unittest.TestCase):
    def test_only_exact_apk_records_are_included(self):
        records = [
            {"file_type": "apk", "sha256_hash": "a" * 64},
            {"file_type": "APK", "sha256_hash": "b" * 64},
            {"file_type": "exe", "sha256_hash": "c" * 64},
            {"file_type": "apk", "sha256_hash": "invalid"},
        ]
        records.extend({"file_type": "apk", "sha256_hash": f"{i:064x}"} for i in range(1, 10))
        payload = json.dumps({"query_status": "ok", "data": records}).encode()

        class FakeResponse:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, limit): return payload

        with patch("urllib.request.urlopen", return_value=FakeResponse()):
            hashes = fetch_apk_hashes("test-key")

        self.assertIn("a" * 64, hashes)
        self.assertIn("b" * 64, hashes)
        self.assertNotIn("c" * 64, hashes)
        self.assertEqual(len(hashes), 11)

    def test_non_ok_query_status_fails_closed(self):
        payload = json.dumps({"query_status": "no_api_key", "data": []}).encode()

        class FakeResponse:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, limit): return payload

        with patch("urllib.request.urlopen", return_value=FakeResponse()):
            with self.assertRaises(RuntimeError):
                fetch_apk_hashes("bad-key")


if __name__ == "__main__":
    unittest.main()
