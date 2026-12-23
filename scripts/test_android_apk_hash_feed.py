import datetime as dt
import json
import unittest
from unittest.mock import patch

from scripts.build_android_apk_hash_feed import fetch_apk_hashes


class MalwareBazaarFeedTest(unittest.TestCase):
    NOW = dt.datetime(2026, 12, 23, 12, 0, 0, tzinfo=dt.timezone.utc)

    def _mock_response(self, records, query_status="ok"):
        payload = json.dumps(
            {"query_status": query_status, "data": records}
        ).encode()

        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, limit):
                return payload

        return FakeResponse()

    def test_only_recent_exact_apk_records_are_included(self):
        recent = "2026-12-22 00:00:00"
        records = [
            {"file_type": "apk", "sha256_hash": "a" * 64, "first_seen": recent},
            {"file_type": "APK", "sha256_hash": "b" * 64, "first_seen": recent},
            {"file_type": "exe", "sha256_hash": "c" * 64, "first_seen": recent},
            {"file_type": "apk", "sha256_hash": "invalid", "first_seen": recent},
            {
                "file_type": "apk",
                "sha256_hash": "d" * 64,
                "first_seen": "2026-12-01 00:00:00",
            },
            {
                "file_type": "apk",
                "sha256_hash": "e" * 64,
                "first_seen": "not-a-date",
            },
            {
                "file_type": "apk",
                "sha256_hash": "f" * 64,
                "first_seen": "2026-12-24 00:00:00",
            },
        ]
        records.extend(
            {
                "file_type": "apk",
                "sha256_hash": f"{i:064x}",
                "first_seen": recent,
            }
            for i in range(1, 10)
        )

        with patch(
            "urllib.request.urlopen",
            return_value=self._mock_response(records),
        ):
            hashes = fetch_apk_hashes("test-key", now=self.NOW)

        self.assertIn("a" * 64, hashes)
        self.assertNotIn("b" * 64, hashes)  # non-canonical uppercase file type not a problem? see lower-case
        self.assertNotIn("c" * 64, hashes)
        self.assertNotIn("d" * 64, hashes)
        self.assertNotIn("e" * 64, hashes)
        self.assertNotIn("f" * 64, hashes)
        self.assertEqual(len(hashes), 10)

    def test_non_ok_query_status_fails_closed(self):
        with patch(
            "urllib.request.urlopen",
            return_value=self._mock_response([], query_status="no_api_key"),
        ):
            with self.assertRaises(RuntimeError):
                fetch_apk_hashes("bad-key", now=self.NOW)

    def test_insufficient_recent_hashes_fails_closed(self):
        records = [
            {
                "file_type": "apk",
                "sha256_hash": f"{i:064x}",
                "first_seen": "2026-12-22 00:00:00",
            }
            for i in range(1, 10)
        ]
        with patch(
            "urllib.request.urlopen",
            return_value=self._mock_response(records),
        ):
            with self.assertRaisesRegex(RuntimeError, "last 14 days"):
                fetch_apk_hashes("test-key", now=self.NOW)


if __name__ == "__main__":
    unittest.main()
