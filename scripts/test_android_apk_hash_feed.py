import contextlib
import datetime as dt
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts.build_android_apk_hash_feed import (
    SCOPE_MARKER,
    SOURCE_MARKER,
    fetch_apk_hashes,
    render_feed,
    main as build_main,
)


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
        self.assertIn("b" * 64, hashes)  # file_type comparison is case-insensitive
        self.assertNotIn("c" * 64, hashes)
        self.assertNotIn("d" * 64, hashes)
        self.assertNotIn("e" * 64, hashes)
        self.assertNotIn("f" * 64, hashes)
        self.assertEqual(len(hashes), 11)

    def test_rendered_feed_uses_exact_android_importer_scope_contract(self):
        hashes = {f"{index:064x}" for index in range(1, 11)}
        rendered = render_feed(hashes, self.NOW)
        lines = set(rendered.splitlines())

        self.assertIn(SOURCE_MARKER, lines)
        self.assertIn(SCOPE_MARKER, lines)
        self.assertIn(
            "# Scope: exact file_type=apk records first seen within the last 14 days",
            lines,
        )
        self.assertIn("# SHA-256 count: 10", lines)
        self.assertEqual(10, sum(1 for line in rendered.splitlines() if len(line) == 64))

    def test_cli_builds_valid_feed_and_reports_generated_timestamp(self):
        hashes = {f"{index:064x}" for index in range(1, 11)}
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "android-apk-sha256.txt"
            stdout = io.StringIO()
            with (
                patch.dict(os.environ, {"MALWAREBAZAAR_AUTH_KEY": "test-key"}),
                patch("sys.argv", ["build_android_apk_hash_feed.py", "--output", str(output)]),
                patch("scripts.build_android_apk_hash_feed.fetch_apk_hashes", return_value=hashes),
                contextlib.redirect_stdout(stdout),
            ):
                result = build_main()

            self.assertEqual(0, result)
            self.assertTrue(output.is_file())
            lines = set(output.read_text(encoding="utf-8").splitlines())
            self.assertIn(SOURCE_MARKER, lines)
            self.assertIn(SCOPE_MARKER, lines)
            self.assertIn("# SHA-256 count: 10", lines)
            self.assertIn("generated ", stdout.getvalue())
            self.assertEqual(10, sum(1 for line in lines if len(line) == 64))

    def test_first_seen_requires_exact_utc_timestamp_shape_and_full_field(self):
        from scripts.build_android_apk_hash_feed import parse_first_seen

        self.assertIsNotNone(parse_first_seen("2026-12-23 09:05:07"))
        self.assertIsNone(parse_first_seen("2026-2-23 09:05:07"))
        self.assertIsNone(parse_first_seen("2026-12-23 9:05:07"))
        self.assertIsNone(parse_first_seen("2026-12-23 09:05:07Z"))
        self.assertIsNone(parse_first_seen("2026-12-23 09:05:07 trailing"))
        self.assertIsNone(parse_first_seen("2026-13-23 09:05:07"))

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
