#!/usr/bin/env python3
"""Build a normalized Android APK hash feed from MalwareBazaar's confirmed-malware corpus."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

API_URL = "https://mb-api.abuse.ch/api/v1/"
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
FIRST_SEEN_RE = re.compile(r"^\\d{4}-\\d{2}-\\d{2} \\d{2}:\\d{2}:\\d{2}$")
MIN_HASHES = 10
MAX_HASHES = 100_000
MAX_AGE_DAYS = 14
SOURCE_MARKER = "# Source: MalwareBazaar Community API (abuse.ch)"
SCOPE_MARKER = "# Scope: exact file_type=apk records first seen within the last 14 days"


def parse_first_seen(value: object) -> dt.datetime | None:
    """MalwareBazaar timestamps are UTC in YYYY-MM-DD HH:MM:SS format."""
    if not isinstance(value, str) or FIRST_SEEN_RE.fullmatch(value) is None:
        return None
    try:
        return dt.datetime.strptime(value, "%Y-%m-%d %H:%M:%S").replace(
            tzinfo=dt.timezone.utc
        )
    except ValueError:
        return None


def fetch_apk_hashes(
    api_key: str, *, now: dt.datetime | None = None
) -> set[str]:
    payload = urllib.parse.urlencode(
        {"query": "get_file_type", "file_type": "apk", "limit": "1000"}
    ).encode("ascii")
    request = urllib.request.Request(
        API_URL,
        data=payload,
        headers={
            "Auth-Key": api_key,
            "User-Agent": "Ceri-Android-APK-Threat-Feed/1.0",
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=45) as response:
            raw = response.read(4 * 1024 * 1024 + 1)
    except urllib.error.URLError as exc:
        raise RuntimeError(f"MalwareBazaar API request failed: {exc}") from exc

    if len(raw) > 4 * 1024 * 1024:
        raise RuntimeError("MalwareBazaar response exceeded the 4 MiB safety limit.")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError("MalwareBazaar returned invalid JSON.") from exc

    if not isinstance(data, dict):
        raise RuntimeError("MalwareBazaar returned an unexpected JSON object.")
    status = data.get("query_status")
    if status != "ok":
        raise RuntimeError(
            f"MalwareBazaar query_status was {status!r}; previous feed was not touched."
        )
    records = data.get("data")
    if not isinstance(records, list):
        raise RuntimeError("MalwareBazaar response did not contain a data list.")

    current = now or dt.datetime.now(dt.timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=dt.timezone.utc)
    current = current.astimezone(dt.timezone.utc)
    cutoff = current - dt.timedelta(days=MAX_AGE_DAYS)

    hashes: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            continue

        # MalwareBazaar is the source of confirmed/vetted malware records.
        # Accept exact APK file_type records only, not tags or filenames.
        if str(record.get("file_type", "")).lower() != "apk":
            continue

        first_seen = parse_first_seen(record.get("first_seen"))
        if first_seen is None or first_seen < cutoff or first_seen > current:
            continue

        digest = str(record.get("sha256_hash", "")).lower()
        if SHA256_RE.fullmatch(digest):
            hashes.add(digest)

    if not (MIN_HASHES <= len(hashes) <= MAX_HASHES):
        raise RuntimeError(
            f"Only {len(hashes)} unique APK SHA-256 values from the last "
            f"{MAX_AGE_DAYS} days were returned; expected "
            f"{MIN_HASHES}..{MAX_HASHES}. Previous feed was not touched."
        )
    return hashes


def render_feed(hashes: set[str], generated_at: dt.datetime) -> str:
    """Render the exact metadata contract consumed by ThreatHashStore."""
    if generated_at.tzinfo is None:
        generated_at = generated_at.replace(tzinfo=dt.timezone.utc)
    generated_at = generated_at.astimezone(dt.timezone.utc).replace(microsecond=0)
    if not (MIN_HASHES <= len(hashes) <= MAX_HASHES):
        raise ValueError("APK feed hash count is outside the accepted range.")
    if any(not SHA256_RE.fullmatch(value) for value in hashes):
        raise ValueError("APK feed contains an invalid SHA-256 value.")

    generated = generated_at.strftime("%Y-%m-%dT%H:%M:%SZ")
    body = [
        "# Ceri Android APK threat SHA-256 database",
        SOURCE_MARKER,
        SCOPE_MARKER,
        "# API query: get_file_type; maximum 1,000 source records",
        f"# Generated: {generated}",
        f"# SHA-256 count: {len(hashes)}",
        *sorted(hashes),
        "",
    ]
    return "\n".join(body)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    api_key = os.environ.get("MALWAREBAZAAR_AUTH_KEY", "").strip()
    if not api_key:
        print(
            "MALWAREBAZAAR_AUTH_KEY is not configured; refusing to publish an empty feed.",
            file=sys.stderr,
        )
        return 2

    hashes = fetch_apk_hashes(api_key)
    generated_at = dt.datetime.now(dt.timezone.utc)
    body = render_feed(hashes, generated_at)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    temporary = args.output.with_suffix(args.output.suffix + ".tmp")
    temporary.write_text(body, encoding="utf-8")

    # Validate the complete output before replacing the previous known-good file.
    lines = temporary.read_text(encoding="utf-8").splitlines()
    emitted = [line for line in lines if line and not line.startswith("#")]
    if (
        len(emitted) != len(set(emitted))
        or not (MIN_HASHES <= len(emitted) <= MAX_HASHES)
        or any(not SHA256_RE.fullmatch(value) for value in emitted)
    ):
        temporary.unlink(missing_ok=True)
        raise RuntimeError("Generated feed failed local validation.")

    temporary.replace(args.output)
    print(
        f"Published {len(hashes)} unique MalwareBazaar Android APK hashes "
        f"from the last {MAX_AGE_DAYS} days, generated "
        f"{generated_at.astimezone(dt.timezone.utc).replace(microsecond=0).strftime('%Y-%m-%dT%H:%M:%SZ')}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
