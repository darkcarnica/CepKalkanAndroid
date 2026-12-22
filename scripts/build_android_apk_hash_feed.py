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
MIN_HASHES = 10
MAX_HASHES = 100_000


def fetch_apk_hashes(api_key: str) -> set[str]:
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

    status = data.get("query_status")
    if status != "ok":
        raise RuntimeError(f"MalwareBazaar query_status was {status!r}; previous feed was not touched.")
    records = data.get("data")
    if not isinstance(records, list):
        raise RuntimeError("MalwareBazaar response did not contain a data list.")

    hashes: set[str] = set()
    for record in records:
        if not isinstance(record, dict):
            continue
        # API results come from MalwareBazaar's confirmed/vetted malware corpus.
        # Keep only exact APK file-type records, never tags or filenames alone.
        if str(record.get("file_type", "")).lower() != "apk":
            continue
        digest = str(record.get("sha256_hash", "")).lower()
        if SHA256_RE.fullmatch(digest):
            hashes.add(digest)

    if not (MIN_HASHES <= len(hashes) <= MAX_HASHES):
        raise RuntimeError(
            f"Only {len(hashes)} unique APK SHA-256 values were returned; "
            f"expected {MIN_HASHES}..{MAX_HASHES}. Previous feed was not touched."
        )
    return hashes


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    api_key = os.environ.get("MALWAREBAZAAR_AUTH_KEY", "").strip()
    if not api_key:
        print("MALWAREBAZAAR_AUTH_KEY is not configured; refusing to publish an empty feed.", file=sys.stderr)
        return 2

    hashes = fetch_apk_hashes(api_key)
    generated = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = [
        "# Ceri Android APK threat SHA-256 database",
        "# Source: MalwareBazaar Community API (abuse.ch)",
        "# Scope: latest MalwareBazaar file_type=apk results; API maximum 1,000 records",
        f"# Generated: {generated}",
        f"# SHA-256 count: {len(hashes)}",
        *sorted(hashes),
        "",
    ]
    args.output.parent.mkdir(parents=True, exist_ok=True)
    content = "\n".join(body)
    temporary = args.output.with_suffix(args.output.suffix + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    # Validate the on-disk output before replacing the previous known-good feed.
    lines = temporary.read_text(encoding="utf-8").splitlines()
    emitted = [line for line in lines if line and not line.startswith("#")]
    if len(emitted) != len(set(emitted)) or any(not SHA256_RE.fullmatch(x) for x in emitted):
        temporary.unlink(missing_ok=True)
        raise RuntimeError("Generated feed failed local validation.")
    temporary.replace(args.output)
    print(f"Published {len(hashes)} unique MalwareBazaar Android APK hashes, generated {generated}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
