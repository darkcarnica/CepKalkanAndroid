#!/usr/bin/env python3
"""Authenticated smoke tests for the Çeri Bilge cloud retrieval API.

The client credential is read only from CERI_CLOUD_TEST_API_KEY.
It is never printed, written to disk, or embedded in the Android package.
"""
import json
import os
import re
import sys
import urllib.error
import urllib.request


def configure_utf8_streams() -> None:
    """Keep Turkish API diagnostics printable on every GitHub runner."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="backslashreplace")
            except (OSError, ValueError):
                # Some wrapped streams do not permit changing their encoding.
                pass

BASE_URL = "https://darkcarnica-cepkalkanceri.hf.space"
CONNECT_TIMEOUT_SECONDS = 30
SEARCH_TIMEOUT_SECONDS = 600
QUERIES = (
    ("SMS izinleri hangi durumda güvenlik riski oluşturur?", ("sms", "mesaj", "izin")),
    ("APK dosyasının dijital imzası neden kontrol edilmelidir?", ("apk", "imza", "signature")),
    ("YARA-X eşleşmesi bulunduğunda dosya otomatik silinmeli midir?", ("yara", "karantina", "silin", "silme")),
)


def request_json(url: str, *, method: str = "GET", payload: dict | None = None,
                 api_key: str | None = None, timeout: int) -> dict:
    data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json; charset=utf-8"
    if api_key:
        headers["X-Ceri-Api-Key"] = api_key
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read()
            if response.status != 200:
                raise RuntimeError(f"HTTP {response.status} from {url}")
    except urllib.error.HTTPError as exc:
        detail = exc.read(1000).decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} from {url}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Connection failed for {url}: {exc.reason}") from exc
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Non-JSON response from {url}") from exc
    if not isinstance(value, dict):
        raise RuntimeError(f"Expected a JSON object from {url}")
    return value


def main() -> int:
    api_key = os.environ.get("CERI_CLOUD_TEST_API_KEY", "").strip()
    # Public/fork PRs may not receive repository secrets. The documented safe
    # fallback is health-only; authenticated retrieval remains mandatory whenever
    # a key is configured.
    if api_key and not api_key.isascii():
        non_ascii_count = sum(not char.isascii() for char in api_key)
        raise RuntimeError(
            "CERI_CLOUD_TEST_API_KEY contains "
            f"{non_ascii_count} non-ASCII character(s). Regenerate a URL-safe key "
            "and store the identical value in Hugging Face CERI_API_KEY and "
            "GitHub CERI_CLOUD_TEST_API_KEY."
        )
    if api_key and not re.fullmatch(r"[A-Za-z0-9_-]{20,512}", api_key):
        raise RuntimeError(
            "CERI_CLOUD_TEST_API_KEY must be a 20-512 character URL-safe token "
            "(ASCII letters, numbers, underscore or hyphen)."
        )

    print("Checking Bilge cloud health endpoint…")
    health = request_json(
        f"{BASE_URL}/health",
        timeout=CONNECT_TIMEOUT_SECONDS,
    )
    if health.get("status") not in ("ok", "needs_model_load"):
        raise RuntimeError(f"Health endpoint reports an unavailable status: {health.get('status')!r}")
    chunks = health.get("indexed_chunks", 0)
    if not isinstance(chunks, int) or chunks <= 0:
        raise RuntimeError(f"Health endpoint reports no indexed knowledge chunks: {chunks!r}")
    print(
        "PASS: health endpoint responded; "
        f"status={health.get('status', 'unknown')}, "
        f"model_loaded={health.get('model_loaded', 'unknown')}, "
        f"indexed_chunks={chunks}, "
        f"knowledge_files={health.get('knowledge_files', 'unknown')}"
    )

    if not api_key:
        print("SKIP: CERI_CLOUD_TEST_API_KEY is not available; authenticated search checks are skipped.")
        print("PASS: Bilge cloud health-only check completed; no authenticated retrieval claim is made.")
        return 0

    for index, (query, expected_terms) in enumerate(QUERIES, start=1):
        print(f"Running retrieval query {index}/{len(QUERIES)}…")
        response = request_json(
            f"{BASE_URL}/search",
            method="POST",
            payload={"query": query, "top_k": 3},
            api_key=api_key,
            timeout=SEARCH_TIMEOUT_SECONDS,
        )
        results = response.get("results")
        if not isinstance(results, list) or not results:
            raise RuntimeError(f"Query {index} returned no results or an invalid results field.")

        first = results[0]
        if not isinstance(first, dict):
            raise RuntimeError(f"Query {index} returned a malformed first result.")
        source = first.get("source")
        content = first.get("content")
        similarity = first.get("similarity")
        if not isinstance(source, str) or not source.strip():
            raise RuntimeError(f"Query {index} result has no source field.")
        if not isinstance(content, str) or not content.strip():
            raise RuntimeError(f"Query {index} result has no content field.")
        if not isinstance(similarity, (int, float)):
            raise RuntimeError(f"Query {index} result has no numeric similarity score.")

        corpus = " ".join(
            item.get("content", "")
            for item in results
            if isinstance(item, dict) and isinstance(item.get("content"), str)
        ).casefold()
        relevant = any(term.casefold() in corpus for term in expected_terms)
        if not relevant:
            raise RuntimeError(
                f"Query {index} returned results, but none contained an expected topic signal."
            )
        print(
            f"PASS: query {index}; results={len(results)}; "
            f"top_source={source}; similarity={float(similarity):.4f}; topic signal present"
        )

    print("Checking Bilge model state after retrieval…")
    final_health = request_json(
        f"{BASE_URL}/health",
        timeout=CONNECT_TIMEOUT_SECONDS,
    )
    if final_health.get("model_loaded") is not True:
        raise RuntimeError(
            "Search requests completed, but /health does not report model_loaded=true."
        )
    print(
        "PASS: model_loaded=true after retrieval; "
        f"indexed_chunks={final_health.get('indexed_chunks', 0)}"
    )
    print("PASS: authenticated Bilge retrieval API smoke tests completed.")
    return 0


if __name__ == "__main__":
    configure_utf8_streams()
    try:
        raise SystemExit(main())
    except Exception as exc:
        # Always emit an ASCII-safe diagnostic. Some wrapped CI streams still
        # expose a latin-1 encoder even when Python UTF-8 mode is enabled.
        diagnostic = str(exc).encode("ascii", errors="backslashreplace").decode("ascii")
        print(f"FAIL: {diagnostic}", file=sys.stderr)
        raise SystemExit(1)
