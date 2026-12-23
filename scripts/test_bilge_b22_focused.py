#!/usr/bin/env python3
"""Run only the B22 SQLite SHA-256 cache evidence test against Bilge Staging."""

from __future__ import annotations

import os
import sys
import time

from test_bilge_staging_quality import (
    BASE_URL,
    CASES,
    StagingConnectionError,
    evaluate,
    request_json,
)


def main() -> int:
    token = os.environ.get("HF_STAGING_READ_TOKEN", "").strip()
    key = os.environ.get("CERI_STAGING_API_KEY", "").strip()
    if not token.startswith("hf_"):
        raise RuntimeError("HF_STAGING_READ_TOKEN tanımlı değil veya geçersiz.")
    if not key:
        raise RuntimeError("CERI_STAGING_API_KEY tanımlı değil.")

    health = request_json(BASE_URL + "/health", token)
    print(
        "Health:",
        {
            "status": health.get("status"),
            "model_loaded": health.get("model_loaded"),
            "indexed_chunks": health.get("indexed_chunks"),
            "knowledge_files": health.get("knowledge_files"),
            "reranker_status": health.get("reranker_status"),
        },
    )
    if health.get("status") != "ok":
        raise RuntimeError(f"Staging health status ok değil: {health.get('status')!r}")

    case = next(item for item in CASES if item["id"] == "B22")
    print("\nB22 odaklı arama:", case["query"])

    started = time.monotonic()
    response = request_json(
        BASE_URL + "/search",
        token,
        key,
        {"query": case["query"], "top_k": 5},
        timeout=240,
    )
    client_seconds = round(time.monotonic() - started, 2)
    outcome = evaluate(case, response)

    print("\n=== B22 SONUCU ===")
    print("status:", outcome["status"])
    print("reason:", outcome["reason"])
    print("client_seconds:", client_seconds)
    print("server_seconds:", response.get("elapsed_seconds"))
    print("max_similarity:", response.get("max_similarity"))
    print("abstained:", response.get("abstained"))
    print("grounding_passed:", response.get("grounding_passed"))
    print("reranked:", response.get("reranked"))
    print("top_sources:", outcome.get("top_sources"))

    for index, item in enumerate(response.get("results", []), 1):
        if not isinstance(item, dict):
            continue
        print(f"\n--- KANIT {index}: {item.get('source')} ---")
        print("similarity:", item.get("similarity"))
        text = item.get("content")
        if isinstance(text, str):
            print(text[:2200])

    # Performance is reported separately: a valid retrieval can still be slow.
    return 0 if outcome["status"] == "PASS" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except StagingConnectionError as exc:
        print(f"STAGING AĞ HATASI: {exc}", file=sys.stderr)
        raise SystemExit(2)
    except Exception as exc:
        safe = str(exc).encode("ascii", errors="backslashreplace").decode("ascii")
        print(f"HATA: {safe}", file=sys.stderr)
        raise SystemExit(2)
