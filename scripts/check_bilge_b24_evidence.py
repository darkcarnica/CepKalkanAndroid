#!/usr/bin/env python3
"""Focused evidence diagnostic for Bilge Staging case B24 (Android/data and Android/obb)."""
from __future__ import annotations

import os
import sys

from test_bilge_staging_quality import (
    BASE_URL,
    TOP_K,
    request_json,
    CASES,
    StagingConnectionError,
)


def main() -> int:
    token = os.environ.get("HF_STAGING_READ_TOKEN", "").strip()
    key = os.environ.get("CERI_STAGING_API_KEY", "").strip()
    if not token or not token.startswith("hf_"):
        raise RuntimeError("HF_STAGING_READ_TOKEN tanımlı değil veya biçimi geçersiz.")
    if not key:
        raise RuntimeError("CERI_STAGING_API_KEY tanımlı değil.")

    case = next(item for item in CASES if item["id"] == "B24")
    print("Bilge Staging B24 odaklı kanıt incelemesi…")
    print("Sorgu:", case["query"])

    response = request_json(
        BASE_URL + "/search",
        token,
        key,
        {"query": "Android/data Android/obb API 30 Storage Access Framework ACTION_OPEN_DOCUMENT_TREE MANAGE_EXTERNAL_STORAGE: which Android directories cannot be selected, and how must inaccessible files be reported?", "top_k": 5},
        600,
    )

    print("\n=== ARAMA KARARI ===")
    for name in ("abstained", "max_similarity", "grounding_passed", "reranked", "elapsed_seconds"):
        print(f"{name}: {response.get(name)}")

    results = response.get("results")
    if not isinstance(results, list) or not results:
        print("Sonuç parçası dönmedi.")
        return 0

    for index, item in enumerate(results, 1):
        if not isinstance(item, dict):
            continue
        print(f"\n=== KANIT {index} ===")
        print("Kaynak:", item.get("source"))
        print("Benzerlik:", item.get("similarity"))
        content = item.get("content")
        if isinstance(content, str):
            print("İçerik:")
            print(content[:3000])
        else:
            print("Bu sonuçta content metni bulunmuyor.")

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except StagingConnectionError as exc:
        print(f"STAGING AĞ HATASI: {exc}", file=sys.stderr)
        raise SystemExit(2)
    except Exception as exc:
        safe = str(exc).encode("ascii", errors="backslashreplace").decode("ascii")
        print(f"HATA: {safe}", file=sys.stderr)
        raise SystemExit(1)
