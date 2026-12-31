#!/usr/bin/env python3
"""Two-part B22 evidence test for Bilge Staging cache correctness."""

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


QUERIES = [
    (
        "CACHE_FINGERPRINT",
        "Çeri hızlı taramada SQLite SHA-256 önbellek kaydını hangi iki anahtarla eşleştirir? Dosya parmak izi hangi metadata alanlarını içerir: st_size, mtime, st_ino ve st_ctime? Bu alanlardan biri değişirse aynı eski hash kullanılabilir mi?",
    ),
    (
        "CHANGE_READ_DEEP",
        "Çeri DeviceStorageScanner dosyayı hash hesaplarken başlangıç ve bitiş parmak izlerini karşılaştırır mı? Dosya tarama sırasında değişirse hash önbelleğe yazılır mı ve güvenilir hüküm verilir mi? Dosya okunamazsa nasıl raporlanır? DEEP taramada shouldUseHashCache neden false olur ve SHA-256 nasıl hesaplanır?",
    ),
]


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
    if health.get("status") not in ("ok", "needs_model_load"):
        raise RuntimeError(f"Staging health status kullanılabilir değil: {health.get('status')!r}")
    if health.get("model_loaded") is not True:
        print("Bilge modeli henüz yüklü değil; ilk B22 sorgusu soğuk başlangıç süresi içerebilir.")

    all_results = []
    responses = []
    total_client_seconds = 0.0

    for label, query in QUERIES:
        print(f"\n=== {label} ===")
        print("Sorgu:", query)
        started = time.monotonic()
        response = request_json(
            BASE_URL + "/search",
            token,
            key,
            {"query": query, "top_k": 5},
            timeout=600,
        )
        elapsed = round(time.monotonic() - started, 2)
        total_client_seconds += elapsed
        responses.append(response)

        results = response.get("results")
        if isinstance(results, list):
            all_results.extend(
                item for item in results if isinstance(item, dict)
            )

        print("client_seconds:", elapsed)
        print("server_seconds:", response.get("elapsed_seconds"))
        print("abstained:", response.get("abstained"))
        print("max_similarity:", response.get("max_similarity"))
        print("grounding_passed:", response.get("grounding_passed"))
        print("reranked:", response.get("reranked"))

        for index, item in enumerate(results if isinstance(results, list) else [], 1):
            if not isinstance(item, dict):
                continue
            print(f"\n--- KANIT {index}: {item.get('source')} ---")
            print("similarity:", item.get("similarity"))
            content = item.get("content")
            if isinstance(content, str):
                print(content[:4500])

    # Evaluate the combined evidence while requiring both subqueries to ground.
    unique_results = []
    seen = set()
    for item in all_results:
        marker = (item.get("source"), item.get("content"))
        if marker in seen:
            continue
        seen.add(marker)
        unique_results.append(item)

    scores = [
        value
        for response in responses
        for value in [response.get("max_similarity")]
        if isinstance(value, (int, float))
    ]
    combined = {
        "results": unique_results,
        "abstained": any(response.get("abstained") is True for response in responses),
        "max_similarity": max(scores) if scores else None,
        "grounding_passed": all(
            response.get("grounding_passed") is True for response in responses
        ),
        "reranked": all(response.get("reranked") is True for response in responses),
        "elapsed_seconds": sum(
            float(response.get("elapsed_seconds") or 0) for response in responses
        ),
    }

    case = next(item for item in CASES if item["id"] == "B22")
    outcome = evaluate(case, combined)
    print("\n=== B22 BİRLEŞİK KANIT SONUCU ===")
    print("status:", outcome["status"])
    print("reason:", outcome["reason"])
    print("client_seconds_total:", round(total_client_seconds, 2))
    print("server_seconds_total:", combined["elapsed_seconds"])
    print("max_similarity:", combined["max_similarity"])
    print("abstained_any:", combined["abstained"])
    print("all_grounding_passed:", combined["grounding_passed"])
    print("all_reranked:", combined["reranked"])
    print("unique_sources:", sorted({item.get("source", "") for item in unique_results}))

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
