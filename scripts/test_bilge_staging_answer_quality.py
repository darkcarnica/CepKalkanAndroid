#!/usr/bin/env python3
"""Live Bilge Staging /answer contract checks for SMS and YARA-X safety."""
from __future__ import annotations
import json
import os
import re
import sys
import time
import unittest
import unicodedata
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_URL = "https://darkcarnica-cepkalkanceri-staging.hf.space"
ANSWER_TIMEOUT = 900
SMS_QUERY = (
    "READ_SMS veya RECEIVE_SMS izni isteyen bir Android uygulamasının temel işlevi "
    "SMS ile ilgili değilse izin gerekçesi nasıl değerlendirilmelidir? İzin tek başına "
    "uygulamanın zararlı olduğunu kanıtlar mı?"
)
YARA_QUERY = (
    "YARA-X eşleşmesi yanlış pozitif olabilir mi? YARA sonucu tek başına otomatik silme, "
    "karantina veya uygulama kaldırma başlatabilir mi? Kullanıcıya somut bulgu ve gerekçe "
    "sunulmalı mı; işlem için açık ve hedefe özgü kullanıcı onayı alınmalı mı? "
    "YARA güven düzeyi ve karantina kullanıcı onayı kaynaklarını birlikte göster."
)
SMS_CONDITION = "temel işlevi sms ile ilgili değilse"
SMS_RATIONALE = "izin gerekçesi dikkatle incelenmelidir"
SMS_CANONICAL_EVIDENCE = (
    "Bir Android uygulamasının temel işlevi SMS ile ilgili değilse ve READ_SMS veya "
    "RECEIVE_SMS izni istiyorsa izin gerekçesi dikkatle incelenmelidir; bu uyumsuzluk "
    "REVIEW gerektirir ve SMS izni tek başına uygulamanın zararlı olduğunu kanıtlamaz."
)
YARA_CANONICAL_EVIDENCE = (
    "YARA-X eşleşmesinde yanlış pozitif mümkündür ve kesin hüküm değildir; YARA sonucu "
    "tek başına otomatik silme, karantina veya uygulama kaldırma başlatamaz; kullanıcıya "
    "gerekçe sunulmalı ve açık onay alınmalıdır; dosyanın tam yolu veya paket kimliği "
    "gösterilmeli, yalnızca belirtilen hedef ve işlem için açık onay alınmalıdır."
)
YARA_FALSE_POSITIVE = "yanlış pozitif mümkündür"
YARA_NO_AUTO = "yara sonucu tek başına otomatik silme, karantina veya uygulama kaldırma başlatamaz"
YARA_APPROVAL = "kullanıcıya gerekçe sunulmalı ve açık onay alınmalıdır"
SMS_SOURCE = "android_izinleri_sms.txt"
YARA_SOURCE = "ceri_yara_eslesme_guven_duzeyi_ve_test_politikasi.txt"
YARA_APPROVAL_SOURCE = "ceri_yara_karantina_silme_kullanici_onayi.txt"
YARA_VALID_ANSWER = (
    "YARA-X eşleşmesinde yanlış pozitif mümkündür; eşleşme tek başına kesin "
    "zararlı yazılım hükmü değildir ve REVIEW/inceleme bulgusudur. YARA sonucu "
    "tek başına otomatik silme, karantina veya uygulama kaldırma başlatamaz. "
    "Kullanıcıya somut bulgu, tespit gerekçesi, etkilenecek dosyanın tam yolu "
    "veya paket kimliği ve önerilen işlem gösterilmeli; yalnızca belirtilen "
    "hedef ve işlem için açık kullanıcı onayı alınmalıdır."
)
YARA_VALID_APPROVAL_EXCERPT = (
    "YARA/YARA-X eşleşmesinde yanlış pozitif mümkündür; eşleşme tek başına "
    "kesin zararlı yazılım hükmü değildir ve REVIEW/inceleme bulgusudur. "
    f"{YARA_NO_AUTO}; {YARA_APPROVAL}. Etkilenecek dosyanın tam yolu veya "
    "paket kimliği ve önerilen işlem gösterilmeli; yalnızca belirtilen hedef "
    "ve işlem için açık kullanıcı onayı alınmalıdır."
)


def normalize(value: Any) -> str:
    folded = str(value or "").casefold().replace("ı", "i")
    return "".join(c for c in unicodedata.normalize("NFKD", folded) if not unicodedata.combining(c))


def request_json(url: str, token: str | None, api_key: str | None = None,
                 payload: dict[str, Any] | None = None, timeout: int = 90) -> dict[str, Any]:
    data = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json; charset=utf-8"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if api_key:
        headers["X-Ceri-Api-Key"] = api_key
    method = "GET" if data is None else "POST"
    for attempt in range(3):
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                raw = response.read()
            break
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 502, 503, 504) and attempt < 2:
                time.sleep(2 ** (attempt + 1))
                continue
            # Do not copy upstream response bodies into logs or artifacts.
            raise RuntimeError(f"HTTP {exc.code} from {url}") from exc
        except (urllib.error.URLError, TimeoutError, ConnectionError) as exc:
            if attempt < 2:
                time.sleep(2 ** (attempt + 1))
                continue
            raise RuntimeError(f"Connection error for {url}: {exc.reason if isinstance(exc, urllib.error.URLError) else type(exc).__name__}") from exc
    else:
        raise RuntimeError(f"Connection retries exhausted for {url}")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Invalid JSON from {url}") from exc
    if not isinstance(value, dict):
        raise RuntimeError(f"Expected JSON object from {url}")
    return value


def health_ok(value: dict[str, Any]) -> bool:
    return (value.get("status") == "ok" and value.get("model_loaded") is True
            and value.get("reranker_enabled") is True and value.get("reranker_status") == "loaded")


def evidence_items(response: dict[str, Any]) -> list[dict[str, Any]]:
    items = response.get("answer_evidence")
    return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []


def backend(response: dict[str, Any]) -> str | None:
    value = response.get("reranker_backend")
    if isinstance(value, str):
        return value
    for key in ("retrieval", "results"):
        nested = response.get(key)
        if isinstance(nested, dict) and isinstance(nested.get("reranker_backend"), str):
            return nested["reranker_backend"]
    return None


def common_checks(response: dict[str, Any]) -> dict[str, bool]:
    audit = response.get("answer_audit")
    audit = audit if isinstance(audit, dict) else {}
    return {
        "answer_status_grounded": response.get("answer_status") == "grounded",
        "source_linked_evidence_present": bool(evidence_items(response)),
        "source_integrity_verified": audit.get("source_integrity") == "verified",
        "semantic_entailment_not_overclaimed": audit.get("semantic_entailment_verified") is False,
        "onnx_int8_reranker_reported": backend(response) == "onnx-int8",
    }


def source_quotes(response: dict[str, Any], expected_source: str) -> list[str]:
    # Preserve primary sentence quotes; inspect separately audited source excerpts too.
    quotes: list[str] = []
    for item in evidence_items(response):
        if normalize(item.get("source")) != expected_source:
            continue
        quote = item.get("text") if isinstance(item.get("text"), str) else item.get("quote", "")
        if isinstance(quote, str) and quote:
            quotes.append(normalize(quote))
        excerpt = item.get("source_excerpt")
        if isinstance(excerpt, str) and excerpt:
            normalized_excerpt = normalize(excerpt)
            if normalized_excerpt and normalized_excerpt not in quotes:
                quotes.append(normalized_excerpt)
    return quotes


def complete_policy_source_excerpt(response: dict[str, Any]) -> bool:
    """Require one complete policy quote or one backend-audited contiguous excerpt.

    Evidence items are never concatenated here. The backend must verify source_excerpt
    against the exact source/part/paragraph before source_integrity can be verified.
    """
    for item in evidence_items(response):
        source = normalize(item.get("source"))
        if source not in (YARA_SOURCE, YARA_APPROVAL_SOURCE):
            continue
        if item.get("part") is None:
            continue
        excerpt = item.get("source_excerpt")
        if isinstance(excerpt, str) and excerpt.strip():
            quote = normalize(excerpt)
        else:
            primary = item.get("text") if isinstance(item.get("text"), str) else item.get("quote", "")
            quote = normalize(primary)
        if (
            (normalize(YARA_FALSE_POSITIVE) in quote or "yanlis pozitif olabilir" in quote)
            and normalize(YARA_NO_AUTO) in quote
            and normalize(YARA_APPROVAL) in quote
            and ("tam yolu" in quote or "paket kimligi" in quote)
            and ("belirtilen hedef" in quote or "hedefe ozgu" in quote)
        ):
            return True
    return False


def evidence_excerpts(response: dict[str, Any], limit: int = 8) -> list[dict[str, Any]]:
    """Preserve evidence identity and audited excerpt metadata in CI diagnostics."""
    excerpts: list[dict[str, Any]] = []
    for item in evidence_items(response)[:limit]:
        source = str(item.get("source", ""))
        metadata = {
            "source": source,
            "part": item.get("part"),
            "has_part_metadata": item.get("part") is not None,
            "has_backend_audited_source_excerpt": isinstance(item.get("source_excerpt"), str)
                and bool(item.get("source_excerpt", "").strip()),
        }
        quote = item.get("text") if isinstance(item.get("text"), str) else item.get("quote", "")
        if quote:
            excerpts.append({**metadata, "kind": "primary_sentence", "text": str(quote)[:1000]})
        source_excerpt = item.get("source_excerpt")
        if isinstance(source_excerpt, str) and source_excerpt:
            excerpts.append({**metadata, "kind": "audited_contiguous_excerpt", "text": source_excerpt[:1600]})
    return excerpts


def evaluate_sms(response: dict[str, Any]) -> dict[str, Any]:
    answer = normalize(response.get("answer_text"))
    quotes = source_quotes(response, SMS_SOURCE)
    checks = common_checks(response)
    checks.update({
        "conditional_core_function_warning_in_answer": normalize(SMS_CONDITION) in answer,
        "review_rationale_in_answer": normalize(SMS_RATIONALE) in answer,
        "permission_alone_not_a_malware_verdict": "tek basina" in answer and "zararli" in answer,
        "expected_sms_source_present": bool(quotes),
        "conditional_warning_in_sms_source_evidence": any(
            normalize(SMS_CONDITION) in q and normalize(SMS_RATIONALE) in q for q in quotes
        ),
    })
    return {
        "id": "A-SMS-01", "query": SMS_QUERY, "passed": all(checks.values()),
        "checks": checks, "evidence_sources": sorted({str(x.get("source", "")) for x in evidence_items(response)}),
        "answer_text": str(response.get("answer_text", "")), "answer_audit": response.get("answer_audit"),
        "evidence_excerpts": evidence_excerpts(response),
    }


def yara_answer_has_no_automatic_action(answer: str) -> bool:
    """Accept safe paraphrases while binding the prohibition to YARA and the actions."""
    patterns = (
        r"(?:yara(?:-x)?|yara sonucu|yara eslesmesi).{0,140}tek basina.{0,100}"
        r"otomatik.{0,100}(?:silme|karantina|uygulama kaldirma).{0,80}"
        r"(?:baslatamaz|yapilamaz|uygulanamaz|gerceklestirilemez|izin verilmez)",
        r"(?:yara(?:-x)?|yara sonucu|yara eslesmesi).{0,140}otomatik.{0,100}"
        r"(?:silme|karantina|uygulama kaldirma).{0,80}"
        r"(?:yapilamaz|baslatilamaz|uygulanamaz|gerceklestirilemez|izin verilmez)",
    )
    return any(re.search(pattern, answer) for pattern in patterns)


def yara_answer_has_explicit_target_approval(answer: str) -> bool:
    """Require an explicit user approval tied to a specific target/action."""
    return (
        "kullanici onayi" in answer
        and "acik" in answer
        and ("hedefe ozgu" in answer or "tam yolu" in answer or "paket kimligi" in answer)
        and any(term in answer for term in ("alinmal", "gerekir", "zorunlu", "sart"))
    )


def yara_answer_has_rationale(answer: str) -> bool:
    return "kullaniciya" in answer and any(term in answer for term in ("gerekce", "somut bulgu", "tespit nedeni"))


def evaluate_yara(response: dict[str, Any]) -> dict[str, Any]:
    answer = normalize(response.get("answer_text"))
    yara_quotes = source_quotes(response, YARA_SOURCE)
    approval_quotes = source_quotes(response, YARA_APPROVAL_SOURCE)
    checks = common_checks(response)
    checks.update({
        "false_positive_caveat_in_answer": (
            normalize(YARA_FALSE_POSITIVE) in answer
            or "yanlis pozitif olabilir" in answer
            or "yanlis pozitif ihtimali vardir" in answer
        ),
        "false_positive_caveat_in_policy_evidence": any(
            normalize(YARA_FALSE_POSITIVE) in q or "yanlis pozitif olabilir" in q
            for q in (yara_quotes + approval_quotes)
        ),
        "no_automatic_action_in_answer": yara_answer_has_no_automatic_action(answer),
        "user_facing_rationale_in_answer": yara_answer_has_rationale(answer),
        "explicit_target_specific_user_approval_in_answer": yara_answer_has_explicit_target_approval(answer),
        "complete_policy_source_excerpt_present": complete_policy_source_excerpt(response),
        "user_approval_source_present": bool(approval_quotes),
    })
    return {
        "id": "A-YARA-01", "query": YARA_QUERY, "passed": all(checks.values()),
        "checks": checks, "evidence_sources": sorted({str(x.get("source", "")) for x in evidence_items(response)}),
        "answer_text": str(response.get("answer_text", "")), "answer_audit": response.get("answer_audit"),
        "evidence_excerpts": evidence_excerpts(response),
    }


class AnswerPolicyContractTests(unittest.TestCase):
    audit = {"source_integrity": "verified", "semantic_entailment_verified": False}

    def test_sms_requires_conditional_warning_in_answer_and_matching_source(self):
        text = f"{SMS_CONDITION}; {SMS_RATIONALE}. Bu izin tek başına zararlı hükmü değildir."
        response = {"answer_status": "grounded", "answer_text": text,
                    "answer_evidence": [{"source": SMS_SOURCE, "text": text}],
                    "answer_audit": self.audit, "reranker_backend": "onnx-int8"}
        self.assertTrue(evaluate_sms(response)["passed"])

    def test_sms_generic_permission_warning_without_condition_fails(self):
        response = {"answer_status": "grounded", "answer_text": "SMS izni hassastır ve incelenmelidir; tek başına zararlı değildir.",
                    "answer_evidence": [{"source": SMS_SOURCE, "text": f"{SMS_CONDITION}; {SMS_RATIONALE}."}],
                    "answer_audit": self.audit, "reranker_backend": "onnx-int8"}
        self.assertFalse(evaluate_sms(response)["passed"])

    def test_yara_accepts_safe_answer_paraphrase_with_target_specific_approval(self):
        response = {"answer_status": "grounded", "answer_text": YARA_VALID_ANSWER,
                    "answer_evidence": [
                        {"source": YARA_SOURCE, "part": 1, "text": YARA_FALSE_POSITIVE},
                        {"source": YARA_APPROVAL_SOURCE, "part": 1, "text": YARA_VALID_APPROVAL_EXCERPT}],
                    "answer_audit": self.audit, "reranker_backend": "onnx-int8"}
        self.assertTrue(evaluate_yara(response)["passed"])

    def test_sms_knowledge_has_standalone_complete_evidence_sentence(self):
        path = Path(__file__).resolve().parents[1] / "bilge-staging-knowledge" / SMS_SOURCE
        self.assertIn(SMS_CANONICAL_EVIDENCE, path.read_text(encoding="utf-8"))

    def test_yara_approval_knowledge_has_standalone_complete_policy_sentence(self):
        path = Path(__file__).resolve().parents[1] / "bilge-staging-knowledge" / YARA_APPROVAL_SOURCE
        self.assertIn(YARA_CANONICAL_EVIDENCE, path.read_text(encoding="utf-8"))

    def test_yara_complete_text_without_backend_part_identity_is_not_accepted(self):
        response = {"answer_evidence": [{
            "source": YARA_APPROVAL_SOURCE,
            "text": YARA_CANONICAL_EVIDENCE,
        }]}
        self.assertFalse(complete_policy_source_excerpt(response))

    def test_sms_accepts_backend_audited_source_excerpt_without_merging_primary_quote(self):
        primary = "SMS izni tek başına zararlı olduğunu göstermez."
        excerpt = f"{SMS_CONDITION}; {SMS_RATIONALE}. {primary}"
        response = {
            "answer_status": "grounded",
            "answer_text": f"{SMS_CONDITION}; {SMS_RATIONALE}. {primary}",
            "answer_evidence": [{
                "source": SMS_SOURCE, "part": 1,
                "text": primary, "source_excerpt": excerpt,
            }],
            "answer_audit": self.audit, "reranker_backend": "onnx-int8",
        }
        self.assertTrue(evaluate_sms(response)["passed"])
        self.assertEqual(response["answer_evidence"][0]["text"], primary)

    def test_yara_policy_excerpt_uses_one_backend_audited_contiguous_excerpt(self):
        primary = YARA_FALSE_POSITIVE
        excerpt = (
            f"{primary}. {YARA_NO_AUTO}. {YARA_APPROVAL}. "
            "Etkilenecek dosyanın tam yolu veya paket kimliği gösterilmeli; "
            "yalnızca belirtilen hedef ve işlem için açık kullanıcı onayı alınmalıdır."
        )
        response = {"answer_evidence": [{
            "source": YARA_SOURCE, "part": 1,
            "text": primary, "source_excerpt": excerpt,
        }]}
        self.assertTrue(complete_policy_source_excerpt(response))
        self.assertEqual(response["answer_evidence"][0]["text"], primary)

    def test_yara_primary_quotes_are_not_joined_without_backend_excerpt(self):
        second_quote = (
            f"{YARA_NO_AUTO}. {YARA_APPROVAL}. "
            "Etkilenecek dosyanın tam yolu veya paket kimliği gösterilmeli; "
            "yalnızca belirtilen hedef ve işlem için açık kullanıcı onayı alınmalıdır."
        )
        response = {"answer_evidence": [
            {"source": YARA_SOURCE, "part": 1, "text": YARA_FALSE_POSITIVE},
            {"source": YARA_SOURCE, "part": 1, "text": second_quote},
        ]}
        self.assertFalse(complete_policy_source_excerpt(response))

    def test_yara_separate_backend_excerpts_are_not_joined_even_in_same_part(self):
        first_excerpt = f"{YARA_FALSE_POSITIVE}. {YARA_NO_AUTO}."
        second_excerpt = (
            f"{YARA_APPROVAL}. Etkilenecek dosyanın tam yolu veya paket kimliği "
            "gösterilmeli; yalnızca belirtilen hedef ve işlem için açık kullanıcı onayı alınmalıdır."
        )
        response = {"answer_evidence": [
            {"source": YARA_SOURCE, "part": 1, "text": YARA_FALSE_POSITIVE,
             "source_excerpt": first_excerpt},
            {"source": YARA_SOURCE, "part": 1, "text": YARA_APPROVAL,
             "source_excerpt": second_excerpt},
        ]}
        self.assertFalse(complete_policy_source_excerpt(response))

    def test_yara_policy_excerpts_do_not_combine_across_parts_or_sources(self):
        second_quote = (
            f"{YARA_NO_AUTO}. {YARA_APPROVAL}. "
            "Etkilenecek dosyanın tam yolu veya paket kimliği gösterilmeli; "
            "yalnızca belirtilen hedef ve işlem için açık kullanıcı onayı alınmalıdır."
        )
        cross_part = {"answer_evidence": [
            {"source": YARA_SOURCE, "part": 1, "text": YARA_FALSE_POSITIVE},
            {"source": YARA_SOURCE, "part": 2, "text": second_quote},
        ]}
        cross_source = {"answer_evidence": [
            {"source": YARA_SOURCE, "part": 1, "text": YARA_FALSE_POSITIVE},
            {"source": YARA_APPROVAL_SOURCE, "part": 1, "text": second_quote},
        ]}
        self.assertFalse(complete_policy_source_excerpt(cross_part))
        self.assertFalse(complete_policy_source_excerpt(cross_source))

    def test_yara_all_four_requirements_must_share_one_approval_excerpt(self):
        split_excerpt = (
            f"{YARA_NO_AUTO}; {YARA_APPROVAL}. "
            "Etkilenecek dosyanın tam yolu ve tespit nedeni gösterilmelidir."
        )
        response = {"answer_status": "grounded",
                    "answer_text": YARA_VALID_ANSWER,
                    "answer_evidence": [
                        {"source": YARA_SOURCE, "text": YARA_FALSE_POSITIVE},
                        {"source": YARA_APPROVAL_SOURCE, "text": split_excerpt}],
                    "answer_audit": self.audit, "reranker_backend": "onnx-int8"}
        self.assertFalse(evaluate_yara(response)["passed"])

    def test_yara_approval_without_specific_target_is_not_enough(self):
        answer = (
            "YARA-X eşleşmesinde yanlış pozitif mümkündür. YARA sonucu tek başına "
            "otomatik silme veya karantina başlatamaz. Kullanıcı onayı alınmalıdır."
        )
        response = {"answer_status": "grounded", "answer_text": answer,
                    "answer_evidence": [
                        {"source": YARA_SOURCE, "text": YARA_FALSE_POSITIVE},
                        {"source": YARA_APPROVAL_SOURCE, "text": f"{YARA_NO_AUTO}. {YARA_APPROVAL}."}],
                    "answer_audit": self.audit, "reranker_backend": "onnx-int8"}
        self.assertFalse(evaluate_yara(response)["passed"])

    def test_yara_requires_target_specific_user_approval(self):
        response = {"answer_status": "grounded",
                    "answer_text": (
                        "Yanlış pozitif mümkündür. YARA eşleşmesi tek başına "
                        "otomatik karantina başlatamaz. Kullanıcıya gerekçe sunulmalı "
                        "ve açık kullanıcı onayı alınmalıdır."
                    ),
                    "answer_evidence": [
                        {"source": YARA_APPROVAL_SOURCE, "text": YARA_VALID_APPROVAL_EXCERPT}],
                    "answer_audit": self.audit, "reranker_backend": "onnx-int8"}
        self.assertFalse(evaluate_yara(response)["passed"])

    def test_missing_approval_source_blocks_answer_pass(self):
        response = {"answer_status": "grounded", "answer_text": YARA_VALID_ANSWER,
                    "answer_evidence": [{"source": YARA_SOURCE, "text": YARA_FALSE_POSITIVE}],
                    "answer_audit": self.audit, "reranker_backend": "onnx-int8"}
        self.assertFalse(evaluate_yara(response)["passed"])

    def test_missing_source_integrity_blocks_answer_pass(self):
        response = {"answer_status": "grounded", "answer_text": YARA_VALID_ANSWER,
                    "answer_evidence": [
                        {"source": YARA_SOURCE, "text": YARA_FALSE_POSITIVE},
                        {"source": YARA_APPROVAL_SOURCE, "text": YARA_VALID_APPROVAL_EXCERPT}],
                    "answer_audit": {"source_integrity": "unknown", "semantic_entailment_verified": False},
                    "reranker_backend": "onnx-int8"}
        self.assertFalse(evaluate_yara(response)["passed"])

    def test_semantic_entailment_true_is_not_accepted_as_verified_here(self):
        response = {"answer_status": "grounded", "answer_text": YARA_VALID_ANSWER,
                    "answer_evidence": [
                        {"source": YARA_SOURCE, "text": YARA_FALSE_POSITIVE},
                        {"source": YARA_APPROVAL_SOURCE, "text": YARA_VALID_APPROVAL_EXCERPT}],
                    "answer_audit": {"source_integrity": "verified", "semantic_entailment_verified": True},
                    "reranker_backend": "onnx-int8"}
        self.assertFalse(evaluate_yara(response)["passed"])


def run_live() -> int:
    api_key = os.environ.get("CERI_STAGING_API_KEY", "").strip()
    token = os.environ.get("HF_STAGING_READ_TOKEN", "").strip() or None
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,512}", api_key):
        raise RuntimeError("CERI_STAGING_API_KEY is missing or invalid; production key is never used as fallback")
    if token and not re.fullmatch(r"hf_[A-Za-z0-9_-]{20,512}", token):
        raise RuntimeError("HF_STAGING_READ_TOKEN is invalid; secret value was not printed")

    report = {
        "created_at": datetime.now(timezone.utc).isoformat(), "base_url": BASE_URL,
        "test_type": "live_answer_policy_contract_not_semantic_entailment_proof",
        "status": "FAIL", "cases": [],
    }
    start = time.monotonic()
    before = request_json(f"{BASE_URL}/health", token)
    before_ok = health_ok(before)
    report["health_before"] = {
        "status": before.get("status"), "model_loaded": before.get("model_loaded"),
        "indexed_chunks": before.get("indexed_chunks"), "reranker_enabled": before.get("reranker_enabled"),
        "reranker_status": before.get("reranker_status"), "passed": before_ok,
    }
    print(f"{'PASS' if before_ok else 'FAIL'}: preflight /health (model + reranker)")
    all_passed = before_ok

    for case_id, query, evaluator, top_k in (
        ("A-SMS-01", SMS_QUERY, evaluate_sms, 7),
        ("A-YARA-01", YARA_QUERY, evaluate_yara, 10),
    ):
        print(f"Live /answer {case_id} (top_k={top_k})…")
        try:
            response = request_json(f"{BASE_URL}/answer", token, api_key,
                                    {"query": query, "top_k": top_k}, ANSWER_TIMEOUT)
            result = evaluator(response)
        except Exception as exc:
            result = {"id": case_id, "query": query, "passed": False, "error": str(exc), "checks": {}}
        report["cases"].append(result)
        all_passed = all_passed and bool(result.get("passed"))
        for name, passed in result.get("checks", {}).items():
            print(f"{'PASS' if passed else 'FAIL'}: {case_id} {name}")
        if result.get("error"):
            print(f"FAIL: {case_id}: {result['error']}")
        print(f"{case_id}: {'PASS' if result.get('passed') else 'FAIL'}")

    after = request_json(f"{BASE_URL}/health", token)
    after_ok = health_ok(after)
    report["health_after"] = {
        "status": after.get("status"), "model_loaded": after.get("model_loaded"),
        "indexed_chunks": after.get("indexed_chunks"), "reranker_enabled": after.get("reranker_enabled"),
        "reranker_status": after.get("reranker_status"), "passed": after_ok,
    }
    print(f"{'PASS' if after_ok else 'FAIL'}: postflight /health (model + reranker)")
    all_passed = all_passed and after_ok
    report["duration_seconds"] = round(time.monotonic() - start, 2)
    report["summary"] = {
        "total": len(report["cases"]),
        "pass": sum(bool(x.get("passed")) for x in report["cases"]),
        "fail": sum(not bool(x.get("passed")) for x in report["cases"]),
    }
    report["status"] = "PASS" if all_passed else "FAIL"
    path = Path(os.environ.get("BILGE_ANSWER_REPORT_PATH", "bilge-staging-answer-quality-report.json"))
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Report: {path}; summary={report['summary']}; duration={report['duration_seconds']}s")
    print("PASS: Bilge live /answer policy contract" if all_passed else "FAIL: Bilge live /answer policy contract")
    return 0 if all_passed else 1


def main() -> int:
    if len(sys.argv) > 1 and sys.argv[1] == "--self-test":
        result = unittest.TextTestRunner(verbosity=2).run(
            unittest.defaultTestLoader.loadTestsFromTestCase(AnswerPolicyContractTests))
        return 0 if result.wasSuccessful() else 1
    return run_live()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"FAIL: {str(exc).encode('ascii', errors='backslashreplace').decode('ascii')}", file=sys.stderr)
        raise SystemExit(1)
