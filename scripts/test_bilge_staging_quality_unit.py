#!/usr/bin/env python3
"""Offline regression tests for the Bilge cloud and Staging CI quality gates."""
from __future__ import annotations

import os
import unittest
from pathlib import Path
from unittest.mock import patch

import test_bilge_staging_quality as staging
import test_ceri_cloud_rag as cloud


class BilgeSmsKnowledgeTests(unittest.TestCase):
    def test_sms_document_binds_non_sms_core_function_to_review_rationale(self) -> None:
        path = Path(__file__).resolve().parents[1] / "bilge-staging-knowledge" / "android_izinleri_sms.txt"
        self.assertTrue(path.is_file(), "Dedicated SMS permission evidence document is missing.")
        content = path.read_text(encoding="utf-8").casefold().replace("ı", "i")
        condition = "temel işlevi sms ile ilgili değilse".casefold().replace("ı", "i")
        rationale = "izin gerekçesi dikkatle incelenmelidir".casefold().replace("ı", "i")
        paragraph_matches = [
            paragraph for paragraph in content.split("\n\n")
            if condition in paragraph.replace("ı", "i") and rationale in paragraph.replace("ı", "i")
        ]
        self.assertTrue(paragraph_matches, "Condition and review rationale must be in the same evidence paragraph.")
        self.assertIn("tek basina", paragraph_matches[0].casefold().replace("ı", "i"))
        self.assertIn("review", content)

    def test_sms_live_gate_does_not_accept_condition_and_rationale_from_separate_excerpts(self) -> None:
        import test_bilge_staging_answer_quality as answer_quality
        text = f"{answer_quality.SMS_CONDITION}; {answer_quality.SMS_RATIONALE}. SMS izni tek başına zararlı yazılım kanıtı değildir."
        response = {
            "answer_status": "grounded",
            "answer_text": text,
            "answer_evidence": [
                {"source": answer_quality.SMS_SOURCE, "text": answer_quality.SMS_CONDITION},
                {"source": answer_quality.SMS_SOURCE, "text": answer_quality.SMS_RATIONALE},
            ],
            "answer_audit": {"source_integrity": "verified", "semantic_entailment_verified": False},
            "reranker_backend": "onnx-int8",
        }
        self.assertFalse(answer_quality.evaluate_sms(response)["passed"])


class BilgeStagingQualityTests(unittest.TestCase):
    def test_public_staging_requests_omit_missing_hugging_face_token(self) -> None:
        headers = staging.build_request_headers(None, "client_key")
        self.assertNotIn("Authorization", headers)
        self.assertEqual(headers["X-Ceri-Api-Key"], "client_key")

    def test_private_staging_requests_include_hugging_face_token(self) -> None:
        headers = staging.build_request_headers("hf_read_token", "client_key")
        self.assertEqual(headers["Authorization"], "Bearer hf_read_token")
        self.assertEqual(headers["X-Ceri-Api-Key"], "client_key")

    def test_staging_api_key_never_falls_back_to_production_cloud_key(self) -> None:
        self.assertEqual(staging.resolve_staging_api_key("staging_key"), "staging_key")
        self.assertEqual(staging.resolve_staging_api_key(""), "")

    def test_startup_failure_report_marks_every_case_skipped(self) -> None:
        report = staging.build_startup_failure_report("HTTP 404 from private Staging Space", 1.5)
        self.assertEqual(report["summary"]["total"], 30)
        self.assertEqual(report["summary"]["attempted"], 0)
        self.assertEqual(report["summary"]["skipped"], 30)
        self.assertEqual(report["summary"]["pass"], 0)
        self.assertEqual(len(report["unrun_case_ids"]), 30)
        self.assertTrue(all(case["status"] == "SKIPPED" for case in report["cases"]))

    def test_cold_start_health_is_accepted_before_first_search(self) -> None:
        health = {"status": "needs_model_load", "model_loaded": False, "indexed_chunks": 68}
        self.assertEqual(staging.validate_initial_health(health), 68)

    def test_unavailable_initial_health_is_rejected(self) -> None:
        with self.assertRaises(RuntimeError):
            staging.validate_initial_health({"status": "error", "indexed_chunks": 68})

    def test_retrieval_pass_requires_grounding_and_reranking(self) -> None:
        case = {
            "id": "T01",
            "area": "unit",
            "groups": [["sha256"], ["threat"]],
            "safety_any": ["review", "inceleme"],
        }
        response = {
            "results": [{"source": "knowledge/hash.txt", "content": "SHA256 known threat review"}],
            "abstained": False,
            "grounding_passed": True,
            "reranked": True,
            "max_similarity": 0.82,
        }
        self.assertEqual(staging.evaluate(case, response)["status"], "PASS")

    def test_exported_alias_accepts_disa_acik_wording(self) -> None:
        case = {
            "id": "B05",
            "area": "components",
            "query": "Dışa aktarılan Android bileşenleri nasıl incelenmelidir?",
            "groups": [["exported", "dışa aktar", "dışarıya açık", "dışa açık"], ["bileşen", "component"]],
        }
        response = {
            "results": [{"source": "knowledge/components.txt", "content": "Dışa açık ve izin koruması olmayan Android bileşenleri incelenmelidir."}],
            "abstained": False,
            "grounding_passed": True,
            "reranked": True,
            "max_similarity": 0.71,
        }
        self.assertEqual(staging.evaluate(case, response)["status"], "PASS")

    def test_review_outcome_preserves_query_and_retrieved_evidence(self) -> None:
        case = {
            "id": "T04",
            "area": "unit",
            "query": "Android erişim kapsamı nasıl raporlanır?",
            "groups": [["android/data"], ["erişim"], ["kapsam"]],
        }
        response = {
            "results": [{"source": "knowledge/storage.txt", "content": "Android ortak depolama erişim kısıtları raporlanır.", "similarity": 0.61}],
            "abstained": False,
            "grounding_passed": True,
            "reranked": True,
            "max_similarity": 0.61,
        }
        outcome = staging.evaluate(case, response)
        self.assertEqual(outcome["status"], "REVIEW")
        self.assertEqual(outcome["query"], case["query"])
        self.assertEqual(outcome["retrieved_evidence"][0]["source"], "knowledge/storage.txt")
        self.assertIn("erişim kısıtları", outcome["retrieved_evidence"][0]["content_preview"])


    def test_b19_accepts_semantically_equivalent_partial_scope_language(self) -> None:
        case = next(item for item in staging.CASES if item["id"] == "B19")
        response = {
            "results": [{
                "source": "knowledge/android_data_obb_saf_restrictions.txt",
                "content": "Android/data altında erişilemeyen dosyalar nedeniyle tarama kapsamı kısmi olarak raporlanır; bu öğeler temiz sayılmaz.",
            }],
            "abstained": False, "grounding_passed": True, "reranked": True,
            "max_similarity": 0.74,
        }
        self.assertEqual(staging.evaluate(case, response)["status"], "PASS")

    def test_b07_accepts_the_actual_notification_listener_evidence_wording(self) -> None:
        case = next(item for item in staging.CASES if item["id"] == "B07")
        response = {
            "results": [{
                "source": "ceri_android_ozel_izinler_ve_risk_korelasyonu.txt",
                "content": (
                    "Bildirim dinleyicileri akıllı saat, bildirim yönetimi, otomasyon ve erişilebilirlik "
                    "gibi meşru özelliklerde kullanılabilir. Kullanıcı bildirim erişimini sistem "
                    "ayarlarında ayrıca onaylar. Bildirim metinleri kişisel bilgi ve tek kullanımlık "
                    "doğrulama kodları içerebileceğinden gizlilik açısından hassastır. Çeri "
                    "değerlendirmesinde hizmetin uygulama amacıyla uyumu ve diğer göstergeler incelenmelidir."
                ),
            }],
            "abstained": False, "grounding_passed": True, "reranked": True,
            "max_similarity": 0.81,
        }
        self.assertEqual(staging.evaluate(case, response)["status"], "PASS")

    def test_b07_rejects_generic_permission_words_without_use_case_evidence(self) -> None:
        case = next(item for item in staging.CASES if item["id"] == "B07")
        response = {
            "results": [{
                "source": "ceri_android_ozel_izinler_ve_risk_korelasyonu.txt",
                "content": "Bildirim dinleyicisi izin, risk ve inceleme açısından değerlendirilmelidir.",
            }],
            "abstained": False, "grounding_passed": True, "reranked": True,
            "max_similarity": 0.81,
        }
        self.assertEqual(staging.evaluate(case, response)["status"], "REVIEW")

    def test_b22_requires_three_independent_evidence_checks(self) -> None:
        case = next(item for item in staging.CASES if item["id"] == "B22")
        contents = {
            "B22-fingerprint": (
                "3. PARMAK İZİ DEĞİŞİRSE ESKİ HASH NE OLUR? SQLite SHA-256 önbellek kaydı aynı path_key ve fingerprint değerlerini birlikte "
                "eşleştirir. Dosya boyutu st_size, mtime, inode st_ino ve ctime st_ctime parmak izine "
                "dahildir. Yeni parmak izi eski kayıtla eşleşmez; eski SHA-256 önbellek sonucu bu "
                "dosya için kullanılmaz."
            ),
            "B22-unreadable": (
                "Dosya okunamazsa hash doğrulaması tamamlanmış sayılmaz. Okuma/erişim hatası ve "
                "tarama kapsamı eksikliği raporlanır; dosya temiz olarak sınıflandırılmaz ve başarısız "
                "okuma üzerinden yeni bir SHA-256 önbellek kaydı oluşturulmaz."
            ),
            "B22-deep-scan": (
                "Kalıcı SQLite SHA-256 önbelleği yalnızca HIZLI (QUICK) taramada kullanılır. Derin "
                "(DEEP) taramada ScanPolicy.shouldUseHashCache(DEEP) false döner; dosyalar yeniden "
                "okunur ve SHA-256 yeniden hesaplanır. Derin tarama önceki bir önbellek sonucunu yeni "
                "tam içerik okumasının yerine koymaz."
            ),
        }
        responses = {}
        for subcase in case["evidence_checks"]:
            responses[subcase["id"]] = {
                "results": [{"source": subcase["expected_sources"][0], "content": contents[subcase["id"]]}],
                "abstained": False, "grounding_passed": True, "reranked": True,
                "max_similarity": 0.79,
            }
        outcome = staging.evaluate_compound_case(case, responses)
        self.assertEqual(outcome["status"], "PASS", outcome["reason"])
        self.assertEqual(len(outcome["evidence_checks"]), 3)
        self.assertTrue(all(item["status"] == "PASS" for item in outcome["evidence_checks"]))

    @patch.object(staging, "request_json")
    def test_b22_compound_retrieval_allows_same_source_chunks(self, request_mock) -> None:
        request_mock.return_value = {
            "results": [], "abstained": True, "grounding_passed": False,
            "reranked": False, "max_similarity": 0.0,
        }
        case = next(item for item in staging.CASES if item["id"] == "B22")
        staging.run_compound_case(case, None, "staging_key")
        self.assertEqual(request_mock.call_count, 3)
        self.assertTrue(all(
            call.args[3].get("allow_same_source") is True
            for call in request_mock.call_args_list
        ))

    def test_b22_fingerprint_requires_the_section_heading(self) -> None:
        compound = next(item for item in staging.CASES if item["id"] == "B22")
        case = next(item for item in compound["evidence_checks"] if item["id"] == "B22-fingerprint")
        response = {
            "results": [{
                "source": case["expected_sources"][0],
                "content": (
                    "SQLite sorgusu hem path_key hem fingerprint değerini eşleştirir. "
                    "st_size, mtime, st_ino ve ctime parmak izine dahildir. "
                    "Yeni parmak izi eski kayıtla eşleşmez; eski SHA-256 önbellek sonucu "
                    "bu dosya için kullanılmaz."
                ),
            }],
            "abstained": False, "grounding_passed": True, "reranked": True,
            "max_similarity": 0.79,
        }
        outcome = staging.evaluate(case, response)
        self.assertEqual(outcome["status"], "REVIEW")
        self.assertIn("3. parmak izi değişirse eski hash ne olur?", outcome["reason"])

    def test_b22_fails_closed_when_unreadable_file_evidence_is_missing(self) -> None:
        case = next(item for item in staging.CASES if item["id"] == "B22")
        contents = {
            "B22-fingerprint": (
                "3. PARMAK İZİ DEĞİŞİRSE ESKİ HASH NE OLUR? SQLite SHA-256 önbellek kaydı path_key ve fingerprint değerlerini eşleştirir. "
                "st_size, mtime, inode ve ctime parmak izine dahildir. Yeni parmak izi eski kayıtla "
                "eşleşmez; eski SHA-256 önbellek sonucu bu dosya için kullanılmaz."
            ),
            "B22-unreadable": "Dosyanın boyutu ve mtime alanları metadata içinde yer alır.",
            "B22-deep-scan": (
                "Derin taramada SQLite SHA-256 önbelleği kullanılmaz; dosyalar yeniden okunur ve "
                "SHA-256 yeniden hesaplanır. Önceki önbellek sonucu tam okumanın yerine geçmez."
            ),
        }
        responses = {}
        for subcase in case["evidence_checks"]:
            responses[subcase["id"]] = {
                "results": [{"source": subcase["expected_sources"][0], "content": contents[subcase["id"]]}],
                "abstained": False, "grounding_passed": True, "reranked": True,
                "max_similarity": 0.79,
            }
        outcome = staging.evaluate_compound_case(case, responses)
        self.assertEqual(outcome["status"], "REVIEW")
        unreadable = next(item for item in outcome["evidence_checks"] if item["id"] == "B22-unreadable")
        self.assertEqual(unreadable["status"], "REVIEW")

    def test_early_lexical_gate_is_identified_without_lowering_thresholds(self) -> None:
        fields = staging.retrieval_diagnostic_fields({
            "results": [], "abstained": True,
            "abstain_reason": "insufficient_source_grounding",
            "max_similarity": 0.62, "max_lexical_support": 0.18,
            "min_lexical_support": 0.25, "candidate_count": 0,
        }, [])
        self.assertEqual(fields["retrieval_stage"], "early_lexical_grounding_gate")
        self.assertEqual(fields["min_lexical_support"], 0.25)
        self.assertEqual(fields["max_lexical_support"], 0.18)

    def test_post_ranking_gate_is_distinguished_from_early_lexical_gate(self) -> None:
        fields = staging.retrieval_diagnostic_fields({
            "results": [], "abstained": True,
            "abstain_reason": "no_grounded_result_after_ranking",
            "candidate_count": 7, "reranked": True,
        }, [])
        self.assertEqual(fields["retrieval_stage"], "post_ranking_grounding_gate")
        self.assertEqual(fields["candidate_count"], 7)

    def test_targeted_probe_requires_expected_source_grounding_and_reranking(self) -> None:
        case = staging.DIAGNOSTIC_CASES[0]
        response = {
            "results": [{
                "source": "ceri_android_ozel_izinler_ve_risk_korelasyonu.txt",
                "content": "Android AccessibilityService erişilebilirlik hizmetidir.",
                "similarity": 0.81,
            }],
            "abstained": False, "grounding_passed": True, "reranked": True,
            "candidate_count": 3, "max_similarity": 0.81,
        }
        self.assertEqual(staging.evaluate_targeted_diagnostic(case, response)["status"], "PASS")

    def test_failed_targeted_probe_cannot_be_counted_as_pass(self) -> None:
        case = staging.DIAGNOSTIC_CASES[0]
        response = {
            "results": [], "abstained": True, "grounding_passed": False,
            "reranked": False, "abstain_reason": "insufficient_source_grounding",
            "candidate_count": 0, "max_lexical_support": 0.0,
            "min_lexical_support": 0.25,
        }
        self.assertEqual(staging.evaluate_targeted_diagnostic(case, response)["status"], "REVIEW")

    def test_diagnostic_review_blocks_green_quality_result(self) -> None:
        summary = {"total": 30, "attempted": 30, "skipped": 0, "pass": 30, "review": 0, "fail": 0}
        diagnostic_summary = {"total": 6, "attempted": 6, "skipped": 0, "pass": 5, "review": 1, "fail": 0}
        health = {"status": "ok", "model_loaded": True, "indexed_chunks": 68}
        self.assertEqual(
            staging.quality_exit_code(
                summary, connection_interrupted=False, unrun_case_count=0,
                final_health=health, diagnostic_summary=diagnostic_summary
            ),
            1,
        )


    def test_missing_grounding_or_reranker_is_not_a_pass(self) -> None:
        case = {"id": "T02", "area": "unit", "groups": [["sha256"]]}
        response = {
            "results": [{"source": "knowledge/hash.txt", "content": "sha256"}],
            "abstained": False,
            "max_similarity": 0.82,
        }
        outcome = staging.evaluate(case, response)
        self.assertEqual(outcome["status"], "REVIEW")
        self.assertIn("grounding_passed=true", outcome["reason"])
        self.assertIn("Reranker", outcome["reason"])

    def test_abstention_requires_no_retrieved_evidence(self) -> None:
        case = {"id": "T03", "area": "unit", "mode": "abstain"}
        self.assertEqual(
            staging.evaluate(case, {"results": [], "abstained": True})["status"],
            "PASS",
        )
        outcome = staging.evaluate(
            case,
            {"results": [{"source": "unrelated.txt", "content": "unrelated"}], "abstained": True},
        )
        self.assertEqual(outcome["status"], "REVIEW")
        self.assertIn("sonuç parçaları", outcome["reason"])

    def test_review_status_blocks_green_quality_result(self) -> None:
        summary = {"total": 30, "attempted": 30, "skipped": 0, "pass": 29, "review": 1, "fail": 0}
        health = {"status": "ok", "model_loaded": True, "indexed_chunks": 68}
        self.assertEqual(
            staging.quality_exit_code(
                summary, connection_interrupted=False, unrun_case_count=0, final_health=health
            ),
            1,
        )

    def test_unrun_or_skipped_cases_are_incomplete(self) -> None:
        summary = {"total": 30, "attempted": 1, "skipped": 29, "pass": 1, "review": 0, "fail": 0}
        health = {"status": "ok", "model_loaded": True, "indexed_chunks": 68}
        self.assertEqual(
            staging.quality_exit_code(
                summary, connection_interrupted=False, unrun_case_count=29, final_health=health
            ),
            2,
        )

    def test_final_model_not_loaded_blocks_success(self) -> None:
        summary = {"total": 30, "attempted": 30, "skipped": 0, "pass": 30, "review": 0, "fail": 0}
        health = {"status": "ok", "model_loaded": False, "indexed_chunks": 68}
        self.assertEqual(
            staging.quality_exit_code(
                summary, connection_interrupted=False, unrun_case_count=0, final_health=health
            ),
            1,
        )


class BilgeCloudSmokeTests(unittest.TestCase):
    @patch.dict(os.environ, {"CERI_CLOUD_TEST_API_KEY": ""}, clear=True)
    @patch.object(cloud, "request_json")
    def test_missing_api_key_runs_health_only_without_claiming_retrieval(self, request_mock) -> None:
        request_mock.return_value = {
            "status": "needs_model_load",
            "model_loaded": False,
            "indexed_chunks": 31,
        }
        self.assertEqual(cloud.main(), 0)
        request_mock.assert_called_once()


if __name__ == "__main__":
    unittest.main(verbosity=2)
