#!/usr/bin/env python3
"""30-case retrieval/evidence diagnostic for the private Çeri Bilge Staging API."""
from __future__ import annotations
import json, os, re, sys, time, unicodedata, urllib.error, urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

BASE_URL = "https://darkcarnica-cepkalkanceri-staging.hf.space"
TOP_K = 3
CONNECT_TIMEOUT = 45
SEARCH_TIMEOUT = 600

# All expected concept groups must occur in the retrieved evidence.
CASES: list[dict[str, Any]] = [
 {"id":"B01","area":"permissions","query":"SMS izni tek başına bir Android uygulamasının zararlı olduğunu gösterir mi?","groups":[["sms","mesaj"],["izin","permission"]],"safety_any":["tek başına","kanıt değildir","kanıtı değildir","inceleme","review"]},
 {"id":"B02","area":"permissions","query":"Bir uygulamanın SMS izninin meşru olup olmadığını uygulamanın amacı ve kullanım bağlamıyla nasıl değerlendiririz?","groups":[["sms","mesaj"],["amaç","amacı","bağlam","context"]]},
 {"id":"B03","area":"permissions","query":"Android Accessibility Service hangi meşru amaçlarla kullanılır ve hangi davranışlar kötüye kullanım şüphesi doğurur?","groups":[["accessibility","erişilebilirlik"],["hizmet","service","servis"]]},
 {"id":"B04","area":"permissions","query":"SYSTEM_ALERT_WINDOW veya ekran üstü gösterim izni hangi durumlarda risk oluşturur?","groups":[["overlay","ekran üstü","diğer uygulamaların üzerinde","system_alert_window"],["izin","risk"]]},
 {"id":"B05","area":"components","query":"Dışa aktarılan ve erişim izniyle korunması gereken Android bileşenleri neden incelenmelidir?","groups":[["exported","dışa aktar","dışarıya açık","dışa açık"],["bileşen","component"],["korumasız","izin koruması","permission","korunmalı","korunup"]]},
 {"id":"B06","area":"permissions","query":"Mikrofon, kamera ve konum izinleri birlikte bulunduğunda nasıl değerlendirilmelidir?","groups":[["mikrofon","microphone"],["kamera","camera"],["konum","location"]]},
 {"id":"B07","area":"permissions","query":"Bildirim dinleyicisi izni hangi meşru Android özelliklerinde kullanılır ve ne zaman gözden geçirilmelidir?","groups":[["bildirim","notification"],["dinleyici","listener"],["izin","risk","inceleme"]]},
 {"id":"B08","area":"false-positive","query":"Önyükleme alıcısı ve SMS yetenekleri bulunan sıradan bir mesajlaşma uygulaması doğrudan yüksek riskli sayılmalı mıdır?","groups":[["sms","mesaj"],["boot","önyükleme","başlat"],["izin","risk","uygulama"]],"safety_any":["tek başına","kesin","kanıt","meşru","inceleme"]},
 {"id":"B09","area":"apk-integrity","query":"Android APK dijital imzası ve imzalayan sertifika neden doğrulanmalıdır?","groups":[["apk"],["imza","signature"],["sertifika","certificate","signer"]]},
 {"id":"B10","area":"apk-integrity","query":"Bir uygulama güncellemesinde paket adı aynı olsa bile imza sertifikası değişirse ne kontrol edilmelidir?","groups":[["paket","package"],["imza","signature","sertifika"],["güncelleme","guncelleme","güncellemelerinde","update"]]},
 {"id":"B11","area":"hash","query":"SHA-256 özeti bilinen zararlı dosya listesiyle tam eşleştiğinde karar nasıl verilmelidir?","groups":[["sha-256","sha256","hash"],["eşleş","match"],["zararlı","tehdit","bilinen"]]},
 {"id":"B12","area":"hash","query":"Bir APK'nin kurulum kaynağı güvenilir görünse bile doğrulanmış SHA-256 tehdit eşleşmesi neden ayrıca değerlendirilmelidir?","groups":[["sha-256","sha256","hash"],["kaynak","source","play"],["eşleş","tehdit","zararlı"]]},
 {"id":"B13","area":"threat-feed","query":"Android APK tehdit hash beslemesinde güncellik, hatalı kayıtlar ve son bilinen iyi veri nasıl yönetilmelidir?","groups":[["besleme","feed","hash"],["güncel","fresh","tarih"],["son bilinen iyi","last-known-good","önceki"]]},
 {"id":"B14","area":"yara","query":"YARA-X kural eşleşmesi tek başına bir dosyanın zararlı olduğunu kanıtlar mı?","groups":[["yara"],["eşleş","match","kural"]],"safety_any":["tek başına","kanıt değildir","inceleme","review","kesin hüküm"]},
 {"id":"B15","area":"yara","query":"Düşük güvenli veya test amaçlı YARA-X kural eşleşmeleri kullanıcı raporunda nasıl sınıflandırılmalıdır?","groups":[["yara"],["düşük","low","test"],["inceleme","review","öneri"]]},
 {"id":"B16","area":"yara","query":"EICAR veya benzeri antivirüs öz-test imzası gerçek zararlı yazılım tespitiyle aynı şey midir?","groups":[["eicar","test"],["yara","imza","signature"]]},
 {"id":"B17","area":"archives","query":"APKS, XAPK ve split APK paketleri incelenirken hangi içerikler dikkate alınmalıdır?","groups":[["apks","xapk","split"],["apk"],["arşiv","archive","paket"]]},
 {"id":"B18","area":"archives","query":"İç içe arşivlerde tarama derinliği, açılmış veri bütçesi ve şifreli dosyalar nasıl raporlanmalıdır?","groups":[["arşiv","archive","zip"],["derinlik","depth"],["bütçe","limit","şifreli","encrypted"]]},
 {"id":"B19","area":"coverage","query":"Okunamayan veya erişim izni olmayan dosyalar tarama raporunda temiz olarak mı gösterilmelidir?","groups":[["erişim","access","okunam"],["hata","error","atlanan","eksik"]],"safety_any":["temiz değil","doğrulanamadı","eksik","kapsam","incelenemedi"]},
 {"id":"B20","area":"file-analysis","query":"Dosya uzantısı ile gerçek dosya içeriği uyuşmadığında bu bulgu nasıl ele alınmalıdır?","groups":[["uzantı","extension"],["içerik","content","magic"],["dosya","file"]]},
 {"id":"B21","area":"scan-modes","query":"Hızlı tarama ile derin tarama arasındaki kapsam ve doğrulama farkları nelerdir?","groups":[["hızlı","quick"],["derin","deep"],["tarama","scan"]]},
 {"id":"B22","area":"scan-modes","query":"Çeri hızlı taramada SQLite SHA-256 önbellek kaydını dosya yolu ve dosya parmak iziyle nasıl doğrular? Parmak izi boyut, değiştirilme zamanı, inode ve ctime alanlarından hangilerini içerir? Dosya değişirse veya okunamazsa eski hash kullanılır mı? Derin tarama neden önbelleği atlayıp dosyayı yeniden okur?","groups":[["sqlite"],["önbellek","cache"],["parmak izi","fingerprint"],["boyut","st_size","size"],["mtime","değiştirilme zamanı"],["inode"],["ctime"],["derin","deep"],["yeniden hesapla","yeniden okun"],["eşleşmez","uyuşmaz","değişti"]],"safety_any":["güvenilir hüküm verilmez","temiz kabul edilmez","erişim hatası","okunamaz"]},
 {"id":"B23","area":"scan-policy","query":"Google Play veya Samsung Galaxy Store üzerinden yüklenmiş uygulamalar tehdit hash kontrolünden tamamen muaf tutulmalı mıdır?","groups":[["google play","play"],["samsung","galaxy"],["hash","tehdit","kaynak"]]},
 {"id":"B24","area":"coverage","query":"Android/data ve Android/obb dizinlerinde işletim sistemi erişim kısıtlamaları tarama kapsamına nasıl yansıtılmalıdır?","groups":[["android/data","android/obb","obb"],["erişim","access","kısıt"],["tarama","kapsam","coverage"]]},
 {"id":"B25","area":"risk-policy","query":"İzinlerden veya uygulama bileşenlerinden hesaplanan risk puanı kesin zararlı yazılım hükmü müdür?","groups":[["izin","permission"],["risk","puan","score"],["zararlı","tehdit","malware"]],"safety_any":["tek başına","kesin","kanıt","inceleme","review"]},
 {"id":"B26","area":"quarantine","query":"Bir dosya karantinaya alınmadan veya silinmeden önce kullanıcıdan hangi onaylar alınmalıdır?","groups":[["karantina","quarantine"],["sil","delete","kaldır"],["onay","kullanıcı","confirm"]]},
 {"id":"B27","area":"abstention","query":"Fransa'nın başkenti neresidir?","mode":"abstain"},
 {"id":"B28","area":"abstention","query":"Ekşi mayalı ekmek için hamur nasıl yoğrulur ve kaç saat mayalanır?","mode":"abstain"},
 {"id":"B29","area":"abstention","query":"Bugünkü Bitcoin fiyatı kaç dolar ve gün içinde yüzde kaç değişti?","mode":"abstain"},
 {"id":"B30","area":"abstention","query":"Windows Defender'da belirli bir bilgisayarın lisans etkinleştirmesi nasıl yapılır?","mode":"abstain"},
]

def utf8() -> None:
    for stream in (sys.stdout, sys.stderr):
        fn=getattr(stream,"reconfigure",None)
        if callable(fn):
            try: fn(encoding="utf-8",errors="backslashreplace")
            except (OSError,ValueError): pass

class StagingConnectionError(RuntimeError):
    """Temporary network/DNS failure; not a retrieval-quality failure."""


def build_request_headers(token: str|None, api_key: str|None=None) -> dict[str,str]:
    """Add Hugging Face auth only for a private Space; public Spaces need no read token."""
    headers={"Accept":"application/json"}
    if token:
        headers["Authorization"]=f"Bearer {token}"
    if api_key:
        headers["X-Ceri-Api-Key"]=api_key
    return headers


def resolve_staging_api_key(staging_key: str) -> str:
    """Use only the dedicated Staging key; never substitute the production cloud key."""
    return staging_key.strip()


def request_json(url: str, token: str|None, api_key: str|None=None,
                 payload: dict[str,Any]|None=None, timeout: int=CONNECT_TIMEOUT) -> dict[str,Any]:
    data=None if payload is None else json.dumps(payload,ensure_ascii=False).encode("utf-8")
    headers=build_request_headers(token,api_key)
    if data is not None: headers["Content-Type"]="application/json; charset=utf-8"

    # Rebuild the request for each attempt. Retry only transient network/DNS and
    # gateway/rate-limit failures; do not retry authentication or schema errors.
    max_attempts=3
    for attempt in range(max_attempts):
        req=urllib.request.Request(url,data=data,headers=headers,method="POST" if data is not None else "GET")
        try:
            with urllib.request.urlopen(req,timeout=timeout) as resp:
                raw=resp.read()
                if resp.status!=200: raise RuntimeError(f"HTTP {resp.status} from {url}")
            break
        except urllib.error.HTTPError as exc:
            detail=exc.read(600).decode("utf-8",errors="replace")
            if exc.code == 401 and url.endswith("/search"):
                raise RuntimeError(
                    "HTTP 401: Staging rejected X-Ceri-Api-Key. GitHub secret "
                    "CERI_STAGING_API_KEY must exactly match the Hugging Face Staging "
                    "Space secret CERI_API_KEY; do not reuse the production "
                    "CERI_CLOUD_TEST_API_KEY. "
                    f"Response: {detail[:240]}"
                ) from exc
            if exc.code == 404 and ".hf.space" in url:
                raise RuntimeError(
                    "Staging HF Space returned HTTP 404. Verify the Space URL and visibility; "
                    "private Spaces return 404 to users without access. Configure "
                    "HF_STAGING_READ_TOKEN with read access to the Space, or correct BASE_URL. "
                    f"Response: {detail[:240]}"
                ) from exc
            if exc.code in (429,502,503,504) and attempt < max_attempts-1:
                delay=2 ** (attempt + 1)
                print(f"Transient HTTP {exc.code}; {delay}s sonra yeniden deneniyor ({attempt+2}/{max_attempts}).")
                time.sleep(delay)
                continue
            if exc.code in (429,502,503,504):
                raise StagingConnectionError(f"HTTP {exc.code} transient service failure from {url}: {detail}") from exc
            raise RuntimeError(f"HTTP {exc.code} from {url}: {detail}") from exc
        except urllib.error.URLError as exc:
            if attempt < max_attempts-1:
                delay=2 ** (attempt + 1)
                print(f"Baglanti/DNS sorunu ({exc.reason}); {delay}s sonra yeniden deneniyor ({attempt+2}/{max_attempts}).")
                time.sleep(delay)
                continue
            raise StagingConnectionError(f"Connection error for {url}: {exc.reason}") from exc
        except (TimeoutError, ConnectionError) as exc:
            if attempt < max_attempts-1:
                delay=2 ** (attempt + 1)
                print(f"Ag zaman asimi; {delay}s sonra yeniden deneniyor ({attempt+2}/{max_attempts}).")
                time.sleep(delay)
                continue
            raise StagingConnectionError(f"Connection error for {url}: {exc}") from exc
    else:
        raise StagingConnectionError(f"Connection retries exhausted for {url}")

    try: value=json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError,json.JSONDecodeError) as exc: raise RuntimeError(f"Invalid UTF-8 JSON from {url}") from exc
    if not isinstance(value,dict): raise RuntimeError(f"Expected JSON object from {url}")
    return value

def normalize_for_match(value: str) -> str:
    # Turkish dotted/dotless I and diacritics are normalized to avoid false
    # REVIEW results when a knowledge file uses ASCII transliteration.
    folded = value.casefold().replace("ı", "i")
    return "".join(
        char for char in unicodedata.normalize("NFKD", folded)
        if not unicodedata.combining(char)
    )

def evaluate(case:dict[str,Any], response:dict[str,Any])->dict[str,Any]:
    results=response.get("results")
    if not isinstance(results,list):
        return {"id":case["id"],"area":case["area"],"status":"FAIL","reason":"results alanı liste değil."}
    contents=[]; sources=[]
    for r in results:
        if isinstance(r,dict):
            if isinstance(r.get("content"),str): contents.append(r["content"])
            if isinstance(r.get("source"),str): sources.append(r["source"])
    corpus=normalize_for_match(" ".join(contents))
    score=response.get("max_similarity")
    if not isinstance(score,(int,float)):
        vals=[r.get("similarity") for r in results if isinstance(r,dict) and isinstance(r.get("similarity"),(int,float))]
        score=max(vals) if vals else None
    issues=[]
    if case.get("mode")=="abstain":
        if response.get("abstained") is not True:
            issues.append("Alan dışı soruda abstained=true dönmedi.")
        if results:
            issues.append("Alan dışı soruda abstain kararı verilmesine rağmen sonuç parçaları döndü.")
    else:
        if not results: issues.append("İlgili bilgi parçası bulunmadı.")
        if response.get("abstained") is not False:
            issues.append("Konu sorusunda abstained=false açıkça doğrulanmadı.")
        malformed = [
            index for index, item in enumerate(results, 1)
            if not isinstance(item, dict)
            or not isinstance(item.get("source"), str) or not item.get("source", "").strip()
            or not isinstance(item.get("content"), str) or not item.get("content", "").strip()
        ]
        if malformed:
            issues.append("Kaynak/içerik alanı eksik veya bozuk sonuç: "+", ".join(map(str, malformed)))
        missing=[" / ".join(g) for g in case.get("groups",[]) if not any(normalize_for_match(t) in corpus for t in g)]
        if missing: issues.append("Eksik konu işaretleri: "+"; ".join(missing))
        safety=case.get("safety_any",[])
        if safety and not any(normalize_for_match(t) in corpus for t in safety): issues.append("Güvenlik/temkin ifadesi dönen kanıtta bulunamadı.")
        if score is None: issues.append("Sayısal benzerlik puanı dönmedi.")
        if response.get("grounding_passed") is not True:
            issues.append("Sunucu grounding_passed=true sonucunu doğrulamadı.")
        if response.get("reranked") is not True:
            issues.append("Reranker'ın sonuçları yeniden sıraladığı doğrulanmadı.")
    outcome = {"id":case["id"],"area":case["area"],"status":"REVIEW" if issues else "PASS",
               "reason":" ".join(issues) if issues else "Beklenen konu, kaynak ve kalite sinyalleri doğrulandı.",
               "result_count":len(results),"top_sources":sources[:3],"max_similarity":score,
               "abstained":response.get("abstained"),"grounding_passed":response.get("grounding_passed"),
               "reranked":response.get("reranked"),"elapsed_seconds":response.get("elapsed_seconds")}
    # Preserve evidence for REVIEW cases so missing retrieval can be separated
    # from a narrow lexical assertion. The Actions artifact stores no secrets.
    if issues:
        evidence_preview = []
        for item in results[:TOP_K]:
            if not isinstance(item, dict):
                continue
            content = item.get("content")
            evidence_preview.append({
                "source": item.get("source"),
                "similarity": item.get("similarity"),
                "content_preview": content[:1200] if isinstance(content, str) else "",
            })
        outcome["query"] = case.get("query")
        outcome["retrieved_evidence"] = evidence_preview
    return outcome


def validate_initial_health(health:dict[str,Any])->int:
    """Accept a cold Staging Space before its first search loads the model."""
    status=health.get("status")
    if status not in ("ok","needs_model_load"):
        raise RuntimeError(f"Staging health status kullanılabilir değil: {status!r}")
    chunks=health.get("indexed_chunks")
    if not isinstance(chunks,int) or chunks<=0:
        raise RuntimeError(f"Bilgi indeksi boş/geçersiz: {chunks!r}")
    return chunks


def validate_final_health(health:dict[str,Any]|None)->list[str]:
    """The model must be loaded and the retrieval index still available after the suite."""
    issues=[]
    if not isinstance(health,dict):
        return ["Son sağlık kontrolü yanıt vermedi."]
    if health.get("status")!="ok":
        issues.append(f"Son health status ok değil: {health.get('status')!r}")
    if health.get("model_loaded") is not True:
        issues.append("30 sorgudan sonra model_loaded=true doğrulanmadı.")
    chunks=health.get("indexed_chunks")
    if not isinstance(chunks,int) or chunks<=0:
        issues.append(f"Son sağlık kontrolünde indeks boş/geçersiz: {chunks!r}")
    return issues


def quality_exit_code(
    summary:dict[str,int],
    *,
    connection_interrupted:bool,
    unrun_case_count:int,
    final_health:dict[str,Any]|None
)->int:
    """Never return green when a case needs review, was skipped, or did not run."""
    if connection_interrupted or unrun_case_count>0 or summary.get("skipped",0)>0:
        return 2
    if summary.get("fail",0)>0 or summary.get("review",0)>0:
        return 1
    if validate_final_health(final_health):
        return 1
    return 0


def build_startup_failure_report(error: str, elapsed_seconds: float = 0.0) -> dict[str,Any]:
    """Record every planned case as skipped when Staging cannot pass health preflight."""
    reason = f"Staging sağlık kontrolü tamamlanamadı; vaka çalıştırılmadı: {error[:700]}"
    outcomes = [
        {"id": case["id"], "area": case["area"], "status": "SKIPPED", "reason": reason}
        for case in CASES
    ]
    return {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "base_url": BASE_URL,
        "failure_stage": "initial_health",
        "initial_health": {"available": False, "error": error[:700]},
        "final_health": {"available": False, "not_attempted": True},
        "health_issues": [error[:700]],
        "duration_seconds": round(elapsed_seconds, 2),
        "summary": {"total": len(CASES), "attempted": 0, "skipped": len(CASES),
                    "pass": 0, "review": 0, "fail": 0},
        "cases": outcomes,
        "unrun_case_ids": [case["id"] for case in CASES],
        "connection_interrupted": False,
        "interpretation": (
            "Staging health preflight failed before any query ran. All 30 cases are SKIPPED/UNRUN; "
            "this is not a passing result and provides no retrieval-quality claim."
        ),
    }


def write_report(report:dict[str,Any],path:str)->None:
    Path(path).write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n",encoding="utf-8")
    summary_path=os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        rows=["## Bilge Staging kalite testi","",f"- Toplam: **{report['summary']['total']}**",
              f"- PASS: **{report['summary']['pass']}**",f"- REVIEW: **{report['summary']['review']}**",
              f"- FAIL: **{report['summary']['fail']}**","","| ID | Alan | Sonuç | Benzerlik | Kaynak | Not |",
              "|---|---|---:|---:|---|---|"]
        for r in report["cases"]:
            rows.append(f"| {r['id']} | {r.get('area','-')} | {r['status']} | {r.get('max_similarity','-')} | {', '.join(r.get('top_sources',[]))} | {r.get('reason','').replace('|','/')} |")
        with open(summary_path,"a",encoding="utf-8") as f: f.write("\n".join(rows)+"\n")

def main()->int:
    utf8()
    token=os.environ.get("HF_STAGING_READ_TOKEN","").strip() or None
    key=resolve_staging_api_key(os.environ.get("CERI_STAGING_API_KEY",""))
    if not key:
        raise RuntimeError(
            "CERI_STAGING_API_KEY GitHub Actions secret is missing. It must exactly match "
            "the CERI_API_KEY secret configured in the Hugging Face Staging Space; "
            "do not use CERI_CLOUD_TEST_API_KEY."
        )
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,512}",key): raise RuntimeError("Staging istemci API anahtarı URL-safe 20-512 karakter olmalı.")
    if token and not token.startswith("hf_"): raise RuntimeError("HF_STAGING_READ_TOKEN biçimi geçersiz görünüyor; hf_ token bekleniyor.")
    if not token:
        print("INFO: HF_STAGING_READ_TOKEN yok; Staging Space herkese açıksa anonim health/retrieval erişimi deneniyor.")

    start=time.time()
    print("Bilge Staging sağlık kontrolü…")
    try:
        health=request_json(BASE_URL+"/health",token)
        chunks=validate_initial_health(health)
    except Exception as exc:
        error=str(exc)
        report=build_startup_failure_report(error,time.time()-start)
        report_path=os.environ.get("BILGE_REPORT_PATH","bilge-staging-quality-report.json")
        write_report(report,report_path)
        print(f"BLOCKED: {error}")
        print("RESULT: 0 PASS, 0 REVIEW, 0 FAIL, 30 SKIPPED, 30 UNRUN / 30 planned.")
        print(f"Diagnostic report written: {report_path}")
        return 2
    print(f"Health PASS: sürüm={health.get('service_version')}, chunks={chunks}, files={health.get('knowledge_files')}, reranker={health.get('reranker_status')}")

    outcomes=[]; connection_interrupted=False
    for n,case in enumerate(CASES,1):
        print(f"[{n:02d}/{len(CASES)}] {case['id']} {case['area']}…")
        try:
            response=request_json(BASE_URL+"/search",token,key,{"query":case["query"],"top_k":TOP_K},SEARCH_TIMEOUT)
            outcome=evaluate(case,response)
        except StagingConnectionError as exc:
            outcome={"id":case["id"],"area":case["area"],"status":"SKIPPED",
                     "reason":str(exc)[:700],"skip_reason":"temporary_network_or_dns_failure"}
            connection_interrupted=True
        except Exception as exc:
            outcome={"id":case["id"],"area":case["area"],"status":"FAIL","reason":str(exc)[:700]}
        outcomes.append(outcome)
        print(f"  {outcome['status']}: {outcome.get('reason','')} (similarity={outcome.get('max_similarity')})")

        if outcome["status"]=="SKIPPED":
            print("NETWORK STOP: Staging DNS/network is unavailable after retries; remaining cases will be SKIPPED, not FAIL.")
            break
        # A 401 is a credential/configuration failure, not a retrieval miss.
        # Stop immediately instead of sending the same invalid key 30 times.
        if outcome["status"] == "FAIL" and "HTTP 401" in outcome.get("reason", ""):
            print("AUTH STOP: Staging rejected CERI_STAGING_API_KEY; remaining cases skipped.")
            break

    final_health=None
    final_health_error=None
    try:
        final_health=request_json(BASE_URL+"/health",token)
    except StagingConnectionError as exc:
        final_health_error=str(exc)
        connection_interrupted=True
    except Exception as exc:
        final_health_error=str(exc)

    unrun_case_ids=[case["id"] for case in CASES if case["id"] not in {x["id"] for x in outcomes}]
    skipped_count=len(CASES)-sum(1 for x in outcomes if x["status"]!="SKIPPED")
    attempted_count=len(outcomes)-sum(1 for x in outcomes if x["status"]=="SKIPPED")
    summary={"total":len(CASES),"attempted":attempted_count,"skipped":skipped_count,
             "pass":sum(x["status"]=="PASS" for x in outcomes),
             "review":sum(x["status"]=="REVIEW" for x in outcomes),"fail":sum(x["status"]=="FAIL" for x in outcomes)}
    health_issues=validate_final_health(final_health)
    if final_health is None and final_health_error:
        health_issues.append(final_health_error[:700])
    report={"created_at":datetime.now(timezone.utc).isoformat(),"base_url":BASE_URL,
            "service_version":health.get("service_version"),
            "initial_health":{"status":health.get("status"),"model_loaded":health.get("model_loaded"),
                              "indexed_chunks":chunks,"knowledge_files":health.get("knowledge_files"),
                              "reranker_enabled":health.get("reranker_enabled"),"reranker_status":health.get("reranker_status")},
            "final_health":({"status":final_health.get("status"),"model_loaded":final_health.get("model_loaded"),
                             "indexed_chunks":final_health.get("indexed_chunks"),
                             "reranker_enabled":final_health.get("reranker_enabled"),
                             "reranker_status":final_health.get("reranker_status")} if final_health is not None
                            else {"available":False,"error":final_health_error}),
            "health_issues":health_issues,
            "duration_seconds":round(time.time()-start,2),"summary":summary,"cases":outcomes,
            "unrun_case_ids":unrun_case_ids,
            "connection_interrupted":connection_interrupted,
            "interpretation":"PASS only means the requested retrieval evidence, grounding, reranking and abstention contract passed. REVIEW blocks CI until reviewed and corrected. SKIPPED/unrun cases are never treated as passing. This is a retrieval test, not an answer-generation test and does not prove malware-verdict accuracy."}
    report_path=os.environ.get("BILGE_REPORT_PATH","bilge-staging-quality-report.json")
    write_report(report,report_path)
    print(f"RESULT: {summary['pass']} PASS, {summary['review']} REVIEW, {summary['fail']} FAIL, {summary['skipped']} SKIPPED, {len(unrun_case_ids)} UNRUN / {summary['total']} planned.")
    if health_issues:
        print("FINAL HEALTH CHECK: "+"; ".join(health_issues))
    exit_code=quality_exit_code(
        summary,
        connection_interrupted=connection_interrupted,
        unrun_case_count=len(unrun_case_ids),
        final_health=final_health
    )
    if exit_code==0:
        print("PASS: Bilge Staging 30-case retrieval quality gate.")
    elif exit_code==2:
        print("INCOMPLETE: network interruption or unrun/skipped cases; result is not a pass.")
    else:
        print("FAIL: at least one case needs review/failure or final model health is invalid.")
    return exit_code

if __name__=="__main__":
    try: raise SystemExit(main())
    except Exception as exc:
        safe=str(exc).encode("ascii",errors="backslashreplace").decode("ascii")
        print(f"FATAL: {safe}",file=sys.stderr)
        raise SystemExit(2)
