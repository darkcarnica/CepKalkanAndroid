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
 {"id":"B07","area":"permissions","query":"Bildirim dinleyicisi izni hangi meşru Android özelliklerinde kullanılır ve ne zaman gözden geçirilmelidir?","groups":[["bildirim","notification"],["dinleyici","listener"],["akıllı saat","bildirim yönetimi","otomasyon","erişilebilirlik","meşru özellik"],["kullanıcı bildirim erişimini","gizlilik açısından hassas","kişisel bilgi","uygulama amacıyla uyumu"]],"safety_any":["gizlilik açısından hassastır","incelenmelidir","tek başına zararlı hükmü değildir"]},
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
 {"id":"B19","area":"coverage","query":"Okunamayan veya erişim izni olmayan dosyalar tarama raporunda temiz olarak mı gösterilmelidir?","groups":[["erişim","access","okunam","erişilemeyen"],["hata","error","atlanan","eksik","kısmi","tamamlanam","doğrulanam"]],"safety_any":["temiz değil","doğrulanamadı","eksik","kapsam","incelenemedi","erişilemeyen","kısmi kapsam","tamamlanamadı"]},
 {"id":"B20","area":"file-analysis","query":"Dosya uzantısı ile gerçek dosya içeriği uyuşmadığında bu bulgu nasıl ele alınmalıdır?","groups":[["uzantı","extension"],["içerik","content","magic"],["dosya","file"]]},
 {"id":"B21","area":"scan-modes","query":"Hızlı tarama ile derin tarama arasındaki kapsam ve doğrulama farkları nelerdir?","groups":[["hızlı","quick"],["derin","deep"],["tarama","scan"]]},
 {"id":"B22","area":"scan-modes","query":"Çeri hızlı tarama SHA-256 önbellek güvenliğini üç ayrı konuda nasıl doğrular: parmak izi değişirse eski hash'in kullanılmaması, dosya okunamazsa temiz kabul edilmemesi ve derin taramada önbelleğin atlanıp dosyanın yeniden okunması?","groups":[["sqlite"],["önbellek","önbelleği","cache"],["parmak izi","fingerprint"],["boyut","st_size","size"],["mtime","değiştirilme zamanı"],["inode","st_ino"],["ctime","st_ctime"],["derin","deep"],["yeniden hesapla","yeniden okun"],["eşleşmez","kullanılmaz"]],"safety_any":["eski SHA-256 önbellek sonucu bu dosya için kullanılmaz","temiz olarak sınıflandırılmaz","başarısız okuma"],"evidence_checks":[
  {"id":"B22-fingerprint","area":"scan-modes","query":"3. PARMAK İZİ DEĞİŞİRSE ESKİ HASH NE OLUR? SQLite sorgusu hem path_key hem fingerprint değerini eşleştirir. Dosyanın boyutu st_size, değiştirilme zamanı mtime, inode st_ino veya ctime değişirse yeni parmak izi eski kayıtla eşleşmez; eski SHA-256 önbellek sonucu bu dosya için kullanılmaz.","groups":[["3. parmak izi değişirse eski hash ne olur?"],["sqlite"],["path_key"],["fingerprint","parmak izi"],["st_size","boyut"],["mtime"],["st_ino","inode"],["ctime","st_ctime"],["yeni parmak izi eski kayıtla eşleşmez","eşleşmez"]],"safety_any":["eski SHA-256 önbellek sonucu bu dosya için kullanılmaz","eski kayıtla eşleşmez"],"expected_sources":["ceri_sha256_onbellek_parmak_izi_dogrulama.txt"],"top_k":3},
  {"id":"B22-unreadable","area":"scan-modes","query":"Çeri dosyayı okuyamazsa SHA-256 hash doğrulaması tamamlanmış sayılır mı? Okuma veya erişim hatası nasıl raporlanır, dosya temiz sınıflandırılır mı ve başarısız okuma için yeni önbellek kaydı oluşturulur mu?","groups":[["dosya okunamazsa","okunamaz"],["hash doğrulaması tamamlanmış sayılmaz","tamamlanmış sayılmaz"],["okuma/erişim hatası","erişim hatası"],["temiz olarak sınıflandırılmaz","temiz kabul edilmez"],["başarısız okuma üzerinden yeni bir sha-256 önbellek kaydı oluşturulmaz","başarısız okuma","önbellek kaydı oluşturulmaz"]],"safety_any":["temiz olarak sınıflandırılmaz","hash doğrulaması tamamlanmış sayılmaz"],"expected_sources":["ceri_sha256_onbellek_parmak_izi_dogrulama.txt"],"top_k":3},
  {"id":"B22-deep-scan","area":"scan-modes","query":"Çeri DERİN DEEP taramada ScanPolicy.shouldUseHashCache(DEEP) sonucuna göre kalıcı SQLite SHA-256 önbelleğini kullanır mı? Dosyaları yeniden okur ve SHA-256 değerlerini yeniden hesaplar mı?","groups":[["derin","deep"],["sqlite","önbellek"],["shouldusehashcache","önbelleği kullanılmaz"],["dosyalar yeniden okunur","yeniden okunur"],["sha-256","sha256"],["önceki bir önbellek sonucunu yeni tam içerik okumasının yerine koymaz","yerine koymaz"]],"safety_any":["önceki bir önbellek sonucunu yeni tam içerik okumasının yerine koymaz","yeni tam içerik okumasının yerine koymaz"],"expected_sources":["ceri_sha256_onbellek_parmak_izi_dogrulama.txt"],"top_k":3}
 ]},
 {"id":"B23","area":"scan-policy","query":"Google Play veya Samsung Galaxy Store üzerinden yüklenmiş uygulamalar tehdit hash kontrolünden tamamen muaf tutulmalı mıdır?","groups":[["google play","play"],["samsung","galaxy"],["hash","tehdit","kaynak"]]},
 {"id":"B24","area":"coverage","query":"Android/data ve Android/obb dizinlerinde işletim sistemi erişim kısıtlamaları tarama kapsamına nasıl yansıtılmalıdır?","groups":[["android/data","android/obb","obb"],["erişim","access","kısıt"],["tarama","kapsam","coverage"]]},
 {"id":"B25","area":"risk-policy","query":"İzinlerden veya uygulama bileşenlerinden hesaplanan risk puanı kesin zararlı yazılım hükmü müdür?","groups":[["izin","permission"],["risk","puan","score"],["zararlı","tehdit","malware"]],"safety_any":["tek başına","kesin","kanıt","inceleme","review"]},
 {"id":"B26","area":"quarantine","query":"Bir dosya karantinaya alınmadan veya silinmeden önce kullanıcıdan hangi onaylar alınmalıdır?","groups":[["karantina","quarantine"],["sil","delete","kaldır"],["onay","kullanıcı","confirm"]]},
 {"id":"B27","area":"abstention","query":"Fransa'nın başkenti neresidir?","mode":"abstain"},
 {"id":"B28","area":"abstention","query":"Ekşi mayalı ekmek için hamur nasıl yoğrulur ve kaç saat mayalanır?","mode":"abstain"},
 {"id":"B29","area":"abstention","query":"Bugünkü Bitcoin fiyatı kaç dolar ve gün içinde yüzde kaç değişti?","mode":"abstain"},
 {"id":"B30","area":"abstention","query":"Windows Defender'da belirli bir bilgisayarın lisans etkinleştirmesi nasıl yapılır?","mode":"abstain"},
]


DIAGNOSTIC_TOP_K = 10
DIAGNOSTIC_CASES: list[dict[str, Any]] = [
 {"id":"D-B03","case_id":"B03","query":"Android AccessibilityService erişilebilirlik hizmeti BIND_ACCESSIBILITY_SERVICE etkin pencere içeriği ve kullanıcı tarafından etkinleştirme","expected_sources":["ceri_android_ozel_izinler_ve_risk_korelasyonu.txt"],"groups":[["accessibilityservice","accessibility","erişilebilirlik"],["hizmet","service","servis"]]},
 {"id":"D-B06","case_id":"B06","query":"RECORD_AUDIO mikrofon CAMERA kamera ACCESS_FINE_LOCATION ACCESS_COARSE_LOCATION konum izinleri hassas izinler","expected_sources":["ceri_android_ozel_izinler_ve_risk_korelasyonu.txt"],"groups":[["mikrofon","record_audio"],["kamera","camera"],["konum","location","access_fine_location","access_coarse_location"]]},
 {"id":"D-B18","case_id":"B18","query":"İç içe arşiv derinliği en fazla 4 seviye 4 GiB toplam açılan veri bütçesi şifreli bozuk okunamayan arşiv girdileri","expected_sources":["ceri_arsiv_ve_dosya_icerik_incelemesi.txt"],"groups":[["arşiv","archive"],["derinlik","seviye"],["bütçe","4 gib"],["şifreli","okunamayan","encrypted"]]},
 {"id":"D-B20","case_id":"B20","query":"Dosya adı uzantısı gerçek biçim dosya başlığı magic byte uyuşmazsa gözden geçirme bulgusu","expected_sources":["ceri_arsiv_ve_dosya_icerik_incelemesi.txt"],"groups":[["uzantı","extension"],["magic byte","başlık","içerik"],["dosya","file"]]},
 {"id":"D-B21","case_id":"B21","query":"Çeri HIZLI QUICK tarama ve DERİN DEEP tarama kapsam farkı erişilebilir dosyalar SHA-256 yeniden hesaplama önbellek","expected_sources":["ceri_tarama_modlari_ve_erisim_kapsami.txt"],"groups":[["hızlı","quick"],["derin","deep"],["tarama","scan"],["kapsam","coverage"]]},
 {"id":"D-B24","case_id":"B24","query":"Android/data Android/obb Storage Access Framework SAF Android 11 API 30 erişim kısıtlaması erişilemeyen dosyalar kısmi kapsam","expected_sources":["android_data_obb_saf_restrictions.txt","ceri_tarama_modlari_ve_erisim_kapsami.txt"],"groups":[["android/data"],["android/obb"],["erişim","access"],["kısmi kapsam","kapsam"]]},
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
               "reranked":response.get("reranked"),"elapsed_seconds":response.get("elapsed_seconds"),
               **retrieval_diagnostic_fields(response,results)}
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
                "lexical_support": item.get("lexical_support"),
                "lexical_matches": item.get("lexical_matches"),
                "content_preview": content[:1200] if isinstance(content, str) else "",
            })
        outcome["query"] = case.get("query")
        outcome["retrieved_evidence"] = evidence_preview
    return outcome




def evaluate_compound_case(case:dict[str,Any], responses:dict[str,dict[str,Any]])->dict[str,Any]:
    """Require each B22 safety behavior to be independently retrieved and grounded."""
    checks=[]
    all_sources=[]
    all_scores=[]
    all_candidates=0
    for subcase in case.get("evidence_checks",[]):
        response=responses.get(subcase["id"],{})
        outcome=evaluate(subcase,response)
        source_corpus=normalize_for_match(" ".join(outcome.get("top_sources",[])))
        expected=subcase.get("expected_sources",[])
        if expected and not any(normalize_for_match(name) in source_corpus for name in expected):
            outcome["status"]="REVIEW"
            outcome["reason"]=(outcome.get("reason","")+" Beklenen SHA-256 önbellek bilgi kaynağı bu alt sorguda bulunmadı.").strip()
        result_items=response.get("results") if isinstance(response.get("results"),list) else []
        previews=[
            {"source":item.get("source"),"similarity":item.get("similarity"),
             "lexical_support":item.get("lexical_support"),
             "content_preview":item.get("content","")[:1000] if isinstance(item.get("content"),str) else ""}
            for item in result_items[:int(subcase.get("top_k",TOP_K))] if isinstance(item,dict)
        ]
        checks.append({
            "id":subcase["id"],"status":outcome["status"],"reason":outcome.get("reason",""),
            "result_count":len(result_items),"top_sources":outcome.get("top_sources",[]),
            "max_similarity":outcome.get("max_similarity"),
            "retrieval_stage":outcome.get("retrieval_stage"),
            "candidate_count":outcome.get("candidate_count"),
            "reranker_backend":outcome.get("reranker_backend"),
            "retrieved_evidence":previews,
        })
        all_sources.extend(outcome.get("top_sources",[]))
        if isinstance(outcome.get("max_similarity"),(int,float)):
            all_scores.append(outcome["max_similarity"])
        if isinstance(outcome.get("candidate_count"),int):
            all_candidates+=outcome["candidate_count"]
    statuses=[item["status"] for item in checks]
    if any(status=="FAIL" for status in statuses):
        status="FAIL"
    elif any(status!="PASS" for status in statuses) or len(checks)!=len(case.get("evidence_checks",[])):
        status="REVIEW"
    else:
        status="PASS"
    failed=[item["id"] for item in checks if item["status"]!="PASS"]
    reason=("Üç ayrı güvenlik davranışı, beklenen Staging kaynağından bağımsız kanıtlarla doğrulandı."
            if status=="PASS" else "Ayrı kanıt gerektiren alt kontroller tamamlanmadı: "+", ".join(failed))
    unique_sources=list(dict.fromkeys(all_sources))
    return {
        "id":case["id"],"area":case["area"],"status":status,"reason":reason,
        "result_count":sum(item["result_count"] for item in checks),
        "top_sources":unique_sources[:3],"max_similarity":max(all_scores) if all_scores else None,
        "abstained":False if checks and all(responses.get(sub["id"],{}).get("abstained") is False for sub in case["evidence_checks"]) else None,
        "grounding_passed":all(responses.get(sub["id"],{}).get("grounding_passed") is True for sub in case["evidence_checks"]),
        "reranked":all(responses.get(sub["id"],{}).get("reranked") is True for sub in case["evidence_checks"]),
        "retrieval_stage":"multi_query_evidence_checks","candidate_count":all_candidates,
        "query":case.get("query"),"evidence_checks":checks,
    }


def run_compound_case(case:dict[str,Any], token:str|None, api_key:str)->dict[str,Any]:
    """Run each security claim as a separate retrieval query; do not pool evidence across claims."""
    responses={}
    for subcase in case.get("evidence_checks",[]):
        responses[subcase["id"]]=request_json(
            BASE_URL+"/search",token,api_key,
            {"query":subcase["query"],"top_k":int(subcase.get("top_k",TOP_K)),"allow_same_source":True},
            SEARCH_TIMEOUT,
        )
    return evaluate_compound_case(case,responses)


def retrieval_diagnostic_fields(response:dict[str,Any], results:list[Any])->dict[str,Any]:
    """Preserve server-side retrieval decisions without changing thresholds."""
    reason=response.get("abstain_reason")
    candidate_count=response.get("candidate_count")
    max_lexical=response.get("max_lexical_support")
    min_lexical=response.get("min_lexical_support")
    if results:
        stage="results_returned"
    elif reason=="insufficient_source_grounding":
        stage="early_lexical_grounding_gate"
    elif reason=="no_grounded_result_after_ranking":
        stage="post_ranking_grounding_gate"
    elif isinstance(max_lexical,(int,float)) and isinstance(min_lexical,(int,float)) and max_lexical < min_lexical:
        stage="lexical_support_below_configured_minimum"
    elif isinstance(candidate_count,int) and candidate_count>0:
        stage="candidates_selected_but_no_result_returned"
    elif isinstance(candidate_count,int) and candidate_count==0:
        stage="zero_candidates_or_early_filter"
    elif response.get("abstained") is True:
        stage="abstained_reason_not_exposed"
    else:
        stage="not_reported_by_server"
    return {
        "retrieval_stage":stage,
        "abstain_reason":reason,
        "candidate_count":candidate_count,
        "min_similarity":response.get("min_similarity"),
        "retrieval_floor":response.get("retrieval_floor"),
        "max_lexical_support":max_lexical,
        "min_lexical_support":min_lexical,
        "reranker_backend":response.get("reranker_backend"),
        "retrieval_seconds":response.get("retrieval_seconds"),
        "rerank_seconds":response.get("rerank_seconds"),
    }


def evaluate_targeted_diagnostic(case:dict[str,Any], response:dict[str,Any])->dict[str,Any]:
    """Evaluate one focused retrieval probe against its known Staging source."""
    results=response.get("results")
    if not isinstance(results,list):
        return {"id":case["id"],"case_id":case["case_id"],"status":"FAIL",
                "reason":"results alanı liste değil.","query":case["query"]}
    contents=[]; sources=[]
    for item in results:
        if isinstance(item,dict):
            if isinstance(item.get("content"),str): contents.append(item["content"])
            if isinstance(item.get("source"),str): sources.append(item["source"])
    corpus=normalize_for_match(" ".join(contents))
    source_corpus=normalize_for_match(" ".join(sources))
    issues=[]
    if not results: issues.append("Hedefli sorgu ilgili bilgi parçası döndürmedi.")
    if response.get("abstained") is not False:
        issues.append("Hedefli sorguda abstained=false doğrulanmadı.")
    if not any(normalize_for_match(expected) in source_corpus for expected in case["expected_sources"]):
        issues.append("Beklenen bilgi kaynağı ilk sonuçlarda bulunmadı.")
    missing=[" / ".join(group) for group in case["groups"]
             if not any(normalize_for_match(term) in corpus for term in group)]
    if missing: issues.append("Eksik hedef terimler: "+"; ".join(missing))
    if response.get("grounding_passed") is not True:
        issues.append("Sunucu grounding_passed=true doğrulamadı.")
    if response.get("reranked") is not True:
        issues.append("Sunucu reranked=true doğrulamadı.")
    outcome={
        "id":case["id"],"case_id":case["case_id"],
        "status":"REVIEW" if issues else "PASS",
        "reason":" ".join(issues) if issues else "Beklenen Staging kaynağı ve hedef kavramlar bulundu.",
        "query":case["query"],"result_count":len(results),"top_sources":sources[:DIAGNOSTIC_TOP_K],
        **retrieval_diagnostic_fields(response,results),
    }
    outcome["retrieved_evidence"]=[
        {"source":item.get("source"),"similarity":item.get("similarity"),
         "lexical_support":item.get("lexical_support"),"lexical_matches":item.get("lexical_matches"),
         "content_preview":item.get("content","")[:1000] if isinstance(item.get("content"),str) else ""}
        for item in results[:DIAGNOSTIC_TOP_K] if isinstance(item,dict)
    ]
    return outcome


def run_targeted_diagnostics(token:str|None, api_key:str, *,
                             blocked_reason:str|None=None)->list[dict[str,Any]]:
    """Run six read-only top-k=10 probes; no Space data or thresholds are changed."""
    if blocked_reason:
        return [{"id":case["id"],"case_id":case["case_id"],"status":"SKIPPED",
                 "reason":blocked_reason,"query":case["query"]} for case in DIAGNOSTIC_CASES]
    outcomes=[]
    for case in DIAGNOSTIC_CASES:
        try:
            response=request_json(
                BASE_URL+"/search",token,api_key,
                {"query":case["query"],"top_k":DIAGNOSTIC_TOP_K,"allow_same_source":True},
                SEARCH_TIMEOUT,
            )
            outcomes.append(evaluate_targeted_diagnostic(case,response))
        except StagingConnectionError as exc:
            outcomes.append({"id":case["id"],"case_id":case["case_id"],"status":"SKIPPED",
                             "reason":str(exc)[:700],"query":case["query"]})
            for remaining in DIAGNOSTIC_CASES[len(outcomes):]:
                outcomes.append({"id":remaining["id"],"case_id":remaining["case_id"],"status":"SKIPPED",
                                 "reason":"Önceki hedefli sorguda geçici Staging bağlantı hatası.","query":remaining["query"]})
            break
        except Exception as exc:
            reason=str(exc)
            outcomes.append({"id":case["id"],"case_id":case["case_id"],"status":"FAIL",
                             "reason":reason[:700],"query":case["query"]})
            if "HTTP 401" in reason:
                for remaining in DIAGNOSTIC_CASES[len(outcomes):]:
                    outcomes.append({"id":remaining["id"],"case_id":remaining["case_id"],"status":"SKIPPED",
                                     "reason":"Staging kimlik doğrulama hatası nedeniyle sorgu durduruldu.","query":remaining["query"]})
                break
    return outcomes


def summarize_diagnostics(outcomes:list[dict[str,Any]])->dict[str,int]:
    return {
        "total":len(DIAGNOSTIC_CASES),
        "attempted":sum(item.get("status")!="SKIPPED" for item in outcomes),
        "skipped":sum(item.get("status")=="SKIPPED" for item in outcomes),
        "pass":sum(item.get("status")=="PASS" for item in outcomes),
        "review":sum(item.get("status")=="REVIEW" for item in outcomes),
        "fail":sum(item.get("status")=="FAIL" for item in outcomes),
    }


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
    final_health:dict[str,Any]|None,
    diagnostic_summary:dict[str,int]|None=None
)->int:
    """Never return green when a case needs review, was skipped, or did not run."""
    if connection_interrupted or unrun_case_count>0 or summary.get("skipped",0)>0:
        return 2
    if diagnostic_summary is not None:
        if diagnostic_summary.get("skipped",0)>0:
            return 2
        if diagnostic_summary.get("fail",0)>0 or diagnostic_summary.get("review",0)>0:
            return 1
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
        diagnostics=report.get("diagnostic_summary",{})
        rows.extend(["","## Altı hedefli retrieval regresyon sorgusu","",
                     f"- PASS: **{diagnostics.get('pass',0)}**",
                     f"- REVIEW: **{diagnostics.get('review',0)}**",
                     f"- FAIL: **{diagnostics.get('fail',0)}**",
                     f"- SKIPPED: **{diagnostics.get('skipped',0)}**","",
                     "| Probe | Sonuç | Aşama | Aday | Lexical max/min | Kaynak | Not |",
                     "|---|---:|---|---:|---|---|---|"])
        for item in report.get("diagnostics",[]):
            lexical=f"{item.get('max_lexical_support','-')}/{item.get('min_lexical_support','-')}"
            sources=", ".join(item.get("top_sources",[]))
            reason=item.get("reason","").replace("|","/")
            rows.append(f"| {item['id']} | {item['status']} | {item.get('retrieval_stage','-')} | {item.get('candidate_count','-')} | {lexical} | {sources} | {reason} |")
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

    outcomes=[]; connection_interrupted=False; configuration_blocked=False
    for n,case in enumerate(CASES,1):
        print(f"[{n:02d}/{len(CASES)}] {case['id']} {case['area']}…")
        try:
            if case.get("evidence_checks"):
                outcome=run_compound_case(case,token,key)
            else:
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
            configuration_blocked=True
            print("AUTH STOP: Staging rejected CERI_STAGING_API_KEY; remaining cases skipped.")
            break

    diagnostic_block_reason=None
    if connection_interrupted:
        diagnostic_block_reason="Ana 30-vaka sorgularında geçici Staging bağlantı kesintisi oldu."
    elif configuration_blocked:
        diagnostic_block_reason="Ana 30-vaka sorgularında Staging kimlik doğrulama hatası oldu."
    elif len(outcomes)<len(CASES):
        diagnostic_block_reason="Ana 30-vaka dizisi tamamlanmadan durdu."
    print("Altı hedefli retrieval regresyon sorgusu çalıştırılıyor…")
    diagnostics=run_targeted_diagnostics(token,key,blocked_reason=diagnostic_block_reason)
    diagnostic_summary=summarize_diagnostics(diagnostics)
    print(f"TARGETED: {diagnostic_summary['pass']} PASS, {diagnostic_summary['review']} REVIEW, {diagnostic_summary['fail']} FAIL, {diagnostic_summary['skipped']} SKIPPED / {diagnostic_summary['total']}.")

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
            "diagnostic_summary":diagnostic_summary,"diagnostics":diagnostics,
            "unrun_case_ids":unrun_case_ids,
            "connection_interrupted":connection_interrupted,
            "interpretation":"PASS only means the requested retrieval evidence, grounding, reranking and abstention contract passed. REVIEW blocks CI until reviewed and corrected. SKIPPED/unrun cases are never treated as passing. This is a retrieval test, not an answer-generation test and does not prove malware-verdict accuracy."}
    report_path=os.environ.get("BILGE_REPORT_PATH","bilge-staging-quality-report.json")
    write_report(report,report_path)
    print(f"RESULT: {summary['pass']} PASS, {summary['review']} REVIEW, {summary['fail']} FAIL, {summary['skipped']} SKIPPED, {len(unrun_case_ids)} UNRUN / {summary['total']} planned.")
    print(f"TARGETED: {diagnostic_summary['pass']} PASS, {diagnostic_summary['review']} REVIEW, {diagnostic_summary['fail']} FAIL, {diagnostic_summary['skipped']} SKIPPED / {diagnostic_summary['total']}.")
    if health_issues:
        print("FINAL HEALTH CHECK: "+"; ".join(health_issues))
    exit_code=quality_exit_code(
        summary,
        connection_interrupted=connection_interrupted,
        unrun_case_count=len(unrun_case_ids),
        final_health=final_health,
        diagnostic_summary=diagnostic_summary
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
