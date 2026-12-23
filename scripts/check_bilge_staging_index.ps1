[CmdletBinding()]
param(
    [string]$BaseUrl = "https://darkcarnica-cepkalkanceri-staging.hf.space",
    [string]$ApiKeyPath = (Join-Path $env:USERPROFILE "CeriRAG\hf_staging_client_key.txt")
)

# Windows PowerShell 5.1-compatible Bilge Staging index smoke test.
# Sends JSON as explicit UTF-8 bytes to avoid request-body encoding ambiguity.
# This script only reads /health and /search. It does not upload, delete, or alter data.

$ErrorActionPreference = "Stop"

function Show-Health {
    param([object]$Health, [string]$Label)
    Write-Host ""
    Write-Host "=== $Label ==="
    $Health | Select-Object status, service_version, model_loaded, indexed_chunks, knowledge_text_chunks, sqlite_chunks, index_source, knowledge_files, reranker_status | Format-List | Out-String | Write-Host
}

$token = $null
$apiKey = $null
$headers = $null

try {
    if (-not (Test-Path -LiteralPath $ApiKeyPath -PathType Leaf)) {
        throw "Staging API key dosyasi bulunamadi: $ApiKeyPath"
    }

    $tokenOutput = & hf auth token
    if ($LASTEXITCODE -ne 0) {
        throw "Hugging Face CLI token alamadi. 'hf auth whoami' ile oturumu kontrol edin."
    }

    $token = ($tokenOutput | Out-String).Trim()
    if ([string]::IsNullOrWhiteSpace($token) -or -not $token.StartsWith("hf_")) {
        throw "Aktif Hugging Face tokeni alinamadi veya bicimi gecersiz."
    }

    $apiKey = (Get-Content -LiteralPath $ApiKeyPath -Raw).Trim()
    if ($apiKey -notmatch '^[A-Za-z0-9_-]{20,512}$') {
        throw "Staging API key dosyasindaki deger beklenen bicimde degil. Anahtari ekrana yazdirmayin."
    }

    $headers = @{
        Authorization = "Bearer $token"
        "X-Ceri-Api-Key" = $apiKey
        Accept = "application/json"
    }

    Write-Host "Staging ilk saglik kontrolu..."
    $healthBefore = Invoke-RestMethod -Uri "$BaseUrl/health" -Method Get -Headers $headers -TimeoutSec 120
    Show-Health -Health $healthBefore -Label "ARAMA ONCESI HEALTH"

    $payload = [ordered]@{
        query = "Çeri YARA-X motoru ZIP tabanlı APK APKS XAPK JAR ZIP AAR AAB kapsayıcılarını açıp tarar mı? İç içe arşiv derinliği en fazla 4 seviyedir ve toplam açılan veri bütçesi 4 GiB midir?"
        top_k = 5
        allow_same_source = $true
    }

    $json = ConvertTo-Json -InputObject $payload -Compress
    $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($json)

    Write-Host "UTF-8 JSON baytlariyla, yeni belgeyle dogrudan terim eslesmesi yapan kontrollu arama gonderiliyor..."
    $searchResult = Invoke-RestMethod -Uri "$BaseUrl/search" -Method Post -Headers $headers -ContentType "application/json; charset=utf-8" -Body $bodyBytes -TimeoutSec 600

    Write-Host ""
    Write-Host "=== ARAMA OZETI ==="
    $searchResult | Select-Object abstained, max_similarity, grounding_passed, reranked, elapsed_seconds | Format-List | Out-String | Write-Host

    $results = @($searchResult.results)
    Write-Host "Donen sonuc sayisi: $($results.Count)"

    $expectedSource = "ceri_arsiv_ve_dosya_icerik_incelemesi.txt"
    $expectedSourceFound = $false

    foreach ($item in $results) {
        if ($null -eq $item) { continue }
        $source = [string]$item.source
        $similarity = $item.similarity
        if ($source -match [regex]::Escape($expectedSource)) {
            $expectedSourceFound = $true
        }
        Write-Host ("Kaynak: {0} | Benzerlik: {1}" -f $source, $similarity)
    }

    if ($expectedSourceFound) {
        Write-Host ""
        Write-Host "SONUC: Yeni arsiv bilgi belgesi arama sonuclarinda bulundu."
    }
    else {
        Write-Warning "Yeni arsiv bilgi belgesi bu sorgunun ilk 5 sonucunda gorunmedi. Bu tek basina indekslenmedigini kanitlamaz; health ve kaynak listesini birlikte degerlendirin."
    }

    Write-Host ""
    Write-Host "Arama sonrasi saglik kontrolu..."
    $healthAfter = Invoke-RestMethod -Uri "$BaseUrl/health" -Method Get -Headers $headers -TimeoutSec 120
    Show-Health -Health $healthAfter -Label "ARAMA SONRASI HEALTH"

    if ($healthAfter.model_loaded -eq $true) {
        Write-Host "Model yuklenmis gorunuyor."
    }
    else {
        Write-Warning "Model arama sonrasinda da yuklu gorunmuyor."
    }

    if ($healthBefore.knowledge_files -ne $healthAfter.knowledge_files -or $healthBefore.indexed_chunks -ne $healthAfter.indexed_chunks) {
        Write-Host "Health indeks sayilari arama oncesi/sonrasi degisti."
    }
    else {
        Write-Host "Health indeks sayilari arama oncesi/sonrasi ayni kaldi."
    }

    if (-not $expectedSourceFound) {
        Write-Host "INDEX DOGRULAMASI: HENUZ KESINLESMEDI"
    }
    else {
        Write-Host "INDEX DOGRULAMASI: HEDEFLENEN KAYNAK DONDU"
    }
}
catch {
    Write-Host ""
    Write-Host "STAGING KONTROL HATASI:" -ForegroundColor Red
    Write-Host $_.Exception.Message
    if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
        Write-Host $_.ErrorDetails.Message
    }
    exit 1
}
finally {
    $token = $null
    $apiKey = $null
    if ($headers) {
        $headers.Clear()
    }
}
