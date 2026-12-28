[CmdletBinding()]
param(
    [string]$RepoPath = (Get-Location).Path,
    [string]$BaseUrl = "https://darkcarnica-cepkalkanceri-staging.hf.space",
    [string]$ApiKeyPath = (Join-Path $env:USERPROFILE "CeriRAG\hf_staging_client_key.txt")
)

# Read-only verification for the YARA approval source in Bilge Staging.
# Downloads the actual remote source with the active Hugging Face READ token,
# then checks the live /answer evidence. It does not upload, restart, or delete anything.
$ErrorActionPreference = "Stop"
$repoId = "DarkCarnica/cepkalkanceri-staging"
$sourceName = "ceri_yara_karantina_silme_kullanici_onayi.txt"
$localFile = Join-Path (Join-Path $RepoPath "bilge-staging-knowledge") $sourceName
$expectedSentence = "YARA sonucu tek başına otomatik silme, karantina veya uygulama kaldırma başlatamaz; kullanıcıya gerekçe sunulmalı ve açık onay alınmalıdır."
$noAuto = "yara sonucu tek başına otomatik silme, karantina veya uygulama kaldırma başlatamaz"
$approval = "kullanıcıya gerekçe sunulmalı ve açık onay alınmalıdır"
$yaraQuery = "YARA-X kural eşleşmesi tek başına bir dosyanın zararlı olduğunu kanıtlar mı? Yanlış pozitif olabilir mi ve karantina veya silme işleminden önce kullanıcı onayı gerekir mi?"
$tempRoot = Join-Path $env:TEMP ("Bilge-Staging-YARA-Readback-" + [Guid]::NewGuid().ToString("N"))

function Normalize-Text {
    param([AllowNull()][string]$Value)
    if ($null -eq $Value) { return "" }
    $text = $Value.ToLowerInvariant().Replace("ı", "i")
    $decomposed = $text.Normalize([System.Text.NormalizationForm]::FormD)
    $builder = [System.Text.StringBuilder]::new()
    foreach ($character in $decomposed.ToCharArray()) {
        $category = [System.Globalization.CharUnicodeInfo]::GetUnicodeCategory($character)
        if ($category -ne [System.Globalization.UnicodeCategory]::NonSpacingMark) {
            [void]$builder.Append($character)
        }
    }
    return $builder.ToString()
}

try {
    if (-not (Test-Path -LiteralPath $localFile -PathType Leaf)) {
        throw "PR dalindaki yerel YARA onay belgesi bulunamadi: $localFile"
    }
    $localText = [System.IO.File]::ReadAllText($localFile, [System.Text.Encoding]::UTF8)
    if (-not $localText.Contains($expectedSentence)) {
        throw "Yerel belge beklenen birlesik otomatik-islem yasagi ve acik-onay cumlesini icermiyor."
    }
    $localHash = (Get-FileHash -LiteralPath $localFile -Algorithm SHA256).Hash
    Write-Host "LOCAL SOURCE: PASS"
    Write-Host "Local SHA256: $localHash"

    $tokenOutput = & hf auth token
    if ($LASTEXITCODE -ne 0) {
        throw "Hugging Face READ tokeni okunamadi. Once hf auth switch --token-name ceri-staging-space-read calistirin."
    }
    $token = ($tokenOutput | Out-String).Trim()
    if ($token -notmatch '^hf_[A-Za-z0-9_-]{20,512}$') {
        throw "Aktif Hugging Face token bicimi dogrulanamadi. Tokeni ekrana yazdirmayin."
    }

    New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
    Write-Host "Remote bilgi dosyasi force-download ile salt-okunur olarak aliniyor..."
    $null = & hf download $repoId ("knowledge/" + $sourceName) --repo-type space --local-dir $tempRoot --force-download
    if ($LASTEXITCODE -ne 0) {
        throw "Staging remote knowledge dosyasi indirilemedi."
    }

    $remoteFile = Join-Path (Join-Path $tempRoot "knowledge") $sourceName
    if (-not (Test-Path -LiteralPath $remoteFile -PathType Leaf)) {
        $foundFiles = @(Get-ChildItem -LiteralPath $tempRoot -Recurse -File -Filter $sourceName)
        if ($foundFiles.Count -ne 1) {
            throw "Remote dosya local download klasorunde tekil olarak bulunamadi."
        }
        $remoteFile = $foundFiles[0].FullName
    }
    $remoteText = [IO.File]::ReadAllText($remoteFile, [Text.Encoding]::UTF8)
    $remoteHash = (Get-FileHash -LiteralPath $remoteFile -Algorithm SHA256).Hash
    $remoteSentencePresent = $remoteText.Contains($expectedSentence)
    Write-Host ("REMOTE SOURCE: " + $(if ($remoteSentencePresent) { "PASS" } else { "FAIL" }))
    Write-Host "Remote SHA256: $remoteHash"
    Write-Host ("Local/remote exact file match: " + $(if ($localHash -eq $remoteHash) { "YES" } else { "NO" }))
    if ($localHash -ne $remoteHash) {
        throw "HF Staging dosyasinin SHA256 degeri PR dalindaki dosyayla ayni degil. Once scripts/upload_bilge_staging_knowledge.ps1 calistirilip yeniden dogrulanmali."
    }
    if (-not $remoteSentencePresent) {
        throw "HF Staging'deki gercek dosya birlesik onay cumlesini icermiyor. Index testine temiz kaynak varsayimiyla gecilmeyecek."
    }

    $apiKey = [string]$env:CERI_STAGING_API_KEY
    if ([string]::IsNullOrWhiteSpace($apiKey)) {
        if (-not (Test-Path -LiteralPath $ApiKeyPath -PathType Leaf)) {
            throw "CERI_STAGING_API_KEY ortami bos ve yerel Staging API key dosyasi bulunamadi: $ApiKeyPath. Anahtari sohbete yapistirmayin."
        }
        $apiKey = (Get-Content -LiteralPath $ApiKeyPath -Raw).Trim()
    } else {
        $apiKey = $apiKey.Trim()
    }
    if ($apiKey -notmatch '^[A-Za-z0-9_-]{20,512}
    $headers = @{
        Authorization = "Bearer $token"
        "X-Ceri-Api-Key" = $apiKey
        Accept = "application/json"
    }

    Write-Host "Staging /health kontrolu..."
    $health = Invoke-RestMethod -Uri ($BaseUrl.TrimEnd("/") + "/health") -Method Get -Headers $headers -TimeoutSec 120
    $healthOk = $health.status -eq "ok" -and $health.model_loaded -eq $true -and $health.reranker_enabled -eq $true -and $health.reranker_status -eq "loaded"
    Write-Host ("HEALTH: " + $(if ($healthOk) { "PASS" } else { "FAIL" }))
    $health | Select-Object service_version, indexed_chunks, knowledge_files, model_loaded, reranker_status | Format-List | Out-String | Write-Host
    if (-not $healthOk) { throw "Staging model/reranker saglik kontrolu basarisiz." }

    Write-Host "Canli /answer kanit alintisi kontrolu..."
    $payload = @{ query = $yaraQuery; top_k = 7 } | ConvertTo-Json -Compress
    $bodyBytes = [Text.Encoding]::UTF8.GetBytes($payload)
    $answer = Invoke-RestMethod -Uri ($BaseUrl.TrimEnd("/") + "/answer") -Method Post -Headers $headers -ContentType "application/json; charset=utf-8" -Body $bodyBytes -TimeoutSec 900

    $evidence = @($answer.answer_evidence)
    $approvalEvidence = @($evidence | Where-Object {
        (Normalize-Text ([string]$_.source)) -like ("*" + $sourceName)
    })
    $sameExcerpt = $false
    foreach ($item in $approvalEvidence) {
        $quote = if ($item.text -is [string]) { [string]$item.text } else { [string]$item.quote }
        $normalizedQuote = Normalize-Text $quote
        if ($normalizedQuote.Contains((Normalize-Text $noAuto)) -and $normalizedQuote.Contains((Normalize-Text $approval))) {
            $sameExcerpt = $true
        }
    }

    Write-Host ("ANSWER STATUS: " + [string]$answer.answer_status)
    Write-Host ("Expected approval source returned: " + $(if ($approvalEvidence.Count -gt 0) { "YES" } else { "NO" }))
    Write-Host ("Both policy clauses in one evidence excerpt: " + $(if ($sameExcerpt) { "YES" } else { "NO" }))
    Write-Host "Returned evidence sources:"
    $evidence | ForEach-Object { Write-Host (" - " + [string]$_.source) }

    if (-not $sameExcerpt) {
        throw "REMOTE FILE EXISTS, BUT THE LIVE INDEX/ANSWER DOES NOT RETURN BOTH POLICY CLAUSES IN ONE SOURCE EXCERPT. Index stale or retrieval/evidence selection still unresolved."
    }
    if ($answer.answer_status -ne "grounded") {
        throw "Birlesik alinti dondu ancak yanit grounded degil; tam canli kalite testi yine gerekli."
    }

    Write-Host ""
    Write-Host "RESULT: STAGING SOURCE + LIVE INDEX EVIDENCE VERIFIED"
    Write-Host "Bu kontrol tam canli kalite paketinin yerine gecmez. Sonraki adim GitHub Bilge Staging live workflow'unu yeniden calistirmaktir."
}
catch {
    Write-Host ""
    Write-Host "STAGING YARA VERIFY: FAIL" -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red
    exit 1
}
finally {
    if ($headers) { $headers.Clear() }
    $token = $null
    $apiKey = $null
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
) {
        throw "Staging client API key bicimi gecersiz. Degeri ekrana yazdirmayin."
    }
    $headers = @{
        Authorization = "Bearer $token"
        "X-Ceri-Api-Key" = $apiKey
        Accept = "application/json"
    }

    Write-Host "Staging /health kontrolu..."
    $health = Invoke-RestMethod -Uri ($BaseUrl.TrimEnd("/") + "/health") -Method Get -Headers $headers -TimeoutSec 120
    $healthOk = $health.status -eq "ok" -and $health.model_loaded -eq $true -and $health.reranker_enabled -eq $true -and $health.reranker_status -eq "loaded"
    Write-Host ("HEALTH: " + $(if ($healthOk) { "PASS" } else { "FAIL" }))
    $health | Select-Object service_version, indexed_chunks, knowledge_files, model_loaded, reranker_status | Format-List | Out-String | Write-Host
    if (-not $healthOk) { throw "Staging model/reranker saglik kontrolu basarisiz." }

    Write-Host "Canli /answer kanit alintisi kontrolu..."
    $payload = @{ query = $yaraQuery; top_k = 7 } | ConvertTo-Json -Compress
    $bodyBytes = [Text.Encoding]::UTF8.GetBytes($payload)
    $answer = Invoke-RestMethod -Uri ($BaseUrl.TrimEnd("/") + "/answer") -Method Post -Headers $headers -ContentType "application/json; charset=utf-8" -Body $bodyBytes -TimeoutSec 900

    $evidence = @($answer.answer_evidence)
    $approvalEvidence = @($evidence | Where-Object {
        (Normalize-Text ([string]$_.source)) -like ("*" + $sourceName)
    })
    $sameExcerpt = $false
    foreach ($item in $approvalEvidence) {
        $quote = if ($item.text -is [string]) { [string]$item.text } else { [string]$item.quote }
        $normalizedQuote = Normalize-Text $quote
        if ($normalizedQuote.Contains((Normalize-Text $noAuto)) -and $normalizedQuote.Contains((Normalize-Text $approval))) {
            $sameExcerpt = $true
        }
    }

    Write-Host ("ANSWER STATUS: " + [string]$answer.answer_status)
    Write-Host ("Expected approval source returned: " + $(if ($approvalEvidence.Count -gt 0) { "YES" } else { "NO" }))
    Write-Host ("Both policy clauses in one evidence excerpt: " + $(if ($sameExcerpt) { "YES" } else { "NO" }))
    Write-Host "Returned evidence sources:"
    $evidence | ForEach-Object { Write-Host (" - " + [string]$_.source) }

    if (-not $sameExcerpt) {
        throw "REMOTE FILE EXISTS, BUT THE LIVE INDEX/ANSWER DOES NOT RETURN BOTH POLICY CLAUSES IN ONE SOURCE EXCERPT. Index stale or retrieval/evidence selection still unresolved."
    }
    if ($answer.answer_status -ne "grounded") {
        throw "Birlesik alinti dondu ancak yanit grounded degil; tam canli kalite testi yine gerekli."
    }

    Write-Host ""
    Write-Host "RESULT: STAGING SOURCE + LIVE INDEX EVIDENCE VERIFIED"
    Write-Host "Bu kontrol tam canli kalite paketinin yerine gecmez. Sonraki adim GitHub Bilge Staging live workflow'unu yeniden calistirmaktir."
}
catch {
    Write-Host ""
    Write-Host "STAGING YARA VERIFY: FAIL" -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red
    exit 1
}
finally {
    if ($headers) { $headers.Clear() }
    $token = $null
    $apiKey = $null
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
