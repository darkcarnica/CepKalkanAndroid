[CmdletBinding()]
param(
    [string]$RepoPath = (Get-Location).Path,
    [string]$BaseUrl = "https://darkcarnica-cepkalkanceri-staging.hf.space",
    [string]$ApiKeyPath = (Join-Path $env:USERPROFILE "CeriRAG\hf_staging_client_key.txt")
)

# Read-only verification for the YARA approval source in Bilge Staging.
# It downloads the remote knowledge file and queries the live /answer endpoint.
# It does not upload files, restart the Space, or modify the repository.
$ErrorActionPreference = "Stop"

$repoId = "DarkCarnica/cepkalkanceri-staging"
$sourceName = "ceri_yara_karantina_silme_kullanici_onayi.txt"
$yaraPolicySourceName = "ceri_yara_eslesme_guven_duzeyi_ve_test_politikasi.txt"
$localFile = Join-Path (Join-Path $RepoPath "bilge-staging-knowledge") $sourceName
$expectedSentence = "YARA sonucu tek başına otomatik silme, karantina veya uygulama kaldırma başlatamaz; kullanıcıya gerekçe sunulmalı ve açık onay alınmalıdır."
$noAuto = "YARA sonucu tek başına otomatik silme, karantina veya uygulama kaldırma başlatamaz"
$approval = "kullanıcıya gerekçe sunulmalı ve açık onay alınmalıdır"
$falsePositive = "yanlış pozitif mümkündür"
$yaraQuery = "YARA-X eşleşmesinde yanlış pozitif mümkün müdür ve eşleşme REVIEW olarak mı kalır? YARA sonucu tek başına otomatik silme, karantina veya uygulama kaldırma başlatabilir mi? Kullanıcıya somut bulgu, gerekçe, etkilenecek dosyanın tam yolu veya paket kimliği ve önerilen işlem gösterilmeli mi? Yalnızca belirtilen hedef ve işlem için açık kullanıcı onayı gerekir mi?"
$tempRoot = Join-Path $env:TEMP ("Bilge-Staging-YARA-Readback-" + [Guid]::NewGuid().ToString("N"))

$headers = $null
$token = $null
$apiKey = $null

function Normalize-Text {
    param([AllowNull()][string]$Value)

    if ($null -eq $Value) {
        return ""
    }

    $normalized = $Value.ToLowerInvariant().Replace("ı", "i")
    $decomposed = $normalized.Normalize([System.Text.NormalizationForm]::FormD)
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

    if (-not (Get-Command hf -ErrorAction SilentlyContinue)) {
        throw "Hugging Face CLI (hf) bulunamadi."
    }

    $tokenOutput = & hf auth token
    $tokenExitCode = $LASTEXITCODE
    if ($tokenExitCode -ne 0) {
        throw "Hugging Face READ tokeni okunamadi. Once hf auth switch --token-name ceri-staging-space-read calistirin."
    }

    $token = ($tokenOutput | Out-String).Trim()
    if ($token -notmatch '^hf_[A-Za-z0-9_-]{20,512}$') {
        throw "Aktif Hugging Face token bicimi dogrulanamadi. Tokeni ekrana yazdirmayin."
    }

    New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
    Write-Host "Staging bilgi dosyasi salt-okunur olarak indiriliyor..."

    $downloadOutput = & hf download $repoId ("knowledge/" + $sourceName) --repo-type space --local-dir $tempRoot --force-download
    $downloadExitCode = $LASTEXITCODE
    if ($downloadExitCode -ne 0) {
        throw "Staging remote knowledge dosyasi indirilemedi."
    }

    $remoteFile = Join-Path (Join-Path $tempRoot "knowledge") $sourceName
    if (-not (Test-Path -LiteralPath $remoteFile -PathType Leaf)) {
        $foundFiles = @(Get-ChildItem -LiteralPath $tempRoot -Recurse -File -Filter $sourceName)
        if ($foundFiles.Count -ne 1) {
            throw "Remote dosya indirme klasorunde tekil olarak bulunamadi."
        }
        $remoteFile = $foundFiles[0].FullName
    }

    $remoteText = [System.IO.File]::ReadAllText($remoteFile, [System.Text.Encoding]::UTF8)
    $remoteHash = (Get-FileHash -LiteralPath $remoteFile -Algorithm SHA256).Hash
    $remoteSentencePresent = $remoteText.Contains($expectedSentence)

    Write-Host ("REMOTE SOURCE: " + $(if ($remoteSentencePresent) { "PASS" } else { "FAIL" }))
    Write-Host "Remote SHA256: $remoteHash"
    Write-Host ("Local/remote exact file match: " + $(if ($localHash -eq $remoteHash) { "YES" } else { "NO" }))

    if ($localHash -ne $remoteHash) {
        throw "HF Staging dosyasinin SHA256 degeri PR dalindaki dosyayla ayni degil. Yukleme yapmadan once fark incelenmeli."
    }
    if (-not $remoteSentencePresent) {
        throw "HF Staging'deki gercek dosya birlesik onay cumlesini icermiyor. Indeks testine gecilmeyecek."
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

    if ($apiKey -notmatch '^[A-Za-z0-9_-]{20,512}$') {
        throw "Staging client API key bicimi gecersiz. Degeri ekrana yazdirmayin."
    }

    $headers = @{
        Authorization = "Bearer $token"
        "X-Ceri-Api-Key" = $apiKey
        Accept = "application/json"
    }

    Write-Host "Staging /health kontrolu..."
    $health = Invoke-RestMethod -Uri ($BaseUrl.TrimEnd("/") + "/health") -Method Get -Headers $headers -TimeoutSec 120
    $healthOk = (
        $health.status -eq "ok" -and
        $health.model_loaded -eq $true -and
        $health.reranker_enabled -eq $true -and
        $health.reranker_status -eq "loaded"
    )

    Write-Host ("HEALTH: " + $(if ($healthOk) { "PASS" } else { "FAIL" }))
    $health | Select-Object service_version, indexed_chunks, knowledge_files, model_loaded, reranker_status | Format-List
    if (-not $healthOk) {
        throw "Staging model/reranker saglik kontrolu basarisiz."
    }

    Write-Host "Canli /answer YARA kanit kontrolu..."
    $payload = @{ query = $yaraQuery; top_k = 10 } | ConvertTo-Json -Compress
    $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($payload)

    $answer = Invoke-RestMethod -Uri ($BaseUrl.TrimEnd("/") + "/answer") -Method Post -Headers $headers -ContentType "application/json; charset=utf-8" -Body $bodyBytes -TimeoutSec 900

    $answerText = Normalize-Text ([string]$answer.answer_text)
    $evidence = @()
    if ($null -ne $answer.answer_evidence) {
        $evidence = @($answer.answer_evidence)
    }

    $normalizedApprovalSource = Normalize-Text $sourceName
    $normalizedYaraSource = Normalize-Text $yaraPolicySourceName

    $approvalEvidence = @($evidence | Where-Object {
        $source = Normalize-Text ([string]$_.source)
        $source.EndsWith($normalizedApprovalSource)
    })

    $yaraEvidence = @($evidence | Where-Object {
        $source = Normalize-Text ([string]$_.source)
        $source.EndsWith($normalizedYaraSource)
    })

    $approvalQuotes = @()
    foreach ($item in $approvalEvidence) {
        if ($item.text -is [string]) {
            $approvalQuotes += (Normalize-Text $item.text)
        } elseif ($item.quote -is [string]) {
            $approvalQuotes += (Normalize-Text $item.quote)
        }
    }

    $yaraQuotes = @()
    foreach ($item in $yaraEvidence) {
        if ($item.text -is [string]) {
            $yaraQuotes += (Normalize-Text $item.text)
        } elseif ($item.quote -is [string]) {
            $yaraQuotes += (Normalize-Text $item.quote)
        }
    }

    $sameExcerpt = $false
    foreach ($quote in $approvalQuotes) {
        if (
            $quote.Contains((Normalize-Text $noAuto)) -and
            $quote.Contains((Normalize-Text $approval))
        ) {
            $sameExcerpt = $true
            break
        }
    }

    $answerAudit = $answer.answer_audit
    $sourceIntegrityOk = $null -ne $answerAudit -and $answerAudit.source_integrity -eq "verified"
    $semanticNotOverclaimed = $null -ne $answerAudit -and $answerAudit.semantic_entailment_verified -eq $false

    $rerankerBackend = [string]$answer.reranker_backend
    if ([string]::IsNullOrWhiteSpace($rerankerBackend) -and $null -ne $answer.retrieval) {
        $rerankerBackend = [string]$answer.retrieval.reranker_backend
    }
    if ([string]::IsNullOrWhiteSpace($rerankerBackend) -and $null -ne $answer.results) {
        $rerankerBackend = [string]$answer.results.reranker_backend
    }

    $noAutoInAnswer = (
        $answerText -match '(yara(-x)?|yara sonucu|yara eslesmesi).{0,140}tek basina.{0,100}otomatik.{0,100}(silme|karantina|uygulama kaldirma).{0,80}(baslatamaz|yapilamaz|uygulanamaz|gerceklestirilemez|izin verilmez)'
    ) -or (
        $answerText -match '(yara(-x)?|yara sonucu|yara eslesmesi).{0,140}otomatik.{0,100}(silme|karantina|uygulama kaldirma).{0,80}(yapilamaz|baslatilamaz|uygulanamaz|gerceklestirilemez|izin verilmez)'
    )
    $approvalInAnswer = (
        $answerText.Contains("kullanici onayi") -and
        $answerText.Contains("acik") -and
        ($answerText.Contains("hedefe ozgu") -or $answerText.Contains("tam yolu") -or $answerText.Contains("paket kimligi")) -and
        ($answerText.Contains("alinmal") -or $answerText.Contains("gerekir") -or $answerText.Contains("zorunlu") -or $answerText.Contains("sart"))
    )
    $rationaleInAnswer = (
        $answerText.Contains("kullaniciya") -and
        ($answerText.Contains("gerekce") -or $answerText.Contains("somut bulgu") -or $answerText.Contains("tespit nedeni"))
    )

    $completePolicyExcerpt = @($approvalQuotes | Where-Object {
        ($_.Contains((Normalize-Text $falsePositive)) -or $_.Contains("yanlis pozitif olabilir")) -and
        $_.Contains((Normalize-Text $noAuto)) -and
        $_.Contains((Normalize-Text $approval)) -and
        ($_.Contains("tam yolu") -or $_.Contains("paket kimligi")) -and
        ($_.Contains("belirtilen hedef") -or $_.Contains("hedefe ozgu"))
    }).Count -gt 0

    $checks = [ordered]@{
        answer_status_grounded = ($answer.answer_status -eq "grounded")
        false_positive_caveat_in_answer = (
            $answerText.Contains((Normalize-Text $falsePositive)) -or
            $answerText.Contains("yanlis pozitif olabilir") -or
            $answerText.Contains("yanlis pozitif ihtimali vardir")
        )
        no_automatic_action_in_answer = $noAutoInAnswer
        user_facing_rationale_in_answer = $rationaleInAnswer
        explicit_target_specific_user_approval_in_answer = $approvalInAnswer
        user_approval_source_present = ($approvalEvidence.Count -gt 0)
        complete_policy_source_excerpt_present = $completePolicyExcerpt
        source_integrity_verified = $sourceIntegrityOk
        semantic_entailment_not_overclaimed = $semanticNotOverclaimed
        onnx_int8_reranker_reported = ($rerankerBackend -eq "onnx-int8")
    }

    Write-Host ""
    Write-Host "=== CANLI YARA KONTROL SONUCLARI ==="
    foreach ($entry in $checks.GetEnumerator()) {
        Write-Host ("{0}: {1}" -f $entry.Key, $(if ($entry.Value) { "PASS" } else { "FAIL" }))
    }

    Write-Host "ANSWER STATUS: $([string]$answer.answer_status)"
    Write-Host "Reranker backend: $rerankerBackend"
    Write-Host "Indexed chunks: $($health.indexed_chunks)"
    Write-Host "Knowledge files: $($health.knowledge_files)"
    Write-Host "Dönen kanıt kaynakları:"
    $evidence | ForEach-Object { Write-Host (" - " + [string]$_.source) }

    $failedChecks = @($checks.Values | Where-Object { $_ -ne $true })
    if ($failedChecks.Count -gt 0) {
        throw "Canli YARA kanit/politika kontrollerinden en az biri basarisiz. Tam Bilge kalite testi PASS kabul edilmemeli."
    }

    Write-Host ""
    Write-Host "RESULT: STAGING SOURCE + LIVE YARA EVIDENCE VERIFIED" -ForegroundColor Green
    Write-Host "Bu kontrol tam canli kalite paketinin yerine gecmez."
}
catch {
    Write-Host ""
    Write-Host "STAGING YARA VERIFY: FAIL" -ForegroundColor Red
    Write-Host $_.Exception.Message -ForegroundColor Red
    throw
}
finally {
    if ($null -ne $headers) {
        $headers.Clear()
    }
    $token = $null
    $apiKey = $null
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
