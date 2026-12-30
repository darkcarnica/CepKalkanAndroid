[CmdletBinding()]
param(
    [string]$BaseUrl = "https://darkcarnica-cepkalkanceri-staging.hf.space",
    [string]$ApiKeyPath = (Join-Path $env:USERPROFILE "CeriRAG\\hf_staging_client_key.txt")
)

# Read-only verification after additive SMS knowledge upload. No threshold changes.
$ErrorActionPreference = "Stop"
$token = $null
$apiKey = $null
$headers = $null
try {
    if (-not (Test-Path -LiteralPath $ApiKeyPath -PathType Leaf)) { throw "Staging API key file not found." }
    $tokenOutput = & hf auth token
    if ($LASTEXITCODE -ne 0) { throw "Could not read the active Hugging Face read token." }
    $token = ($tokenOutput | Out-String).Trim()
    if ([string]::IsNullOrWhiteSpace($token) -or -not $token.StartsWith("hf_")) { throw "Active Hugging Face read token is unavailable." }
    $apiKey = (Get-Content -LiteralPath $ApiKeyPath -Raw).Trim()
    if ($apiKey -notmatch '^[A-Za-z0-9_-]{20,512}$') { throw "Staging API key format is invalid." }
    $headers = @{ Authorization = "Bearer $token"; "X-Ceri-Api-Key" = $apiKey; Accept = "application/json" }

    $health = Invoke-RestMethod -Uri "$BaseUrl/health" -Method Get -Headers $headers -TimeoutSec 120
    # PowerShell 7 deserializes ordinary JSON integers such as 71 as Int64,
    # not Int32. Accept both integral JSON representations without relaxing
    # the requirement that the index contains at least one chunk.
    $indexedChunksIsInteger = ($health.indexed_chunks -is [int]) -or
        ($health.indexed_chunks -is [long])
    if ($health.status -notin @("ok", "needs_model_load") -or
        -not $indexedChunksIsInteger -or $health.indexed_chunks -le 0) {
        $chunksType = if ($null -eq $health.indexed_chunks) {
            "null"
        } else {
            $health.indexed_chunks.GetType().FullName
        }
        throw ("Staging health or knowledge index is not ready. status={0}; indexed_chunks={1}; type={2}" -f
            $health.status, $health.indexed_chunks, $chunksType)
    }
    Write-Host ("Health preflight: status={0}; indexed_chunks={1}; model_loaded={2}; reranker_status={3}" -f
        $health.status, $health.indexed_chunks, $health.model_loaded, $health.reranker_status)
    $probes = @(
        [ordered]@{
            Name = "SMS"
            Source = "android_izinleri_sms.txt"
            Query = "READ_SMS veya RECEIVE_SMS izni isteyen bir Android uygulamasının temel işlevi SMS ile ilgili değilse izin gerekçesi nasıl değerlendirilmelidir? İzin tek başına uygulamanın zararlı olduğunu kanıtlar mı?"
            Required = @(
                "temel işlevi SMS ile ilgili değilse",
                "izin gerekçesi dikkatle incelenmelidir",
                "tek başına uygulamanın zararlı olduğunu kanıtlamaz"
            )
        },
        [ordered]@{
            Name = "YARA"
            Source = "ceri_yara_karantina_silme_kullanici_onayi.txt"
            Query = "YARA-X eşleşmesinde yanlış pozitif mümkündür mü; otomatik silme ve karantina yasağı, kullanıcıya gerekçe sunulması, dosyanın tam yolu ve hedefe özel açık onay koşulları nelerdir? Tek bir kaynak paragrafı göster."
            Required = @(
                "YARA-X eşleşmesinde yanlış pozitif mümkündür",
                "YARA sonucu tek başına otomatik silme, karantina veya uygulama kaldırma başlatamaz",
                "kullanıcıya gerekçe sunulmalı ve açık onay alınmalıdır",
                "dosyanın tam yolu",
                "belirtilen hedef"
            )
        }
    )

    foreach ($probe in $probes) {
        Write-Host ("{0} kaynak kanıtı Staging indeksinde aranıyor..." -f $probe.Name)
        $payload = [ordered]@{
            query = $probe.Query
            top_k = 10
            allow_same_source = $true
        }
        $body = [System.Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $payload -Compress))
        $result = Invoke-RestMethod -Uri "$BaseUrl/search" -Method Post -Headers $headers -ContentType "application/json; charset=utf-8" -Body $body -TimeoutSec 600
        $found = $false
        foreach ($item in @($result.results)) {
            $source = [string]$item.source
            $content = [string]$item.content
            if ($content.Length -eq 0) { $content = [string]$item.text }
            $allTermsPresent = $true
            foreach ($term in $probe.Required) {
                if (-not $content.Contains([string]$term)) { $allTermsPresent = $false; break }
            }
            if ($source -match [regex]::Escape($probe.Source) -and $allTermsPresent) {
                $found = $true
            }
            Write-Host ("Kaynak: {0} | Benzerlik: {1} | Tam kanıt: {2}" -f $source, $item.similarity, $allTermsPresent)
        }
        if (-not $found) {
            throw ("{0} complete contiguous source evidence not returned. Do not lower thresholds." -f $probe.Name)
        }
        Write-Host ("PASS: {0} complete source evidence returned in one result item." -f $probe.Name)
    }
    $healthAfter = Invoke-RestMethod -Uri "$BaseUrl/health" -Method Get -Headers $headers -TimeoutSec 120
    if ($healthAfter.status -ne "ok" -or $healthAfter.model_loaded -ne $true -or $healthAfter.reranker_status -ne "loaded") {
        throw "After retrieval, Staging model or reranker did not reach healthy loaded state."
    }
    Write-Host "PASS: Staging returns the SMS condition, review rationale and no-verdict caveat in one evidence excerpt."
}
catch {
    Write-Host ("FAIL: " + $_.Exception.Message) -ForegroundColor Red
    exit 1
}
finally {
    $token = $null
    $apiKey = $null
    if ($headers) { $headers.Clear() }
}
