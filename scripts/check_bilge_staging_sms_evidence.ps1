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
    $payload = [ordered]@{
        query = "Bir Android uygulamasının temel işlevi SMS ile ilgili değilse ve READ_SMS veya RECEIVE_SMS izni istiyorsa izin gerekçesi nasıl değerlendirilmelidir? İzin tek başına zararlı olduğunu kanıtlar mı?"
        top_k = 7
        allow_same_source = $true
    }
    $body = [System.Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $payload -Compress))
    $result = Invoke-RestMethod -Uri "$BaseUrl/search" -Method Post -Headers $headers -ContentType "application/json; charset=utf-8" -Body $body -TimeoutSec 600
    $found = $false
    foreach ($item in @($result.results)) {
        $source = [string]$item.source
        $content = [string]$item.content
        if ($content.Length -eq 0) { $content = [string]$item.text }
        if ($source -match 'android_izinleri_sms\.txt' -and
            $content -match 'temel işlevi SMS ile ilgili değilse' -and
            $content -match 'izin gerekçesi dikkatle incelenmelidir' -and
            $content -match 'tek başına') { $found = $true }
        Write-Host ("Kaynak: {0} | Benzerlik: {1}" -f $source, $item.similarity)
    }
    if (-not $found) { throw "Dedicated SMS source excerpt not returned with condition, rationale and no-verdict caveat. Do not lower thresholds." }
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
