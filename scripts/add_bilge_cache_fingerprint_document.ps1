$ErrorActionPreference = "Stop"

$repoPath = Join-Path $env:TEMP "Ceri-Bilge-Staging-Quality"
$localFile = Join-Path $repoPath "bilge-staging-knowledge\ceri_sha256_onbellek_parmak_izi_dogrulama.txt"
$repoId = "DarkCarnica/cepkalkanceri-staging"
$deploySelected = $false

if (-not (Test-Path -LiteralPath $localFile -PathType Leaf)) {
    throw "SHA-256 onbellek bilgi belgesi bulunamadi: $localFile"
}

try {
    & hf auth switch --token-name ceri-staging-deploy
    if ($LASTEXITCODE -ne 0) { throw "Deploy tokeni secilemedi." }
    $deploySelected = $true

    & hf upload $repoId $localFile "knowledge/ceri_sha256_onbellek_parmak_izi_dogrulama.txt" --repo-type space --commit-message "Add focused SHA-256 cache fingerprint knowledge"
    if ($LASTEXITCODE -ne 0) { throw "Onbellek bilgi belgesi Staging'e yuklenemedi." }

    Write-Host "SHA-256 onbellek bilgi belgesi Staging knowledge/ altina yuklendi."
}
finally {
    if ($deploySelected) {
        & hf auth switch --token-name ceri-staging-space-read
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Read tokenina geri donulemedi. Elle hf auth switch --token-name ceri-staging-space-read calistirin."
        }
    }
}
