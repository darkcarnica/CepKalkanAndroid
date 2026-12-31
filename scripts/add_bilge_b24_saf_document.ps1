$ErrorActionPreference = "Stop"

$repoPath = Join-Path $env:TEMP "Ceri-Bilge-Staging-Quality"
$localFile = Join-Path $repoPath "bilge-staging-knowledge\android_data_obb_saf_restrictions.txt"
$repoId = "DarkCarnica/cepkalkanceri-staging"
$deploySelected = $false

if (-not (Test-Path -LiteralPath $localFile -PathType Leaf)) {
    throw "Yeni B24 bilgi dosyasi bulunamadi: $localFile"
}

try {
    & hf auth switch --token-name ceri-staging-deploy
    if ($LASTEXITCODE -ne 0) { throw "Deploy tokeni secilemedi." }
    $deploySelected = $true

    & hf upload $repoId $localFile "knowledge/android_data_obb_saf_restrictions.txt" --repo-type space --commit-message "Add focused Android data and obb SAF knowledge"
    if ($LASTEXITCODE -ne 0) { throw "Yeni B24 bilgi dosyasi Staging'e yuklenemedi." }

    Write-Host "Yeni B24 belge knowledge/ altina yuklendi."
}
finally {
    if ($deploySelected) {
        & hf auth switch --token-name ceri-staging-space-read
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Read tokenina geri donulemedi. Elle hf auth switch --token-name ceri-staging-space-read calistirin."
        }
    }
}
