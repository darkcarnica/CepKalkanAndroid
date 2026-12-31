[CmdletBinding()]
param(
    [string]$RepoPath = (Join-Path $env:TEMP "Ceri-Bilge-Staging-Quality")
)

# Upload only the revised Android storage knowledge file to the indexed Staging knowledge/ folder.
# Additive/update only. No remote files are deleted.
$ErrorActionPreference = "Stop"
$repoId = "DarkCarnica/cepkalkanceri-staging"
$localFile = Join-Path $RepoPath "bilge-staging-knowledge\ceri_tarama_modlari_ve_erisim_kapsami.txt"

if (-not (Test-Path -LiteralPath $localFile -PathType Leaf)) {
    throw "Guncellenmis bilgi dosyasi bulunamadi: $localFile"
}

$deploySelected = $false
try {
    & hf auth switch --token-name ceri-staging-deploy
    if ($LASTEXITCODE -ne 0) { throw "Deploy tokeni secilemedi; yukleme yapilmadi." }
    $deploySelected = $true

    & hf upload $repoId $localFile "knowledge/ceri_tarama_modlari_ve_erisim_kapsami.txt" --repo-type space --commit-message "Clarify Android data and obb storage restrictions"
    if ($LASTEXITCODE -ne 0) { throw "Staging bilgi dosyasi guncellenemedi." }

    Write-Host "B24 bilgi dosyasi knowledge/ altinda guncellendi."
}
finally {
    if ($deploySelected) {
        & hf auth switch --token-name ceri-staging-space-read
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Read tokenina otomatik donus basarisiz. Elle hf auth switch --token-name ceri-staging-space-read calistirin."
        }
    }
}
