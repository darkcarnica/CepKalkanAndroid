[CmdletBinding()]
param(
    [string]$RepoPath = (Join-Path $env:TEMP "Ceri-Bilge-Staging-Quality")
)

# Windows PowerShell 5.1: upload exactly six knowledge files into Space knowledge/.
# Additive only: no remote files are deleted.
$ErrorActionPreference = "Stop"
$repoId = "DarkCarnica/cepkalkanceri-staging"
$localKnowledge = Join-Path $RepoPath "bilge-staging-knowledge"
$requiredFiles = @(
    "ceri_android_ozel_izinler_ve_risk_korelasyonu.txt",
    "ceri_arsiv_ve_dosya_icerik_incelemesi.txt",
    "ceri_tarama_modlari_ve_erisim_kapsami.txt",
    "ceri_tehdit_hash_beslemesi_ve_kayit_dogrulama.txt",
    "ceri_yara_eslesme_guven_duzeyi_ve_test_politikasi.txt",
    "ceri_yara_karantina_silme_kullanici_onayi.txt"
)

if (-not (Test-Path -LiteralPath $localKnowledge -PathType Container)) {
    throw "Bilgi klasoru bulunamadi: $localKnowledge"
}

$actualFiles = @(Get-ChildItem -LiteralPath $localKnowledge -File | ForEach-Object { $_.Name } | Sort-Object)
$expectedFiles = @($requiredFiles | Sort-Object)
if (($actualFiles -join [Environment]::NewLine) -ne ($expectedFiles -join [Environment]::NewLine)) {
    throw "Bilgi klasorundeki dosya listesi beklenen alti dosyayla ayni degil. Yukleme durduruldu."
}

$deploySelected = $false
try {
    Write-Host "Hugging Face Staging deploy tokeni seciliyor..."
    & hf auth switch --token-name bilge-staging-secrets
    if ($LASTEXITCODE -ne 0) {
        throw "bilge-staging-secrets tokeni secilemedi. Yukleme yapilmadi."
    }
    $deploySelected = $true

    Write-Host "Alti bilgi dosyasi Staging knowledge/ klasorune yukleniyor..."
    & hf upload $repoId $localKnowledge "knowledge" --repo-type space --commit-message "Place Ceri-specific Bilge knowledge in indexed directory"
    if ($LASTEXITCODE -ne 0) {
        throw "Hugging Face Staging bilgi dosyasi yuklemesi basarisiz oldu."
    }

    Write-Host "YUKLEME BASARILI: 6 dosya knowledge/ klasorune gonderildi."
    Write-Host "Kok dizindeki onceki kopyalar silinmedi; mevcut dosyalar korunuyor."
}
finally {
    if ($deploySelected) {
        Write-Host "Hugging Face read tokenine geri donuluyor..."
        & hf auth switch --token-name ceri-staging-space-read
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Read tokenine otomatik donus basarisiz. Gerektiginde: hf auth switch --token-name ceri-staging-space-read"
        }
    }
}
