[CmdletBinding()]
param(
    [string]$RepoPath = (Join-Path $env:TEMP "Ceri-Bilge-Staging-Quality")
)

# Upload only the two updated YARA policy documents to the private HF Staging Space.
# Additive folder upload: no --delete flag; unrelated knowledge files are retained.
# The script never prints token values and restores the read-only token in finally.
$ErrorActionPreference = "Stop"
$repoId = "DarkCarnica/cepkalkanceri-staging"
$branch = "fix/low-ram-scan-stability"
$requiredCommit = "b6c990192fa3b6a86594ecf12ce180e205664c59"
$fileNames = @(
    "ceri_yara_eslesme_guven_duzeyi_ve_test_politikasi.txt",
    "ceri_yara_karantina_silme_kullanici_onayi.txt"
)

$stageRoot = Join-Path $env:TEMP ("Bilge-YARA-Stage-" + [Guid]::NewGuid().ToString("N"))
$readRoot = Join-Path $env:TEMP ("Bilge-YARA-Readback-" + [Guid]::NewGuid().ToString("N"))
$switched = $false

try {
    if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw "Git is required." }
    if (-not (Get-Command hf -ErrorAction SilentlyContinue)) { throw "Hugging Face CLI is required." }
    if (-not (Test-Path -LiteralPath (Join-Path $RepoPath ".git") -PathType Container)) {
        throw "RepoPath is not a Git clone: $RepoPath"
    }

    $origin = (& git -C $RepoPath remote get-url origin 2>$null | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $origin -notmatch "darkcarnica/CepKalkanAndroid") {
        throw "The selected folder is not the expected Çeri repository."
    }

    $currentBranch = (& git -C $RepoPath branch --show-current | Out-String).Trim()
    if ($LASTEXITCODE -ne 0 -or $currentBranch -ne $branch) {
        throw "Switch to PR #21 branch $branch before uploading."
    }

    & git -C $RepoPath merge-base --is-ancestor $requiredCommit HEAD
    if ($LASTEXITCODE -ne 0) {
        throw "The local branch does not contain the verified YARA policy commit. Pull the latest PR #21 branch first."
    }

    $localDir = Join-Path $RepoPath "bilge-staging-knowledge"
    New-Item -ItemType Directory -Path $stageRoot -Force | Out-Null

    foreach ($name in $fileNames) {
        $source = Join-Path $localDir $name
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            throw "Required local YARA source is missing: $source"
        }
        Copy-Item -LiteralPath $source -Destination (Join-Path $stageRoot $name)
    }

    $localHashes = @{}
    foreach ($name in $fileNames) {
        $localHashes[$name] = (Get-FileHash -LiteralPath (Join-Path $stageRoot $name) -Algorithm SHA256).Hash
        Write-Host ("LOCAL {0}: {1}" -f $name, $localHashes[$name])
    }

    Write-Host "HF Staging deploy tokeni seciliyor..."
    & hf auth switch --token-name bilge-staging-secrets
    if ($LASTEXITCODE -ne 0) { throw "bilge-staging-secrets tokeni secilemedi; yukleme yapilmadi." }
    $switched = $true

    Write-Host "Yalnizca iki YARA bilgi belgesi knowledge/ klasorune yukleniyor..."
    & hf upload $repoId $stageRoot "knowledge" --repo-type space --commit-message "Consolidate YARA safety evidence into retrievable policy excerpts"
    if ($LASTEXITCODE -ne 0) { throw "YARA bilgi belgeleri HF Staging yuklemesi basarisiz oldu." }

    Write-Host "Yukleme komutu basariyla tamamlandi."
}
finally {
    if ($switched) {
        Write-Host "HF read tokenine geri donuluyor..."
        & hf auth switch --token-name ceri-staging-space-read
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Read tokenine otomatik donus basarisiz. Gerekirse: hf auth switch --token-name ceri-staging-space-read"
        }
    }
}

try {
    New-Item -ItemType Directory -Path $readRoot -Force | Out-Null
    foreach ($name in $fileNames) {
        Write-Host ("Staging dosyasi salt-okunur olarak dogrulaniyor: {0}" -f $name)
        & hf download $repoId ("knowledge/" + $name) --repo-type space --local-dir $readRoot --force-download
        if ($LASTEXITCODE -ne 0) { throw "Remote readback failed for $name." }

        $remote = Join-Path (Join-Path $readRoot "knowledge") $name
        if (-not (Test-Path -LiteralPath $remote -PathType Leaf)) {
            $matches = @(Get-ChildItem -LiteralPath $readRoot -Recurse -File -Filter $name)
            if ($matches.Count -ne 1) { throw "Remote readback file is missing or ambiguous: $name." }
            $remote = $matches[0].FullName
        }

        $remoteHash = (Get-FileHash -LiteralPath $remote -Algorithm SHA256).Hash
        Write-Host ("REMOTE {0}: {1}" -f $name, $remoteHash)
        if ($remoteHash -ne $localHashes[$name]) {
            throw "Local/remote SHA256 mismatch for $name."
        }
        Write-Host ("PASS: Local and HF Staging copies match: {0}" -f $name)
    }

    Write-Host "PASS: Two YARA policy documents uploaded additively and verified by SHA256."
    Write-Host "Production, Android version, PR merge state and GitHub Release were not changed."
}
finally {
    if (Test-Path -LiteralPath $stageRoot) {
        Remove-Item -LiteralPath $stageRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $readRoot) {
        Remove-Item -LiteralPath $readRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
