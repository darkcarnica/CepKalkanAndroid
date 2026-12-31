[CmdletBinding()]
param(
    [string]$RepoPath = (Join-Path $env:TEMP "Ceri-Bilge-Staging-Quality")
)

# One-command Staging-only deployment of the verified SMS knowledge fix.
# Uses the existing local HF CLI token name bilge-staging-secrets; never prints token values.
$ErrorActionPreference = "Stop"
$repoUrl = "https://github.com/darkcarnica/CepKalkanAndroid.git"
$branch = "fix/low-ram-scan-stability"

if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw "Git is required." }
if (-not (Get-Command hf -ErrorAction SilentlyContinue)) { throw "Hugging Face CLI is required." }

if (-not (Test-Path -LiteralPath $RepoPath)) {
    Write-Host "Çeri PR deposu indiriliyor..."
    & git clone --branch $branch --single-branch $repoUrl $RepoPath
    if ($LASTEXITCODE -ne 0) { throw "Git clone failed." }
}
if (-not (Test-Path -LiteralPath (Join-Path $RepoPath ".git"))) {
    throw "RepoPath is not a Git clone: $RepoPath"
}

$origin = (& git -C $RepoPath remote get-url origin 2>$null | Out-String).Trim()
if ($LASTEXITCODE -ne 0 -or $origin -notmatch "darkcarnica/CepKalkanAndroid") {
    throw "The selected folder is not the expected Çeri repository."
}
$status = @(& git -C $RepoPath status --porcelain)
if ($LASTEXITCODE -ne 0) { throw "Could not inspect Git working tree." }
if ($status.Count -gt 0) {
    throw "Local Git working tree has uncommitted changes. Commit or safely set them aside before running this deploy script."
}

Write-Host "PR #21 Staging fix dalı güncelleniyor..."
& git -C $RepoPath fetch origin $branch
if ($LASTEXITCODE -ne 0) { throw "Git fetch failed." }
$localBranch = (& git -C $RepoPath branch --list $branch | Out-String).Trim()
if ([string]::IsNullOrWhiteSpace($localBranch)) {
    & git -C $RepoPath switch --track -c $branch "origin/$branch"
} else {
    & git -C $RepoPath switch $branch
}
if ($LASTEXITCODE -ne 0) { throw "Could not switch to the PR #21 fix branch." }
& git -C $RepoPath pull --ff-only origin $branch
if ($LASTEXITCODE -ne 0) { throw "Fast-forward pull failed; no Staging upload was attempted." }

Write-Host "Dokuz doğrulanmış bilgi belgesi yalnızca HF Staging'e yükleniyor..."
& (Join-Path $RepoPath "scripts/upload_bilge_staging_knowledge.ps1") -RepoPath $RepoPath
if (-not $?) { throw "Staging knowledge upload script failed." }

Write-Host "SMS ve YARA kanıtları Staging arama indeksinde doğrulanıyor..."
& (Join-Path $RepoPath "scripts/check_bilge_staging_sms_evidence.ps1")
if (-not $?) { throw "Staging SMS evidence verification failed." }

Write-Host "PASS: SMS and YARA knowledge deployed to Staging and each full policy excerpt was retrieved intact."
Write-Host "Production, Android version, PR merge state and GitHub Release were not changed."
