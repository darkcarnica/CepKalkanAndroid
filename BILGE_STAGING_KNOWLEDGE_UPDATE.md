# Bilge Staging knowledge update – Çeri 1.4.4

This folder contains five additional Turkish knowledge documents prepared from:
1. the first 30-case Staging quality report,
2. the current Çeri 1.4.4 PR #21 implementation, and
3. official Android documentation for platform permission and storage behavior.

The documents cover:
- special permissions, accessibility, overlay, notification listeners, and false-positive-safe permission correlation;
- archive formats, nested archive limits, and incomplete YARA coverage;
- quick/deep scan behavior, SHA-256 cache rules, app-origin scan policy, and Android storage access limits;
- threat hash feeds, feed validation, and last-known-good retention;
- YARA review/test severity and evidence interpretation.

## Upload only these five new text files to the Staging Space root

The downloaded Space sources in the user's local checkout are separate from this Android repository. After pulling this branch, use hf upload with the Space deployment token. The command uploads only this folder's five files to the Space root. It does not delete or replace the existing knowledge files and does not touch Production.

PowerShell:

    $repoPath = Join-Path $env:TEMP "Ceri-Bilge-Staging-Quality"
    Set-Location $repoPath
    git pull --ff-only
    if ($LASTEXITCODE -ne 0) { throw "Git pull failed." }

    hf auth switch --token-name ceri-staging-deploy
    if ($LASTEXITCODE -ne 0) { throw "Staging deployment token could not be selected." }

    hf upload DarkCarnica/cepkalkanceri-staging "$repoPath\bilge-staging-knowledge" . --repo-type space --commit-message "Add Çeri-specific Bilge security knowledge"

    if ($LASTEXITCODE -ne 0) { throw "Staging knowledge upload failed." }

    hf auth switch --token-name ceri-staging-space-read
    if ($LASTEXITCODE -ne 0) { throw "Staging read token could not be selected." }

hf upload is run against the Space repository root without a delete option. Existing files and secrets are not removed. The Space may restart after this upload; wait until GET /health returns status=ok before running retrieval tests.

## Re-run the local quality suite

    $env:HF_STAGING_READ_TOKEN = (hf auth token).Trim()
    $keyFile = Join-Path $env:USERPROFILE "CeriRAG\hf_staging_client_key.txt"
    $env:CERI_STAGING_API_KEY = (Get-Content $keyFile -Raw).Trim()
    try {
        python -X utf8 scripts/test_bilge_staging_quality.py
        $testExitCode = $LASTEXITCODE
    }
    finally {
        Remove-Item Env:HF_STAGING_READ_TOKEN -ErrorAction SilentlyContinue
        Remove-Item Env:CERI_STAGING_API_KEY -ErrorAction SilentlyContinue
    }
    "TEST EXIT CODE: $testExitCode"

The test runner normalizes Turkish diacritics/ASCII transliteration for its lexical diagnostic and accepts semantically equivalent Turkish component-protection wording. These are evaluation fixes, not changes to the Bilge retrieval thresholds.

## Safety notes

- Do not reduce the global similarity or lexical/grounding thresholds to make the first report look better.
- REVIEW remains a human-inspection state, not a malware verdict.
- This retrieval test does not validate generated answers and does not prove malware-classification accuracy.
- Do not merge PR #21 or change Çeri's version. Production remains untouched.
