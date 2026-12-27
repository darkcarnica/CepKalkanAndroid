# Bilge Staging knowledge update – Çeri 1.4.4

This folder contains six additional Turkish knowledge documents prepared from:
1. the first 30-case Staging quality report,
2. the current Çeri 1.4.4 PR #21 implementation, and
3. official Android documentation for platform permission and storage behavior.

The documents cover special Android permissions and false-positive-safe correlation; archive formats, nested archive limits and incomplete YARA coverage; quick/deep scan behavior and storage limits; threat hash feeds and last-known-good retention; YARA review/test confidence, and explicit user approval before quarantine/deletion.

## Correct Staging destination: knowledge/

The Space file listing showed the original 11 indexed knowledge documents under knowledge/, while the earlier knowledge documents were previously uploaded to the repository root; the new sixth document adds a focused quarantine/deletion-consent source. The Staging health endpoint currently reports 18 knowledge files and 68 chunks. This indicates that the new root-level files are outside the directory currently consumed by the knowledge indexer.

The six files must be uploaded to the Space path knowledge/ (not the repository root). Hugging Face CLI syntax is hf upload REPO_ID LOCAL_PATH PATH_IN_REPO; therefore the third positional argument is knowledge. See the official [Hugging Face CLI upload documentation](https://huggingface.co/docs/huggingface_hub/guides/cli).

## Upload the six files safely

After pulling the current PR branch, run the provided script:

    $repoPath = Join-Path $env:TEMP "Ceri-Bilge-Staging-Quality"
    Set-Location $repoPath
    git pull --ff-only
    if ($LASTEXITCODE -ne 0) { throw "Git pull failed." }

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\scripts\upload_bilge_staging_knowledge.ps1"

The script verifies that the local folder contains exactly the expected six documents, selects the already-configured `bilge-staging-secrets` token (Space write access), uploads the six files additively to `knowledge/`, does not use `--delete`, retains earlier root-level copies, and switches back to `ceri-staging-space-read` in a `finally` block.

The command does not change Production, Android app code, Çeri version, or the PR merge state. The Space may restart after the upload. After it becomes ready, run:

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\scripts\check_bilge_staging_index.ps1"

Expected validation: the health endpoint should show the knowledge file count increasing from 18 (expected at least 19) if the indexer loads every .txt file in knowledge/, and the targeted archive search should return ceri_arsiv_ve_dosya_icerik_incelemesi.txt. If those do not happen, stop and inspect the Space indexer; do not lower retrieval or grounding thresholds.

## Re-run the local quality suite

Only after the indexed-file count and targeted retrieval are verified:

    $env:HF_STAGING_READ_TOKEN = (hf auth token).Trim()
    $keyFile = Join-Path $env:USERPROFILE "CeriRAG\\hf_staging_client_key.txt"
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

- Do not reduce global similarity or lexical/grounding thresholds to make the first report look better.
- REVIEW remains a human-inspection state, not a malware verdict.
- This retrieval test does not validate generated answers and does not prove malware-classification accuracy.
- Do not merge PR #21 or change Çeri's version. Production remains untouched.
