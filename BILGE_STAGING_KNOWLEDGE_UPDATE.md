# Bilge Staging knowledge update – Çeri 1.4.4

This folder contains nine verified Turkish knowledge documents prepared from:
1. the first 30-case Staging quality report,
2. the current Çeri 1.4.4 PR #21 implementation, and
3. official Android documentation for platform permission and storage behavior.

The documents cover Android/data and Android/obb SAF restrictions; special Android permissions and false-positive-safe correlation; archive formats, nested archive limits and incomplete YARA coverage; SHA-256 cache fingerprints; quick/deep scan behavior and storage limits; threat hash feeds and last-known-good retention; YARA review/test confidence; and explicit user approval before quarantine/deletion.

## Correct Staging destination: knowledge/

The Space health endpoint reported 18 knowledge files and 68 chunks before this upload. The repository folder contains nine verified documents. They must be uploaded under the Space path knowledge/ (not the repository root), where the indexer reads knowledge sources. The nine-file manifest is checked against the actual PR branch contents before any token switch or upload.

Hugging Face CLI syntax is hf upload REPO_ID LOCAL_PATH PATH_IN_REPO; therefore the third positional argument is knowledge. See the official [Hugging Face CLI upload documentation](https://huggingface.co/docs/huggingface_hub/guides/cli).

## Contiguous live-answer policy evidence

The SMS source and both YARA policy sources begin with short, standalone canonical evidence paragraphs. Each paragraph keeps the policy requirements together so retrieval cannot return only the tail of the SMS sentence or split YARA's false-positive, no-automatic-action, target-identification and explicit-approval clauses across unrelated evidence items.

After additive Staging upload, `scripts/check_bilge_staging_sms_evidence.ps1` performs read-only `/search` checks for both:
- SMS: non-SMS core-function condition, review rationale, and the no-malware-verdict caveat in one result.
- YARA: false-positive caveat, prohibition of automatic deletion/quarantine/removal, user-facing rationale, full path or package identity, and target-specific approval in one result item.

Both checks fail closed. Do not lower retrieval thresholds or combine results from separate source items to manufacture a complete quote. The script checks the Staging index only; Production remains untouched.

## Upload the nine files safely

After pulling the current PR branch, run:

    $repoPath = Join-Path $env:TEMP "Ceri-Bilge-Staging-Quality"
    Set-Location $repoPath
    git pull --ff-only
    if ($LASTEXITCODE -ne 0) { throw "Git pull failed." }

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\scripts\upload_bilge_staging_knowledge.ps1"

The script verifies that the local folder contains exactly these nine documents:
- android_data_obb_saf_restrictions.txt
- android_izinleri_sms.txt
- ceri_android_ozel_izinler_ve_risk_korelasyonu.txt
- ceri_arsiv_ve_dosya_icerik_incelemesi.txt
- ceri_sha256_onbellek_parmak_izi_dogrulama.txt
- ceri_tarama_modlari_ve_erisim_kapsami.txt
- ceri_tehdit_hash_beslemesi_ve_kayit_dogrulama.txt
- ceri_yara_eslesme_guven_duzeyi_ve_test_politikasi.txt
- ceri_yara_karantina_silme_kullanici_onayi.txt

Only after that exact check does it select the already-configured `bilge-staging-secrets` token (Space write access) and upload the nine files additively to `knowledge/`. It does not use `--delete`; existing remote files and earlier root-level copies are retained. The script switches back to `ceri-staging-space-read` in a `finally` block.

The command does not change Production, Android app code, Çeri version, or the PR merge state. The Space may restart after upload. Run the one-command deployment and verification script from PowerShell:

    powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\scripts\deploy_bilge_sms_knowledge_staging.ps1"

The script fast-forward updates the clean local PR #21 clone, uses the locally saved `bilge-staging-secrets` Hugging Face CLI token, additively uploads the nine documents to Staging `knowledge/`, restores the read token, then checks that `android_izinleri_sms.txt` returns one excerpt containing the non-SMS core-function condition, the review rationale and the no-verdict caveat. It does not print or request either token. It stops if the local repository has uncommitted changes.

## Re-run the quality suite

Only after the indexed-file count and targeted retrieval are verified, run the Staging quality suite and the live answer-policy workflow. Do not treat retrieval-only success as proof that generated answers satisfy the YARA approval policy.

## Safety notes

- Do not reduce global similarity or lexical/grounding thresholds to make a report pass.
- REVIEW remains a human-inspection state, not a malware verdict.
- YARA alone must never trigger automatic deletion, quarantine, or app removal; require explicit, target-specific user approval.
- Retrieval tests do not prove malware-classification accuracy.
- Do not merge PR #21 or change Çeri's version. Production remains untouched.
