# Bilge Staging – 30-case quality suite

This suite targets only the private Staging endpoints verified in the current work:

- GET https://darkcarnica-cepkalkanceri-staging.hf.space/health
- POST https://darkcarnica-cepkalkanceri-staging.hf.space/search

It deliberately does not call /answer; that endpoint has not been verified for this Space.

## Coverage

The 30 cases cover Android permissions and context, exported components, APK signature integrity, exact SHA-256 matches, threat-feed handling, YARA-X confidence, archive inspection, scan coverage, quick/deep scan behavior, false-positive safeguards, quarantine consent, and four out-of-domain abstention probes.

The suite records retrieved source names, similarity, grounding, reranking, and abstention fields when returned. Each topic case requires its expected concept groups to appear in retrieved evidence. Selected safety cases also require caution/evidence language.

**Important:** this is a retrieval/evidence diagnostic, not a malware classifier test and not an answer-generation test. PASS does not certify the correctness of generated prose. REVIEW means a human should inspect the retrieved evidence or add/correct knowledge documents. Similarity is not a malware probability.

## GitHub Actions secrets

Add these repository secrets under Settings → Secrets and variables → Actions:

- HF_STAGING_READ_TOKEN: the Hugging Face read token that can access the private DarkCarnica/cepkalkanceri-staging Space.
- CERI_STAGING_API_KEY: exactly the same URL-safe client key as the Staging Space secret CERI_API_KEY.

Do not reuse the Production API key or a Space deployment/write token. Never place either secret in source files, workflow arguments, issue comments, or test reports.

## Local execution on Windows PowerShell

First activate the Hugging Face token named ceri-staging-space-read:

    hf auth switch --token-name ceri-staging-space-read

Set the two process environment variables without echoing either value:

    $env:HF_STAGING_READ_TOKEN = (hf auth token).Trim()
    $env:CERI_STAGING_API_KEY = (Get-Content "$env:USERPROFILE\CeriRAG\hf_staging_client_key.txt" -Raw).Trim()
    python -X utf8 scripts/test_bilge_staging_quality.py

When complete, clear them:

    Remove-Item Env:HF_STAGING_READ_TOKEN -ErrorAction SilentlyContinue
    Remove-Item Env:CERI_STAGING_API_KEY -ErrorAction SilentlyContinue

The Staging key file is separate from Production hf_space_client_key.txt.

## Manual Actions run

After the two repository secrets are configured, open Actions → Bilge Staging 30-Case Quality Test → Run workflow and select branch fix/low-ram-scan-stability. The JSON report is uploaded as bilge-staging-quality-report.

FAIL means an API, authentication, or response-contract error. REVIEW means required evidence, safety language, retrieval grounding, reranking, or abstention was not demonstrated. REVIEW blocks the quality gate (exit code 1) until the evidence is corrected and the suite passes; it is not a pass or a harmless warning. SKIPPED or unrun cases also block acceptance (exit code 2) and are never treated as passing. Temporary DNS/network failures are retried up to three times; if connectivity remains unavailable, the current and remaining cases are marked SKIPPED (not FAIL), and a partial JSON report is still written. Exit code 2 means the suite was interrupted by network availability and is incomplete. Do not change Production based on this run alone.
