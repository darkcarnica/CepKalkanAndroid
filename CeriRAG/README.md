# Çeri RAG – Bilge + Hugging Face Reranker

This package updates the **local Windows RAG API** used by Çeri. It does not change the Android APK, does not delete/rebuild `knowledge.sqlite3`, and does not turn Bilge into a chat bot.

## Verified model sources

- **Retriever:** the existing local `BILGEM-AI/Bilge-embedding-1B`. Its model card documents Sentence-Transformers usage, `trust_remote_code=True`, and the Bilge Community License acceptance requirement. The model files remain on the user's PC.
- **Reranker:** `ytu-ce-cosmos/modernbert-tr-reranker`. Hugging Face lists the license as Apache-2.0 and documents direct Python use with `sentence_transformers.CrossEncoder`.
- **Low-memory default:** the published `onnx/model_quantized.onnx` graph, approximately 150 MB. The model card explicitly documents an accuracy trade-off for the INT8 graph.
- **Pinned model revision:** `044870c827db0263c96e456c38bce857e0e26d67`; the tokenizer and ONNX graph are downloaded from this immutable revision rather than the moving `main` branch.
- **Higher-precision option:** `fp32` uses the official CrossEncoder model weights and requires more memory.

Sources: [Bilge model card](https://huggingface.co/BILGEM-AI/Bilge-embedding-1B), [ModernBERT-TR Reranker model card](https://huggingface.co/ytu-ce-cosmos/modernbert-tr-reranker).

## Behaviour and safety

1. Bilge retrieves the best matching knowledge chunks using the existing SQLite vectors.
2. ModernBERT-TR optionally reorders only those candidates.
3. The reranker is downloaded lazily on the first suitable search, not while the API starts.
4. If download, ONNX Runtime, or inference fails, the API falls back to the original Bilge ranking and exposes the reason at `/health`.
5. Similarity and reranker scores are relevance signals only. They are not malware probabilities or security verdicts. This API never deletes or quarantines files.

## Expected local paths

```
%USERPROFILE%\CeriRAG\knowledge.sqlite3
%USERPROFILE%\CeriRAG\ceri_rag_api.py
%USERPROFILE%\Downloads\Bilge-embedding-1B\Bilge-embedding-1B\
%USERPROFILE%\bilge-rag-env\Scripts\python.exe
```

Do not remove or recreate the existing knowledge database.

## Install/update on Windows

Stop the currently running RAG server first with **Ctrl+C** in its PowerShell window. Then run this command in a new PowerShell window:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
irm "https://raw.githubusercontent.com/darkcarnica/CepKalkanAndroid/feat/huggingface-rag-reranker/CeriRAG/install_update.ps1" | iex
```

The script installs official CPU-only PyTorch on Windows (no CUDA wheel), installs the remaining compatible dependencies, backs up the current API, downloads the checked-in API and requirements, and syntax-checks the new file. It does not alter the knowledge database or the Bilge model folder.

Start the API:

```powershell
$env:CERIRAG_ENABLE_RERANKER = "1"
$env:CERIRAG_RERANKER_BACKEND = "onnx-int8"
Set-Location "$env:USERPROFILE\CeriRAG"
& "$env:USERPROFILE\bilge-rag-env\Scripts\python.exe" -m uvicorn ceri_rag_api:app --host 127.0.0.1 --port 8765
```

The first suitable search downloads the public tokenizer and INT8 ONNX file into the normal Hugging Face cache. No Hugging Face token is needed for the public reranker. No paid endpoint, Ollama, CUDA, or cloud inference is used.

For the higher-precision alternative, set `CERIRAG_RERANKER_BACKEND=fp32` instead of `onnx-int8`. The 8 GB PC should start with INT8.

## Verification

`GET http://127.0.0.1:8765/health` should show:

- `service_version: 1.3.2`
- `model_loaded: true`
- `reranker_enabled: true`
- `reranker_status: not_loaded` before first use
- `reranker_status: loaded` after the first successful reranked search

A successful `POST /search` should show `reranked: true` and `reranker_backend: "onnx-int8"`. If the model cannot load, check `reranker_error`; Bilge search remains available.

## Compatibility

The Bilge model card currently specifies `torch>=2.5.0`, `transformers>=4.57.1`, and `sentence-transformers>=5.0.0`. The requirements file reflects those minimums and adds CPU ONNX Runtime. Python 3.10 or 3.11 is recommended for the existing Windows environment.
