"""Çeri local RAG API: Bilge retrieval + optional Hugging Face reranking."""
from __future__ import annotations

import os
os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")

from contextlib import asynccontextmanager
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any

import numpy as np
import torch
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from sentence_transformers import SentenceTransformer

ROOT = Path.home() / "CeriRAG"
DB = ROOT / "knowledge.sqlite3"
MODEL_PATH = Path.home() / "Downloads" / "Bilge-embedding-1B" / "Bilge-embedding-1B"
SERVICE_VERSION = "1.3.2"
MIN_SIMILARITY = 0.40

RERANKER_MODEL = "ytu-ce-cosmos/modernbert-tr-reranker"
# Immutable HF revision containing the published INT8 ONNX graph and tokenizer.
RERANKER_REVISION = "044870c827db0263c96e456c38bce857e0e26d67"
RERANKER_ENABLED = os.getenv("CERIRAG_ENABLE_RERANKER", "1").strip().lower() not in {
    "0", "false", "no", "off"
}
RERANKER_BACKEND = os.getenv("CERIRAG_RERANKER_BACKEND", "onnx-int8").strip().lower()
RERANKER_CANDIDATES = 12
RERANKER_MAX_LENGTH = 512
_RERANKER_LOCK = threading.Lock()
DATABASE_ERROR_MESSAGE = "Bilgi veritabani okunamadi."
EMBEDDING_ERROR_MESSAGE = "Bilge sorgusu islenemedi."
RERANKER_LOAD_ERROR_MESSAGE = "ModernBERT-TR yuklenemedi; Bilge siralamasi kullaniliyor."
RERANKER_INFERENCE_ERROR_MESSAGE = "ModernBERT-TR yeniden siralayamadi; Bilge siralamasi korunuyor."


def _load_reranker() -> Any:
    """Load the public HF INT8 ONNX graph (low memory) or optional FP32 model."""
    if RERANKER_BACKEND == "onnx-int8":
        from huggingface_hub import hf_hub_download
        from transformers import AutoTokenizer
        import onnxruntime as ort

        tokenizer = AutoTokenizer.from_pretrained(RERANKER_MODEL, revision=RERANKER_REVISION)
        onnx_path = hf_hub_download(
            repo_id=RERANKER_MODEL,
            filename="onnx/model_quantized.onnx",
            revision=RERANKER_REVISION,
        )
        if "CPUExecutionProvider" not in ort.get_available_providers():
            raise RuntimeError("ONNX Runtime CPUExecutionProvider kullanilamiyor.")
        options = ort.SessionOptions()
        options.intra_op_num_threads = 2
        options.inter_op_num_threads = 1
        session = ort.InferenceSession(
            onnx_path, sess_options=options, providers=["CPUExecutionProvider"]
        )
        return ("onnx-int8", tokenizer, session)

    if RERANKER_BACKEND == "fp32":
        from sentence_transformers import CrossEncoder
        model = CrossEncoder(
            RERANKER_MODEL, device="cpu", max_length=RERANKER_MAX_LENGTH,
            revision=RERANKER_REVISION,
        )
        return ("fp32", model)

    raise ValueError("CERIRAG_RERANKER_BACKEND 'onnx-int8' veya 'fp32' olmali.")


@asynccontextmanager
async def lifespan(app: FastAPI):
    if not DB.exists():
        raise RuntimeError(f"Bilgi veritabani bulunamadi: {DB}")
    if not MODEL_PATH.exists():
        raise RuntimeError(f"Bilge yerel model klasoru bulunamadi: {MODEL_PATH}")

    torch.set_num_threads(2)
    try:
        torch.set_num_interop_threads(1)
    except RuntimeError:
        pass

    print("Bilge embedding modeli yukleniyor...")
    app.state.model = SentenceTransformer(
        str(MODEL_PATH),
        device="cpu",
        trust_remote_code=True,
        model_kwargs={"dtype": torch.bfloat16},
    )
    app.state.model.max_seq_length = 256
    app.state.reranker = None
    app.state.reranker_status = "not_loaded" if RERANKER_ENABLED else "disabled"
    app.state.reranker_error = None
    app.state.reranker_error_code = None
    print(
        f"Ceri RAG API {SERVICE_VERSION} hazir; "
        f"reranker={'enabled' if RERANKER_ENABLED else 'disabled'} "
        f"backend={RERANKER_BACKEND if RERANKER_ENABLED else 'none'} "
        f"revision={RERANKER_REVISION if RERANKER_ENABLED else 'none'}"
    )
    yield
    app.state.reranker = None
    app.state.model = None


app = FastAPI(title="Ceri RAG API", version=SERVICE_VERSION, lifespan=lifespan)


class SearchRequest(BaseModel):
    query: str = Field(min_length=3, max_length=2000)
    top_k: int = Field(default=3, ge=1, le=5)


def _get_reranker() -> Any | None:
    if not RERANKER_ENABLED or getattr(app.state, "reranker_status", "") == "failed":
        return None
    if app.state.reranker is not None:
        return app.state.reranker
    with _RERANKER_LOCK:
        if app.state.reranker is not None:
            return app.state.reranker
        try:
            print(f"Hugging Face modeli indiriliyor/yukleniyor: {RERANKER_MODEL}")
            app.state.reranker = _load_reranker()
            app.state.reranker_status = "loaded"
            app.state.reranker_error = None
            app.state.reranker_error_code = None
            return app.state.reranker
        except Exception as exc:
            app.state.reranker_status = "failed"
            app.state.reranker_error_code = "load_failed"
            app.state.reranker_error = RERANKER_LOAD_ERROR_MESSAGE
            print(f"Reranker yukleme hatasi ({type(exc).__name__}); Bilge siralamasi kullaniliyor.")
            return None


def _rerank(query: str, candidates: list[dict]) -> tuple[list[dict], bool, float | None]:
    model = _get_reranker()
    if model is None or not candidates:
        return candidates, False, None
    started = time.perf_counter()
    try:
        with _RERANKER_LOCK:
            if model[0] == "onnx-int8":
                _, tokenizer, session = model
                texts = [item["content"] for item in candidates]
                encoded = tokenizer(
                    [query] * len(texts), texts,
                    padding=True, truncation="longest_first",
                    max_length=RERANKER_MAX_LENGTH, return_tensors="np"
                )
                names = {item.name for item in session.get_inputs()}
                feed = {name: np.asarray(encoded[name]) for name in names if name in encoded}
                missing = names.difference(feed)
                if missing:
                    raise RuntimeError("Eksik ONNX girdileri: " + ", ".join(sorted(missing)))
                scores = np.asarray(session.run(None, feed)[0], dtype=np.float32).reshape(-1)
            else:
                _, cross_encoder = model
                pairs = [(query, item["content"]) for item in candidates]
                scores = np.asarray(
                    cross_encoder.predict(pairs, batch_size=2, show_progress_bar=False),
                    dtype=np.float32,
                ).reshape(-1)

        if len(scores) != len(candidates) or not np.all(np.isfinite(scores)):
            raise ValueError("Reranker gecerli puan dondermedi.")
        results = []
        for item, score in zip(candidates, scores):
            updated = dict(item)
            updated["rerank_score"] = round(float(score), 6)
            results.append(updated)
        results.sort(key=lambda item: item["rerank_score"], reverse=True)
        return results, True, round(time.perf_counter() - started, 4)
    except Exception as exc:
        app.state.reranker_status = "failed"
        app.state.reranker_error_code = "inference_failed"
        app.state.reranker_error = RERANKER_INFERENCE_ERROR_MESSAGE
        print(f"Reranker calistirma hatasi ({type(exc).__name__}); Bilge siralamasi korunuyor.")
        return candidates, False, round(time.perf_counter() - started, 4)


@app.get("/health")
def health():
    if not DB.exists():
        return {"status": "needs_index", "service_version": SERVICE_VERSION, "indexed_chunks": 0}
    try:
        with sqlite3.connect(DB, timeout=10) as conn:
            count = conn.execute("SELECT COUNT(*) FROM chunks").fetchone()[0]
    except sqlite3.Error as exc:
        print(f"SQLite sorgu hatasi ({type(exc).__name__}).")
        raise HTTPException(500, DATABASE_ERROR_MESSAGE) from None
    return {
        "status": "ok" if count else "needs_index",
        "service_version": SERVICE_VERSION,
        "indexed_chunks": count,
        "model_loaded": getattr(app.state, "model", None) is not None,
        "min_similarity": MIN_SIMILARITY,
        "reranker_enabled": RERANKER_ENABLED,
        "reranker_status": getattr(app.state, "reranker_status", "not_started"),
        "reranker_model": RERANKER_MODEL if RERANKER_ENABLED else None,
        "reranker_revision": RERANKER_REVISION if RERANKER_ENABLED else None,
        "reranker_backend": RERANKER_BACKEND if RERANKER_ENABLED else None,
        "reranker_error": getattr(app.state, "reranker_error", None),
        "reranker_error_code": getattr(app.state, "reranker_error_code", None),
    }


@app.post("/search")
def search(request: SearchRequest):
    model = getattr(app.state, "model", None)
    if model is None:
        raise HTTPException(503, "Bilge modeli hazir degil.")
    started = time.perf_counter()
    try:
        with sqlite3.connect(DB, timeout=15) as conn:
            rows = conn.execute("SELECT source, part, content, vector FROM chunks").fetchall()
    except sqlite3.Error as exc:
        print(f"SQLite sorgu hatasi ({type(exc).__name__}).")
        raise HTTPException(500, DATABASE_ERROR_MESSAGE) from None
    if not rows:
        raise HTTPException(404, "Bilgi tabani bos.")

    try:
        encoded = model.encode(
            [request.query], prompt_name="query", normalize_embeddings=True,
            convert_to_tensor=True, batch_size=1
        )
        query_vector = encoded[0].float().cpu().numpy().astype(np.float32)
    except Exception as exc:
        print(f"Bilge embedding hatasi ({type(exc).__name__}).")
        raise HTTPException(500, EMBEDDING_ERROR_MESSAGE) from None

    ranked = []
    for source, part, content, blob in rows:
        try:
            vector = np.frombuffer(blob, dtype=np.float32)
        except (TypeError, ValueError):
            continue
        if vector.shape != query_vector.shape:
            continue
        ranked.append({
            "source": source, "part": int(part) + 1,
            "similarity": round(float(np.dot(query_vector, vector)), 4),
            "content": content,
        })
    ranked.sort(key=lambda item: item["similarity"], reverse=True)
    max_similarity = ranked[0]["similarity"] if ranked else None
    supported = [item for item in ranked if item["similarity"] >= MIN_SIMILARITY]
    retrieval_seconds = round(time.perf_counter() - started, 4)

    if not supported:
        return {
            "query": request.query, "results": [], "abstained": True,
            "max_similarity": max_similarity, "min_similarity": MIN_SIMILARITY,
            "reranked": False, "retrieval_seconds": retrieval_seconds,
            "rerank_seconds": None,
            "notice": "Bilgi tabaninda bu soruyu destekleyen yeterli kaynak bulunamadi.",
        }

    candidate_count = min(len(supported), max(RERANKER_CANDIDATES, request.top_k * 4))
    results, reranked, rerank_seconds = _rerank(request.query, supported[:candidate_count])
    return {
        "query": request.query, "results": results[:request.top_k],
        "abstained": False, "max_similarity": max_similarity,
        "min_similarity": MIN_SIMILARITY, "reranked": reranked,
        "reranker_backend": RERANKER_BACKEND if reranked else None,
        "candidate_count": candidate_count, "retrieval_seconds": retrieval_seconds,
        "rerank_seconds": rerank_seconds,
        "notice": (
            "Bilge kaynaklari ModernBERT-TR ile yeniden siralandi; puanlar guvenlik karari degildir."
            if reranked else
            "Bilge siralamasi kullanildi; puanlar tek basina guvenlik karari degildir."
        ),
    }
