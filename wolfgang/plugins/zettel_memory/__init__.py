"""Optional graph-memory backend for Wolfgang, backed by zettelkasten-memory.

This is an *optional default plugin*: it's installed by default, but the whole
module is import-guarded so the agent runs fine without it (NullMemoryBackend).

A backend is namespaced — the same store serves global agent memory
(`global`), per-project / chat memory (`project:<hash>`), and per-skill
knowledge (`skill:<name>`) — each persisted to its own JSON file.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from pathlib import Path
from typing import Any, Optional, Protocol, runtime_checkable

log = logging.getLogger("wolfgang")

# Detect availability WITHOUT importing the package — zettelkasten_memory pulls in
# sklearn/scipy (its TF-IDF backend), a multi-second import we must keep out of the
# startup critical path. find_spec only locates the package; the real (heavy) import
# is deferred to ZettelMemoryBackend.__init__, i.e. first actual memory use.
try:
    import importlib.util as _ilu
    HAS_ZETTEL = _ilu.find_spec("zettelkasten_memory") is not None
except Exception:
    HAS_ZETTEL = False


def _openai_compat_embed_fn(base_url: str, model: str):
    """An embed function (list[str] -> np.ndarray) against an OpenAI-compatible
    /v1/embeddings endpoint (llama.cpp router, vLLM, LM Studio, …). Returns None when
    no base URL or deps are available, so the caller falls back to TF-IDF."""
    base = (base_url or "").strip().rstrip("/")
    if not base:
        return None
    if not base.endswith("/v1"):
        base = base + "/v1"
    try:
        import numpy as _np
        import requests as _rq
    except Exception:
        return None

    def _embed(texts):
        r = _rq.post(f"{base}/embeddings",
                     json={"model": model, "input": list(texts)}, timeout=60)
        r.raise_for_status()
        data = r.json().get("data") or []
        return _np.array([d["embedding"] for d in data], dtype="float32")

    return _embed


@runtime_checkable
class MemoryBackend(Protocol):
    """Interface every memory backend satisfies (namespace-scoped)."""
    name: str
    available: bool

    def add(self, namespace: str, content: str, *, tags=None, importance: float = 0.5,
            content_type: str = "text", search_text=None) -> dict: ...
    def search(self, namespace: str, query: str, *, limit: int = 5, content_type=None) -> list[dict]: ...
    def get_context(self, namespace: str, query: str, *, max_tokens: int = 1500) -> str: ...
    def list(self, namespace: str, *, limit: int = 50) -> list[dict]: ...
    def delete(self, namespace: str, zettel_id: str) -> bool: ...
    def clear(self, namespace: str) -> None: ...
    def stats(self) -> dict: ...
    def reflect(self, namespace: str, topic: str, *, limit: int = 10) -> dict: ...
    def prune(self, namespace: str, *, max_age_days=None, min_importance=None,
              limit: int = 20, dry_run: bool = True) -> dict: ...
    def consolidate(self, namespace: str, summarize_fn, *, min_similarity: float = 0.85,
                    dry_run: bool = True) -> dict: ...
    def export_graph(self, namespace: str, *, fmt: str = "dot", path=None, max_nodes: int = 200) -> str: ...


class NullMemoryBackend:
    """No-op backend — the agent runs fine without graph memory."""
    name = "none"
    available = False

    def add(self, namespace, content, *, tags=None, importance=0.5, content_type="text", search_text=None): return {}
    def search(self, namespace, query, *, limit=5, content_type=None): return []
    def get_context(self, namespace, query, *, max_tokens=1500): return ""
    def list(self, namespace, *, limit=50): return []
    def delete(self, namespace, zettel_id): return False
    def clear(self, namespace): pass
    def stats(self): return {"backend": "none", "namespaces": 0, "total_zettels": 0}
    def reflect(self, namespace, topic, *, limit=10): return {"topic": topic, "found": 0, "context": "", "memories": []}
    def prune(self, namespace, *, max_age_days=None, min_importance=None, limit=20, dry_run=True):
        return {"dry_run": dry_run, "matched": 0, "removed": 0, "candidates": []}
    def consolidate(self, namespace, summarize_fn, *, min_similarity=0.85, dry_run=True):
        return {"dry_run": dry_run, "clusters": [], "consolidated": 0, "removed": 0}
    def export_graph(self, namespace, *, fmt="dot", path=None, max_nodes=200): return ""


def _safe_ns(ns: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.:-]", "_", str(ns)) or "default"


class ZettelMemoryBackend:
    """zettelkasten-memory backed graph store, one ZettelMemory per namespace."""
    available = True

    def __init__(self, *, persist_dir: str, embed_provider: str = "", embed_model: str = "",
                 embed_kwargs: Optional[dict] = None, max_zettels: int = 5000,
                 connection_threshold: float = 0.25,
                 index_backend: str = "embedding", faiss_index: str = "hnsw",
                 importance_half_life_days: Optional[float] = None, reinforcement: float = 0.0,
                 journal: bool = True) -> None:
        from zettelkasten_memory import ZettelMemory, EmbeddingBackend
        self._ZM = ZettelMemory
        self._EB = EmbeddingBackend
        self._dir = Path(persist_dir).expanduser()
        self._dir.mkdir(parents=True, exist_ok=True)
        self._provider = (embed_provider or "").strip().lower()
        self._model = (embed_model or "").strip()
        self._embed_kwargs = dict(embed_kwargs or {})
        self._max = int(max_zettels)
        self._thr = float(connection_threshold)
        # 0.3.0 features:
        self._index_backend = (index_backend or "embedding").strip().lower()  # embedding|hybrid|faiss
        self._faiss_index = (faiss_index or "hnsw").strip().lower()
        self._half_life = importance_half_life_days
        self._reinforcement = float(reinforcement or 0.0)
        self._journal = bool(journal)
        self._cache: dict[str, Any] = {}
        self._lock = threading.Lock()
        _idx = "" if self._index_backend in ("", "embedding") else f"+{self._index_backend}"
        self.name = f"zettel:{self._provider or 'tfidf'}{_idx}"

    # -- embedding backend (None => TF-IDF default) --
    def _resolve_embed_fn(self):
        """Return a (list[str]) -> np.ndarray embed function, or None for TF-IDF."""
        if not self._provider or self._provider == "tfidf":
            return None
        kw = dict(self._embed_kwargs)
        if self._model:
            kw["model"] = self._model
        # A caller-supplied embed function (e.g. a provider plugin that needs
        # app-side auth) wins — keeps this plugin decoupled from those credentials.
        fn = kw.get("embed_fn")
        if callable(fn):
            return fn
        # OpenAI-compatible /v1/embeddings (llama.cpp router, vLLM, LM Studio, …).
        if self._provider in ("openai-compat", "openai_compat", "llamacpp", "llama.cpp"):
            return _openai_compat_embed_fn(kw.get("base_url", ""), kw.get("model", "") or "nomic-embed-text")
        # Provider-backed: build via from_provider and extract its embed callable.
        return getattr(self._EB.from_provider(self._provider, **kw), "_embed_fn", None)

    def _make_backend(self):
        """Build the search backend: TF-IDF (None), or embedding/hybrid/faiss."""
        try:
            embed_fn = self._resolve_embed_fn()
            if embed_fn is None:
                return None
            if self._index_backend == "hybrid":
                from zettelkasten_memory import HybridBackend
                return HybridBackend(embed_fn=embed_fn)
            if self._index_backend == "faiss":
                from zettelkasten_memory import FaissBackend
                return FaissBackend(embed_fn=embed_fn, index=self._faiss_index)
            return self._EB(embed_fn=embed_fn)
        except Exception as e:
            log.warning("zettel embedding backend %s/%s failed (%s); using TF-IDF",
                        self._provider, self._index_backend, e)
            return None

    @staticmethod
    def _embed_fn_of(backend):
        """Extract the embed callable from any backend kind, for load()."""
        if backend is None:
            return None
        if getattr(backend, "_embed_fn", None) is not None:  # EmbeddingBackend / FaissBackend
            return backend._embed_fn
        emb = getattr(backend, "_embedding", None)  # HybridBackend wraps an EmbeddingBackend
        return getattr(emb, "_embed_fn", None)

    def _path(self, ns: str) -> Path:
        return self._dir / f"{_safe_ns(ns)}.json"

    def _new_mem(self, backend):
        kw: dict[str, Any] = {
            "max_zettels": self._max,
            "connection_threshold": self._thr,
            "importance_half_life_days": self._half_life,
            "reinforcement": self._reinforcement,
        }
        if backend is not None:
            kw["backend"] = backend
        return self._ZM(**kw)

    def _get(self, ns: str):
        with self._lock:
            if ns in self._cache:
                return self._cache[ns]
            pp = self._path(ns)
            backend = self._make_backend()
            mem = None
            if pp.exists():
                try:
                    # load() auto-replays a sibling <pp>.jrnl for crash recovery
                    mem = self._ZM.load(str(pp), embed_fn=self._embed_fn_of(backend))
                except Exception as e:
                    log.warning("failed to load zettel namespace %s: %s", ns, e)
            if mem is None:
                mem = self._new_mem(backend)
            # apply current decay/reinforcement config (overrides whatever loaded)
            mem.importance_half_life_days = self._half_life
            mem.reinforcement = self._reinforcement
            # streaming journal: append add/delete ops; _save() compacts it
            if self._journal:
                try:
                    mem.enable_journal(str(pp))
                except Exception as e:
                    log.warning("could not enable journal for %s: %s", ns, e)
            self._cache[ns] = mem
            return mem

    def _save(self, ns: str) -> None:
        with self._lock:
            mem = self._cache.get(ns)
            if mem is not None:
                try:
                    mem.save(str(self._path(ns)))
                except Exception as e:
                    log.warning("failed to save zettel namespace %s: %s", ns, e)

    def add(self, namespace, content, *, tags=None, importance=0.5,
            content_type="text", search_text=None) -> dict:
        content = (content or "").strip()
        if not content:
            return {}
        mem = self._get(namespace)
        z = mem.add(content, tags=set(tags) if tags else None, importance=float(importance),
                    content_type=content_type or "text", search_text=search_text)
        self._save(namespace)
        return {"id": z.id, "content": z.content, "tags": sorted(z.tags),
                "importance": z.importance, "content_type": z.content_type}

    def search(self, namespace, query, *, limit=5, content_type=None) -> list[dict]:
        mem = self._get(namespace)
        out = []
        for r in mem.search(query, limit=limit, content_type=content_type):
            out.append({"id": r.zettel.id, "content": r.zettel.content,
                        "score": round(float(r.score), 4), "tags": sorted(r.zettel.tags),
                        "content_type": r.zettel.content_type})
        return out

    def get_context(self, namespace, query, *, max_tokens=1500) -> str:
        try:
            return self._get(namespace).get_context(query, max_tokens=max_tokens) or ""
        except Exception:
            return ""

    def list(self, namespace, *, limit=50) -> list[dict]:
        mem = self._get(namespace)
        zettels = list(getattr(mem, "_zettels", {}).values())[:limit]
        return [{"id": z.id, "content": z.content, "tags": sorted(z.tags),
                 "importance": z.importance} for z in zettels]

    def delete(self, namespace, zettel_id) -> bool:
        mem = self._get(namespace)
        ok = mem.delete(zettel_id)
        if ok:
            self._save(namespace)
        return ok

    def clear(self, namespace) -> None:
        with self._lock:
            self._cache.pop(namespace, None)
        pp = self._path(namespace)
        if pp.exists():
            pp.unlink()

    def stats(self) -> dict:
        files = sorted(self._dir.glob("*.json"))
        total = 0
        per = {}
        for f in files:
            try:
                mem = self._get(f.stem)
                n = len(getattr(mem, "_zettels", {}))
            except Exception:
                n = 0
            per[f.stem] = n
            total += n
        return {"backend": self.name, "namespaces": len(files),
                "total_zettels": total, "per_namespace": per, "dir": str(self._dir)}

    def reflect(self, namespace, topic, *, limit=10) -> dict:
        """Gather what memory knows about *topic* for the agent to summarize."""
        mem = self._get(namespace)
        results = mem.search(topic, limit=limit)
        try:
            context = mem.get_context(topic, max_tokens=2000) or ""
        except Exception:
            context = ""
        return {
            "topic": topic,
            "found": len(results),
            "context": context,
            "memories": [
                {"id": r.zettel.id, "content": r.zettel.content,
                 "tags": sorted(r.zettel.tags), "connections": len(r.zettel.connections),
                 "score": round(float(r.score), 4)}
                for r in results
            ],
        }

    def prune(self, namespace, *, max_age_days=None, min_importance=None,
              limit=20, dry_run=True) -> dict:
        """Find (and optionally delete) stale, low-value memories in a namespace."""
        # each wolfgang namespace is its own store; zettels live in the library's
        # "default" namespace, so prune there.
        result = self._get(namespace).prune(
            namespace="default", max_age_days=max_age_days,
            min_importance=min_importance, limit=limit, dry_run=dry_run)
        if result.get("removed"):
            self._save(namespace)
        return result

    def consolidate(self, namespace, summarize_fn, *, min_similarity=0.85, dry_run=True) -> dict:
        """Merge near-duplicate memories in a namespace via an LLM summariser."""
        result = self._get(namespace).consolidate(
            summarize_fn, namespace="default",
            min_similarity=min_similarity, dry_run=dry_run)
        if result.get("consolidated"):
            self._save(namespace)
        return result

    def export_graph(self, namespace, *, fmt="dot", path=None, max_nodes=200) -> str:
        """Export the namespace's link graph as Graphviz DOT or self-contained HTML."""
        return self._get(namespace).export_graph(
            namespace="default", fmt=fmt, max_nodes=max_nodes, path=path)


def build_memory_backend(*, persist_dir: str, embed_provider: str = "", embed_model: str = "",
                         embed_kwargs: Optional[dict] = None, max_zettels: int = 5000,
                         connection_threshold: float = 0.25,
                         index_backend: str = "embedding", faiss_index: str = "hnsw",
                         importance_half_life_days: Optional[float] = None,
                         reinforcement: float = 0.0, journal: bool = True) -> MemoryBackend:
    """Construct a ZettelMemoryBackend, or NullMemoryBackend if the library
    isn't installed or construction fails (graceful degradation)."""
    if not HAS_ZETTEL:
        return NullMemoryBackend()
    try:
        return ZettelMemoryBackend(
            persist_dir=persist_dir, embed_provider=embed_provider, embed_model=embed_model,
            embed_kwargs=embed_kwargs, max_zettels=max_zettels,
            connection_threshold=connection_threshold,
            index_backend=index_backend, faiss_index=faiss_index,
            importance_half_life_days=importance_half_life_days,
            reinforcement=reinforcement, journal=journal,
        )
    except Exception as e:
        log.warning("failed to build zettel memory backend (%s); memory disabled", e)
        return NullMemoryBackend()
