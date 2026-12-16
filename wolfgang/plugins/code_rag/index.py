"""Codebase index: chunk source files and store/search them in a dedicated vector
backend (reusing wolfgang's existing embedding + zettel vector store). A small
JSON manifest tracks per-file mtime/size + chunk ids for cheap incremental refresh.

The index is per-project under ~/.wolfgang/code_index/<hash>/ and is built lazily.
Defaults to offline TF-IDF embeddings (the memory default) and auto-upgrades to
whatever embedding provider the user configured.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path

from wolfgang.plugins.code_rag.walk import iter_source_files, project_root

NS = "code"

_log = logging.getLogger("code_rag")

# Embedding providers that ship code chunks off the local machine. We never use
# these for the code index unless the user explicitly opts in (see _embed_config).
REMOTE_EMBED_PROVIDERS = {
    "openai-compat", "openai_compat", "llamacpp", "llama.cpp",
    "openai", "ollama",
}
_warned_remote = False

DEFAULTS = {
    "chunk_lines": 70,
    "overlap": 10,
    "max_file_bytes": 256_000,
    "max_files": 4000,
    "max_chunks": 8000,
    "refresh_cap": 50,        # files re-indexed per search-time staleness scan
}

# root -> {"backend":…, "manifest":dict, "dir":Path, "loaded":bool}
_CACHE: dict[str, dict] = {}


def _settings() -> dict:
    from wolfgang import app
    cfg = {}
    try:
        cfg = app.load_wolfgang_config().get("code_rag", {}) or {}
    except Exception:
        cfg = {}
    out = dict(DEFAULTS)
    for k in DEFAULTS:
        if cfg.get(k) is not None:
            try:
                out[k] = int(cfg[k])
            except Exception:
                pass
    out["excludes"] = list(cfg.get("exclude") or [])
    return out


def _index_dir(root: str) -> Path:
    from wolfgang import app
    h = hashlib.sha1(root.encode("utf-8")).hexdigest()[:12]
    return Path(app.WOLFGANG_HOME) / "code_index" / h


def _embed_config():
    """Embedding for the code index. Defaults to deterministic offline TF-IDF;
    inherits the memory embedding ONLY when the user set it explicitly (a code
    index can be thousands of chunks, so we never auto-pick a paid/remote embedder).

    A REMOTE embedder (openai-compat/ollama/...) ships raw code chunks off
    the machine, so it is used only when the user has explicitly opted in via
    `[code_rag] allow_remote_embeddings = true`. Otherwise we fall back to offline
    TF-IDF and warn once. A `[code_rag] embedding_provider` could override later."""
    global _warned_remote
    from wolfgang import app
    mp = ""
    try:
        mp = (app.get_memory_setting("embedding_provider") or "").strip().lower()
    except Exception:
        mp = ""
    if mp and mp not in ("auto", "tfidf"):
        if mp in REMOTE_EMBED_PROVIDERS:
            allow = False
            try:
                allow = bool((app.load_wolfgang_config().get("code_rag", {}) or {}).get("allow_remote_embeddings"))
            except Exception:
                allow = False
            if not allow:
                if not _warned_remote:
                    _warned_remote = True
                    _log.warning(
                        "code_rag: memory embedding provider %r is remote and would receive "
                        "raw code chunks; using offline TF-IDF instead. Set "
                        "[code_rag] allow_remote_embeddings = true to opt in.", mp)
                return "", "", {}
        try:
            return app._resolve_embedding()
        except Exception:
            pass
    return "", "", {}


def _new_backend(root: str):
    from wolfgang import app
    provider, model, kwargs = _embed_config()
    persist = str(_index_dir(root) / "zettel")
    return app.build_memory_backend(
        persist_dir=persist, embed_provider=provider, embed_model=model,
        embed_kwargs=kwargs, max_zettels=DEFAULTS["max_chunks"],
        connection_threshold=0.99,   # we want vector search, not a knowledge graph
    )


def available() -> bool:
    from wolfgang import app
    return bool(getattr(app, "build_memory_backend", None) and getattr(app, "HAS_ZETTEL", False))


def _state(root: str) -> dict:
    st = _CACHE.get(root)
    if st is not None:
        return st
    d = _index_dir(root)
    manifest = {"root": root, "files": {}}
    mpath = d / "manifest.json"
    if mpath.exists():
        try:
            manifest = json.loads(mpath.read_text())
        except Exception:
            manifest = {"root": root, "files": {}}
    st = {"backend": _new_backend(root), "manifest": manifest, "dir": d}
    _CACHE[root] = st
    return st


def _save_manifest(st: dict) -> None:
    st["dir"].mkdir(parents=True, exist_ok=True)
    (st["dir"] / "manifest.json").write_text(json.dumps(st["manifest"]))


def _rel(root: str, path: str) -> str:
    try:
        return os.path.relpath(path, root)
    except Exception:
        return path


def chunk_text(text: str, *, chunk_lines: int, overlap: int):
    """Yield (start_line, end_line, body) 1-based line windows over ``text``."""
    lines = text.splitlines()
    if not lines:
        return
    step = max(1, chunk_lines - overlap)
    i = 0
    n = len(lines)
    while i < n:
        end = min(i + chunk_lines, n)
        body = "\n".join(lines[i:end])
        if body.strip():
            yield i + 1, end, body
        if end >= n:
            break
        i += step


def _index_file(st: dict, root: str, path: str, cfg: dict) -> int:
    """(Re)index a single file: drop its old chunks, add fresh ones. Returns chunk count."""
    backend = st["backend"]
    files = st["manifest"]["files"]
    rel = _rel(root, path)
    # Drop previous chunks for this file.
    old = files.get(rel, {}).get("ids", [])
    for cid in old:
        try:
            backend.delete(NS, cid)
        except Exception:
            pass
    try:
        text = Path(path).read_text(errors="ignore")
        stat = Path(path).stat()
    except Exception:
        files.pop(rel, None)
        return 0
    ids = []
    for start, end, body in chunk_text(text, chunk_lines=cfg["chunk_lines"], overlap=cfg["overlap"]):
        content = f"# {rel}:{start}-{end}\n{body}"
        try:
            res = backend.add(NS, content, tags=[rel, f"{start}-{end}"], content_type="code")
            if res and res.get("id"):
                ids.append(res["id"])
        except Exception:
            continue
    files[rel] = {"mtime": stat.st_mtime, "size": stat.st_size, "ids": ids}
    return len(ids)


def build(root=None, *, rebuild=False, progress=None) -> dict:
    """Build (or rebuild) the index. Returns {files, chunks}."""
    root = root or project_root()
    cfg = _settings()
    if rebuild:
        _CACHE.pop(root, None)
        d = _index_dir(root)
        try:
            backend = _new_backend(root)
            backend.clear(NS)
        except Exception:
            pass
        st = {"backend": _new_backend(root), "manifest": {"root": root, "files": {}}, "dir": d}
        _CACHE[root] = st
    st = _state(root)
    files = chunks = 0
    for path in iter_source_files(root, max_file_bytes=cfg["max_file_bytes"],
                                  max_files=cfg["max_files"], excludes=cfg["excludes"]):
        c = _index_file(st, root, path, cfg)
        files += 1
        chunks += c
        if progress and files % 25 == 0:
            progress(files, chunks)
    _save_manifest(st)
    return {"files": files, "chunks": chunks}


def refresh(root=None, *, cap=None) -> int:
    """Re-index changed/new files and drop deleted ones (bounded by ``cap``).
    Returns the number of files re-indexed."""
    root = root or project_root()
    cfg = _settings()
    cap = cfg["refresh_cap"] if cap is None else cap
    st = _state(root)
    files = st["manifest"]["files"]
    on_disk = set()
    done = 0
    for path in iter_source_files(root, max_file_bytes=cfg["max_file_bytes"],
                                  max_files=cfg["max_files"], excludes=cfg["excludes"]):
        rel = _rel(root, path)
        on_disk.add(rel)
        if done >= cap:
            continue
        try:
            stat = Path(path).stat()
        except Exception:
            continue
        rec = files.get(rel)
        if rec and abs(rec.get("mtime", 0) - stat.st_mtime) < 1e-6 and rec.get("size") == stat.st_size:
            continue
        _index_file(st, root, path, cfg)
        done += 1
    # Drop entries for files that no longer exist.
    for rel in [r for r in files if r not in on_disk]:
        for cid in files[rel].get("ids", []):
            try:
                st["backend"].delete(NS, cid)
            except Exception:
                pass
        files.pop(rel, None)
    if done or files:
        _save_manifest(st)
    return done


def refresh_file(root=None, path=None) -> None:
    """Targeted refresh for a single edited/written file (post-tool hook)."""
    if not path:
        return
    root = root or project_root()
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = Path(root) / p
    # Keep the path in the same (unresolved) form the walker uses so the manifest
    # key matches; only use resolved paths for the inside-project guard.
    try:
        rp, rr = str(p.resolve()), str(Path(root).resolve())
        if os.path.commonpath([rp, rr]) != rr:
            return  # outside the project
    except Exception:
        return
    if not p.is_file():
        return
    st = _state(root)
    _index_file(st, root, str(p), _settings())
    _save_manifest(st)


def is_empty(root=None) -> bool:
    root = root or project_root()
    return not _state(root)["manifest"]["files"]


def search(query, *, root=None, k=8):
    """Return ranked code chunks: list of {path, lines, score, content}."""
    root = root or project_root()
    st = _state(root)
    if is_empty(root):
        build(root)
    else:
        refresh(root)
    try:
        hits = st["backend"].search(NS, query, limit=k) or []
    except Exception:
        hits = []
    out = []
    for h in hits:
        # The backend overrides our tags with auto-extracted keywords, so recover
        # the location from the "# path:lines" header we prepended to each chunk.
        content = h.get("content", "")
        path, lines = "", ""
        if content.startswith("# "):
            head = content.splitlines()[0][2:]
            path, _, lines = head.partition(":")
        out.append({"path": path, "lines": lines, "score": h.get("score", 0.0),
                    "content": content})
    return out


def status(root=None) -> dict:
    root = root or project_root()
    st = _state(root)
    files = st["manifest"]["files"]
    chunks = sum(len(v.get("ids", [])) for v in files.values())
    backend = st["backend"]
    return {"root": root, "files": len(files), "chunks": chunks,
            "backend": getattr(backend, "name", "?"), "dir": str(st["dir"])}
