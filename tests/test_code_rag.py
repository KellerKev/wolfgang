"""Codebase RAG: walk/chunk/index/search + tool wiring. Offline (forces TF-IDF)."""
import pytest


@pytest.fixture
def rag(app_mod, monkeypatch, tmp_path):
    from wolfgang.plugins.code_rag import index as _index
    if not _index.available():
        pytest.skip("zettel/memory backend not installed")
    # Deterministic offline embeddings: no Ollama probe -> TF-IDF.
    monkeypatch.setattr(app_mod, "detect_ollama_models", lambda *a, **k: [], raising=False)
    app_mod._wolfgang_config = {"memory": {"embedding_provider": ""}, "code_rag": {"enabled": True}}
    app_mod._cached_memory_backend = None
    _index._CACHE.clear()
    return _index


def _mkproj(tmp_path):
    # A project dir distinct from WOLFGANG_HOME (which conftest points at tmp_path),
    # so the index store never lands inside the tree being indexed.
    tmp_path = tmp_path / "proj"
    tmp_path.mkdir(exist_ok=True)
    (tmp_path / "retry.py").write_text(
        "def call_with_retry(fn, attempts):\n"
        "    # exponential backoff retry loop for transient failures\n"
        "    for i in range(attempts):\n"
        "        try:\n            return fn()\n        except Exception:\n            continue\n")
    (tmp_path / "render.py").write_text(
        "def render_markdown(text):\n    # pretty-print markdown to the terminal\n    return text\n")
    (tmp_path / "data.bin").write_bytes(b"\x00\x01\x02binary")
    return str(tmp_path)


def test_walk_skips_binary_and_excludes(rag, tmp_path):
    from wolfgang.plugins.code_rag.walk import iter_source_files
    root = _mkproj(tmp_path)
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text("ignored")
    found = {p.rsplit("/", 1)[-1] for p in iter_source_files(root)}
    assert "retry.py" in found and "render.py" in found
    assert "data.bin" not in found        # binary skipped
    assert "x.js" not in found            # excluded dir


def test_walk_skips_secret_files(rag, tmp_path):
    import pathlib
    from wolfgang.plugins.code_rag.walk import iter_source_files
    root = _mkproj(tmp_path)
    # Drop a handful of secret/credential files into the project.
    p = pathlib.Path(root)
    (p / ".env").write_text("SECRET_TOKEN=hunter2\n")
    (p / "id_rsa").write_text("-----BEGIN " + "PRIVATE KEY-----\nabc\n")
    (p / "foo.pem").write_text("-----BEGIN CERTIFICATE-----\nxyz\n")
    found = {x.rsplit("/", 1)[-1] for x in iter_source_files(root)}
    assert ".env" not in found
    assert "id_rsa" not in found
    assert "foo.pem" not in found
    # And they must not be searchable once the index is built.
    rag.build(root=root, rebuild=True)
    for q in ("SECRET_TOKEN hunter2", "BEGIN PRIVATE KEY", "BEGIN CERTIFICATE"):
        hits = rag.search(q, root=root, k=5)
        for h in hits:
            assert not h["path"].endswith((".env", "id_rsa", "foo.pem"))


def test_is_secret_file_matches():
    from wolfgang.plugins.code_rag.walk import _is_secret_file
    for name in (".env", ".env.local", "server.pem", "app.key", "id_rsa",
                 "id_ed25519.pub", "store.p12", "x.pfx", "my.keystore",
                 "cert.crt", "credentials", ".netrc", ".npmrc", ".pypirc",
                 "token.secret", "secrets.yaml", "vault.kdbx", "ID_RSA", "SERVER.PEM"):
        assert _is_secret_file(name), name
    for name in ("retry.py", "render.py", "README.md", "main.go", "envoy.py",
                 "keystore_helper.py", "credentials_loader.py"):
        assert not _is_secret_file(name), name


def test_embed_config_remote_opt_in(rag, app_mod):
    from wolfgang.plugins.code_rag import index as _index
    # A remote memory embedding provider is set, but no opt-in flag => TF-IDF.
    _index._warned_remote = False
    app_mod._wolfgang_config = {
        "memory": {"embedding_provider": "openai-compat"},
        "code_rag": {"enabled": True},
    }
    assert _index._embed_config() == ("", "", {})

    # With the explicit opt-in, the remote provider is resolved and used.
    app_mod._wolfgang_config = {
        "memory": {"embedding_provider": "openai-compat",
                   "embedding_model": "text-embed", "embedding_base_url": "http://x/v1"},
        "code_rag": {"enabled": True, "allow_remote_embeddings": True},
    }
    prov, model, kwargs = _index._embed_config()
    assert prov == "openai-compat"


def test_chunk_text_windows():
    from wolfgang.plugins.code_rag.index import chunk_text
    text = "\n".join(f"line{i}" for i in range(200))
    chunks = list(chunk_text(text, chunk_lines=70, overlap=10))
    assert chunks[0][0] == 1
    assert all(c[2].strip() for c in chunks)
    assert chunks[-1][1] == 200           # covers the end


def test_build_and_search_finds_relevant_file(rag, tmp_path):
    root = _mkproj(tmp_path)
    stats = rag.build(root=root)
    assert stats["files"] >= 2 and stats["chunks"] >= 2
    hits = rag.search("retry loop for transient failures", root=root, k=3)
    assert hits, "expected a match"
    assert hits[0]["path"].endswith("retry.py")


def test_refresh_file_updates_index(rag, tmp_path):
    import pathlib
    root = _mkproj(tmp_path)
    rag.build(root=root)
    # Add a new distinctive file (inside the project root) and refresh just it.
    new = pathlib.Path(root) / "websocket.py"
    new.write_text("def open_websocket_stream(url):\n    # establish a websocket connection\n    return url\n")
    rag.refresh_file(root=root, path=str(new))
    hits = rag.search("establish a websocket connection", root=root, k=3)
    assert any(h["path"].endswith("websocket.py") for h in hits)


def test_status_reports_counts(rag, tmp_path):
    root = _mkproj(tmp_path)
    rag.build(root=root)
    s = rag.status(root=root)
    assert s["files"] >= 2 and s["chunks"] >= 2 and s["root"] == root


# --- tool wiring -------------------------------------------------------------

def test_code_search_tool_registered(app_mod):
    if not app_mod._PLUGIN_HOST or "code_search" not in app_mod.TOOLS:
        pytest.skip("code_rag not registered (backend unavailable)")
    assert "code_search" in app_mod.TOOLS


def test_code_search_tool_requires_query(app_mod):
    from wolfgang.plugins.code_rag import code_search
    out = code_search({"query": ""})
    assert out.startswith("error")


def test_code_search_tool_disabled_message(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "_wolfgang_config", {"code_rag": {"enabled": False}}, raising=False)
    from wolfgang.plugins.code_rag import code_search
    assert "disabled" in code_search({"query": "anything"})
