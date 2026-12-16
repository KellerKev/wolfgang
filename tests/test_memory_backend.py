"""Graph memory backend: round-trip, namespaces, recall tool, degradation."""
import pytest

from wolfgang.plugins.zettel_memory import build_memory_backend, NullMemoryBackend, HAS_ZETTEL


def _tfidf_backend(tmp_path):
    return build_memory_backend(persist_dir=str(tmp_path), embed_provider="tfidf")


@pytest.mark.skipif(not HAS_ZETTEL, reason="zettelkasten-memory not installed")
def test_add_search_get_context_roundtrip(tmp_path):
    b = _tfidf_backend(tmp_path)
    b.add("global", "Wolfgang uses pixi run test for the suite", tags=["build"], importance=0.8)
    b.add("global", "The Textual TUI renders chat and pickers", importance=0.6)
    hits = b.search("global", "run tests")
    assert hits and "pixi" in hits[0]["content"]
    assert "pixi" in b.get_context("global", "pixi run test")


@pytest.mark.skipif(not HAS_ZETTEL, reason="zettelkasten-memory not installed")
def test_namespaces_are_isolated_and_persisted(tmp_path):
    b = _tfidf_backend(tmp_path)
    b.add("global", "global note about pixi", importance=0.7)
    b.add("project:abc", "project note about wolfgang repo", importance=0.7)
    assert b.search("global", "project repo") == [] or \
        all("project note" not in h["content"] for h in b.search("global", "project repo"))
    # New backend instance loads persisted state.
    b2 = _tfidf_backend(tmp_path)
    assert any("project note" in h["content"] for h in b2.search("project:abc", "wolfgang repo"))


@pytest.mark.skipif(not HAS_ZETTEL, reason="zettelkasten-memory not installed")
def test_stats(tmp_path):
    b = _tfidf_backend(tmp_path)
    b.add("global", "one", importance=0.5)
    b.add("global", "two", importance=0.5)
    s = b.stats()
    assert s["total_zettels"] == 2 and s["namespaces"] >= 1


def test_null_backend_when_disabled(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "HAS_ZETTEL", False, raising=False)
    monkeypatch.setattr(app_mod, "_cached_memory_backend", None, raising=False)
    b = app_mod.get_memory_backend()
    assert b.available is False
    assert app_mod.run_tool("recall", {"q": "x"}) == "(memory backend not available)"


def test_recall_tool_roundtrip(app_mod, tmp_path, monkeypatch):
    if not HAS_ZETTEL:
        pytest.skip("zettelkasten-memory not installed")
    monkeypatch.setattr(app_mod, "WOLFGANG_HOME", tmp_path, raising=False)
    monkeypatch.setattr(app_mod, "_cached_memory_backend", None, raising=False)
    monkeypatch.setattr(app_mod, "_wolfgang_config",
                        {"default_model": "x", "memory": {"backend": "auto", "embedding_provider": "tfidf"}},
                        raising=False)
    assert app_mod.memory_write_tool(text="The build command is pixi run test").startswith("Saved")
    out = app_mod.run_tool("recall", {"query": "how do I build"})
    assert "pixi run test" in out


def test_recall_param_aliases(app_mod, tmp_path, monkeypatch):
    if not HAS_ZETTEL:
        pytest.skip("zettelkasten-memory not installed")
    monkeypatch.setattr(app_mod, "WOLFGANG_HOME", tmp_path, raising=False)
    monkeypatch.setattr(app_mod, "_cached_memory_backend", None, raising=False)
    monkeypatch.setattr(app_mod, "_wolfgang_config",
                        {"default_model": "x", "memory": {"backend": "auto", "embedding_provider": "tfidf"}},
                        raising=False)
    app_mod.memory_write_tool(text="Textual powers the TUI")
    # 'search' alias maps to query
    out = app_mod.run_tool("recall", {"search": "what powers the UI"})
    assert "Textual" in out


def _graph_cfg(app_mod, tmp_path, monkeypatch, recall_auto=False):
    monkeypatch.setattr(app_mod, "WOLFGANG_HOME", tmp_path, raising=False)
    monkeypatch.setattr(app_mod, "_cached_memory_backend", None, raising=False)
    monkeypatch.setattr(app_mod, "_wolfgang_config",
                        {"default_model": "x", "memory": {"backend": "auto", "embedding_provider": "tfidf",
                                                          "recall_auto": recall_auto}},
                        raising=False)


def test_auto_retrieval_when_enabled(app_mod, tmp_path, monkeypatch):
    if not HAS_ZETTEL:
        pytest.skip("zettelkasten-memory not installed")
    _graph_cfg(app_mod, tmp_path, monkeypatch, recall_auto=True)
    app_mod.memory_write_tool(text="The verify command is pixi run test", scope="project")
    msgs = [{"role": "user", "content": [{"type": "text", "text": "how do I verify my changes?"}]}]
    sp = app_mod.system_prompt_with_recall("BASE", msgs)
    assert "pixi run test" in sp and "Relevant memory" in sp


def test_auto_retrieval_off_by_default(app_mod, tmp_path, monkeypatch):
    if not HAS_ZETTEL:
        pytest.skip("zettelkasten-memory not installed")
    _graph_cfg(app_mod, tmp_path, monkeypatch, recall_auto=False)
    app_mod.memory_write_tool(text="some note about pixi", scope="project")
    msgs = [{"role": "user", "content": [{"type": "text", "text": "pixi question"}]}]
    assert app_mod.system_prompt_with_recall("BASE", msgs) == "BASE"


def test_project_scope_isolated_from_global(app_mod, tmp_path, monkeypatch):
    if not HAS_ZETTEL:
        pytest.skip("zettelkasten-memory not installed")
    _graph_cfg(app_mod, tmp_path, monkeypatch)
    app_mod.memory_write_tool(text="GLOBALFACT about the user", scope="global")
    app_mod.memory_write_tool(text="PROJECTFACT about this repo", scope="project")
    assert "PROJECTFACT" in app_mod.run_tool("recall", {"query": "this repo", "scope": "project"})
    assert "PROJECTFACT" not in app_mod.run_tool("recall", {"query": "the user", "scope": "global"})


def test_forget_by_query(app_mod, tmp_path, monkeypatch):
    if not HAS_ZETTEL:
        pytest.skip("zettelkasten-memory not installed")
    _graph_cfg(app_mod, tmp_path, monkeypatch)
    app_mod.memory_write_tool(text="The deploy command is make ship")
    assert "make ship" in app_mod.run_tool("recall", {"query": "how to deploy"})
    out = app_mod.run_tool("forget", {"query": "deploy command"})
    assert "make ship" in out
    assert "make ship" not in app_mod.run_tool("recall", {"query": "how to deploy"})


def test_forget_by_id(app_mod, tmp_path, monkeypatch):
    if not HAS_ZETTEL:
        pytest.skip("zettelkasten-memory not installed")
    _graph_cfg(app_mod, tmp_path, monkeypatch)
    backend = app_mod.get_memory_backend()
    z = backend.add(app_mod._memory_global_ns(), "a uniquely-tagged fact xyzzy", importance=0.6)
    assert app_mod.run_tool("forget", {"id": z["id"], "scope": "global"}).startswith("Forgot note")
    assert backend.search(app_mod._memory_global_ns(), "xyzzy") == []


def test_forget_no_match(app_mod, tmp_path, monkeypatch):
    if not HAS_ZETTEL:
        pytest.skip("zettelkasten-memory not installed")
    _graph_cfg(app_mod, tmp_path, monkeypatch)
    assert "No matching" in app_mod.run_tool("forget", {"query": "nothing stored yet"})


def test_forget_when_disabled(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "HAS_ZETTEL", False, raising=False)
    monkeypatch.setattr(app_mod, "_cached_memory_backend", None, raising=False)
    assert app_mod.run_tool("forget", {"query": "x"}) == "(memory backend not available)"


def test_embedding_autodetect(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "_wolfgang_config",
                        {"default_model": "x", "memory": {"embedding_provider": ""}}, raising=False)
    # Isolate the Ollama/TF-IDF auto path from a provider-plugin embedding path.
    monkeypatch.setattr(app_mod, "provider_session_active", lambda *a, **k: False)
    # No ollama embed model -> tfidf
    monkeypatch.setattr(app_mod, "detect_ollama_models", lambda *a, **k: ["qwen3-coder"])
    assert app_mod._resolve_embedding()[0] == ""
    # ollama embed model present -> ollama
    monkeypatch.setattr(app_mod, "detect_ollama_models", lambda *a, **k: ["nomic-embed-text:latest", "qwen"])
    prov, model, _ = app_mod._resolve_embedding()
    assert prov == "ollama" and "embed" in model
