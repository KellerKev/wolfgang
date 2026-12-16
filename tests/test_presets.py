"""Provider presets: catalog integrity, config generation (secret refs on
disk, never plaintext), key→store paths, probes/fallbacks, extra_headers.

All offline — HTTP and getpass are mocked."""
from types import SimpleNamespace

import pytest

from wolfgang.plugins.presets import catalog, onboard
from wolfgang.plugins.presets import _cmd_provider


class _Ctx:
    """Minimal _CliContext stand-in that records status lines."""
    def __init__(self, tui_active=False):
        self.tui_active = tui_active
        self.lines = []

    def status(self, msg, level=""):
        self.lines.append((level, msg))

    def refresh_header(self):
        pass

    def text(self):
        return "\n".join(m for _, m in self.lines)


class _Resp:
    def __init__(self, status=200, body=None):
        self.status_code = status
        self._body = body or {}

    def json(self):
        return self._body


# --- catalog integrity ---------------------------------------------------------

def test_catalog_entries_have_required_fields():
    for pid, cat in catalog.CATALOG.items():
        if cat["kind"] == "gateway":          # the address comes from the user
            assert cat["backend"] == "malgra" and cat["display"] and "endpoint" not in cat, pid
            continue
        assert cat["kind"] in ("hosted", "local"), pid
        assert cat["display"] and cat["endpoint"], pid
        assert cat["backend"] in ("openai", "ollama", "anthropic"), pid
        if cat["kind"] == "hosted":
            assert cat["endpoint"].startswith("https://"), pid
            assert cat["key_env"] and cat["secret_name"] and cat["key_url"], pid
            assert "models_auth_required" in cat, pid
            # A fixed suggestion, or (for line-ups that change every few months) the live
            # listing, ordered by the preset's `prefer` pattern.
            assert cat.get("recommended") or cat.get("prefer"), pid
        else:
            assert cat["probe"].startswith("http://localhost"), pid
            assert cat["hints"]["unreachable"], pid
            assert cat["defaults"]["context_window"] >= 8192, pid


def test_catalog_env_first_invariant():
    """key_env == secret_name so ${secret:NAME} resolves from an exported env
    var with no store at all (secrets.resolve is env-first)."""
    for pid, cat in catalog.hosted_providers():
        assert cat["key_env"] == cat["secret_name"], pid


def test_catalog_residency_tags():
    for pid, cat in catalog.CATALOG.items():
        assert cat.get("residency") in (None, "eu", "local"), pid
        if cat.get("residency") == "eu":
            assert cat.get("residency_note"), pid
    assert {pid for pid, _ in catalog.eu_hosted()} == {"mistral", "scaleway", "nebius"}


def test_catalog_endpoints_normalize_cleanly(app_mod):
    from wolfgang.plugins.openai_compat.discovery import normalize_openai_base
    for pid, cat in catalog.CATALOG.items():
        if cat["kind"] == "gateway":
            continue
        base = normalize_openai_base(cat["endpoint"])
        assert "/v1/v1" not in base, pid


def test_catalog_lookup_normalizes_names():
    assert catalog.get("LM Studio") is catalog.CATALOG["lmstudio"]
    assert catalog.get("llama.cpp") is None  # dots are not stripped — llamacpp is
    assert catalog.get("llama-cpp") is catalog.CATALOG["llamacpp"]
    assert catalog.canonical_name("OpenRouter") == "openrouter"
    assert catalog.get("nope") is None


# --- config generation -----------------------------------------------------------

@pytest.fixture
def openrouter_env(monkeypatch):
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-SECRET")


def test_add_hosted_writes_secret_ref_not_key(app_mod, openrouter_env, monkeypatch):
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: pytest.fail("must not prompt"))
    ctx = _Ctx()
    onboard.add_provider("openrouter", ctx, model="qwen/qwen3-coder-next", yes=True)
    text = app_mod.WOLFGANG_CONFIG.read_text()
    assert "${secret:OPENROUTER_API_KEY}" in text
    assert "sk-or-SECRET" not in text
    assert 'preset = "openrouter"' in text
    assert "HTTP-Referer" in text  # attribution headers persisted
    cm = app_mod.get_custom_model("qwen3-coder-next")
    assert cm["model_id"] == "qwen/qwen3-coder-next"
    assert cm["context_window"] == 262144  # from recommended[]
    assert cm["api_key"] == "sk-or-SECRET"  # cache resolves the ref


def test_add_hosted_re_add_is_idempotent(app_mod, openrouter_env):
    ctx = _Ctx()
    onboard.add_provider("openrouter", ctx, model="qwen/qwen3-coder-next", yes=True)
    onboard.add_provider("openrouter", ctx, model="qwen/qwen3-coder-next", yes=True)
    names = [cm["name"] for cm in app_mod.get_custom_models()]
    assert names.count("qwen3-coder-next") == 1


def test_remove_provider_drops_only_tagged(app_mod, openrouter_env):
    ctx = _Ctx()
    onboard.add_provider("openrouter", ctx, model="qwen/qwen3-coder-next", yes=True)
    cfg = app_mod.load_wolfgang_config()
    cfg["custom_models"].append({"name": "mine", "endpoint": "http://x/v1", "backend": "openai"})
    app_mod.save_wolfgang_config(cfg)
    onboard.remove_provider("openrouter", ctx)
    names = [cm["name"] for cm in app_mod.get_custom_models()]
    assert names == ["mine"]
    assert "secret was kept" in ctx.text()


def test_add_unknown_provider_lists_valid(app_mod):
    ctx = _Ctx()
    onboard.add_provider("closedai", ctx)
    assert "unknown provider" in ctx.text()
    assert "openrouter" in ctx.text()


# --- key resolution paths ---------------------------------------------------------

def test_no_key_tui_never_prompts(app_mod, monkeypatch):
    monkeypatch.delenv("MISTRAL_API_KEY", raising=False)
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: pytest.fail("TUI must not prompt"))
    ctx = _Ctx(tui_active=True)
    onboard.add_provider("mistral", ctx, model="devstral-medium-latest")
    assert "needs an API key" in ctx.text()
    assert app_mod.get_custom_models() == []  # nothing written


def test_no_key_store_locked_aborts_without_plaintext(app_mod, monkeypatch):
    from wolfgang.core import secrets
    monkeypatch.delenv("MISTRAL_API_KEY", raising=False)
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: "typed-key")
    monkeypatch.setattr(secrets, "_get_store", lambda **k: None)
    ctx = _Ctx()
    onboard.add_provider("mistral", ctx, model="devstral-medium-latest")
    assert "NOT saved" in ctx.text()
    assert app_mod.get_custom_models() == []
    if app_mod.WOLFGANG_CONFIG.exists():
        assert "typed-key" not in app_mod.WOLFGANG_CONFIG.read_text()


def test_key_prompt_stores_in_encrypted_store(app_mod, monkeypatch, tmp_path):
    monkeypatch.delenv("MISTRAL_API_KEY", raising=False)
    monkeypatch.setenv("WOLFGANG_HOME", str(tmp_path))
    monkeypatch.setenv("WOLFGANG_SECRETS_PASSPHRASE", "test-pass")
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: "typed-key")
    ctx = _Ctx()
    onboard.add_provider("mistral", ctx, model="devstral-medium-latest", yes=True)
    from wolfgang.core import secrets
    assert secrets.resolve("MISTRAL_API_KEY") == "typed-key"
    text = app_mod.WOLFGANG_CONFIG.read_text()
    assert "${secret:MISTRAL_API_KEY}" in text
    assert "typed-key" not in text


# --- probes / discovery -------------------------------------------------------------

def test_local_unreachable_prints_hint(app_mod, monkeypatch):
    def _raise(*a, **k):
        raise ConnectionError("refused")
    monkeypatch.setattr(app_mod, "requests", SimpleNamespace(get=_raise))
    ctx = _Ctx()
    onboard.add_provider("vllm", ctx)
    assert "--enable-auto-tool-choice" in ctx.text()
    assert app_mod.get_custom_models() == []


def test_local_ollama_discovers_and_writes_defaults(app_mod, monkeypatch):
    def fake_get(url, timeout=0, **k):
        if url.endswith("/api/tags"):
            return _Resp(200, {"models": [{"name": "qwen2.5-coder:14b"},
                                          {"name": "nomic-embed-text"}]})
        return _Resp(404)
    monkeypatch.setattr(app_mod, "requests", SimpleNamespace(get=fake_get))
    ctx = _Ctx()
    onboard.add_provider("ollama", ctx, yes=True)
    cm = app_mod.get_custom_model("qwen2.5-coder-14b")
    assert cm is not None
    assert cm["backend"] == "ollama"
    assert cm["context_window"] == 32768
    assert cm["preset"] == "ollama"
    assert "num_ctx" in ctx.text()  # post-add truncation warning
    # embedding model filtered out
    assert all("embed" not in c["name"] for c in app_mod.get_custom_models())


def test_hosted_models_listing_sends_auth_header(app_mod, monkeypatch):
    monkeypatch.setenv("MISTRAL_API_KEY", "mk-1")
    seen = {}

    def fake_get(url, timeout=0, headers=None, **k):
        seen["headers"] = headers
        return _Resp(200, {"data": [{"id": "devstral-medium-latest"}]})

    monkeypatch.setattr(app_mod, "requests", SimpleNamespace(get=fake_get))
    ctx = _Ctx(tui_active=True)  # tui picks first match, no input()
    onboard.add_provider("mistral", ctx)
    assert seen["headers"] == {"Authorization": "Bearer mk-1"}
    assert app_mod.get_custom_model("devstral-medium-latest") is not None


def test_hosted_listing_failure_falls_back_to_recommended(app_mod, monkeypatch):
    monkeypatch.setenv("NEBIUS_API_KEY", "nk-1")

    def _raise(*a, **k):
        raise ConnectionError("down")
    monkeypatch.setattr(app_mod, "requests", SimpleNamespace(get=_raise))
    ctx = _Ctx()
    onboard.add_provider("nebius", ctx, yes=True)
    assert "recommended defaults" in ctx.text()
    first = catalog.CATALOG["nebius"]["recommended"][0]["model_id"]
    assert any(cm["model_id"] == first for cm in app_mod.get_custom_models())


# --- extra_headers on the wire -------------------------------------------------------

def test_extra_headers_merge_cannot_clobber_auth(app_mod, monkeypatch):
    app_mod._wolfgang_config = {
        "default_model": "orm",
        "custom_models": [{
            "name": "orm", "endpoint": "https://openrouter.ai/api/v1", "backend": "openai",
            "model_id": "qwen/qwen3-coder-next", "api_key": "sk-123", "tools": False,
            "extra_headers": {"HTTP-Referer": "https://example.com", "X-Title": "Wolfgang",
                              "Authorization": "Bearer EVIL"},
        }],
    }
    monkeypatch.setattr(app_mod, "MODEL", "orm", raising=False)
    captured = {}

    def fake_stream(url, payload, headers, *a, **k):
        captured.update(headers)
        return {"content": [{"type": "text", "text": "ok"}], "usage": {}, "stop_reason": "end_turn"}

    monkeypatch.setattr(app_mod, "_call_openai_streaming", fake_stream)
    app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    assert captured["HTTP-Referer"] == "https://example.com"
    assert captured["X-Title"] == "Wolfgang"
    assert captured["Authorization"] == "Bearer sk-123"  # setdefault: config can't override


def test_normalize_drops_malformed_extra_headers(app_mod):
    out = app_mod._normalize_custom_models([
        {"name": "a", "extra_headers": "not-a-dict"},
        {"name": "b", "extra_headers": {"X-N": 42}},
    ])
    assert "extra_headers" not in out[0]
    assert out[1]["extra_headers"] == {"X-N": "42"}


# --- command surface -------------------------------------------------------------------

def test_provider_list_groups_and_marks(app_mod, openrouter_env):
    ctx = _Ctx()
    onboard.add_provider("openrouter", ctx, model="qwen/qwen3-coder-next", yes=True)
    ctx2 = _Ctx()
    onboard.list_providers(ctx2, offline=True)
    text = ctx2.text()
    assert "EU-hosted" in text and "Local runtimes" in text
    assert "Mistral La Plateforme" in text
    assert "● (1 configured)" in text  # openrouter marked


def test_cmd_provider_dispatch(app_mod, openrouter_env):
    ctx = _Ctx()
    _cmd_provider("add openrouter qwen/qwen3-coder-next --yes", ctx)
    assert app_mod.get_custom_model("qwen3-coder-next") is not None
    ctx2 = _Ctx()
    _cmd_provider("rm openrouter", ctx2)
    assert app_mod.get_custom_model("qwen3-coder-next") is None
    ctx3 = _Ctx()
    _cmd_provider("bogus", ctx3)
    assert "usage:" in ctx3.text()


def test_plugin_registers_provider_command(app_mod):
    from wolfgang.core.plugin_host import PluginHost
    from wolfgang.plugins import presets
    host = PluginHost()
    presets.register(host)
    assert "provider" in host.cli_commands
    assert "providers" in host.cli_commands  # alias
