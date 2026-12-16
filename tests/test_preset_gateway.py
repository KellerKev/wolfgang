"""/provider add oaa-gateway <url>: an entry for any OAA gateway, with its instance key pinned
(and compared with the operator's published copy when --keys-url is given), the encrypted channel
on, the API key in the store, never in config.toml."""

import pytest

KEY = "cb" * 32
OTHER = "ab" * 32


class _Resp:
    def __init__(self, data, status=200):
        self._data, self.status_code = data, status

    def json(self):
        return self._data

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class _Ctx:
    tui_active = False

    def __init__(self):
        self.lines = []

    def status(self, msg, level=""):
        self.lines.append((level, msg))

    def refresh_header(self):
        pass

    def text(self):
        return "\n".join(m for _, m in self.lines)


@pytest.fixture
def gw(app_mod, monkeypatch):
    from wolfgang.plugins.presets import onboard
    served = {"https://api.example.eu/v1/instance-keys": {"current": KEY, "rotations": []},
              "https://example.eu/.well-known/oaa-instance-keys.json": {"current": KEY},
              "https://evil.example/keys.json": {"current": OTHER}}

    class _Requests:
        @staticmethod
        def get(url, **kw):
            return _Resp(served[url]) if url in served else _Resp({}, 404)
    monkeypatch.setattr(app_mod, "requests", _Requests)
    monkeypatch.setattr(onboard, "_resolve_key", lambda cat, ctx: True)
    monkeypatch.setattr(onboard, "_list_hosted_models",
                        lambda cat, ctx: ["mistral/mistral-small", "scaleway/qwen3-coder"])
    return onboard


def test_names(gw):
    assert gw.gateway_root("https://api.example.eu/v1/") == "https://api.example.eu"
    assert gw.gateway_label("https://api.example.eu") == "example"
    assert gw.gateway_label("https://gateway.corp.example.com") == "corp"
    assert gw.gateway_secret_name("https://api.example.eu/v1") == "OAA_GATEWAY_API_EXAMPLE_EU"


def test_adds_a_pinned_encrypted_entry(gw, app_mod):
    ctx = _Ctx()
    names = gw.add_gateway("https://api.example.eu/v1", ctx, model="scaleway/qwen3-coder",
                           keys_url="https://example.eu/.well-known/oaa-instance-keys.json")
    assert names == ["example-qwen3-coder"]
    cm = app_mod.get_custom_model("example-qwen3-coder")
    assert cm["endpoint"] == "https://api.example.eu" and cm["backend"] == "malgra"
    assert cm["secure"] is True and cm["malgra_instance_pubkey"] == KEY
    assert cm["api_key"] == "${secret:OAA_GATEWAY_API_EXAMPLE_EU}" and cm["preset"] == "oaa-gateway"
    assert "is the one https://example.eu" in ctx.text()
    assert "jwt_sub" not in cm


def test_refuses_when_the_published_key_differs(gw, app_mod):
    ctx = _Ctx()
    assert gw.add_gateway("https://api.example.eu", ctx, model="m",
                          keys_url="https://evil.example/keys.json") == []
    assert "is NOT the key" in ctx.text()
    assert not app_mod.get_custom_models()


def test_without_keys_url_it_says_to_compare(gw):
    ctx = _Ctx()
    gw.add_gateway("https://api.example.eu", ctx, model="m")
    assert any(level == "warning" and KEY in msg for level, msg in ctx.lines)


def test_refuses_plain_http_except_on_this_machine(gw):
    ctx = _Ctx()
    assert gw.add_gateway("http://api.example.eu", ctx, model="m") == []
    assert "https" in ctx.text()


def test_refuses_a_gateway_without_instance_key(gw):
    ctx = _Ctx()
    assert gw.add_gateway("https://nokeys.example", ctx, model="m") == []
    assert "did not give its instance key" in ctx.text()


def test_agent_identity_signs_attestations(gw, app_mod):
    gw.add_gateway("https://api.example.eu", _Ctx(), model="m", agent_id="laptop-1",
                   agent_key="~/.wolfgang/laptop-1.key")
    cm = app_mod.get_custom_model("example-m")
    assert cm["jwt_sub"] == "laptop-1" and cm["jwt_key_file"] == "~/.wolfgang/laptop-1.key"
    assert cm["jwt_alg"] == "RS256"


def test_slash_command_parses_the_gateway_flags(gw, app_mod, monkeypatch):
    seen = {}
    monkeypatch.setattr(gw, "add_gateway", lambda url, ctx, **kw: seen.update(url=url, **kw) or [])
    from wolfgang.plugins.presets import _cmd_provider
    _cmd_provider("add oaa-gateway https://api.example.eu m1 --keys-url https://example.eu/k.json "
                  "--agent-id a1 --agent-key /k --yes", _Ctx())
    assert seen["url"] == "https://api.example.eu" and seen["model"] == "m1"
    assert seen["keys_url"] == "https://example.eu/k.json"
    assert seen["agent_id"] == "a1" and seen["agent_key"] == "/k" and seen["yes"] is True


def test_listed(gw, app_mod):
    ctx = _Ctx()
    gw.list_providers(ctx, offline=True)
    assert "OAA gateways" in ctx.text() and "oaa-gateway" in ctx.text()


def test_without_a_model_every_listed_model_is_added(gw, app_mod, monkeypatch):
    """A gateway's catalogue is what its operator governs: with no model named, every chat model
    it lists becomes an entry (sharing the pinned key and the secret), so the picker shows them."""
    monkeypatch.setattr(gw, "_list_hosted_models", lambda cat, ctx: [
        "scaleway/deepseek-v4", "scaleway/mistral-small", "stackit/mistral-small", "nebius/qwen3"])
    ctx = _Ctx()
    names = gw.add_gateway("https://api.example.eu", ctx)
    assert names == ["example-deepseek-v4", "example-scaleway-mistral-small",
                     "example-stackit-mistral-small", "example-qwen3"]
    for n in names:
        cm = app_mod.get_custom_model(n)
        assert cm["malgra_instance_pubkey"] == KEY and cm["api_key"] == "${secret:OAA_GATEWAY_API_EXAMPLE_EU}"
    assert "added 4 models" in ctx.text()


def test_a_gateway_that_lists_nothing_adds_nothing(gw, app_mod, monkeypatch):
    monkeypatch.setattr(gw, "_list_hosted_models", lambda cat, ctx: [])
    ctx = _Ctx()
    assert gw.add_gateway("https://api.example.eu", ctx) == []
    assert "listed no models" in ctx.text() and not app_mod.get_custom_models()


def test_first_model_becomes_current_when_none_is_usable(gw, app_mod, monkeypatch):
    """The key can arrive on stdin (--key-stdin): nobody is there to answer 'switch now?', and a
    fresh install has no usable model, so the gateway's first model is selected."""
    app_mod.set_current_model("")
    monkeypatch.setattr("builtins.input", lambda *a: (_ for _ in ()).throw(EOFError()))
    gw.add_provider("oaa-gateway", _Ctx(), endpoint="https://api.example.eu")
    assert app_mod.get_current_model() == "example-mistral-small"  # the first listed


def test_a_usable_current_model_is_kept(gw, app_mod, monkeypatch):
    gw.add_gateway("https://api.example.eu", _Ctx(), model="scaleway/qwen3-coder")
    app_mod.set_current_model("example-qwen3-coder")
    monkeypatch.setattr("builtins.input", lambda *a: "n")
    gw.add_provider("oaa-gateway", _Ctx(), endpoint="https://api.example.eu", model="m2")
    assert app_mod.get_custom_model("example-m2")  # added...
    assert app_mod.get_current_model() == "example-qwen3-coder"  # ...and the current one kept


def test_embedding_models_are_left_out(gw):
    from wolfgang.plugins.presets.onboard import _EMBED_RE
    for mid in ("scaleway/bge-multilingual-gemma2", "stackit/e5-mistral-7b-instruct",
                "scaleway/qwen3-embedding-8b", "nomic-embed-text", "jina-reranker-v2", "thenlper/gte-large"):
        assert _EMBED_RE.search(mid), mid
    for mid in ("scaleway/deepseek-v4-flash-0731", "stackit/gemma-3-27b-it", "scaleway/qwen3-coder-30b-a3b-instruct",
                "openai/gpt-5", "mistral/mistral-small"):
        assert not _EMBED_RE.search(mid), mid
