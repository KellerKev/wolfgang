"""--auto-discover: OpenAI-compatible model discovery, env-gated loading, honored
tweaks, and openai-compat memory embeddings. All offline (requests mocked)."""
import json
from types import SimpleNamespace

import pytest

from wolfgang.plugins import zettel_memory as zm


# --- detect_openai_models ----------------------------------------------------

class _Resp:
    def __init__(self, status=200, body=None):
        self.status_code = status
        self._body = body or {}

    def json(self):
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise Exception(f"HTTP {self.status_code}")


def test_detect_openai_models_parses_v1_models(app_mod, monkeypatch):
    body = {"data": [{"id": "qwen3.6-35b-a3b-mtp"}, {"id": "nomic-embed-text"}, {"id": "default"}]}
    monkeypatch.setattr(app_mod, "requests", SimpleNamespace(get=lambda url, timeout=0, **k: _Resp(200, body)))
    got = app_mod.detect_openai_models("http://localhost:8092")
    assert got == ["qwen3.6-35b-a3b-mtp", "nomic-embed-text", "default"]


def test_normalize_openai_base(app_mod):
    n = app_mod._normalize_openai_base
    assert n("http://h:8092") == "http://h:8092/v1"
    assert n("http://h:8092/v1") == "http://h:8092/v1"
    assert n("http://h:8092/v1/chat/completions") == "http://h:8092/v1"
    assert n("") == ""


# --- run_auto_discovery: writes the block, skips embed/default ---------------

def test_run_auto_discovery_writes_block(app_mod, monkeypatch):
    from wolfgang.plugins.openai_compat import discovery as _disc
    monkeypatch.setattr(_disc, "detect_openai_models",
                        lambda base: ["qwen-a", "qwen-b", "nomic-embed-text", "default"])
    n = app_mod.run_auto_discovery(["http://localhost:8092/v1"])
    assert n == 2
    cfg = app_mod.load_wolfgang_config()
    names = [m["name"] for m in cfg["auto_discovered_models"]]
    assert names == ["qwen-a", "qwen-b"]                 # embed + default skipped
    entry = cfg["auto_discovered_models"][0]
    assert entry["backend"] == "openai" and entry["model_id"] == "qwen-a"
    assert entry["temperature"] == 0.7 and entry["max_tokens"] == 8192
    assert cfg["auto_discover"]["endpoints"] == ["http://localhost:8092/v1"]
    assert cfg["auto_discover"]["embedding_model"] == "nomic-embed-text"


# --- get_custom_models is gated by the env flag ------------------------------

def test_auto_discovered_models_gated_by_flag(app_mod, monkeypatch):
    app_mod._wolfgang_config = {
        "custom_models": [{"name": "mine", "endpoint": "x", "backend": "openai"}],
        "auto_discovered_models": [{"name": "disc", "endpoint": "y", "backend": "openai"}],
    }
    monkeypatch.delenv("WOLFGANG_AUTO_DISCOVER", raising=False)
    assert [m["name"] for m in app_mod.get_custom_models()] == ["mine"]
    monkeypatch.setenv("WOLFGANG_AUTO_DISCOVER", "1")
    assert {m["name"] for m in app_mod.get_custom_models()} == {"mine", "disc"}


# --- per-model tweaks are honored in the payload -----------------------------

def test_payload_honors_temperature_and_max_tokens(app_mod, monkeypatch):
    app_mod._wolfgang_config = {
        "default_model": "tuned",
        "custom_models": [{
            "name": "tuned", "endpoint": "http://localhost:8092/v1", "backend": "openai",
            "model_id": "qwen", "temperature": 0.15, "max_tokens": 256,
        }],
    }
    monkeypatch.setattr(app_mod, "MODEL", "tuned", raising=False)
    captured = {}

    def fake_stream(url, payload, headers, *a, **k):
        captured.update(payload)
        return {"content": [{"type": "text", "text": "ok"}], "usage": {}, "stop_reason": "end_turn"}

    monkeypatch.setattr(app_mod, "_call_openai_streaming", fake_stream)
    app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    assert captured["temperature"] == 0.15
    assert captured["max_tokens"] == 256

    # an entry without overrides keeps the defaults
    app_mod._wolfgang_config["custom_models"][0].pop("temperature")
    app_mod._wolfgang_config["custom_models"][0].pop("max_tokens")
    captured.clear()
    app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    assert captured["temperature"] == 0.7 and captured["max_tokens"] == 8192


# --- openai-compat memory embeddings -----------------------------------------

def test_openai_compat_embed_fn_maps_response(monkeypatch):
    import requests
    monkeypatch.setattr(requests, "post",
                        lambda url, json=None, timeout=0: _Resp(200, {"data": [{"embedding": [0.1, 0.2, 0.3]},
                                                                                {"embedding": [0.4, 0.5, 0.6]}]}))
    fn = zm._openai_compat_embed_fn("http://localhost:8092", "nomic-embed-text")
    assert fn is not None
    out = fn(["a", "b"])
    assert out.shape == (2, 3)
    assert abs(float(out[1][2]) - 0.6) < 1e-6


def test_openai_compat_embed_fn_none_without_base():
    assert zm._openai_compat_embed_fn("", "m") is None


def test_resolve_embedding_openai_compat_explicit(app_mod):
    app_mod._wolfgang_config = {"memory": {
        "embedding_provider": "openai-compat",
        "embedding_base_url": "http://localhost:8092",
        "embedding_model": "nomic-embed-text",
    }}
    provider, model, kw = app_mod._resolve_embedding()
    assert provider == "openai-compat" and model == "nomic-embed-text"
    assert kw["base_url"] == "http://localhost:8092/v1"


def test_resolve_embedding_from_auto_discovery(app_mod, monkeypatch):
    app_mod._wolfgang_config = {
        "memory": {},
        "auto_discover": {"embedding_endpoint": "http://localhost:8092/v1",
                          "embedding_model": "nomic-embed-text"},
    }
    monkeypatch.setenv("WOLFGANG_AUTO_DISCOVER", "1")
    provider, model, kw = app_mod._resolve_embedding()
    assert provider == "openai-compat" and model == "nomic-embed-text"
    assert kw["base_url"] == "http://localhost:8092/v1"
    # off without the flag
    monkeypatch.delenv("WOLFGANG_AUTO_DISCOVER", raising=False)
    assert app_mod._resolve_embedding()[0] != "openai-compat"
