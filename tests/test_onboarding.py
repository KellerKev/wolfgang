"""First-run onboarding: detect Ollama + configure a model via the wizard."""
import json


def test_needs_onboarding_when_empty(app_mod, monkeypatch):
    app_mod._wolfgang_config = {"default_model": "x", "custom_models": []}
    monkeypatch.setattr(app_mod, "get_connection_params", lambda *a, **k: (None, None))
    assert app_mod.needs_onboarding() is True


def test_no_onboarding_with_custom_model(app_mod):
    app_mod._wolfgang_config = {"default_model": "lc",
                                "custom_models": [{"name": "lc", "endpoint": "http://localhost:11434/v1", "backend": "ollama"}]}
    assert app_mod.needs_onboarding() is False


def test_run_setup_configures_chosen_ollama_model(app_mod, monkeypatch):
    app_mod._wolfgang_config = {"default_model": "", "custom_models": []}
    monkeypatch.setattr(app_mod, "detect_ollama_models", lambda *a, **k: ["qwen3-coder", "llama3"])

    def fake_ask(payload):
        # Simulate the user picking the first option.
        return json.dumps({"Model": "qwen3-coder"})

    msg = app_mod.run_setup(ask=fake_ask)
    assert "qwen3-coder" in msg
    cms = app_mod.get_custom_models()
    assert any(c["name"] == "qwen3-coder" and c["backend"] == "ollama" for c in cms)
    assert app_mod.get_current_model() == "qwen3-coder"


def test_run_setup_no_ollama_gives_guidance(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "detect_ollama_models", lambda *a, **k: [])
    msg = app_mod.run_setup(ask=lambda p: json.dumps({}))
    assert "Ollama" in msg and "/custom add" in msg


def test_detect_ollama_handles_down_server(app_mod, monkeypatch):
    # No requests / connection error -> empty list, no crash.
    class Boom:
        def get(self, *a, **k):
            raise Exception("connection refused")
    monkeypatch.setattr(app_mod, "requests", Boom())
    assert app_mod.detect_ollama_models() == []
