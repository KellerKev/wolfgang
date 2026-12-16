"""Local/OpenAI-compatible models must be sent tools by default."""


def _cfg(app_mod, entry):
    app_mod._wolfgang_config = {"default_model": entry["name"], "custom_models": [entry]}


def test_local_ollama_supports_tools_by_default(app_mod):
    _cfg(app_mod, {"name": "local-coder", "endpoint": "http://localhost:11434/v1", "backend": "ollama"})
    # Even with no explicit tools flag (and even tools=false), local sends tools.
    assert app_mod.custom_model_supports_tools("local-coder") is True


def test_local_ollama_ignores_stored_false(app_mod):
    _cfg(app_mod, {"name": "lc", "endpoint": "http://localhost:11434/v1", "backend": "ollama", "tools": False})
    assert app_mod.custom_model_supports_tools("lc") is True


def test_openai_compat_supports_tools(app_mod):
    _cfg(app_mod, {"name": "gpt", "endpoint": "https://api.example.com/v1", "backend": "openai"})
    assert app_mod.custom_model_supports_tools("gpt") is True


def test_unknown_model_false(app_mod):
    app_mod._wolfgang_config = {"default_model": "m", "custom_models": []}
    assert app_mod.custom_model_supports_tools("nope") is False
