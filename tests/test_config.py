"""Config persistence round-trip tests ."""


def test_unknown_keys_survive_roundtrip(app_mod):
    cfg = {
        "default_model": "local-coder",
        "api_mode": "rest",
        "harness": {"max_steps": 25, "verify_command": "pixi run test"},
        "models": {"ACME-ACCT": ["m1", "m2"]},
    }
    assert app_mod.save_wolfgang_config(cfg) is True

    app_mod._wolfgang_config = None
    back = app_mod.load_wolfgang_config()
    assert back["harness"] == {"max_steps": 25, "verify_command": "pixi run test"}
    assert back["models"] == {"ACME-ACCT": ["m1", "m2"]}


def test_custom_model_normalization(app_mod):
    cfg = {
        "default_model": "m",
        "custom_models": [
            # the tools flag is coerced to a bool
            {"name": "sp", "endpoint": "https://x", "backend": "openai", "tools": 1},
            # legacy api_format migrates to backend; None fields dropped
            {"name": "lo", "endpoint": "http://localhost:11434/v1", "api_format": "openai", "connection": None},
        ],
    }
    app_mod.save_wolfgang_config(cfg)
    app_mod._wolfgang_config = None
    back = app_mod.load_wolfgang_config()

    by_name = {c["name"]: c for c in back["custom_models"]}
    assert by_name["sp"]["tools"] is True
    assert by_name["lo"]["backend"] == "openai"
    assert "api_format" not in by_name["lo"]
    assert "connection" not in by_name["lo"]


def test_save_does_not_mutate_caller(app_mod):
    cfg = {"default_model": "m", "custom_models": [{"name": "x", "endpoint": "e", "api_format": "openai"}]}
    app_mod.save_wolfgang_config(cfg)
    # Caller's dict must be untouched (normalization works on a copy).
    assert cfg["custom_models"][0] == {"name": "x", "endpoint": "e", "api_format": "openai"}
