"""Secret-ref preservation: a load→save round-trip must never flatten
``${secret:NAME}`` references into resolved plaintext on disk.

Regression tests for the config save path (the cache holds resolved values;
the file keeps the references)."""
import pytest


SECRET_VAL = "sk-live-VERY-SECRET"


def _write_config(app, text):
    app.WOLFGANG_HOME.mkdir(parents=True, exist_ok=True)
    app.WOLFGANG_CONFIG.write_text(text)


def _config_with_ref():
    return (
        'default_model = "m1"\n'
        '\n'
        '[[custom_models]]\n'
        'name = "m1"\n'
        'endpoint = "https://api.example.com/v1"\n'
        'backend = "openai"\n'
        'model_id = "big-model"\n'
        'api_key = "${secret:WOLFGANG_TEST_KEY}"\n'
    )


@pytest.fixture
def secret_env(monkeypatch):
    monkeypatch.setenv("WOLFGANG_TEST_KEY", SECRET_VAL)


def test_load_resolves_ref_in_cache(app_mod, secret_env):
    _write_config(app_mod, _config_with_ref())
    cfg = app_mod.load_wolfgang_config()
    assert cfg["custom_models"][0]["api_key"] == SECRET_VAL


def test_save_after_load_keeps_ref_on_disk(app_mod, secret_env):
    _write_config(app_mod, _config_with_ref())
    cfg = app_mod.load_wolfgang_config()
    # Any unrelated mutation + save (the /custom add, /m, /think paths).
    cfg["show_thinking"] = True
    assert app_mod.save_wolfgang_config(cfg)
    text = app_mod.WOLFGANG_CONFIG.read_text()
    assert "${secret:WOLFGANG_TEST_KEY}" in text
    assert SECRET_VAL not in text
    # Cache still serves the resolved value.
    assert app_mod.load_wolfgang_config()["custom_models"][0]["api_key"] == SECRET_VAL


def test_user_changed_value_is_kept(app_mod, secret_env):
    _write_config(app_mod, _config_with_ref())
    cfg = app_mod.load_wolfgang_config()
    cfg["custom_models"][0]["api_key"] = "new-literal-key"
    assert app_mod.save_wolfgang_config(cfg)
    text = app_mod.WOLFGANG_CONFIG.read_text()
    assert "new-literal-key" in text
    assert "${secret:WOLFGANG_TEST_KEY}" not in text


def test_restore_aligns_by_name_after_reorder(app_mod, secret_env, monkeypatch):
    monkeypatch.setenv("WOLFGANG_OTHER_KEY", "other-secret")
    _write_config(
        app_mod,
        _config_with_ref()
        + '\n[[custom_models]]\n'
          'name = "m2"\n'
          'endpoint = "https://other.example.com/v1"\n'
          'backend = "openai"\n'
          'model_id = "small-model"\n'
          'api_key = "${secret:WOLFGANG_OTHER_KEY}"\n',
    )
    cfg = app_mod.load_wolfgang_config()
    cfg["custom_models"].reverse()
    assert app_mod.save_wolfgang_config(cfg)
    text = app_mod.WOLFGANG_CONFIG.read_text()
    assert "${secret:WOLFGANG_TEST_KEY}" in text
    assert "${secret:WOLFGANG_OTHER_KEY}" in text
    assert SECRET_VAL not in text and "other-secret" not in text


def test_new_entry_with_ref_added_mid_session(app_mod, secret_env):
    """A ref written by e.g. /provider add: disk keeps the ref, cache resolves."""
    _write_config(app_mod, 'default_model = "x"\ncustom_models = []\n')
    cfg = app_mod.load_wolfgang_config()
    cfg["custom_models"].append({
        "name": "fresh",
        "endpoint": "https://api.example.com/v1",
        "backend": "openai",
        "model_id": "fresh-model",
        "api_key": "${secret:WOLFGANG_TEST_KEY}",
    })
    assert app_mod.save_wolfgang_config(cfg)
    text = app_mod.WOLFGANG_CONFIG.read_text()
    assert "${secret:WOLFGANG_TEST_KEY}" in text
    assert SECRET_VAL not in text
    cached = app_mod.load_wolfgang_config()
    assert cached["custom_models"][0]["api_key"] == SECRET_VAL


def test_no_refs_config_unchanged(app_mod):
    _write_config(app_mod, 'default_model = "plain"\n')
    cfg = app_mod.load_wolfgang_config()
    assert app_mod._wolfgang_config_raw is None
    cfg["show_thinking"] = True
    assert app_mod.save_wolfgang_config(cfg)
    assert app_mod.load_wolfgang_config() is cfg
