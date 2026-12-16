"""Secret store: round-trip, wrong passphrase, interpolation, import migration,
and the externalized system prompt template."""
import json
import os

import pytest

from wolfgang.core import secrets as secrets_mod
from wolfgang.core.secrets import SecretStore, SecretStoreError


@pytest.fixture
def secret_env(tmp_path, monkeypatch):
    """Isolated store dir + fixed passphrase + clean module caches."""
    monkeypatch.setenv("WOLFGANG_HOME", str(tmp_path))
    monkeypatch.setenv("WOLFGANG_SECRETS_PASSPHRASE", "test-passphrase")
    monkeypatch.delenv("WOLFGANG_SECRETS_KEY_FILE", raising=False)
    monkeypatch.setattr(secrets_mod, "_cached_store", None)
    monkeypatch.setattr(secrets_mod, "_unlock_failed", False)
    monkeypatch.setattr(secrets_mod, "_prompts_disabled", False)
    return tmp_path


def test_store_round_trip(secret_env):
    store = SecretStore.open(create=True)
    store.set("API_KEY", "sk-12345")
    store.set("OTHER", "val")

    reopened = SecretStore.open()
    assert reopened.get("API_KEY") == "sk-12345"
    assert reopened.names() == ["API_KEY", "OTHER"]
    assert reopened.remove("OTHER") is True
    assert SecretStore.open().names() == ["API_KEY"]


def test_wrong_passphrase_clean_error(secret_env, monkeypatch):
    SecretStore.open(create=True).set("X", "y")
    monkeypatch.setenv("WOLFGANG_SECRETS_PASSPHRASE", "wrong")
    with pytest.raises(SecretStoreError, match="wrong passphrase"):
        SecretStore.open()


def test_store_files_are_private(secret_env):
    SecretStore.open(create=True).set("X", "y")
    d = secrets_mod.secrets_dir()
    assert (d.stat().st_mode & 0o777) == 0o700
    assert ((d / "store.enc").stat().st_mode & 0o777) == 0o600


def test_keyfile_mode(secret_env, monkeypatch, tmp_path):
    from cryptography.fernet import Fernet
    keyfile = tmp_path / "key"
    keyfile.write_bytes(Fernet.generate_key())
    monkeypatch.delenv("WOLFGANG_SECRETS_PASSPHRASE")
    monkeypatch.setenv("WOLFGANG_SECRETS_KEY_FILE", str(keyfile))
    SecretStore.open(create=True).set("K", "v")
    assert SecretStore.open().get("K") == "v"


def test_no_passphrase_noninteractive_fails_clean(secret_env, monkeypatch):
    SecretStore.open(create=True).set("X", "y")
    monkeypatch.delenv("WOLFGANG_SECRETS_PASSPHRASE")
    secrets_mod.disable_prompts()
    with pytest.raises(SecretStoreError, match="no passphrase"):
        SecretStore.open()


def test_default_keyfile_unlocks_without_env(secret_env, monkeypatch, tmp_path):
    """A keyfile at $XDG_CONFIG_HOME/wolfgang/secrets.key opens the store with nothing set:
    the TUI (no prompts) and piped commands find the key themselves."""
    from cryptography.fernet import Fernet
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    default = secrets_mod.default_key_file()
    assert default == tmp_path / "cfg" / "wolfgang" / "secrets.key"
    default.parent.mkdir(parents=True)
    default.write_bytes(Fernet.generate_key())
    monkeypatch.delenv("WOLFGANG_SECRETS_PASSPHRASE")
    secrets_mod.disable_prompts()
    SecretStore.open(create=True).set("K", "v")
    assert SecretStore.open().get("K") == "v"


def test_default_keyfile_never_blocks_a_passphrase_store(secret_env, monkeypatch, tmp_path):
    """A store made with a passphrase still opens with it when an unrelated default keyfile
    exists; without the passphrase it fails as before, naming where the keyfile is looked for."""
    from cryptography.fernet import Fernet
    SecretStore.open(create=True).set("X", "y")          # passphrase store
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "cfg"))
    default = secrets_mod.default_key_file()
    default.parent.mkdir(parents=True)
    default.write_bytes(Fernet.generate_key())            # not this store's key
    assert SecretStore.open().get("X") == "y"             # the env passphrase still wins
    monkeypatch.delenv("WOLFGANG_SECRETS_PASSPHRASE")
    secrets_mod.disable_prompts()
    with pytest.raises(SecretStoreError, match="secrets.key"):
        SecretStore.open()


# --- interpolation -------------------------------------------------------------

def test_interpolate_env_wins_over_store(secret_env, monkeypatch):
    SecretStore.open(create=True).set("MY_KEY", "from-store")
    monkeypatch.setenv("MY_KEY", "from-env")
    out = secrets_mod.interpolate({"api_key": "${secret:MY_KEY}"})
    assert out == {"api_key": "from-env"}


def test_interpolate_falls_back_to_store(secret_env, monkeypatch):
    SecretStore.open(create=True).set("MY_KEY", "from-store")
    monkeypatch.delenv("MY_KEY", raising=False)
    out = secrets_mod.interpolate({"nested": [{"token": "pre ${secret:MY_KEY} post"}]})
    assert out == {"nested": [{"token": "pre from-store post"}]}


def test_interpolate_noop_without_refs(secret_env, monkeypatch):
    # Must not attempt any unlock when the config carries no references.
    def boom(**kw):
        raise AssertionError("store unlocked for a ref-free config")
    monkeypatch.setattr(secrets_mod, "_get_store", boom)
    obj = {"api_key": "plain", "n": 1, "l": ["x"]}
    assert secrets_mod.interpolate(obj) == obj


def test_interpolate_unresolved_left_in_place(secret_env, monkeypatch):
    monkeypatch.delenv("NOPE", raising=False)
    out = secrets_mod.interpolate({"k": "${secret:NOPE}"})
    assert out == {"k": "${secret:NOPE}"}


def test_config_loader_interpolates(app_mod, secret_env, monkeypatch):
    SecretStore.open(create=True).set("CFG_KEY", "resolved-value")
    monkeypatch.delenv("CFG_KEY", raising=False)
    app_mod.WOLFGANG_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    app_mod.WOLFGANG_CONFIG.write_text('api_key = "${secret:CFG_KEY}"\n')
    monkeypatch.setattr(app_mod, "_wolfgang_config", None, raising=False)
    cfg = app_mod.load_wolfgang_config()
    assert cfg["api_key"] == "resolved-value"


def test_unlock_if_referenced_only_when_referenced(secret_env, tmp_path, monkeypatch):
    unlocks = []
    monkeypatch.setattr(secrets_mod, "_get_store", lambda **kw: unlocks.append(1))
    plain = tmp_path / "plain.toml"
    plain.write_text('x = "1"\n')
    secrets_mod.unlock_if_referenced([plain, tmp_path / "missing.json"])
    assert unlocks == []
    ref = tmp_path / "ref.toml"
    ref.write_text('k = "${secret:A}"\n')
    secrets_mod.unlock_if_referenced([plain, ref])
    assert unlocks == [1]


# --- import migration ------------------------------------------------------------

def test_import_migrates_plaintext(secret_env, monkeypatch, capsys):
    cfg = secret_env / "config.toml"
    cfg.write_text(
        'default_model = "m"\n'
        'api_key = "sk-plain"\n'
        '[[custom_models]]\n'
        'name = "x"\n'
        'jwt_secret = "topsecret"\n'
    )
    monkeypatch.setattr("builtins.input", lambda *a: "y")
    assert secrets_mod._cmd_import() == 0

    text = cfg.read_text()
    assert "sk-plain" not in text
    assert "topsecret" not in text
    assert "${secret:API_KEY}" in text
    assert (secret_env / "config.toml.bak").exists()
    store = SecretStore.open()
    assert store.get("API_KEY") == "sk-plain"
    assert store.get("CUSTOM_MODELS_0_JWT_SECRET") == "topsecret"


def test_import_aborts_without_confirm(secret_env, monkeypatch):
    cfg = secret_env / "config.toml"
    cfg.write_text('api_key = "sk-plain"\n')
    monkeypatch.setattr("builtins.input", lambda *a: "n")
    assert secrets_mod._cmd_import() == 1
    assert 'api_key = "sk-plain"' in cfg.read_text()


# --- system prompt template -------------------------------------------------------

def test_build_system_prompt_from_repo_template(app_mod, monkeypatch):
    prompt = app_mod.build_system_prompt(memory="\n# Memory\nremember-me\n")
    assert prompt.startswith("You are Wolfgang")
    assert "Working directory: " + os.getcwd() in prompt
    assert "remember-me" in prompt
    assert "{fragments}" not in prompt and "{memory}" not in prompt


def test_build_system_prompt_user_override(app_mod, monkeypatch, tmp_path):
    (app_mod.WOLFGANG_HOME).mkdir(parents=True, exist_ok=True)
    (app_mod.WOLFGANG_HOME / "system_prompt.md").write_text(
        "CUSTOM PROMPT {cwd} with {literal braces} kept\n"
    )
    prompt = app_mod.build_system_prompt(include_guidance=False)
    assert prompt.startswith("CUSTOM PROMPT " + os.getcwd())
    # literal braces in a user template must not break rendering
    assert "{literal braces}" in prompt


def test_build_system_prompt_ui_guidance_slot(app_mod):
    prompt = app_mod.build_system_prompt(ui_guidance="\nUSE-THE-QUESTION-TOOL")
    assert "USE-THE-QUESTION-TOOL" in prompt


def test_new_store_records_its_kdf_and_old_stores_keep_theirs(secret_env):
    """A new store is derived with scrypt N=2^17 and says so next to its salt; a store made
    before the parameters were recorded has no such file and still opens with the old ones."""
    store = SecretStore.open(create=True)
    store.set("A", "1")
    sdir = secrets_mod.secrets_dir()
    assert json.loads((sdir / "kdf.json").read_text()) == {"n": 2 ** 17, "r": 8, "p": 1}
    for name in ("store.enc", "salt", "kdf.json"):
        assert oct((sdir / name).stat().st_mode & 0o777) == "0o600", name
    assert sorted(p.name for p in sdir.iterdir()) == ["kdf.json", "salt", "store.enc"], "no temporary file is left"
    assert SecretStore.open().get("A") == "1"

    # an old store: same salt, no kdf.json, key derived with the old parameters
    (sdir / "kdf.json").unlink()
    (sdir / "store.enc").unlink()
    assert secrets_mod._kdf_params() == {"n": 2 ** 14, "r": 8, "p": 1}
    old = SecretStore.open()
    old.set("B", "2")
    assert not (sdir / "kdf.json").exists(), "an old store is not silently re-labelled"
    assert SecretStore.open().get("B") == "2"

    # parameters weaker than any store ever had are refused, not used
    (sdir / "kdf.json").write_text('{"n": 1024, "r": 8, "p": 1}')
    with pytest.raises(SecretStoreError, match="out of range"):
        SecretStore.open()
    (sdir / "kdf.json").write_text("not json")
    with pytest.raises(SecretStoreError, match="unreadable"):
        SecretStore.open()
