"""The command line's --help, the hosted presets for the large cloud providers, and the smaller
fixes that came with the documentation review: receipts --host with a key pinned in config,
the sandbox launcher id, guard init on an existing key, receipts as a control file, and skill
auto-loading on the latest message."""
import pytest

from wolfgang import cli
from wolfgang.plugins.presets import catalog, onboard


# --- wolfgang --help -----------------------------------------------------------------------------

@pytest.mark.parametrize("argv", [["--help"], ["-h"], ["help"], ["-m", "x", "--help"]])
def test_help_prints_options_and_commands(argv, capsys):
    assert cli.main(argv) == 0
    out = capsys.readouterr().out
    assert out.startswith("usage: wolfgang")
    for word in ("--model", "--project", "--no-tui", "--bypass", "--auto-discover",
                 "wolfgang provider", "wolfgang secrets", "wolfgang sandbox", "wolfgang guard",
                 "wolfgang update", "/help"):
        assert word in out, word


def test_an_unknown_option_stops_instead_of_opening_the_ui(app_mod, capsys):
    with pytest.raises(SystemExit) as e:
        app_mod.build_arg_parser().parse_args(["--bogus"])
    assert e.value.code == 2
    assert "unrecognized arguments: --bogus" in capsys.readouterr().err


def test_version_flag(app_mod, capsys):
    from wolfgang import __version__
    with pytest.raises(SystemExit):
        app_mod.build_arg_parser().parse_args(["--version"])
    assert capsys.readouterr().out.strip() == f"wolfgang {__version__}"


# --- hosted presets ------------------------------------------------------------------------------

@pytest.mark.parametrize("pid,key", [("openai", "OPENAI_API_KEY"), ("anthropic", "ANTHROPIC_API_KEY"),
                                     ("gemini", "GEMINI_API_KEY"), ("groq", "GROQ_API_KEY")])
def test_cloud_presets_are_hosted(pid, key):
    cat = catalog.get(pid)
    assert cat["kind"] == "hosted" and cat["endpoint"].startswith("https://")
    assert cat["key_env"] == cat["secret_name"] == key


def test_openai_listing_keeps_chat_models_newest_first():
    listed = ["whisper-1", "tts-1-hd", "dall-e-3", "text-embedding-3-large", "omni-moderation-latest",
              "babbage-002", "gpt-4o-realtime-preview", "gpt-4o-transcribe", "gpt-4o-mini",
              "gpt-5.2", "gpt-6.2-sol", "gpt-6.2-sol-mini", "o4-mini", "gpt-image-1"]
    got = onboard._chat_models(catalog.get("openai"), listed)
    assert got[0] == "gpt-6.2-sol"
    assert set(got) == {"gpt-4o-mini", "gpt-5.2", "gpt-6.2-sol", "gpt-6.2-sol-mini", "o4-mini"}
    assert got.index("gpt-6.2-sol") < got.index("gpt-6.2-sol-mini")


def test_gemini_listing_strips_the_models_prefix_and_drops_non_chat():
    listed = ["models/gemini-3.5-flash", "models/gemini-3.1-pro", "models/text-embedding-004",
              "models/imagen-4", "models/gemini-3.5-flash-image", "models/gemma-3-27b-it"]
    got = onboard._chat_models(catalog.get("gemini"), listed)
    assert got == ["gemini-3.5-flash", "gemini-3.1-pro"]


def test_groq_listing_drops_speech_and_guard_models():
    listed = ["openai/gpt-oss-120b", "whisper-large-v3", "meta-llama/llama-guard-4-12b",
              "llama-3.3-70b-versatile"]
    assert onboard._chat_models(catalog.get("groq"), listed) == [
        "openai/gpt-oss-120b", "llama-3.3-70b-versatile"]


def test_anthropic_lists_models_with_its_own_key_header(monkeypatch):
    from wolfgang.core import secrets
    monkeypatch.setattr(secrets, "resolve", lambda name: "sk-ant-test" if name == "ANTHROPIC_API_KEY" else None)
    h = onboard._auth_headers(catalog.get("anthropic"))
    assert h == {"x-api-key": "sk-ant-test", "anthropic-version": "2023-06-01"}
    monkeypatch.setattr(secrets, "resolve", lambda name: "sk-test")
    assert onboard._auth_headers(catalog.get("openai")) == {"Authorization": "Bearer sk-test"}


def test_an_openai_base_under_a_versioned_path_is_kept():
    from wolfgang.plugins.openai_compat.discovery import normalize_openai_base
    gem = "https://generativelanguage.googleapis.com/v1beta/openai"
    assert normalize_openai_base(gem) == gem
    assert normalize_openai_base(gem + "/") == gem
    assert normalize_openai_base("http://h:8092") == "http://h:8092/v1"


def test_gemini_requests_go_to_its_chat_completions(app_mod, monkeypatch):
    app_mod._wolfgang_config = {
        "default_model": "gem",
        "custom_models": [{"name": "gem", "backend": "openai", "model_id": "gemini-3.5-flash",
                           "endpoint": "https://generativelanguage.googleapis.com/v1beta/openai",
                           "api_key": "k"}],
    }
    monkeypatch.setattr(app_mod, "MODEL", "gem", raising=False)
    seen = {}

    def fake_stream(url, payload, headers, *a, **k):
        seen["url"] = url
        return {"content": [{"type": "text", "text": "ok"}], "usage": {}, "stop_reason": "end_turn"}

    monkeypatch.setattr(app_mod, "_call_openai_streaming", fake_stream)
    app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    assert seen["url"] == "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"


# --- skill auto-loading on the latest message -----------------------------------------------------

def test_skills_match_the_first_and_the_latest_message(app_mod, monkeypatch):
    app_mod._wolfgang_config = {
        "default_model": "loc",
        "custom_models": [{"name": "loc", "endpoint": "http://localhost:8092/v1",
                           "backend": "openai", "model_id": "m"}],
    }
    monkeypatch.setattr(app_mod, "MODEL", "loc", raising=False)
    asked = []
    monkeypatch.setattr(app_mod, "_select_required_skills", lambda text: asked.append(text) or [])
    monkeypatch.setattr(app_mod, "_call_openai_streaming", lambda *a, **k: {
        "content": [{"type": "text", "text": "ok"}], "usage": {}, "stop_reason": "end_turn"})
    msgs = [{"role": "user", "content": "hello"}, {"role": "assistant", "content": "hi"},
            {"role": "user", "content": "now review this diff for bugs"}]
    app_mod.call_openai_compatible(msgs, "sys")
    assert asked and "hello" in asked[-1] and "review this diff" in asked[-1]


# --- receipts --host with a key pinned in config -------------------------------------------------

def test_a_config_pinned_gateway_key_is_found_by_host(app_mod, monkeypatch):
    from wolfgang.plugins import malgra
    key = "ab" * 32
    monkeypatch.setattr(app_mod, "get_custom_models", lambda: [
        {"name": "g1", "backend": "malgra", "endpoint": "https://gw.example.com",
         "malgra_instance_pubkey": key},
        {"name": "other", "backend": "openai", "endpoint": "https://gw.example.com",
         "malgra_instance_pubkey": "cd" * 32}])
    assert malgra.pinned_instance_pubkey("gw.example.com") == key
    assert malgra.pinned_instance_pubkey("elsewhere.example.com") is None


# --- control files, sandbox, guard ---------------------------------------------------------------

def test_kept_receipts_are_a_control_file(app_mod):
    from pathlib import Path
    assert app_mod._control_file_target(Path(app_mod.WOLFGANG_HOME) / "receipts.jsonl")


def test_keygen_names_the_launcher_id_the_vouchers_carry(monkeypatch, capsys, tmp_path):
    from wolfgang.sandbox import __main__ as sb, voucher
    monkeypatch.setattr(voucher, "launcher_key_path", lambda: tmp_path / "launcher.key")
    assert sb.main(["keygen"]) == 0
    out = capsys.readouterr().out
    assert "[policy.sandbox.launchers.default]" in out and "host-1" not in out
    assert "malgra" not in out.lower().replace("malgra.toml", "")


def test_guard_init_keeps_an_existing_key(tmp_path, capsys):
    from wolfgang.guard import __main__ as guard
    d = tmp_path / "g"
    assert guard.main(["init", "--dir", str(d)]) == 0
    before = (d / "guard_key.pem").read_bytes()
    assert guard.main(["init", "--dir", str(d)]) == 1
    assert "already exists" in capsys.readouterr().err
    assert (d / "guard_key.pem").read_bytes() == before


def test_a_profile_naming_an_unwired_proxy_is_refused_when_validated():
    import copy
    from wolfgang.sandbox import profiles
    p = copy.deepcopy(profiles.DEFAULTS)
    p["network"].update(mode="proxy", proxy_impl="malgra", egress_allow=["api.openai.com"])
    errs = profiles.validate(p)
    assert any("proxy_impl" in e for e in errs)


# --- provider add: local runtimes elsewhere, and a first model --------------------------------------

class _Ctx:
    tui_active = False

    def __init__(self):
        self.lines = []

    def status(self, msg, level=""):
        self.lines.append(msg)

    def refresh_header(self):
        pass


def test_a_local_runtime_on_another_host_stays_keyless(app_mod, monkeypatch):
    app_mod._wolfgang_config = {"custom_models": []}
    monkeypatch.setattr(app_mod, "save_wolfgang_config", lambda *a, **k: None, raising=False)
    monkeypatch.setattr(onboard, "_probe_local", lambda cat: True)
    monkeypatch.setattr(onboard, "_list_local_models", lambda cat, name: ["qwen-coder"])
    onboard.add_provider("vllm", _Ctx(), model="qwen-coder", yes=True,
                         endpoint="http://gpu-box.lan:8000/v1")
    cm = app_mod.get_custom_model("qwen-coder")
    assert cm["backend"] == "local" and cm["endpoint"] == "http://gpu-box.lan:8000/v1"
    onboard.add_provider("vllm", _Ctx(), model="qwen-coder", yes=True, entry_name="here")
    assert app_mod.get_custom_model("here")["backend"] == "openai"   # localhost: unchanged


def test_the_shell_command_selects_the_first_model_of_a_fresh_install(app_mod, monkeypatch):
    app_mod._wolfgang_config = {"custom_models": []}
    monkeypatch.setattr(app_mod, "save_wolfgang_config", lambda *a, **k: None, raising=False)
    monkeypatch.setattr(app_mod, "MODEL", "", raising=False)
    monkeypatch.setattr(onboard, "_resolve_key", lambda cat, ctx: True)
    ctx = _Ctx()
    onboard.add_provider("groq", ctx, model="openai/gpt-oss-120b", yes=True)
    assert app_mod.get_current_model() == "gpt-oss-120b"
    assert any("model set to gpt-oss-120b" in line for line in ctx.lines)


# --- memory_write through the tool registry -------------------------------------------------------

def test_memory_write_works_when_the_model_calls_it(app_mod):
    out = app_mod.run_tool("memory_write", {"text": "the build runs with pixi run test", "scope": "global"})
    assert "TypeError" not in out and out.startswith("Saved"), out
    assert app_mod.memory_write_tool(text="keyword form still works").startswith("Saved")


# --- the plain REPL asks before a gated tool runs -------------------------------------------------

class _Tty:
    def __init__(self, tty): self._tty = tty
    def isatty(self): return self._tty


@pytest.mark.parametrize("answer,decision", [("y", "allow_once"), ("s", "allow_session"),
                                             ("a", "allow_always"), ("n", "deny"), ("", "deny")])
def test_the_repl_asks_before_a_gated_tool(app_mod, monkeypatch, capsys, answer, decision):
    monkeypatch.setattr(app_mod.sys, "stdin", _Tty(True))
    monkeypatch.setattr("builtins.input", lambda *_: answer)
    assert app_mod._repl_approval_handler("bash", {"command": "ls -la"}, []) == decision
    assert "ls -la" in capsys.readouterr().out


def test_the_repl_offers_only_once_for_a_query_reading_files(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod.sys, "stdin", _Tty(True))
    monkeypatch.setattr("builtins.input", lambda *_: "a")
    keys = [{"reads_files": True}]
    assert app_mod._repl_approval_handler("lakesh_query", {"sql": "select 1"}, keys) == "deny"


def test_without_a_terminal_the_repl_denies(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod.sys, "stdin", _Tty(False))
    monkeypatch.setattr("builtins.input", lambda *_: (_ for _ in ()).throw(AssertionError("asked")))
    assert app_mod._repl_approval_handler("bash", {"command": "ls"}, []) == "deny"
