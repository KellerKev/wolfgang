"""Behaviour fixes after 0.1.1: listing and searching outside the project need read permission,
Ctrl+P never turns bypass on."""
import pytest


@pytest.fixture
def proj(bash_gate, tmp_path, monkeypatch):
    project = tmp_path / "project"
    (project / "src").mkdir(parents=True)
    (project / "src" / "a.py").write_text("needle = 1\n")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "notes.txt").write_text("needle outside\n")
    monkeypatch.chdir(project)
    bash_gate.set_approval_handler(None)
    yield bash_gate, project, outside
    bash_gate.set_approval_handler(None)


def test_search_inside_the_project_needs_no_approval(proj):
    app, project, _ = proj
    assert "needle = 1" in app.run_tool("grep", {"pattern": "needle"})
    assert "a.py" in app.run_tool("glob", {"pattern": "**/*.py"})
    assert "src/" in app.run_tool("ls", {})


@pytest.mark.parametrize("tool,args", [
    ("grep", {"pattern": "needle", "path": "OUT"}),
    ("ls", {"path": "OUT"}),
    ("ls", {"path": ".."}),
    ("glob", {"pattern": "OUT/*"}),
    ("glob", {"pattern": "*.txt", "path": "OUT"}),
    ("glob", {"pattern": "../outside/*.txt"}),
])
def test_search_outside_the_project_asks_like_read(proj, tool, args):
    app, _, outside = proj
    args = {k: v.replace("OUT", str(outside)) for k, v in args.items()}
    assert app.run_tool(tool, dict(args)) == "error: user denied"      # no one to ask: no
    asked = []
    app.set_approval_handler(lambda name, a, keys: asked.append(keys) or "allow_once")
    out = app.run_tool(tool, dict(args))
    assert asked and asked[0][0]["type"] == "file_read_dir"
    assert "denied" not in out


def test_a_session_grant_on_the_folder_covers_later_searches(proj):
    app, _, outside = proj
    asked = []
    app.set_approval_handler(lambda name, a, keys: asked.append(1) or "allow_session")
    assert "needle outside" in app.run_tool("grep", {"pattern": "needle", "path": str(outside)})
    assert "notes.txt" in app.run_tool("ls", {"path": str(outside)})
    assert len(asked) == 1


def test_a_glob_climbing_out_after_a_wildcard_is_refused(proj):
    app, _, _ = proj
    out = app.run_tool("glob", {"pattern": "**/../../outside/*"})
    assert out.startswith("error: a glob pattern may not climb out")


def test_each_project_folder_has_its_own_todos(app_mod, tmp_path, monkeypatch):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(); b.mkdir()
    monkeypatch.chdir(a)
    app_mod.run_tool("todo_write", {"todos": [{"content": "fix a", "status": "pending"}]})
    monkeypatch.chdir(b)
    assert app_mod._ctx_tasks.todo_list() == []
    app_mod.run_tool("todo_write", {"todos": [{"content": "fix b", "status": "pending"}]})
    monkeypatch.chdir(a)
    assert [t["content"] for t in app_mod._ctx_tasks.todo_list()] == ["fix a"]


def test_the_records_check_asks_the_gateway_for_its_statement(monkeypatch):
    from wolfgang.plugins import malgra
    cm = {"name": "gw", "backend": "malgra", "endpoint": "https://gw.example/v1", "api_key": "k"}
    key = malgra._statement_key(cm)
    malgra._STATEMENTS.pop(key, None)
    asked = []

    def fake_statement(c):
        asked.append(c["name"])
        malgra._STATEMENTS[key] = (__import__("time").time(), 600,
                                   {"kind": "governance", "audit": {"passes": True}, "_verified": True})
        return malgra._STATEMENTS[key][2]
    monkeypatch.setattr(malgra, "governance_statement", fake_statement)
    try:
        assert malgra.audit_passes_for(cm) is True
        assert malgra.audit_passes_for(cm) is True and asked == ["gw"]     # kept, not asked again
    finally:
        malgra._STATEMENTS.pop(key, None)


def test_ctrl_p_never_turns_bypass_on(app_mod, monkeypatch):
    from wolfgang.ui import tui
    calls = []
    fake = type("A", (), {"_plan_enabled": False, "_add_status": lambda s, *a: calls.append(a[0]),
                          "_refresh_header": lambda s: None,
                          "_switch_mode": tui.WolfgangApp._switch_mode})()
    monkeypatch.setattr(tui.oc, "run_tool", lambda *a, **k: "")
    app_mod.set_bypass_safeguards(False)
    for _ in range(5):
        tui.WolfgangApp.action_cycle_mode(fake)
        assert not app_mod.get_bypass_safeguards()
    app_mod.set_bypass_safeguards(True)
    tui.WolfgangApp.action_cycle_mode(fake)
    assert not app_mod.get_bypass_safeguards()


@pytest.mark.parametrize("name,ok", [("OPENAI_API_KEY", True), ("_X1", True), ("my.key", False),
                                     ("my-key", False), ("1KEY", False), ("SCHLÜSSEL", False)])
def test_injected_secret_names_must_be_variable_names(name, ok):
    from wolfgang.sandbox import profiles
    p = profiles._merge(profiles.DEFAULTS, {"secrets": {"inject": [name]}})
    errs = [e for e in profiles.validate(p) if e.startswith("secrets.inject")]
    assert (not errs) == ok, errs


def _payload_for(app_mod, monkeypatch, entry):
    app_mod._wolfgang_config = {"default_model": entry["name"], "custom_models": [entry]}
    monkeypatch.setattr(app_mod, "MODEL", entry["name"], raising=False)
    seen = {}

    def fake_stream(url, payload, headers, *a, **k):
        seen.update(payload)
        return {"content": [{"type": "text", "text": "ok"}], "usage": {}, "stop_reason": "end_turn"}
    monkeypatch.setattr(app_mod, "_call_openai_streaming", fake_stream)
    app_mod.call_openai_compatible([{"role": "user", "content": "hi"}], "sys")
    return seen


def test_a_reasoning_model_gets_the_parameters_it_accepts(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "get_harness_setting",
                        lambda k: "high" if k == "thinking_effort" else None)
    base = {"name": "g5", "endpoint": "https://api.openai.com/v1", "backend": "openai",
            "model_id": "gpt-5.2", "api_key": "k"}
    p = _payload_for(app_mod, monkeypatch, dict(base, reasoning=True))
    assert "max_tokens" not in p and p["max_completion_tokens"] == 8192
    assert "temperature" not in p and p["reasoning_effort"] == "high"
    p = _payload_for(app_mod, monkeypatch, dict(base, reasoning=True, reasoning_effort="low",
                                                temperature=1))
    assert p["reasoning_effort"] == "low" and p["temperature"] == 1
    p = _payload_for(app_mod, monkeypatch, dict(base, model_id="gpt-4.1"))
    assert p["max_tokens"] == 8192 and "reasoning_effort" not in p and p["temperature"] == 0.7


def test_the_openai_and_groq_presets_mark_their_reasoning_models(app_mod, monkeypatch):
    from wolfgang.plugins.presets import onboard
    app_mod._wolfgang_config = {"custom_models": []}
    monkeypatch.setattr(app_mod, "save_wolfgang_config", lambda *a, **k: None, raising=False)
    monkeypatch.setattr(onboard, "_resolve_key", lambda cat, ctx: True)

    class Ctx:
        tui_active = False
        def status(self, *a, **k): pass

    for preset, mid, reasoning in (("openai", "gpt-5.2", True), ("openai", "o4-mini", True),
                                   ("openai", "gpt-4.1", None), ("groq", "openai/gpt-oss-120b", True),
                                   ("anthropic", "claude-sonnet-5-5", None)):
        onboard.add_provider(preset, Ctx(), model=mid, yes=True, entry_name=f"{preset}-{mid}")
        assert app_mod.get_custom_model(f"{preset}-{mid}").get("reasoning") is reasoning, mid


# --- ollama-cloud, provider show, --recommended, exit codes -------------------------------------

class _Ctx:
    tui_active = False
    def __init__(self): self.lines = []
    def status(self, msg, level=""): self.lines.append(msg)


@pytest.fixture
def fresh(app_mod, monkeypatch):
    from wolfgang.plugins.presets import onboard
    app_mod._wolfgang_config = {"custom_models": []}
    monkeypatch.setattr(app_mod, "save_wolfgang_config", lambda *a, **k: None, raising=False)
    monkeypatch.setattr(app_mod, "MODEL", "", raising=False)
    monkeypatch.setattr(onboard, "_resolve_key", lambda cat, ctx: True)
    return app_mod, onboard


def test_recommended_adds_every_listed_recommended_model(fresh, monkeypatch):
    app, onboard = fresh
    listed = ["glm-5.3", "gpt-oss:120b", "deepseek-v4.1-flash", "some-other"]
    monkeypatch.setattr(onboard, "_list_hosted_models", lambda cat, ctx: listed)
    ctx = _Ctx()
    names = onboard.add_provider("ollama-cloud", ctx, yes=True, recommended=True)
    assert names == ["deepseek-v4.1-flash", "glm-5.3", "gpt-oss-120b"]      # kimi not listed: skipped
    assert any("skipped: kimi-k3.1-pro" in line for line in ctx.lines)
    assert app.get_custom_model("gpt-oss-120b")["reasoning"] is True
    assert app.get_custom_model("glm-5.3")["api_key"] == "${secret:OLLAMA_API_KEY}"
    assert app.get_current_model() == "deepseek-v4.1-flash"


def test_provider_show_prints_key_value_lines(capsys):
    from wolfgang.plugins.presets.__main__ import main
    assert main(["show", "Ollama Cloud"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert "name=ollama-cloud" in out and "kind=hosted" in out and "key_env=OLLAMA_API_KEY" in out
    assert "recommended=glm-5.3" in out
    assert main(["show", "nosuch"]) == 1


def test_the_shell_add_fails_with_exit_1_when_nothing_is_added(app_mod, monkeypatch):
    from wolfgang.plugins.presets import onboard
    from wolfgang.plugins.presets.__main__ import main
    monkeypatch.setattr(onboard, "_resolve_key", lambda cat, ctx: False)      # no key
    assert main(["add", "openai"]) == 1
    assert main(["add", "nosuch"]) == 1


def test_setup_examples_openai_newest_gpt_and_anthropic_three(fresh, monkeypatch):
    app, onboard = fresh
    listings = {
        "openai": ["gpt-4.1", "o3", "gpt-5", "o4-mini", "gpt-5.2", "gpt-5.2-mini", "whisper-1",
                   "text-embedding-3-large", "gpt-image-1"],
        "anthropic": ["claude-haiku-5-5", "claude-opus-5-5", "claude-sonnet-5-5", "claude-3-haiku"],
    }
    from wolfgang.plugins.openai_compat import discovery
    monkeypatch.setattr(discovery, "detect_openai_models",
                        lambda endpoint, headers=None: listings["anthropic" if "anthropic" in endpoint
                                                               else "openai"])
    assert onboard.add_provider("openai", _Ctx(), yes=True, recommended=True) == ["gpt-5.2"]
    assert app.get_custom_model("gpt-5.2")["reasoning"] is True
    assert onboard.add_provider("anthropic", _Ctx(), yes=True, recommended=True) == [
        "claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5"]


def test_newest_first_ranks_versions_properly():
    from wolfgang.plugins.presets import onboard
    ids = ["gpt-4o-2024-08-06", "gpt-5", "gpt-4.1", "gpt-5.2-pro", "gpt-5.2", "gpt-5-2025-08-07",
           "gpt-5.2-mini", "gpt-4o"]
    assert sorted(ids, key=onboard._version_key) == [
        "gpt-5.2", "gpt-5.2-pro", "gpt-5", "gpt-5-2025-08-07", "gpt-4.1", "gpt-4o",
        "gpt-4o-2024-08-06", "gpt-5.2-mini"]


def test_setup_examples_gemini_newest_and_groq_gpt_oss(fresh, monkeypatch):
    app, onboard = fresh
    from wolfgang.plugins.openai_compat import discovery
    listings = {
        "generativelanguage": ["models/gemini-2.5-pro", "models/gemini-3.5-flash",
                               "models/gemini-3.5-flash-lite", "models/text-embedding-004",
                               "models/imagen-4", "models/gemma-3-27b-it"],
        "groq": ["llama-3.3-70b-versatile", "openai/gpt-oss-120b", "whisper-large-v3"],
    }
    monkeypatch.setattr(discovery, "detect_openai_models", lambda endpoint, headers=None: next(
        v for k, v in listings.items() if k in endpoint))
    assert onboard.add_provider("gemini", _Ctx(), yes=True, recommended=True) == ["gemini-3.5-flash"]
    assert onboard.add_provider("groq", _Ctx(), yes=True, recommended=True) == ["gpt-oss-120b"]
    assert app.get_custom_model("gpt-oss-120b")["model_id"] == "openai/gpt-oss-120b"


def test_setup_examples_mistral_and_openrouter(fresh, monkeypatch):
    app, onboard = fresh
    from wolfgang.plugins.openai_compat import discovery
    listings = {
        "openrouter": ["openai/gpt-5.2", "deepseek/deepseek-v4.1-flash", "z-ai/glm-5.3",
                       "moonshotai/kimi-k3.1-pro", "qwen/qwen3-coder-next", "x/other"],
        "mistral": ["mistral-large-latest", "mistral-large-2512", "codestral-2508",
                    "mistral-embed"],
    }
    monkeypatch.setattr(discovery, "detect_openai_models", lambda endpoint, headers=None: next(
        v for k, v in listings.items() if k in endpoint))
    names = onboard.add_provider("openrouter", _Ctx(), yes=True, recommended=True)
    assert [app.get_custom_model(n)["model_id"] for n in names] == [
        "deepseek/deepseek-v4.1-flash", "z-ai/glm-5.3", "moonshotai/kimi-k3.1-pro",
        "qwen/qwen3-coder-next"]
    assert app.get_custom_model(names[0])["context_window"] == 1048576
    names = onboard.add_provider("mistral", _Ctx(), yes=True, recommended=True)
    assert [app.get_custom_model(n)["model_id"] for n in names] == ["mistral-large-latest"]


def test_recommended_falls_back_to_newest_listed(fresh, monkeypatch):
    """When none of a preset's recommended models is offered any more, --recommended adds the
    newest one the provider lists instead of nothing."""
    app, onboard = fresh
    from wolfgang.plugins.openai_compat import discovery
    monkeypatch.setattr(discovery, "detect_openai_models", lambda endpoint, headers=None: [
        "mistral-small-latest", "mistral-large-2512", "mistral-large-4-0", "mistral-embed"])
    ctx = _Ctx()
    names = onboard.add_provider("mistral", ctx, yes=True, recommended=True)
    assert [app.get_custom_model(n)["model_id"] for n in names] == ["mistral-large-4-0"]
    said = " ".join(ctx.lines)
    assert "skipped: mistral-large-latest" in said and "instead" in said
