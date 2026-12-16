"""Model roles ([roles] in config): resolver semantics, per-call override
threading (contextvar), consumers (subagent/compaction), orchestrator mode.

A role changes ONLY the serving model — never the tool set or permissions."""
import threading

import pytest


def _cfg(app, roles=None, custom_models=None, harness=None, default_model="default-model"):
    cfg = {
        "default_model": default_model,
        "custom_models": custom_models if custom_models is not None else [],
    }
    if roles is not None:
        cfg["roles"] = roles
    if harness is not None:
        cfg["harness"] = harness
    app._wolfgang_config = cfg
    return cfg


CUSTOM = [
    {"name": "big-model", "endpoint": "https://x.example/v1", "backend": "openai",
     "model_id": "big", "tools": True},
    {"name": "small-fast", "endpoint": "http://localhost:11434/v1", "backend": "ollama",
     "model_id": "small", "tools": True},
    {"name": "sealed", "endpoint": "https://mg.example", "backend": "malgra",
     "model_id": "sealed", "tools": True},
]


@pytest.fixture
def roles_app(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "MODEL", "", raising=False)
    monkeypatch.setattr(app_mod, "_warned_roles", set(), raising=False)
    return app_mod


# --- resolver -----------------------------------------------------------------

def test_no_roles_table_is_noop(roles_app):
    _cfg(roles_app, custom_models=CUSTOM)
    assert roles_app.get_roles() == {}
    assert roles_app.resolve_role_model("architect") is None


def test_resolve_role_to_custom_model(roles_app):
    _cfg(roles_app, roles={"architect": "big-model"}, custom_models=CUSTOM)
    assert roles_app.resolve_role_model("architect") == "big-model"


def test_resolve_unknown_role_returns_none(roles_app):
    _cfg(roles_app, roles={"architect": "big-model"}, custom_models=CUSTOM)
    assert roles_app.resolve_role_model("plumber") is None


def test_resolve_role_missing_model_falls_back(roles_app):
    _cfg(roles_app, roles={"architect": "ghost"}, custom_models=CUSTOM)
    assert roles_app.resolve_role_model("architect") is None
    assert "architect" in roles_app._warned_roles  # warned once


def test_model_env_pin_disables_roles(roles_app, monkeypatch):
    _cfg(roles_app, roles={"architect": "big-model"}, custom_models=CUSTOM)
    monkeypatch.setattr(roles_app, "MODEL", "pinned-model", raising=False)
    assert roles_app.resolve_role_model("architect") is None


def test_set_role_unset_role_roundtrip(roles_app):
    _cfg(roles_app, custom_models=CUSTOM)
    ok, msg = roles_app.set_role("reviewer", "small-fast")
    assert ok
    assert roles_app.get_roles() == {"reviewer": "small-fast"}
    assert roles_app.WOLFGANG_CONFIG.exists()
    assert roles_app.unset_role("reviewer")
    assert roles_app.get_roles() == {}
    assert not roles_app.unset_role("reviewer")


def test_set_role_refuses_unknown_model(roles_app):
    _cfg(roles_app, custom_models=CUSTOM)
    ok, msg = roles_app.set_role("reviewer", "ghost")
    assert not ok and "unknown model" in msg


# --- override threading -------------------------------------------------------

class _RecordingProvider:
    def __init__(self, app, fail=False):
        self.app = app
        self.fail = fail
        self.seen_models = []

    def generate(self, messages, system_prompt, **k):
        self.seen_models.append(self.app.get_current_model())
        if self.fail:
            raise RuntimeError("boom")
        return {"content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn"}


def test_route_inference_override_reaches_provider(roles_app, monkeypatch):
    _cfg(roles_app, custom_models=CUSTOM)
    prov = _RecordingProvider(roles_app)
    monkeypatch.setattr(roles_app, "select_provider", lambda **k: prov)
    roles_app.route_inference([{"role": "user", "content": "x"}], "", model="big-model")
    assert prov.seen_models == ["big-model"]
    # Reset after the call: back to the config default.
    assert roles_app.get_current_model() == "default-model"


def test_route_inference_no_override_unchanged(roles_app, monkeypatch):
    _cfg(roles_app, custom_models=CUSTOM)
    prov = _RecordingProvider(roles_app)
    monkeypatch.setattr(roles_app, "select_provider", lambda **k: prov)
    roles_app.route_inference([{"role": "user", "content": "x"}], "")
    assert prov.seen_models == ["default-model"]


def test_override_resets_on_provider_exception(roles_app, monkeypatch):
    _cfg(roles_app, custom_models=CUSTOM, harness={"retry_attempts": 1})
    prov = _RecordingProvider(roles_app, fail=True)
    monkeypatch.setattr(roles_app, "select_provider", lambda **k: prov)
    with pytest.raises(RuntimeError):
        roles_app.route_inference([{"role": "user", "content": "x"}], "", model="big-model")
    assert roles_app.get_current_model() == "default-model"


def test_route_inference_selects_custom_provider_for_override(roles_app, monkeypatch):
    """Default model is NOT custom; the override IS — provider selection must
    see is_custom=True (the token is set before select_provider)."""
    _cfg(roles_app, custom_models=CUSTOM)
    seen = {}

    def fake_select(**kw):
        seen.update(kw)
        return _RecordingProvider(roles_app)

    monkeypatch.setattr(roles_app, "select_provider", fake_select)
    roles_app.route_inference([{"role": "user", "content": "x"}], "", model="big-model")
    assert seen["is_custom"] is True


def test_malgra_role_keeps_malgra_transport(roles_app, monkeypatch):
    """A role pointing at a malgra-backend model keeps the malgra transport
    (attestation path) inside the override's dynamic extent."""
    _cfg(roles_app, custom_models=CUSTOM)
    transports = []

    class _P:
        def generate(self, messages, system_prompt, **k):
            transports.append(roles_app.get_custom_model_transport())
            return {"content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn"}

    monkeypatch.setattr(roles_app, "select_provider", lambda **k: _P())
    roles_app.route_inference([{"role": "user", "content": "x"}], "", model="sealed")
    assert transports == ["malgra"]


def test_override_thread_isolation(roles_app, monkeypatch):
    _cfg(roles_app, custom_models=CUSTOM)
    inside = threading.Event()
    release = threading.Event()
    results = {}

    class _Blocking:
        def generate(self, messages, system_prompt, **k):
            inside.set()
            release.wait(timeout=5)
            results["worker"] = roles_app.get_current_model()
            return {"content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn"}

    monkeypatch.setattr(roles_app, "select_provider", lambda **k: _Blocking())
    t = threading.Thread(
        target=lambda: roles_app.route_inference([{"role": "user", "content": "x"}], "",
                                                 model="big-model"),
        daemon=True)
    t.start()
    assert inside.wait(timeout=5)
    # Main thread is NOT affected by the worker's override.
    results["main"] = roles_app.get_current_model()
    release.set()
    t.join(timeout=5)
    assert results["main"] == "default-model"
    assert results["worker"] == "big-model"


# --- consumers ----------------------------------------------------------------

def test_subagent_role_passes_model_override(roles_app, monkeypatch):
    _cfg(roles_app, roles={"architect": "big-model"}, custom_models=CUSTOM)
    captured = {}

    def fake(messages, sys, **k):
        captured.update(k)
        return {"content": [{"type": "text", "text": "done"}], "stop_reason": "end_turn"}

    monkeypatch.setattr(roles_app, "route_inference", fake)
    out = roles_app.run_subagent("design it", role="architect")
    assert captured.get("model") == "big-model"
    assert out.startswith("[subagent general-purpose · role=architect · model=big-model]")


def test_subagent_no_roles_no_override(roles_app, monkeypatch):
    _cfg(roles_app, custom_models=CUSTOM)
    captured = {}

    def fake(messages, sys, **k):
        captured.update(k)
        return {"content": [{"type": "text", "text": "done"}], "stop_reason": "end_turn"}

    monkeypatch.setattr(roles_app, "route_inference", fake)
    out = roles_app.run_subagent("task", role="architect")  # role not configured
    assert captured.get("model") is None
    assert out == "done"  # no audit header when not overridden


def test_subagent_label_doubles_as_role_key(roles_app, monkeypatch):
    _cfg(roles_app, roles={"Explore": "small-fast"}, custom_models=CUSTOM)
    captured = {}

    def fake(messages, sys, **k):
        captured.update(k)
        return {"content": [{"type": "text", "text": "found"}], "stop_reason": "end_turn"}

    monkeypatch.setattr(roles_app, "route_inference", fake)
    roles_app.run_subagent("look around", label="Explore")
    assert captured.get("model") == "small-fast"


def test_subagent_role_does_not_escalate_tools(roles_app, monkeypatch):
    """The role changes the model only: a disallowed tool is still refused."""
    _cfg(roles_app, roles={"coder": "big-model"}, custom_models=CUSTOM)
    calls = {"n": 0}

    def fake(messages, sys, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"content": [{"type": "tool_use", "name": "write", "input": {}, "id": "1"}],
                    "stop_reason": "tool_use"}
        return {"content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn"}

    monkeypatch.setattr(roles_app, "route_inference", fake)
    events = []
    roles_app.run_subagent("do", allowed_tools=["read"], role="coder",
                           on_event=lambda n, r: events.append((n, r)))
    assert any(n == "write" and "not permitted" in r for n, r in events)


def test_subagent_tool_role_param_and_alias(roles_app, monkeypatch):
    _cfg(roles_app, roles={"coder": "big-model"}, custom_models=CUSTOM)
    captured = {}

    def fake_run(prompt, **k):
        captured.update(k)
        return "ok"

    monkeypatch.setattr(roles_app, "run_subagent", fake_run)
    roles_app.subagent_tool({"prompt": "x", "role": "coder"})
    assert captured.get("role") == "coder"
    # PARAM_MAP maps persona/model_role -> role for models that guess names.
    assert roles_app.PARAM_MAP["subagent"]["persona"] == "role"
    assert roles_app.PARAM_MAP["subagent"]["model_role"] == "role"


def test_compaction_uses_summarizer_role(roles_app, monkeypatch):
    _cfg(roles_app, roles={"summarizer": "small-fast"}, custom_models=CUSTOM)
    captured = {}

    def fake(messages, sys, **k):
        captured.update(k)
        return {"content": [{"type": "text", "text": "summary"}], "stop_reason": "end_turn"}

    monkeypatch.setattr(roles_app, "route_inference", fake)
    out = roles_app._compaction_summarize("long transcript")
    assert captured.get("model") == "small-fast"
    assert "summary" in out


def test_compaction_summarizer_falls_back_on_error(roles_app, monkeypatch):
    _cfg(roles_app, roles={"summarizer": "small-fast"}, custom_models=CUSTOM)
    seen = []

    def fake(messages, sys, **k):
        seen.append(k.get("model"))
        if k.get("model"):
            raise RuntimeError("window too small")
        return {"content": [{"type": "text", "text": "summary"}], "stop_reason": "end_turn"}

    monkeypatch.setattr(roles_app, "route_inference", fake)
    out = roles_app._compaction_summarize("long transcript")
    assert seen == ["small-fast", None]
    assert "summary" in out


# --- orchestrator mode ----------------------------------------------------------

def test_orchestrator_default_off(roles_app):
    _cfg(roles_app, roles={"orchestrator": "big-model"}, custom_models=CUSTOM)
    assert roles_app.HARNESS_DEFAULTS["orchestrator"] is False
    assert roles_app.top_level_model_override() is None


def test_orchestrator_override_and_guidance(roles_app):
    _cfg(roles_app, roles={"orchestrator": "big-model", "coder": "small-fast"},
         custom_models=CUSTOM, harness={"orchestrator": True})
    assert roles_app.top_level_model_override() == "big-model"
    guidance = roles_app.harness_prompt_guidance()
    assert "ORCHESTRATOR MODE" in guidance
    assert "coder→small-fast" in guidance  # roles advertisement


def test_orchestrator_on_without_role_is_guidance_only(roles_app):
    _cfg(roles_app, custom_models=CUSTOM, harness={"orchestrator": True})
    assert roles_app.top_level_model_override() is None
    assert "ORCHESTRATOR MODE" in roles_app.harness_prompt_guidance()


def test_no_roles_no_guidance(roles_app):
    _cfg(roles_app, custom_models=CUSTOM)
    guidance = roles_app.harness_prompt_guidance()
    assert "Model roles configured" not in guidance
    assert "ORCHESTRATOR MODE" not in guidance


# --- /role command surface -------------------------------------------------------

def test_role_command_list_set_unset(roles_app):
    _cfg(roles_app, custom_models=CUSTOM)
    handled, out = roles_app._role_command("/roles")
    assert handled and "No model roles" in out
    handled, out = roles_app._role_command("/role set architect big-model")
    assert handled and "architect" in out
    handled, out = roles_app._role_command("/roles")
    assert "big-model" in out
    handled, out = roles_app._role_command("/role unset architect")
    assert handled and "removed" in out


def test_role_command_run(roles_app, monkeypatch):
    _cfg(roles_app, roles={"reviewer": "small-fast"}, custom_models=CUSTOM)
    captured = {}

    def fake_run(prompt, **k):
        captured["prompt"] = prompt
        captured.update(k)
        return "review done"

    monkeypatch.setattr(roles_app, "run_subagent", fake_run)
    handled, out = roles_app._role_command("/role run reviewer check the diff please")
    assert handled and out == "review done"
    assert captured["prompt"] == "check the diff please"
    assert captured["role"] == "reviewer"
