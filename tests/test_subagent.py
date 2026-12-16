"""Subagents: scoped delegation with restricted tools, depth + step caps."""


def test_run_subagent_returns_summary(app_mod, monkeypatch):
    monkeypatch.setattr(
        app_mod, "route_inference",
        lambda messages, sys, **k: {"content": [{"type": "text", "text": "done: found 3 files"}],
                                    "stop_reason": "end_turn"},
    )
    out = app_mod.run_subagent("find files")
    assert "found 3 files" in out


def test_subagent_refuses_disallowed_tool(app_mod, monkeypatch):
    calls = {"n": 0}

    def fake(messages, sys, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"content": [{"type": "tool_use", "name": "write", "input": {}, "id": "1"}],
                    "stop_reason": "tool_use"}
        return {"content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn"}

    monkeypatch.setattr(app_mod, "route_inference", fake)
    events = []
    out = app_mod.run_subagent("do", allowed_tools=["read"],
                               on_event=lambda n, r: events.append((n, r)))
    assert any(n == "write" and "not permitted" in r for n, r in events)
    assert out == "ok"


def test_subagent_runs_allowed_tool(app_allow, monkeypatch, tmp_path):
    f = tmp_path / "a.txt"
    f.write_text("hi there\n")
    calls = {"n": 0}

    def fake(messages, sys, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"content": [{"type": "tool_use", "name": "read",
                                 "input": {"path": str(f)}, "id": "1"}], "stop_reason": "tool_use"}
        return {"content": [{"type": "text", "text": "read complete"}], "stop_reason": "end_turn"}

    monkeypatch.setattr(app_allow, "route_inference", fake)
    seen = []
    out = app_allow.run_subagent("read it", allowed_tools=["read"],
                                 on_event=lambda n, r: seen.append(r))
    assert any("hi there" in r for r in seen)
    assert out == "read complete"


def test_subagent_respects_step_cap(app_mod, monkeypatch):
    calls = {"n": 0}

    def fake(messages, sys, **k):
        calls["n"] += 1
        return {"content": [{"type": "tool_use", "name": "glob",
                             "input": {"pattern": "*"}, "id": str(calls["n"])}], "stop_reason": "tool_use"}

    monkeypatch.setattr(app_mod, "route_inference", fake)
    app_mod.run_subagent("loop forever", max_steps=3)
    assert calls["n"] == 3  # capped


def test_subagent_depth_limit(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "_subagent_depth", app_mod._SUBAGENT_MAX_DEPTH, raising=False)
    assert "nesting limit" in app_mod.run_subagent("x")


def test_subagent_tool_missing_prompt(app_mod):
    assert app_mod.subagent_tool({}).startswith("error")


def test_subagent_tool_registered_for_rest_not_agent(app_mod):
    rest = {t["tool_spec"]["name"] for t in app_mod.make_tool_schema()}
    agent = {t["tool_spec"]["name"] for t in app_mod.make_agent_tool_schema()}
    assert "subagent" in rest        # local/REST models can call it
    assert "subagent" not in agent   # Agent API uses its server-side task tool
