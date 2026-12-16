"""Executable skills: load instructions or run as a restricted sub-agent."""
from wolfgang.core.skills import SkillDef


def _skill(tmp_path, name="foo", body="# How to foo\nDo foo.", tools=("read",)):
    d = tmp_path / name
    d.mkdir()
    (d / "SKILL.md").write_text(body)
    return SkillDef(name=name, description="", allowed_tools=list(tools), base_path=d)


def test_skill_load_returns_md(app_mod, tmp_path, monkeypatch):
    sd = _skill(tmp_path)
    monkeypatch.setattr(app_mod, "_load_skill_defs", lambda: [sd])
    out = app_mod.run_tool("skill", {"command": "foo"})
    assert "How to foo" in out


def test_skill_execute_runs_restricted_subagent(app_mod, tmp_path, monkeypatch):
    sd = _skill(tmp_path, name="searcher", body="Search the codebase.", tools=("Grep", "Glob"))
    monkeypatch.setattr(app_mod, "_load_skill_defs", lambda: [sd])
    captured = {}

    def fake_subagent(prompt, *, allowed_tools=None, system_prompt=None, label=None, **k):
        captured.update(allowed=allowed_tools, sys=system_prompt, label=label, prompt=prompt)
        return "did the search"

    monkeypatch.setattr(app_mod, "run_subagent", fake_subagent)
    out = app_mod.run_tool("skill", {"command": "searcher", "prompt": "find TODOs"})
    assert out == "did the search"
    # normalized to our tool names; the skill tool is always granted too
    assert captured["allowed"][:2] == ["grep", "glob"]
    assert "skill" in captured["allowed"]
    assert "Search the codebase" in captured["sys"]
    assert captured["label"] == "skill:searcher"
    assert captured["prompt"] == "find TODOs"


def test_skill_unknown(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "_load_skill_defs", lambda: [])
    assert app_mod.run_tool("skill", {"command": "nope"}).startswith("error")


def test_skill_in_local_schema(app_mod):
    rest = {t["tool_spec"]["name"] for t in app_mod.make_tool_schema()}
    openai = {t["function"]["name"] for t in app_mod.build_openai_schema(app_mod.REGISTRY)}
    assert "skill" in rest and "skill" in openai
