"""run_tool now delegates to ToolExecutor — lock in the behavior
that was previously inline (plan-mode block, approval gate, special routing)."""
import json

import pytest


def test_plan_mode_blocks_mutating_tools(app_mod, monkeypatch, tmp_path):
    monkeypatch.setattr(app_mod, "_plan_mode_active", True, raising=False)
    cases = [
        ("write", {"path": str(tmp_path / "x"), "content": "y"}),
        ("edit", {"path": str(tmp_path / "x"), "old": "a", "new": "b"}),
        ("bash", {"cmd": "echo hi"}),
    ]
    for tool, args in cases:
        out = app_mod.run_tool(tool, args)
        assert "blocked in plan mode" in out, (tool, out)


def test_plan_mode_allows_read(app_allow, monkeypatch, tmp_path):
    f = tmp_path / "ok.txt"
    f.write_text("hello\n")
    monkeypatch.setattr(app_allow, "_plan_mode_active", True, raising=False)
    out = app_allow.run_tool("read", {"path": str(f)})
    assert "hello" in out  # read is not plan-blocked


def test_task_list_routes_to_special(app_mod):
    out = app_mod.run_tool("task_list", {})
    json.loads(out)  # valid JSON array/string


def test_unknown_skill_errors(app_mod):
    out = app_mod.run_tool("skill", {"command": "definitely-not-a-skill"})
    assert out.startswith("error")


def test_write_then_read_roundtrip_under_approval(app_allow, tmp_path):
    target = tmp_path / "out.txt"
    w = app_allow.run_tool("write", {"path": str(target), "content": "written\n"})
    assert not w.startswith("error"), w
    assert target.read_text() == "written\n"


def test_write_denied_without_handler(app_mod, tmp_path):
    out = app_mod.run_tool("write", {"path": str(tmp_path / "z.txt"), "content": "no"})
    assert out == "error: user denied"
    assert not (tmp_path / "z.txt").exists()


def test_param_map_translates_server_names(app_allow, tmp_path):
    # Agent API style param names (file_path) must map to local (path).
    f = tmp_path / "p.txt"
    f.write_text("data\n")
    out = app_allow.run_tool("read", {"file_path": str(f)})
    assert "data" in out
