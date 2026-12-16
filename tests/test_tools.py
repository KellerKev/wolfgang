"""Tool dispatch + schema tests .

These lock in the current behavior so the registry/executor migration
can be proven non-regressive.
"""
import json


def test_read_tool_returns_file_contents(app_allow, tmp_path):
    f = tmp_path / "hello.txt"
    f.write_text("line one\nline two\n")
    out = app_allow.run_tool("read", {"path": str(f)})
    assert "line one" in out and "line two" in out


def test_read_denied_without_handler(app_mod, tmp_path):
    # Safe default: file reads are gated; no approval handler -> denied.
    f = tmp_path / "secret.txt"
    f.write_text("data\n")
    out = app_mod.run_tool("read", {"path": str(f)})
    assert out == "error: user denied"


def test_glob_tool_finds_files(app_mod, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)          # inside the project: no approval needed
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "b.py").write_text("y = 2\n")
    out = app_mod.run_tool("glob", {"pattern": "*.py", "path": str(tmp_path)})
    assert "a.py" in out and "b.py" in out


def test_grep_tool_matches(app_mod, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)          # inside the project: no approval needed
    (tmp_path / "c.py").write_text("needle = 42\n")
    out = app_mod.run_tool("grep", {"pattern": "needle", "path": str(tmp_path)})
    assert "needle" in out


def test_unknown_tool_errors(app_mod):
    out = app_mod.run_tool("does_not_exist", {})
    assert out.lower().startswith("error") or "unknown" in out.lower()


def test_tool_catalog_count(app_mod):
    # Core/bundled tools. A dropped-in provider plugin may add its own (gated by
    # _provider_present); code_search comes from code_rag when the memory backend
    # is available. Count only what wolfgang ships.
    # 22 core tools (task_step_add/task_step_done are routed by name, not offered).
    expected = 22 + (1 if "code_search" in app_mod.TOOLS else 0)
    expected += 2 if app_mod._provider_present() else 0  # an active provider plugin's tools
    assert len(app_mod.TOOLS) == expected
    for t in ("subagent", "todo_write", "skill", "recall", "forget",
              "lakesh_query", "lakesh_profiles"):
        assert t in app_mod.TOOLS


def test_schema_is_json_serializable(app_mod):
    # Both schema shapes must be valid JSON payloads.
    json.dumps(app_mod.make_tool_schema())
    json.dumps(app_mod.make_agent_tool_schema())
