"""Three-tier skills: mandatory / enabled / disabled + cross-skill loading."""
from wolfgang.core.skills import load_skills_from_paths


def _mk(tmp_path, name, body="do the thing", frontmatter=""):
    d = tmp_path / name
    d.mkdir()
    fm = f"---\n{frontmatter}\n---\n" if frontmatter else ""
    (d / "SKILL.md").write_text(f"{fm}# {name}\n{body}\n")
    return str(d)


def test_frontmatter_parses_states_and_requires(tmp_path):
    p = _mk(tmp_path, "alpha", frontmatter="name: alpha\nmandatory: true\nrequires:\n  - beta\n  - gamma")
    sk = load_skills_from_paths([p])[0]
    assert sk.is_required is True
    assert sk.enabled is True
    assert sk.requires == ("beta", "gamma")


def test_disabled_frontmatter(tmp_path):
    p = _mk(tmp_path, "off", frontmatter="name: off\nenabled: false")
    sk = load_skills_from_paths([p])[0]
    assert sk.enabled is False


def _wire(app_mod, monkeypatch, defs):
    monkeypatch.setattr(app_mod, "_cached_skill_defs", None, raising=False)
    monkeypatch.setattr(app_mod, "_load_skill_defs", lambda: defs)


def test_partitioning(app_mod, monkeypatch, tmp_path):
    defs = load_skills_from_paths([
        _mk(tmp_path, "must", frontmatter="name: must\nmandatory: true"),
        _mk(tmp_path, "opt", frontmatter="name: opt"),
        _mk(tmp_path, "gone", frontmatter="name: gone\nenabled: false"),
    ])
    _wire(app_mod, monkeypatch, defs)
    assert [s.name for s in app_mod.get_mandatory_skills()] == ["must"]
    assert [s.name for s in app_mod.get_loadable_skills()] == ["opt"]
    # mandatory always injected regardless of message text
    assert [s.name for s in app_mod._select_required_skills("anything")] == ["must"]


def test_disabled_skill_refused_by_tool(app_mod, monkeypatch, tmp_path):
    defs = load_skills_from_paths([_mk(tmp_path, "gone", frontmatter="name: gone\nenabled: false")])
    _wire(app_mod, monkeypatch, defs)
    out = app_mod.run_tool("skill", {"command": "gone"})
    assert "disabled" in out


def test_load_pulls_in_requires(app_mod, monkeypatch, tmp_path):
    defs = load_skills_from_paths([
        _mk(tmp_path, "parent", body="parent body", frontmatter="name: parent\nrequires:\n  - child"),
        _mk(tmp_path, "child", body="child body", frontmatter="name: child"),
    ])
    _wire(app_mod, monkeypatch, defs)
    out = app_mod.run_tool("skill", {"command": "parent"})
    assert "parent body" in out and "child body" in out
    assert "Required skill: child" in out


def test_execute_grants_skill_tool(app_mod, monkeypatch, tmp_path):
    defs = load_skills_from_paths([_mk(tmp_path, "worker", frontmatter="name: worker\nallowed-tools:\n  - read")])
    _wire(app_mod, monkeypatch, defs)
    captured = {}
    monkeypatch.setattr(app_mod, "run_subagent",
                        lambda prompt, *, allowed_tools=None, **k: captured.update(allowed=allowed_tools) or "ok")
    app_mod.run_tool("skill", {"command": "worker", "prompt": "go"})
    assert "read" in captured["allowed"] and "skill" in captured["allowed"]


def test_set_skill_state_persists(app_mod, monkeypatch, tmp_path):
    monkeypatch.setattr(app_mod, "WOLFGANG_HOME", tmp_path, raising=False)
    assert app_mod.set_skill_state("foo", "disabled") == "disabled"
    import json
    cfg = json.loads((tmp_path / "extensions" / "skills.json").read_text())
    assert "foo" in cfg["disabled"]
