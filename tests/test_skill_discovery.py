"""Skill discovery: root-directory expansion + bundled opt-in + shipped skills."""
import json
from pathlib import Path

REPO_SKILLS = Path(__file__).resolve().parent.parent / "wolfgang" / "skills"


def test_root_expansion(app_mod, tmp_path, monkeypatch):
    # A root dir whose subdirs each contain SKILL.md should expand.
    for n in ("a", "b"):
        d = tmp_path / "skills" / n
        d.mkdir(parents=True)
        (d / "SKILL.md").write_text(f"---\nname: {n}\n---\n# {n}\n")
    monkeypatch.setattr(app_mod, "WOLFGANG_HOME", tmp_path, raising=False)
    monkeypatch.setattr(app_mod, "_cached_skill_defs", None, raising=False)
    (tmp_path / "extensions").mkdir(parents=True, exist_ok=True)
    (tmp_path / "extensions" / "skills.json").write_text(
        json.dumps({"paths": [str(tmp_path / "skills")]}))
    names = {s["name"] for s in app_mod.list_configured_skills()}
    assert {"a", "b"} <= names


def test_shipped_skills_present_and_valid():
    from wolfgang.core.skills import load_skills_from_paths
    dirs = [str(p.parent) for p in REPO_SKILLS.glob("*/SKILL.md")]
    skills = load_skills_from_paths(dirs)
    by_name = {s.name: s for s in skills}
    assert "engineering-style" in by_name and by_name["engineering-style"].is_required
    assert "refactor" in by_name
    assert set(by_name["refactor"].requires) == {"code-review", "writing-tests"}
    # Every shipped skill has a name + non-empty description.
    for s in skills:
        assert s.name and s.description
