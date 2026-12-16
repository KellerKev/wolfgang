"""Skill knowledge: parse *.knowledge.md and index into the graph."""
from pathlib import Path

import pytest

from wolfgang.engine import skill_knowledge as sk
from wolfgang.plugins.zettel_memory import build_memory_backend, HAS_ZETTEL

KFILE = """# Knowledge: Demo

---
domain: demo
relates-to: [other]
---

## Entry: Alpha

```yaml
id: alpha
importance: 0.9
tags: [a, b]
connects-to: [beta]
```

Alpha is the first fact about pixi builds.

## Entry: Beta

```yaml
id: beta
importance: 0.7
tags: [b]
```

Beta is the second fact about Textual UI.
"""


def _mk_skill(tmp_path, body=KFILE):
    base = tmp_path / "demo-skill"
    (base / "knowledge").mkdir(parents=True)
    (base / "SKILL.md").write_text("---\nname: demo-skill\n---\n# Demo\ninstructions")
    (base / "knowledge" / "facts.knowledge.md").write_text(body)
    return base


def test_parse_knowledge_entries(tmp_path):
    base = _mk_skill(tmp_path)
    entries = sk.parse_knowledge_file(base / "knowledge" / "facts.knowledge.md")
    assert [e["id"] for e in entries] == ["alpha", "beta"]
    assert entries[0]["importance"] == 0.9
    assert entries[0]["tags"] == ["a", "b"]
    assert entries[0]["connects_to"] == ["beta"]
    assert "pixi builds" in entries[0]["content"]


def test_parse_file_without_entries_is_single(tmp_path):
    base = _mk_skill(tmp_path, body="# Just prose\n\nSome facts here, no entry headers.")
    entries = sk.parse_knowledge_file(base / "knowledge" / "facts.knowledge.md")
    assert len(entries) == 1 and "Some facts here" in entries[0]["content"]


def test_discover_knowledge_files(tmp_path):
    base = _mk_skill(tmp_path)
    files = sk.discover_knowledge_files(base)
    assert len(files) == 1 and files[0].name == "facts.knowledge.md"
    assert sk.discover_knowledge_files(tmp_path / "no-knowledge") == []


@pytest.mark.skipif(not HAS_ZETTEL, reason="zettelkasten-memory not installed")
def test_index_and_recall(tmp_path):
    base = _mk_skill(tmp_path)
    backend = build_memory_backend(persist_dir=str(tmp_path / "z"), embed_provider="tfidf")
    n = sk.index_skill_knowledge(backend, "demo-skill", base)
    assert n == 2
    hits = backend.search("skill:demo-skill", "Textual UI fact")
    assert hits and "Beta" in hits[0]["content"]


def test_index_noop_without_backend(tmp_path):
    base = _mk_skill(tmp_path)
    from wolfgang.plugins.zettel_memory import NullMemoryBackend
    assert sk.index_skill_knowledge(NullMemoryBackend(), "demo-skill", base) == 0


def test_skill_has_knowledge_flag(tmp_path):
    from wolfgang.core.skills import load_skills_from_paths
    base = _mk_skill(tmp_path)
    sd = load_skills_from_paths([str(base)])[0]
    assert sd.has_knowledge is True


def test_shipped_knowledge_files_parse():
    repo_skills = Path(__file__).resolve().parent.parent / "wolfgang" / "skills"
    kfiles = list(repo_skills.glob("*/knowledge/*.knowledge.md"))
    assert kfiles, "expected shipped knowledge files"
    for f in kfiles:
        entries = sk.parse_knowledge_file(f)
        assert entries, f"{f} produced no entries"
        for e in entries:
            assert e["id"] and e["title"] and e["content"]
            assert 0.0 <= e["importance"] <= 1.0

