"""Trigger-based skill auto-selection, knowledge auto-recall, clarify fallback,
and the YAML block-scalar frontmatter fix."""
from types import SimpleNamespace

import pytest

from wolfgang.core.skills import _parse_frontmatter, _extract_triggers


# --- frontmatter block scalars (the root-cause fix) --------------------------

def test_parse_frontmatter_folded_scalar():
    md = (
        "---\n"
        "name: demo\n"
        "description: >-\n"
        "  First line of the description.\n"
        "  Second line. Triggers: alpha, beta gamma, delta\n"
        "allowed-tools:\n"
        "  - read\n"
        "  - bash\n"
        "---\n"
        "# body\n"
    )
    fm = _parse_frontmatter(md)
    assert fm["name"] == "demo"
    # folded into one space-joined line (not just ">-")
    assert fm["description"].startswith("First line of the description. Second line.")
    assert fm["allowed-tools"] == ["read", "bash"]
    assert _extract_triggers(fm["description"]) == ["alpha", "beta gamma", "delta"]


def test_bundled_skill_descriptions_and_triggers_parse(app_mod):
    app_mod._cached_skill_defs = None
    by_name = {s.name: s for s in app_mod._load_skill_defs()}
    duckdb = by_name["duckdb"]
    assert not duckdb.description.startswith(">")  # not the broken ">-" value
    assert "csv" in duckdb.triggers and "parquet" in duckdb.triggers


# --- detect_skills scoring ---------------------------------------------------

def _names(app_mod, text):
    return [s.name for s in app_mod.detect_skills(text)]


@pytest.mark.parametrize("text,expected", [
    ("please review this diff for bugs", "code-review"),
    ("summarize the csv at https://example.com/data.csv", "duckdb"),
    ("what tables are in my iceberg catalog", "iceberg"),
    ("refactor this function to be cleaner", "refactor"),
    ("write tests for the parser module", "writing-tests"),
    ("review this for security vulnerabilities", "security-review"),
    ("this endpoint is really slow, optimize it", "performance"),
    ("review the module boundaries and coupling", "architecture-review"),
    ("write a README for this project", "documentation"),
])
def test_detect_matches_expected_skill(app_mod, text, expected):
    app_mod._cached_skill_defs = None
    assert expected in _names(app_mod, text)


def test_detect_returns_nothing_for_chitchat(app_mod):
    app_mod._cached_skill_defs = None
    assert _names(app_mod, "hello how are you today") == []


def test_detect_caps_and_excludes_disabled_mandatory(app_mod, monkeypatch):
    app_mod._cached_skill_defs = None
    # cap at limit
    assert len(app_mod.detect_skills("iceberg ducklake duckdb csv parquet query", limit=2)) <= 2
    # mandatory/disabled skills are never returned (they're not "loadable")
    loadable = {s.name for s in app_mod.get_loadable_skills()}
    assert "engineering-style" not in loadable  # it's mandatory


# --- _select_required_skills = mandatory + detected, gated by skill_autoload --

def test_select_includes_detected_when_autoload_on(app_mod):
    app_mod._cached_skill_defs = None
    names = [s.name for s in app_mod._select_required_skills("review this diff")]
    assert "engineering-style" in names   # mandatory always
    assert "code-review" in names          # trigger-matched


def test_select_only_mandatory_when_autoload_off(app_mod):
    app_mod._cached_skill_defs = None
    app_mod._wolfgang_config = {"harness": {"skill_autoload": False}}
    names = [s.name for s in app_mod._select_required_skills("review this diff")]
    assert names == ["engineering-style"]


# --- skill knowledge auto-recall in the injection block ----------------------

def test_skill_reminder_includes_knowledge(app_mod, monkeypatch):
    app_mod._cached_skill_defs = None
    sdef = next(s for s in app_mod._load_skill_defs() if s.name == "duckdb")

    fake_backend = SimpleNamespace(
        available=True,
        get_context=lambda ns, q, max_tokens=400: "- read_parquet('https://…')" if ns == "skill:duckdb" else "",
    )
    monkeypatch.setattr(app_mod, "_memory_active", lambda: fake_backend)
    monkeypatch.setattr(app_mod, "ensure_skill_knowledge_indexed", lambda sd: 1)

    body = app_mod._skill_reminder_body(sdef, "read a parquet file from a url")
    assert "Skill auto-loaded (matches this request): duckdb" in body
    assert "Relevant duckdb knowledge" in body and "read_parquet" in body


def test_skill_reminder_mandatory_label(app_mod):
    app_mod._cached_skill_defs = None
    sdef = next(s for s in app_mod._load_skill_defs() if s.name == "engineering-style")
    body = app_mod._skill_reminder_body(sdef, "anything")
    assert body.startswith("REQUIRED skill: engineering-style")


# --- clarification fallback detector -----------------------------------------

def test_looks_like_clarifying_questions_true(app_mod):
    blocks = [{"type": "text", "text": "Sure — a couple of things:\nWhich environment?\nWhat region?"}]
    assert app_mod._looks_like_clarifying_questions(blocks) is True


def test_looks_like_clarifying_questions_false_for_answer(app_mod):
    blocks = [{"type": "text", "text": "## Summary\nHere is the answer.\n\n## Details\nLots of prose explaining the result in depth."}]
    assert app_mod._looks_like_clarifying_questions(blocks) is False


def test_looks_like_clarifying_questions_false_for_plain_answer(app_mod):
    blocks = [{"type": "text", "text": "The capital of France is Paris."}]
    assert app_mod._looks_like_clarifying_questions(blocks) is False


# --- bundled-skill quality guards (regression net for the whole set) ----------

def test_every_loadable_skill_has_triggers(app_mod):
    """Non-mandatory bundled skills must carry a Triggers line so auto-load fires."""
    app_mod._cached_skill_defs = None
    missing = [s.name for s in app_mod.get_loadable_skills() if not (s.triggers or [])]
    assert missing == [], f"loadable skills missing Triggers: {missing}"


def test_every_skill_allowed_tool_is_real(app_mod):
    """A skill's allowed-tools must reference only real Wolfgang tools (catch typos)."""
    app_mod._cached_skill_defs = None
    toolset = set(app_mod.TOOLS)
    bad = {}
    for s in app_mod._load_skill_defs():
        invalid = [t for t in (s.allowed_tools or []) if t.lower() not in toolset]
        if invalid:
            bad[s.name] = invalid
    assert bad == {}, f"skills referencing unknown tools: {bad}"


def test_expected_bundled_skill_set(app_mod):
    app_mod._cached_skill_defs = None
    names = {s.name for s in app_mod._load_skill_defs()}
    expected = {
        "code-review", "security-review", "debugging", "refactor", "performance",
        "writing-tests", "architecture-review", "documentation", "git-commit",
        "engineering-style", "find-skill",
        "lakesh", "iceberg", "duckdb", "ducklake",
    }
    assert expected <= names, f"missing bundled skills: {expected - names}"
