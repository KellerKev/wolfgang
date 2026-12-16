"""System-prompt steering (todos / auto-plan / clarify) is gated by config."""


def test_guidance_includes_all_when_on(app_mod, monkeypatch):
    monkeypatch.setattr(app_mod, "get_harness_setting",
                        lambda k: True if k in ("todos", "auto_plan", "clarify") else None)
    g = app_mod.harness_prompt_guidance()
    assert "todo_write" in g
    assert "enter_plan_mode" in g
    assert "ask_user_question" in g


def test_guidance_respects_toggles(app_mod, monkeypatch):
    flags = {"todos": False, "auto_plan": False, "clarify": True}
    monkeypatch.setattr(app_mod, "get_harness_setting", lambda k: flags.get(k))
    g = app_mod.harness_prompt_guidance()
    assert "todo_write" not in g
    assert "enter_plan_mode" not in g
    assert "ask_user_question" in g


def test_ask_user_question_in_local_schema(app_mod):
    rest = {t["tool_spec"]["name"] for t in app_mod.make_tool_schema()}
    openai = {t["function"]["name"] for t in app_mod.build_openai_schema(app_mod.REGISTRY)}
    assert "ask_user_question" in rest
    assert "ask_user_question" in openai


def test_ask_user_question_no_questions_errors(app_mod):
    assert app_mod.ask_user_question({"questions": []}).startswith("error")


def test_normalize_string_questions(app_mod):
    out = app_mod._normalize_questions(["What context?", "Which platform?"])
    assert [q["question"] for q in out] == ["What context?", "Which platform?"]
    assert out[0]["header"] == "Q1" and out[1]["header"] == "Q2"
    assert out[0]["options"] == [] and out[0]["multiSelect"] is False


def test_normalize_dict_with_alt_keys(app_mod):
    out = app_mod._normalize_questions([
        {"text": "Pick one", "options": ["a", {"value": "b", "description": "the b"}],
         "multi_select": True},
    ])
    q = out[0]
    assert q["question"] == "Pick one"
    assert q["multiSelect"] is True
    assert q["options"][0] == {"label": "a", "description": ""}
    assert q["options"][1] == {"label": "b", "description": "the b"}


def test_normalize_drops_empty(app_mod):
    assert app_mod._normalize_questions([{"options": []}, "", 123]) == []


def test_normalized_questions_render_safely(app_mod):
    # The panel does q.get(...); strings would crash without normalization.
    for q in app_mod._normalize_questions(["plain string question"]):
        assert isinstance(q, dict) and "question" in q and "options" in q


def test_normalize_uses_header_as_question_fallback(app_mod):
    # Some local models put the question text in "header".
    out = app_mod._normalize_questions([{"header": "What area?", "options": ["web", "db"]}])
    assert out[0]["question"] == "What area?"
    assert out[0]["header"] == "Q1"  # generic tab label since header == question
    assert [o["label"] for o in out[0]["options"]] == ["web", "db"]


def test_dedup_interactive_calls(app_mod):
    blocks = [
        {"type": "text", "text": "hi"},
        {"type": "tool_use", "name": "ask_user_question", "id": "1", "input": {}},
        {"type": "tool_use", "name": "ask_user_question", "id": "2", "input": {}},
        {"type": "tool_use", "name": "read", "id": "3", "input": {}},
    ]
    out = app_mod.dedup_interactive_calls(blocks)
    names = [b.get("name") for b in out if b.get("type") == "tool_use"]
    assert names == ["ask_user_question", "read"]  # duplicate ask dropped, read kept


def test_ask_user_question_delegates_to_ui_handler(app_mod):
    captured = {}

    def fake_ui(kind, payload):
        captured["kind"] = kind
        captured["payload"] = payload
        return {"answers": {"Color": "blue"}}

    app_mod.set_plan_ui_handler(fake_ui)
    try:
        out = app_mod.ask_user_question({"questions": [
            {"question": "Color?", "header": "Color",
             "options": [{"label": "blue"}, {"label": "red"}]}
        ]})
    finally:
        app_mod.set_plan_ui_handler(None)
    assert captured["kind"] == "ask_user_question"
    assert '"Color": "blue"' in out
