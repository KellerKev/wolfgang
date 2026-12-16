"""Context-window safety: measure / budget / compaction / overflow detection. Offline."""
from wolfgang.core import context as ctx


def _txt(role, s):
    return {"role": role, "content": [{"type": "text", "text": s}]}


def _assistant_tooluse(tid, name, inp):
    return {"role": "assistant", "content": [{"type": "tool_use", "id": tid, "name": name, "input": inp}]}


def _toolresult(tid, name, out):
    return {"role": "user", "content": [{"type": "tool_result", "tool_use_id": tid, "name": name, "content": out}]}


# --- measure -----------------------------------------------------------------

def test_measure_counts_text_tooluse_toolresult():
    msgs = [
        {"role": "user", "content": "hello"},                       # 5
        _assistant_tooluse("t1", "read", {"path": "a"}),            # json len of {"path": "a"}
        _toolresult("t1", "read", "X" * 100),                       # 100
    ]
    n = ctx.measure(msgs)
    assert n >= 105


def test_measure_counts_image_base64():
    msgs = [{"role": "user", "content": [{"type": "image", "source": {"data": "Z" * 5000}}]}]
    assert ctx.measure(msgs) == 5000


# --- budget ------------------------------------------------------------------

def test_budget_model_aware():
    # (262000*0.75 - 8192) * 3.5
    b = ctx.budget_chars(262_000, 8192, fallback=400_000)
    assert b == int((262_000 * 0.75 - 8192) * 3.5)
    assert b > 400_000  # a big window beats the fallback


def test_budget_falls_back_when_unknown():
    assert ctx.budget_chars(None, 8192, fallback=400_000) == 400_000
    assert ctx.budget_chars(0, 8192, fallback=400_000) == 400_000


def test_budget_floor_clamps_tiny_window():
    b = ctx.budget_chars(1000, 8192, fallback=400_000)  # input_tokens negative
    assert b == ctx.BUDGET_FLOOR


# --- grouping ----------------------------------------------------------------

def test_group_units_keeps_pairs_together():
    msgs = [
        _txt("user", "task one"),
        _assistant_tooluse("t1", "read", {"path": "a"}),
        _toolresult("t1", "read", "data"),
        _txt("user", "task two"),
        _assistant_tooluse("t2", "bash", {"cmd": "ls"}),
        _toolresult("t2", "bash", "out"),
    ]
    units = ctx.group_units(msgs)
    assert len(units) == 2
    assert len(units[0]) == 3 and len(units[1]) == 3


# --- compaction --------------------------------------------------------------

def test_compact_noop_under_budget():
    msgs = [_txt("user", "hi"), _txt("assistant", "yo")]
    out = ctx.compact(msgs, budget=10_000, summarize_fn=lambda s: "SUMMARY")
    assert out is msgs  # unchanged


def test_compact_summarizes_middle_keeps_task_and_tail():
    big = "Z" * 5000
    msgs = [_txt("user", "ORIGINAL TASK")]
    for i in range(6):
        msgs.append(_assistant_tooluse(f"t{i}", "read", {"path": f"f{i}"}))
        msgs.append(_toolresult(f"t{i}", "read", big))
        msgs.append(_txt("user", f"next step {i}"))
    budget = 12_000
    out = ctx.compact(msgs, budget, summarize_fn=lambda s: "MIDDLE SUMMARY")
    # original task preserved as the head
    assert out[0]["content"][0]["text"] == "ORIGINAL TASK"
    # a summary message is present
    assert any(isinstance(m.get("content"), list)
               and m["content"][0].get("text", "").startswith(ctx._SUMMARY_PREFIX)
               for m in out)
    # ends under budget
    assert ctx.measure(out) <= budget


def test_compact_no_split_tooluse_toolresult():
    # Every tool_use id that survives must still have its tool_result, and vice versa.
    big = "Q" * 4000
    msgs = [_txt("user", "TASK")]
    for i in range(8):
        msgs.append(_assistant_tooluse(f"t{i}", "read", {"path": f"f{i}"}))
        msgs.append(_toolresult(f"t{i}", "read", big))
        msgs.append(_txt("user", f"step {i}"))
    out = ctx.compact(msgs, budget=10_000, summarize_fn=lambda s: "S")

    use_ids, res_ids = set(), set()
    for m in out:
        c = m.get("content")
        if isinstance(c, list):
            for b in c:
                if b.get("type") == "tool_use":
                    use_ids.add(b["id"])
                elif b.get("type") == "tool_result":
                    res_ids.add(b["tool_use_id"])
    assert use_ids == res_ids  # no orphans either direction


def test_compact_elide_fallback_when_summarizer_fails():
    big = "W" * 6000
    msgs = [_txt("user", "TASK")]
    for i in range(5):
        msgs.append(_assistant_tooluse(f"t{i}", "read", {"path": f"f{i}"}))
        msgs.append(_toolresult(f"t{i}", "read", big))
        msgs.append(_txt("user", f"step {i}"))

    def boom(_):
        raise RuntimeError("summarizer down")

    out = ctx.compact(msgs, budget=12_000, summarize_fn=boom)
    assert ctx.measure(out) <= 12_000           # still guaranteed to fit
    assert any(ctx._ELIDED in str(m.get("content")) for m in out)  # elided instead


def test_compact_single_huge_unit_elides():
    big = "H" * 30_000
    msgs = [_txt("user", "TASK"),
            _assistant_tooluse("t1", "read", {"path": "a"}),
            _toolresult("t1", "read", big)]
    out = ctx.compact(msgs, budget=5000, summarize_fn=lambda s: "S")
    assert ctx._ELIDED in str(out)


# --- cap_head_tail -----------------------------------------------------------

def test_cap_head_tail_passthrough_when_short():
    assert ctx.cap_head_tail("hello", 100) == "hello"
    assert ctx.cap_head_tail(None, 100) is None


def test_cap_head_tail_keeps_ends_and_marks():
    text = "A" * 1000 + "B" * 1000
    out = ctx.cap_head_tail(text, 600, label="bash output")
    assert len(out) < len(text)
    assert out.startswith("A")
    assert out.rstrip().endswith("B")
    assert "truncated" in out and "bash output" in out


# --- overflow detection ------------------------------------------------------

def test_is_context_length_error_matches():
    assert ctx.is_context_length_error("This model's maximum context length is 8192 tokens")
    assert ctx.is_context_length_error("context_length_exceeded")
    assert ctx.is_context_length_error("Error 413: request too large")
    assert ctx.is_context_length_error(ctx.ContextLengthError("x"))
    assert not ctx.is_context_length_error("connection refused")
    assert not ctx.is_context_length_error("")
