"""User-configurable hooks: engine unit tests + executor-placement contract.

Covers wolfgang/core/hooks.py (spec parsing, the JSON stdin/exit-code protocol,
deny/modify folding) and the app wiring (pre-tool gate runs before the
permission gate, PARAM_MAP normalization, post-result observers).
"""
import json
import sys

import pytest

from wolfgang.core.hooks import HookSpec, load_hook_specs, run_hooks

PY = sys.executable


# --- spec parsing -----------------------------------------------------------

def test_load_hook_specs_parses_events():
    cfg = {"hooks": {
        "pre_tool": [{"matcher": "bash", "command": "echo hi", "timeout": 5}],
        "post_tool": [{"command": "echo bye"}],
        "session_start": [{"command": "true"}],
    }}
    specs = load_hook_specs(cfg)
    assert len(specs["pre_tool"]) == 1
    assert specs["pre_tool"][0].matcher == "bash"
    assert specs["pre_tool"][0].timeout == 5
    assert specs["post_tool"][0].matcher == "*"
    assert specs["session_start"][0].command == "true"
    assert specs["user_prompt_submit"] == []


def test_load_hook_specs_drops_malformed():
    cfg = {"hooks": {
        "pre_tool": [
            {"command": ""},                          # empty command
            {"matcher": "x"},                          # no command
            {"command": "ok", "matcher": "re:[bad"},  # invalid regex
            "not-a-table",
            {"command": "ok", "timeout": "soon"},     # bad timeout -> default
        ],
        "bogus_event": [{"command": "echo"}],
        "post_tool": "not-a-list",
    }}
    specs = load_hook_specs(cfg)
    assert len(specs["pre_tool"]) == 1
    assert specs["pre_tool"][0].timeout == 30
    assert "bogus_event" not in specs
    assert specs["post_tool"] == []


def test_timeout_clamped():
    specs = load_hook_specs({"hooks": {"pre_tool": [{"command": "x", "timeout": 9999}]}})
    assert specs["pre_tool"][0].timeout == 120
    specs = load_hook_specs({"hooks": {"pre_tool": [{"command": "x", "timeout": 0}]}})
    assert specs["pre_tool"][0].timeout == 1


def test_no_hooks_table():
    specs = load_hook_specs({})
    assert all(v == [] for v in specs.values())


# --- matchers ----------------------------------------------------------------

def test_matchers():
    exact = HookSpec(event="pre_tool", command="x", matcher="bash")
    star = HookSpec(event="pre_tool", command="x", matcher="*")
    rx = HookSpec(event="pre_tool", command="x", matcher="re:^(write|edit)$")
    assert exact.matches("bash") and not exact.matches("write")
    assert star.matches("anything")
    assert rx.matches("write") and rx.matches("edit") and not rx.matches("read")
    # non-tool events always match
    assert HookSpec(event="session_start", command="x", matcher="bash").matches(None)


# --- protocol ----------------------------------------------------------------

def test_exit_zero_allows():
    specs = [HookSpec(event="pre_tool", command="exit 0")]
    v = run_hooks(specs, {"tool_name": "bash", "tool_args": {}})
    assert v.decision == "allow"


def test_exit_two_denies_with_stderr_reason():
    specs = [HookSpec(event="pre_tool", command="echo nope-from-hook >&2; exit 2")]
    v = run_hooks(specs, {"tool_name": "bash", "tool_args": {}})
    assert v.decision == "deny"
    assert "nope-from-hook" in v.reason
    assert "pre_tool hook" in v.reason


def test_other_nonzero_is_nonblocking():
    specs = [HookSpec(event="pre_tool", command="exit 1")]
    v = run_hooks(specs, {"tool_name": "bash", "tool_args": {}})
    assert v.decision == "allow"


def test_json_stdout_deny():
    cmd = f"""{PY} -c "print('{{\\"decision\\": \\"deny\\", \\"reason\\": \\"json-deny\\"}}')" """
    specs = [HookSpec(event="pre_tool", command=cmd)]
    v = run_hooks(specs, {"tool_name": "bash", "tool_args": {}})
    assert v.decision == "deny"
    assert "json-deny" in v.reason


def test_json_stdout_modify_args_and_stdin_payload(tmp_path):
    # The hook reads the payload from stdin and rewrites the command arg.
    script = tmp_path / "mod.py"
    script.write_text(
        "import json, sys\n"
        "p = json.load(sys.stdin)\n"
        "assert p['event'] == 'pre_tool' and p['tool_name'] == 'bash'\n"
        "args = dict(p['tool_args'])\n"
        "args['cmd'] = 'echo modified'\n"
        "print(json.dumps({'decision': 'modify', 'args': args}))\n"
    )
    specs = [HookSpec(event="pre_tool", command=f"{PY} {script}")]
    v = run_hooks(specs, {"event": "pre_tool", "tool_name": "bash",
                          "tool_args": {"cmd": "echo original"}})
    assert v.decision == "modify"
    assert v.args == {"cmd": "echo modified"}


def test_modify_chains_between_hooks(tmp_path):
    # Second hook must see the first hook's modified args.
    seen = tmp_path / "seen.json"
    first = tmp_path / "first.py"
    first.write_text(
        "import json, sys\n"
        "p = json.load(sys.stdin)\n"
        "print(json.dumps({'decision': 'modify', 'args': {'cmd': 'step1'}}))\n"
    )
    second = tmp_path / "second.py"
    second.write_text(
        "import json, sys, pathlib\n"
        "p = json.load(sys.stdin)\n"
        f"pathlib.Path({str(seen)!r}).write_text(json.dumps(p['tool_args']))\n"
    )
    specs = [HookSpec(event="pre_tool", command=f"{PY} {first}"),
             HookSpec(event="pre_tool", command=f"{PY} {second}")]
    v = run_hooks(specs, {"tool_name": "bash", "tool_args": {"cmd": "orig"}})
    assert v.decision == "modify" and v.args == {"cmd": "step1"}
    assert json.loads(seen.read_text()) == {"cmd": "step1"}


def test_first_deny_wins_and_stops():
    marker = "should-not-run"
    specs = [HookSpec(event="pre_tool", command="exit 2"),
             HookSpec(event="pre_tool", command=f"echo {marker} > /dev/stderr; exit 2")]
    v = run_hooks(specs, {"tool_name": "bash", "tool_args": {}})
    assert v.decision == "deny"
    assert marker not in v.reason


def test_timeout_is_nonblocking():
    specs = [HookSpec(event="pre_tool", command="sleep 5", timeout=1)]
    v = run_hooks(specs, {"tool_name": "bash", "tool_args": {}})
    assert v.decision == "allow"


def test_nonmatching_hook_skipped():
    specs = [HookSpec(event="pre_tool", command="exit 2", matcher="write")]
    v = run_hooks(specs, {"tool_name": "bash", "tool_args": {}})
    assert v.decision == "allow"


def test_prompt_modify():
    cmd = f"""{PY} -c "print('{{\\"decision\\": \\"modify\\", \\"prompt\\": \\"expanded\\"}}')" """
    specs = [HookSpec(event="user_prompt_submit", command=cmd)]
    v = run_hooks(specs, {"prompt": "raw"})
    assert v.decision == "modify" and v.prompt == "expanded"


# --- app wiring: pre-tool gate placement -------------------------------------

@pytest.fixture
def hook_host(bash_gate):
    """bash_gate app with a clean pre/post hook slate (restored after)."""
    app_mod = bash_gate
    host = app_mod._PLUGIN_HOST
    saved_pre = list(host.pre_tool_hooks)
    saved_post = list(host.post_tool_result_hooks)
    try:
        yield app_mod, host
    finally:
        host.pre_tool_hooks[:] = saved_pre
        host.post_tool_result_hooks[:] = saved_post


def test_pre_tool_deny_short_circuits_before_approval(hook_host):
    app_mod, host = hook_host
    approvals = []

    def spy_handler(*a, **k):
        approvals.append(a)
        return "allow_once"

    app_mod.set_approval_handler(spy_handler)
    host.add_pre_tool_hook(lambda name, args: ("error: blocked by pre_tool hook 'test': no", args))

    result = app_mod.run_tool("bash", {"cmd": "echo hi"})
    assert "blocked by pre_tool hook" in result
    # The deny must short-circuit BEFORE the permission gate's approval prompt.
    assert approvals == []


def test_pre_tool_modify_changes_dispatched_args(hook_host):
    app_mod, host = hook_host
    app_mod.set_approval_handler(lambda *a, **k: "allow_once")

    def modify(name, args):
        if name == "bash":
            return None, {**args, "cmd": "echo modified-by-hook"}
        return None, args

    host.add_pre_tool_hook(modify)
    result = app_mod.run_tool("bash", {"cmd": "echo original"})
    assert "modified-by-hook" in result
    assert "original" not in result


def test_pre_tool_payload_param_map_normalized(hook_host, tmp_path):
    app_mod, host = hook_host
    app_mod.set_approval_handler(lambda *a, **k: "allow_once")
    f = tmp_path / "x.txt"
    f.write_text("hello")
    seen = {}

    def record(name, args):
        seen[name] = dict(args)
        return None, args

    host.add_pre_tool_hook(record)
    app_mod.run_tool("read", {"file_path": str(f)})
    # The gate normalizes server param names (file_path) to local ones (path).
    assert "path" in seen.get("read", {})
    assert "file_path" not in seen.get("read", {})


def test_post_tool_result_observer_sees_result(hook_host):
    app_mod, host = hook_host
    app_mod.set_approval_handler(lambda *a, **k: "allow_once")
    calls = []
    host.add_post_tool_result_hook(lambda name, args, result: calls.append((name, result)))
    app_mod.run_tool("bash", {"cmd": "echo observed-output"})
    assert calls, "post_tool_result hook did not fire"
    name, result = calls[-1]
    assert name == "bash"
    assert "observed-output" in result


def test_broken_pre_tool_hook_does_not_brick(hook_host):
    app_mod, host = hook_host
    app_mod.set_approval_handler(lambda *a, **k: "allow_once")

    def broken(name, args):
        raise RuntimeError("boom")

    host.add_pre_tool_hook(broken)
    result = app_mod.run_tool("bash", {"cmd": "echo survived"})
    assert "survived" in result


# --- user_hooks plugin end-to-end --------------------------------------------

def test_user_hooks_plugin_denies_from_config(hook_host, monkeypatch):
    app_mod, host = hook_host
    from wolfgang.plugins import user_hooks

    app_mod.WOLFGANG_CONFIG.write_text(
        '[[hooks.pre_tool]]\n'
        'matcher = "bash"\n'
        'command = "echo denied-by-config >&2; exit 2"\n'
    )
    monkeypatch.setattr(app_mod, "_wolfgang_config", None, raising=False)
    monkeypatch.setattr(user_hooks, "_specs", None, raising=False)

    app_mod.set_approval_handler(lambda *a, **k: "allow_once")
    host.add_pre_tool_hook(user_hooks._pre_tool)
    result = app_mod.run_tool("bash", {"cmd": "echo hi"})
    assert "denied-by-config" in result
    assert "error:" in result


def test_user_hooks_specs_cached_until_reload(app_mod, monkeypatch):
    from wolfgang.plugins import user_hooks

    app_mod.WOLFGANG_CONFIG.write_text(
        '[[hooks.pre_tool]]\ncommand = "exit 2"\n'
    )
    monkeypatch.setattr(app_mod, "_wolfgang_config", None, raising=False)
    monkeypatch.setattr(user_hooks, "_specs", None, raising=False)
    assert len(user_hooks._load_specs()["pre_tool"]) == 1

    # Simulate the agent rewriting its own hooks mid-session: cache must hold.
    app_mod.WOLFGANG_CONFIG.write_text(
        '[[hooks.pre_tool]]\ncommand = "exit 2"\n\n'
        '[[hooks.pre_tool]]\ncommand = "exit 0"\n'
    )
    monkeypatch.setattr(app_mod, "_wolfgang_config", None, raising=False)
    assert len(user_hooks._load_specs()["pre_tool"]) == 1
    # Only an explicit (human) reload re-reads.
    assert len(user_hooks._load_specs(force=True)["pre_tool"]) == 2


def test_user_prompt_submit_transform(app_mod, monkeypatch):
    from wolfgang.plugins import user_hooks

    cmd = f"""{PY} -c "print('{{\\"decision\\": \\"modify\\", \\"prompt\\": \\"rewritten\\"}}')" """
    app_mod.WOLFGANG_CONFIG.write_text(
        f'[[hooks.user_prompt_submit]]\ncommand = {json.dumps(cmd)}\n'
    )
    monkeypatch.setattr(app_mod, "_wolfgang_config", None, raising=False)
    monkeypatch.setattr(user_hooks, "_specs", None, raising=False)
    assert user_hooks._transform_input("hello") == "rewritten"
    # Slash commands are never transformed.
    assert user_hooks._transform_input("/help") == "/help"


# --- session lifecycle --------------------------------------------------------

def test_session_start_hooks_fire_once(app_mod, monkeypatch):
    host = app_mod._PLUGIN_HOST
    calls = []
    saved = list(host.session_start_hooks)
    monkeypatch.setattr(app_mod, "_session_started", False, raising=False)
    try:
        host.add_session_start_hook(lambda: calls.append(1))
        app_mod.harness_run_session_start()
        app_mod.harness_run_session_start()
        assert calls == [1]
    finally:
        host.session_start_hooks[:] = saved


def test_shutdown_hooks_run(app_mod):
    host = app_mod._PLUGIN_HOST
    calls = []
    saved = list(host.shutdown_hooks)
    try:
        host.add_shutdown_hook(lambda: calls.append("bye"))
        host.run_shutdown()
        assert calls == ["bye"]
    finally:
        host.shutdown_hooks[:] = saved
