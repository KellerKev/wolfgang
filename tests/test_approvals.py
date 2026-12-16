"""Approval tiers: once (no cache) / session (cache, no disk) / always (persist).

Uses the isolated `bash_gate` fixture (fresh empty store, no disk writes).
"""


def test_allow_once_does_not_cache(bash_gate):
    bash_gate.set_approval_handler(lambda *a, **k: "allow_once")
    r1 = bash_gate.run_tool("bash", {"cmd": "echo once_aaa"})
    assert "once_aaa" in r1
    # No handler now: an identical command must re-prompt -> denied (nothing cached).
    bash_gate.set_approval_handler(None)
    r2 = bash_gate.run_tool("bash", {"cmd": "echo once_aaa"})
    assert r2 == "error: user denied"


def test_allow_session_caches_for_session(bash_gate):
    bash_gate.set_approval_handler(lambda *a, **k: "allow_session")
    bash_gate.run_tool("bash", {"cmd": "echo session_bbb"})
    # Same exact command now allowed without a handler (session cache hit).
    bash_gate.set_approval_handler(None)
    r2 = bash_gate.run_tool("bash", {"cmd": "echo session_bbb"})
    assert "session_bbb" in r2


def test_allow_session_does_not_grant_base(bash_gate):
    bash_gate.set_approval_handler(lambda *a, **k: "allow_session")
    bash_gate.run_tool("bash", {"cmd": "echo sess_only one"})
    bash_gate.set_approval_handler(None)
    # A DIFFERENT echo invocation is NOT covered (session was exact-invocation only).
    r2 = bash_gate.run_tool("bash", {"cmd": "echo sess_only two"})
    assert r2 == "error: user denied"


def test_allow_always_grants_base_command(bash_gate):
    bash_gate.set_approval_handler(lambda *a, **k: "allow_always")
    bash_gate.run_tool("bash", {"cmd": "echo always_ccc one"})
    # A different invocation of the same base command (echo) is now allowed.
    bash_gate.set_approval_handler(None)
    r2 = bash_gate.run_tool("bash", {"cmd": "echo always_ccc two_different"})
    assert "two_different" in r2


def test_deny_blocks(bash_gate):
    bash_gate.set_approval_handler(lambda *a, **k: "deny")
    out = bash_gate.run_tool("bash", {"cmd": "echo deny_ddd"})
    assert out == "error: user denied"


def test_bypass_auto_allows(bash_gate):
    bash_gate.set_approval_handler(None)  # no handler at all
    bash_gate.set_bypass_safeguards(True)
    try:
        out = bash_gate.run_tool("bash", {"cmd": "echo bypass_eee"})
        assert "bypass_eee" in out
    finally:
        bash_gate.set_bypass_safeguards(False)
