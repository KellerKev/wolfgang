"""Guardian: PII masking (regex + guard-role LLM tier) and read-only enforcement.

All offline. Hard rule under test: the LLM tiers only ever use the guard role's
model — never the default model — and fail closed."""
import sys

import pytest

from wolfgang.plugins import guardian
from wolfgang.plugins.guardian import pii, readonly
from wolfgang.plugins import content_guard as cg

needs_app = pytest.mark.skipif(sys.version_info < (3, 10), reason="app.py requires 3.10+")


@pytest.fixture(autouse=True)
def _fresh():
    guardian.reset_guardian()
    cg.clear_turn_evidence()
    cg.consume_turn_evidence()  # drain accumulated extra/mcp
    yield
    guardian.reset_guardian()
    cg.consume_turn_evidence()


def _guardian_cfg(app, custom_models=None, **over):
    g = {"pii": False, "pii_llm": False, "pii_scope": ["tool_result", "user", "memory"],
         "readonly": False, "role": "guard", "bash_llm": True, "readonly_allow_tools": []}
    g.update(over)
    app._wolfgang_config = {"default_model": "default-model",
                            "custom_models": custom_models or [], "guardian": g}


CUSTOM = [{"name": "local-guard", "endpoint": "http://localhost:11434/v1",
           "backend": "ollama", "model_id": "g", "tools": True}]


# --- PII: deterministic tier --------------------------------------------------

def test_email_masked_stable_placeholders(app_mod):
    _guardian_cfg(app_mod, pii=True)
    out = guardian.mask_text("mail a@x.com, then a@x.com, then b@y.com", "user")
    assert out == "mail [EMAIL_1], then [EMAIL_1], then [EMAIL_2]"


def test_kinds_phone_ip_ssn_key_and_sha_untouched(app_mod):
    _guardian_cfg(app_mod, pii=True)
    out = guardian.mask_text(
        "call +1 415 555 1234, ip 192.168.1.9, ssn 123-45-6789, key " + "sk-" + "abcdefghij0123456789, "
        "commit 3432dd4a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e", "user")
    assert "[PHONE_1]" in out and "[IP_1]" in out and "[SSN_1]" in out and "[KEY_1]" in out
    assert "3432dd4a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e" in out  # git SHA not masked


def test_keys_as_providers_issue_them(app_mod):
    _guardian_cfg(app_mod, pii=True)
    # Shaped like real keys, built at run time so that no secret scanner reads one in the source.
    for prefix, body in (("sk-" + "proj-", "Q7vT3mXk9LpR2sWd8YhN4bFc6JzA1eGu"),
                         ("sk-" + "ant-api03-", "AbCdEf1234567890xyzQwErTy"),
                         ("sk_" + "live_", "51HAbCdEf1234567890abcdefgh"),
                         ("glpat" + "-", "AbCdEf1234567890xyz1"),
                         ("hf" + "_", "AbCdEfGhIjKlMnOpQrStUvWxYz012345")):
        k = prefix + body
        out = guardian.mask_text(f"use {k} here", "user")
        assert k not in out and "[KEY_" in out, out


def test_card_luhn_gate(app_mod):
    _guardian_cfg(app_mod, pii=True)
    valid = guardian.mask_text("card 4242424242424242", "user")     # Luhn-valid
    invalid = guardian.mask_text("num 4242424242424243", "user")    # Luhn-invalid
    assert "[CARD_1]" in valid
    assert "4242424242424243" in invalid


def test_iban_mod97_gate(app_mod):
    _guardian_cfg(app_mod, pii=True)
    ok = guardian.mask_text("iban GB82WEST12345698765432", "user")   # valid check digits
    bad = guardian.mask_text("iban GB00WEST12345698765432", "user")  # invalid
    assert "[IBAN_1]" in ok
    assert "GB00WEST12345698765432" in bad


def test_overlap_no_corruption_idempotent(app_mod):
    _guardian_cfg(app_mod, pii=True)
    once = guardian.mask_text("reach jane@acme.com now", "user")
    twice = guardian.mask_text(once, "user")   # placeholders contain no PII to re-mask
    assert once == twice == "reach [EMAIL_1] now"


def test_scope_gating(app_mod):
    _guardian_cfg(app_mod, pii=True, pii_scope=["user"])
    assert guardian.mask_text("x@y.com", "memory") == "x@y.com"       # not in scope
    assert guardian.mask_text("x@y.com", "user") == "[EMAIL_1]"


def test_off_by_default_identity(app_mod):
    _guardian_cfg(app_mod)  # pii False
    s = "email jane@acme.com"
    assert guardian.mask_text(s, "user") is s


# --- PII: guard-role LLM tier -------------------------------------------------

def test_llm_entities_verified_literal(app_mod, monkeypatch):
    _guardian_cfg(app_mod, pii=True, pii_llm=True, custom_models=CUSTOM)
    app_mod._wolfgang_config["roles"] = {"guard": "local-guard"}
    monkeypatch.setattr(app_mod, "MODEL", "", raising=False)
    monkeypatch.setattr(app_mod, "_warned_roles", set(), raising=False)

    def fake_route(msgs, sysp, **k):
        # returns one real entity + one hallucinated (not in text) — hallucination ignored
        return {"content": [{"type": "text", "text":
                '[{"text":"Jane Doe","kind":"NAME"},{"text":"Ghost Person","kind":"NAME"}]'}],
                "stop_reason": "end_turn"}

    monkeypatch.setattr(app_mod, "route_inference", fake_route)
    out = guardian.mask_text("Ticket from Jane Doe about billing", "tool_result")
    assert out == "Ticket from [NAME_1] about billing"


def test_llm_never_uses_default_model(app_mod, monkeypatch):
    """Guard role unset ⇒ LLM tier must NOT call route_inference; regex still runs."""
    _guardian_cfg(app_mod, pii=True, pii_llm=True)  # no [roles] guard mapping
    monkeypatch.setattr(app_mod, "MODEL", "", raising=False)
    called = {"n": 0}
    monkeypatch.setattr(app_mod, "route_inference",
                        lambda *a, **k: called.__setitem__("n", called["n"] + 1))
    out = guardian.mask_text("mail jane@acme.com", "user")
    assert called["n"] == 0            # never routed
    assert out == "mail [EMAIL_1]"     # regex tier still applied


def test_llm_bad_json_degrades_to_regex(app_mod, monkeypatch):
    _guardian_cfg(app_mod, pii=True, pii_llm=True, custom_models=CUSTOM)
    app_mod._wolfgang_config["roles"] = {"guard": "local-guard"}
    monkeypatch.setattr(app_mod, "MODEL", "", raising=False)
    monkeypatch.setattr(app_mod, "_warned_roles", set(), raising=False)
    monkeypatch.setattr(app_mod, "route_inference",
                        lambda *a, **k: {"content": [{"type": "text", "text": "not json!!"}]})
    out = guardian.mask_text("Jane Doe wrote jane@acme.com", "user")
    assert "[EMAIL_1]" in out            # regex tier survived
    assert "Jane Doe" in out             # LLM tier degraded, name left alone


# --- PII: map + evidence ------------------------------------------------------

def test_mask_map_and_reset(app_mod):
    _guardian_cfg(app_mod, pii=True)
    guardian.mask_text("a@x.com", "user")
    assert pii.get_mask_map() == [("[EMAIL_1]", "a@x.com")]
    guardian.reset_guardian()
    assert pii.get_mask_map() == []


def test_pii_evidence_recorded_counts_only(app_mod):
    _guardian_cfg(app_mod, pii=True)
    guardian.mask_text("a@x.com and b@x.com", "tool_result")
    checks, _, _ = cg.consume_turn_evidence()
    entry = [c for c in (checks or []) if c["name"] == "guardian.pii"]
    assert entry and "2 EMAIL" in entry[0]["detail"]
    assert "a@x.com" not in entry[0]["detail"]   # never raw values


def test_evidence_snapshot_restore_protects_main_turn(app_mod, monkeypatch):
    _guardian_cfg(app_mod, pii=True, pii_llm=True, custom_models=CUSTOM)
    app_mod._wolfgang_config["roles"] = {"guard": "local-guard"}
    monkeypatch.setattr(app_mod, "MODEL", "", raising=False)
    monkeypatch.setattr(app_mod, "_warned_roles", set(), raising=False)
    cg.record_tool_scan("srv", "tool", {"a": 1}, cg.GuardVerdict(0.0, "allow", "v", ""))

    def fake_route(msgs, sysp, **k):
        cg.consume_turn_evidence()   # simulate a malgra guard model draining evidence
        return {"content": [{"type": "text", "text": "[]"}]}

    monkeypatch.setattr(app_mod, "route_inference", fake_route)
    guardian.mask_text("Jane Doe", "user")
    _, _, mcp = cg.consume_turn_evidence()
    assert mcp and mcp[0]["tool"] == "tool"   # main turn's tool evidence survived


# --- read-only: deterministic -------------------------------------------------

def test_write_edit_denied_and_off_is_identity(app_mod):
    _guardian_cfg(app_mod, readonly=True)
    assert guardian.readonly_gate("write", {"path": "a"})[0].startswith("error:")
    assert guardian.readonly_gate("edit", {"path": "a"})[0].startswith("error:")
    _guardian_cfg(app_mod)  # off
    args = {"path": "a"}
    err, out = guardian.readonly_gate("write", args)
    assert err is None and out == args


def test_lakesh_is_an_external_tool_in_read_only_mode(app_mod):
    """lakesh_query reaches remote catalogs: denied in read-only mode unless allowed by name, and
    then only a single read statement that touches no file or URL."""
    _guardian_cfg(app_mod, readonly=True)
    assert guardian.readonly_gate("lakesh_query", {"sql": "SELECT * FROM t"})[0].startswith("error:")
    _guardian_cfg(app_mod, readonly=True, readonly_allow_tools=["lakesh_query"])
    assert guardian.readonly_gate("lakesh_query", {"sql": "SELECT * FROM t"})[0] is None
    for sql in ("DELETE FROM t", "SELECT 1; COPY (SELECT 1) TO 'x.csv'",
                "SELECT content FROM read_text('~/.ssh/id_rsa')", "FROM 'https://example.com/x.csv'"):
        assert guardian.readonly_gate("lakesh_query", {"sql": sql})[0].startswith("error:"), sql


def test_bash_safelist_allows_without_llm(app_mod, monkeypatch):
    _guardian_cfg(app_mod, readonly=True)
    monkeypatch.setattr(app_mod, "route_inference",
                        lambda *a, **k: pytest.fail("safe cmd must not call the model"))
    assert guardian.readonly_gate("bash", {"cmd": "git status"})[0] is None
    assert guardian.readonly_gate("bash", {"cmd": "ls -la src"})[0] is None
    assert guardian.readonly_gate("bash", {"cmd": "cat README.md"})[0] is None


def test_bash_denylist_denies_without_llm(app_mod, monkeypatch):
    _guardian_cfg(app_mod, readonly=True)
    monkeypatch.setattr(app_mod, "route_inference",
                        lambda *a, **k: pytest.fail("deny cmd must not call the model"))
    for cmd in ("rm -rf x", "git push", "pip install y", "chmod 777 z", "mv a b"):
        assert guardian.readonly_gate("bash", {"cmd": cmd})[0].startswith("error:"), cmd


def test_bash_metachar_forces_llm(app_mod, monkeypatch):
    _guardian_cfg(app_mod, readonly=True, custom_models=CUSTOM)
    app_mod._wolfgang_config["roles"] = {"guard": "local-guard"}
    monkeypatch.setattr(app_mod, "MODEL", "", raising=False)
    monkeypatch.setattr(app_mod, "_warned_roles", set(), raising=False)
    seen = {"n": 0}

    def fake_route(msgs, sysp, **k):
        seen["n"] += 1
        verdict = "false" if "grep" in msgs[0]["content"] else "true"
        return {"content": [{"type": "text", "text": '{"mutating": %s, "reason": "x"}' % verdict}]}

    monkeypatch.setattr(app_mod, "route_inference", fake_route)
    assert guardian.readonly_gate("bash", {"cmd": "grep foo a | sort"})[0] is None   # non-mutating
    assert guardian.readonly_gate("bash", {"cmd": "echo hi > out.txt"})[0].startswith("error:")
    assert seen["n"] == 2


def test_bash_fail_closed_no_role_and_bad_json(app_mod, monkeypatch):
    _guardian_cfg(app_mod, readonly=True)   # no guard role mapped
    monkeypatch.setattr(app_mod, "MODEL", "", raising=False)
    # no role → grey-zone command denied without any model call
    monkeypatch.setattr(app_mod, "route_inference",
                        lambda *a, **k: pytest.fail("no role → must not route"))
    assert guardian.readonly_gate("bash", {"cmd": "somethingweird --flag | x"})[0].startswith("error:")

    # role present but returns garbage → deny (fail closed)
    guardian.reset_guardian()
    _guardian_cfg(app_mod, readonly=True, custom_models=CUSTOM)
    app_mod._wolfgang_config["roles"] = {"guard": "local-guard"}
    monkeypatch.setattr(app_mod, "_warned_roles", set(), raising=False)
    monkeypatch.setattr(app_mod, "route_inference",
                        lambda *a, **k: {"content": [{"type": "text", "text": "nonsense"}]})
    assert guardian.readonly_gate("bash", {"cmd": "weirdcmd | y"})[0].startswith("error:")


def test_bash_verdict_cached(app_mod, monkeypatch):
    _guardian_cfg(app_mod, readonly=True, custom_models=CUSTOM)
    app_mod._wolfgang_config["roles"] = {"guard": "local-guard"}
    monkeypatch.setattr(app_mod, "MODEL", "", raising=False)
    monkeypatch.setattr(app_mod, "_warned_roles", set(), raising=False)
    seen = {"n": 0}

    def fake_route(msgs, sysp, **k):
        seen["n"] += 1
        return {"content": [{"type": "text", "text": '{"mutating": false, "reason": "ok"}'}]}

    monkeypatch.setattr(app_mod, "route_inference", fake_route)
    guardian.readonly_gate("bash", {"cmd": "weird | pipe"})
    guardian.readonly_gate("bash", {"cmd": "weird | pipe"})
    assert seen["n"] == 1   # second identical command served from cache


def test_mcp_denied_default_and_allowlist(app_mod):
    _guardian_cfg(app_mod, readonly=True)
    assert guardian.readonly_gate("mcp__gh__create_issue", {})[0].startswith("error:")
    _guardian_cfg(app_mod, readonly=True, readonly_allow_tools=["mcp__gh__list_issues"])
    assert guardian.readonly_gate("mcp__gh__list_issues", {})[0] is None
    assert guardian.readonly_gate("mcp__gh__create_issue", {})[0].startswith("error:")


# --- command surface ----------------------------------------------------------

def test_guard_command_surface(app_mod):
    _guardian_cfg(app_mod)
    lines = []

    class Ctx:
        tui_active = False
        def status(self, m, l=""):
            lines.append(m)
        def refresh_header(self):
            pass

    guardian._cmd_guard("status", Ctx())
    assert any("Guardian:" in m for m in lines)
    guardian._cmd_guard("pii on", Ctx())
    assert app_mod.get_guardian_setting("pii") is True
    guardian._cmd_guard("readonly on", Ctx())
    assert app_mod.get_guardian_setting("readonly") is True


def test_prompt_fragment_gated_on_readonly(app_mod):
    _guardian_cfg(app_mod)
    assert guardian._prompt_fragment() == ""
    _guardian_cfg(app_mod, readonly=True)
    assert "READ-ONLY MODE" in guardian._prompt_fragment()


def test_register_wires_hooks():
    from wolfgang.core.plugin_host import PluginHost
    host = PluginHost()
    guardian.register(host)
    assert "guard" in host.cli_commands
    assert guardian.readonly_gate in host.pre_tool_hooks
    assert guardian._prompt_fragment in host.prompt_fragment_providers


# --- end-to-end through run_tool ----------------------------------------------

@needs_app
def test_run_tool_result_masked_end_to_end(app_mod, monkeypatch):
    _guardian_cfg(app_mod, pii=True)
    monkeypatch.setattr(app_mod, "_content_guard", lambda: None)

    class Exec:
        def execute(self, name, args):
            return "user row: alice@corp.com, phone +1 202 555 0147"

    monkeypatch.setattr(app_mod, "_get_tool_executor", lambda: Exec())
    out = app_mod.run_tool("read", {"path": "x"})
    assert "[EMAIL_1]" in out and "[PHONE_1]" in out
    assert "alice@corp.com" not in out
