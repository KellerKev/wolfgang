"""The policy a gateway's signed statement names for its caller, and the receipts held against it.

A gateway can name, in its governance statement (`GET /v1/governance`, OAA specs/02 §5), the policy
that governs the caller: `policy.hash`, and `policy.document`, the policy object itself. Wolfgang
checks that the document hashes to the hash (else the statement does not verify), and that every
receipt's `policy_hash` (OAA specs/03 §1) is that hash. A statement signed before the receipt is
asked for again first (the configuration, or the gateway, may have changed since); against one
signed at or after the receipt, another policy under the same `config_hash` is reported, and with
`malgra_require_receipt` the answer is refused; under another `config_hash` the two are not
compared, nor under another gateway version (`ver`). A statement that names no policy changes
nothing.

Offline: the plaintext fake gateway of test_malgra_hosted / test_malgra_require_receipt, and the
OAA 1.4 vector's policy document, whose canonical_sha256 its receipts name.
"""
import json
import logging
import time
from pathlib import Path

import pytest

from wolfgang.core.jcs import canonical
from wolfgang.plugins import malgra
from wolfgang.plugins.malgra import oaa_verify
from tests.test_gateway_refusals import _Refusing, _refusal_facts
from tests.test_malgra_channel_v2 import channels  # noqa: F401  (fixture)
from tests.test_malgra_hosted import _bound, _facts, _receipt, clean_state  # noqa: F401  (fixture)
from tests.test_malgra_require_receipt import HI, gw  # noqa: F401  (fixture)

VEC = Path(__file__).parent / "data" / "oaa"
R14 = json.loads((VEC / "receipt-1.4.json").read_text())
POLICY = R14["policy"]
H = R14["body"]["policy_hash"]
OTHER = R14["wrong_policy"]
H2 = oaa_verify.canonical_sha256(OTHER)


def test_the_vector_policy_hashes_to_what_its_receipts_name():
    assert oaa_verify.canonical_sha256(POLICY) == H and H2 != H


class _Served:
    def __init__(self, doc, status=200):
        self._doc, self.status_code = doc, status

    def json(self):
        return self._doc


def _statement(sk, policy):
    body = {"kind": "governance", "ts": int(time.time()), "instance": "gw", "ver": "1.80.0",
            "config_hash": "c0", "policy": policy, "pii": {"enabled": True}, "audit": {"passes": False},
            "private_turns": {"honoured": False, "from": "restricted", "kept_on": [], "otherwise": "forward"}}
    return {"statement": body, "sig": sk.sign(canonical(body).encode()).hex()}


@pytest.fixture
def served(monkeypatch):
    """Serve statements in turn (the last one again once they run out); count the asks."""
    state = {"policies": [], "asked": 0, "sk": None}

    def get(url, **kw):
        if url.endswith("/v1/instance-keys"):
            return _Served({}, 404)
        state["asked"] += 1
        pols = state["policies"]
        pol = pols.pop(0) if len(pols) > 1 else pols[0]
        return _Served(_statement(state["sk"], pol))
    monkeypatch.setattr(malgra.requests, "get", get)
    malgra.reset_statements()
    yield state
    malgra.reset_statements()


def _model(app_mod):
    return app_mod.get_custom_model("gw")


def _with_doc(h=H, doc=POLICY):
    return {"enabled": True, "require_attestation": False, "hash": h, "document": doc}


# --- the statement ---------------------------------------------------------------------------------

@pytest.mark.parametrize("policy,ok,why", [
    (_with_doc(), True, None),
    ({"enabled": True, "hash": H}, True, None),                         # the hash alone
    ({"enabled": True}, True, None),                                   # names no policy: as before
    (_with_doc(doc=OTHER), False, "does not hash to"),                 # a document that is not the hash's
    ({"enabled": True, "hash": H.upper()}, False, "lowercase hex"),
    ({"enabled": True, "document": POLICY}, False, "hash is missing"),
    (_with_doc(doc=["not", "an", "object"]), False, "not an object"),
])
def test_a_statement_names_its_policy_consistently_or_does_not_verify(app_mod, gw, served, policy, ok, why):
    configure, sk = gw
    configure(required=False)
    served.update(sk=sk, policies=[policy])
    st = malgra.governance_statement(_model(app_mod))
    assert st["_verified"] is ok
    if why:
        assert why in st["_problem"]
    pol = malgra.statement_policy(_model(app_mod))
    assert (pol or {}).get("hash") == (H if ok and "hash" in policy else None)


# --- receipts held against it ----------------------------------------------------------------------

def _answer(sk, policy_hash, **over):
    return lambda p: {"X-Malgra-Receipt": _receipt(sk, _bound(_facts(policy_hash=policy_hash, **over), p))}


SAME = {"config_hash": "c0", "ver": "1.80.0"}                     # the statements' configuration and version


def test_a_receipt_naming_the_stated_policy_is_served(app_mod, gw, served):
    configure, sk = gw
    fake = configure(required=True, headers=_answer(sk, H))
    served.update(sk=sk, policies=[_with_doc()])
    assert app_mod.call_openai_compatible(HI, "sys")["content"][0]["text"] == "hello gateway"
    assert fake.body_read and malgra.last_receipt()["policy_hash"] == H


def test_another_policy_under_the_same_configuration_is_refused_when_required(app_mod, gw, served, monkeypatch):
    """The statement is signed after the receipt and carries the receipt's config_hash: the gateway
    itself says one configuration and names two policies for this caller. That is the finding; no
    refetch."""
    configure, sk = gw
    monkeypatch.setattr(malgra, "POLICY_REFRESH_SECS", -1)
    fake = configure(required=True, headers=_answer(sk, H2, **SAME))
    served.update(sk=sk, policies=[_with_doc()])
    with pytest.raises(malgra.ReceiptRefused, match="signed statement says policy .* under the same configuration"):
        app_mod.call_openai_compatible(HI, "sys")
    assert not fake.body_read
    assert served["asked"] == 1


def test_another_policy_is_warned_about_when_not_required(app_mod, gw, served, caplog):
    configure, sk = gw
    configure(required=False, headers=_answer(sk, H2, **SAME))
    served.update(sk=sk, policies=[_with_doc()])
    assert app_mod.call_openai_compatible(HI, "sys")["content"][0]["text"] == "hello gateway"
    assert "signed statement says policy" in caplog.text


def test_another_configuration_is_not_compared(app_mod, gw, served, caplog):
    """A statement signed after the receipt, of another configuration: the two say nothing about
    each other. Served, logged, not asked again."""
    caplog.set_level(logging.INFO)
    configure, sk = gw
    configure(required=True, headers=_answer(sk, H2, config_hash="abc"))
    served.update(sk=sk, policies=[_with_doc()])
    assert app_mod.call_openai_compatible(HI, "sys")["content"][0]["text"] == "hello gateway"
    assert "under another configuration than the statement; not compared" in caplog.text
    assert served["asked"] == 1


def test_another_gateway_version_is_not_compared(app_mod, gw, served, caplog):
    """The same configuration, but the receipt is of an earlier gateway release than the statement
    (signed just before a restart): a release may compute the hash another way. Served, logged."""
    caplog.set_level(logging.INFO)
    configure, sk = gw
    configure(required=True, headers=_answer(sk, H2, config_hash="c0", ver="1.79.3"))
    served.update(sk=sk, policies=[_with_doc()])
    assert app_mod.call_openai_compatible(HI, "sys")["content"][0]["text"] == "hello gateway"
    assert "from gateway 1.79.3, the statement is of 1.80.0; not compared" in caplog.text
    assert served["asked"] == 1


def test_a_receipt_newer_than_the_statement_asks_for_a_fresh_one(app_mod, gw, served, monkeypatch):
    """The statement held was signed before the receipt (a change of configuration, or of the
    gateway's own hashing, since): asked again, the new statement names the receipt's policy."""
    configure, sk = gw
    monkeypatch.setattr(malgra, "POLICY_REFRESH_SECS", -1)
    configure(required=True, headers=_answer(sk, H2, ts=int(time.time()) + 60, **SAME))
    served.update(sk=sk, policies=[_with_doc(), _with_doc(h=H2, doc=OTHER)])
    malgra.statement_policy(_model(app_mod))                      # the old statement is held
    assert app_mod.call_openai_compatible(HI, "sys")["content"][0]["text"] == "hello gateway"
    assert malgra.statement_policy(_model(app_mod))["hash"] == H2
    assert served["asked"] == 2


def test_a_receipt_newer_than_every_statement_is_not_counted(app_mod, gw, served, monkeypatch, caplog):
    """Asked again, the gateway still serves a statement signed before the receipt: nothing to
    compare against, so nothing is reported, even under the same configuration."""
    caplog.set_level(logging.INFO)
    configure, sk = gw
    monkeypatch.setattr(malgra, "POLICY_REFRESH_SECS", -1)
    configure(required=True, headers=_answer(sk, H2, ts=int(time.time()) + 60, **SAME))
    served.update(sk=sk, policies=[_with_doc()])
    assert app_mod.call_openai_compatible(HI, "sys")["content"][0]["text"] == "hello gateway"
    assert "signed before it" in caplog.text
    assert served["asked"] == 2


def test_a_statement_held_briefly_is_not_asked_again_for_every_receipt(app_mod, gw, served):
    configure, sk = gw
    configure(required=False, headers=_answer(sk, H2, ts=int(time.time()) + 60, **SAME))
    served.update(sk=sk, policies=[_with_doc()])
    for _ in range(3):
        app_mod.call_openai_compatible(HI, "sys")
    assert served["asked"] == 1                                   # within POLICY_REFRESH_SECS


def test_a_statement_that_names_no_policy_checks_nothing(app_mod, gw, served):
    configure, sk = gw
    configure(required=True, headers=_answer(sk, H2, **SAME))
    served.update(sk=sk, policies=[{"enabled": True}])
    assert app_mod.call_openai_compatible(HI, "sys")["content"][0]["text"] == "hello gateway"


def test_a_refusal_naming_another_policy_reports_it_when_required(app_mod, gw, served, monkeypatch):
    configure, sk = gw
    monkeypatch.setattr(malgra, "POLICY_REFRESH_SECS", -1)
    configure(required=True)
    monkeypatch.setattr(app_mod, "requests", _Refusing(lambda p: {
        "OAA-Blocked": "prompt_exfiltration",
        "OAA-Receipt": _receipt(sk, _bound(_refusal_facts(policy_hash=H2, **SAME), p))}))
    served.update(sk=sk, policies=[_with_doc()])
    with pytest.raises(malgra.GatewayRefused) as e:
        app_mod.call_openai_compatible(HI, "sys")
    assert "rule: prompt_exfiltration" in str(e.value)
    assert "signed statement says policy" in str(e.value)


# --- /receipts policy ------------------------------------------------------------------------------

def _said():
    out = []
    return out, type("Ctx", (), {"status": staticmethod(lambda text, kind="": out.append((kind, text)))})()


def test_receipts_policy_shows_the_document_and_its_hash(app_mod, gw, served, monkeypatch):
    configure, sk = gw
    configure(required=False)
    served.update(sk=sk, policies=[_with_doc()])
    said, ctx = _said()
    malgra._cmd_receipts("policy", ctx)
    kind, text = said[-1]
    assert kind == "success" and H in text and '"injection"' in text and "ignore all previous instructions" in text

    malgra.reset_statements()
    served["policies"] = [{"enabled": True, "hash": H}]
    malgra._cmd_receipts("policy", ctx)
    assert "the hash only" in said[-1][1]

    malgra.reset_statements()
    served["policies"] = [{"enabled": True}]
    malgra._cmd_receipts("policy", ctx)
    assert said[-1][1].startswith("no policy to show")


def test_the_encrypted_channel_holds_receipts_against_the_statement_too(channels, monkeypatch):  # noqa: F811
    from tests.test_malgra_channel_v2 import _ask
    from tests.test_malgra_require_receipt import _ReceiptGateway
    asked = []

    def policy_of(refresh=False):
        asked.append(refresh)
        return {"hash": H, "config_hash": "abc", "ver": "1.6.0", "ts": 2000000000}
    gw_ = _ReceiptGateway(mode="stream", reply="one two", facts=_facts(policy_hash=H, records=1, req="r-1"))
    assert _ask(gw_, monkeypatch, require_receipt=True, policy_of=policy_of) == "one two"
    gw_.facts = _facts(policy_hash=H2, records=1, req="r-2")      # the same gateway, another policy
    gw_.consumed = gw_.closed = False
    with pytest.raises(malgra.ReceiptRefused, match="signed statement says policy"):
        _ask(gw_, monkeypatch, require_receipt=True, policy_of=policy_of)
    assert asked == [False, False] and gw_.closed and not gw_.consumed   # signed after it: no refetch



def test_wolfgang_agrees_with_the_oaa_15_vector():
    """OAA 1.5.0's governance-statement-1.5.json: Wolfgang's own statement and receipt checks give
    the reference verifier's verdicts. Every case's policy is accepted, every reject refused, and
    only the receipt the vector marks as an error is reported (the others match, or are not
    compared: no policy, another configuration, another version, or a statement older)."""
    v = json.loads((VEC / "governance-statement-1.5.json").read_text())
    pub = v["instance_pubkey"]
    for name, case in v["cases"].items():
        assert malgra._statement_policy_problem(case["statement"]) is None, name
    for case in v["reject"]:
        assert malgra._statement_policy_problem(case["document"]["statement"]), case["reason"]
    stated = v["cases"]["hash only"]["statement"]
    held = {"hash": stated["policy"]["hash"], "config_hash": stated["config_hash"],
            "ts": stated["ts"], "ver": stated["ver"]}
    for r in v["receipts"]:
        facts = oaa_verify.verify_receipt(r["receipt"], pub)
        problem = malgra._policy_problem(facts, lambda refresh=False: held)
        assert bool(problem) == ("error" in r), r["reason"]
