"""What Wolfgang does with a gateway's refusal, its header names and its key commitments.

- A refusal answered as an answer (OAA specs/10 §7: HTTP 200, `OAA-Blocked: <rule>` or the earlier
  `X-Malgra-Blocked`, and a receipt that says `policy: block`) ends the turn as a refusal, like an
  HTTP 403: the gateway's text is not taken for the model's, its receipt is verified and kept, and
  the request is not sent again.
- Headers are read under their `OAA-` names or their earlier `X-Malgra-` names; a response with
  both names and different values is not used; Wolfgang sends both names with the same value
  (OAA specs/00 §2.1). The guard reads the gateway's headers by the same rule.
- A key commitment is pinned on first use, and a later rotation must fulfil it (OAA specs/01 §7.4):
  a thief's key document that rotates the pinned key elsewhere is refused.

Offline: the fake gateways of test_malgra_hosted, test_malgra_channel_v2 and test_malgra_require_receipt.
"""
import json
from pathlib import Path

import pytest

from wolfgang.core import oaa_headers
from wolfgang.engine.retry import is_transient_error
from wolfgang.plugins import malgra
from wolfgang.plugins.malgra import audit
from tests.test_malgra_channel_v2 import channels  # noqa: F401  (fixture)
from tests.test_malgra_hosted import _bound, _facts, _receipt, _StreamResp, clean_state  # noqa: F401
from tests.test_malgra_require_receipt import HI, _ReceiptGateway, gw  # noqa: F401  (fixture)

VEC = Path(__file__).parent / "data" / "oaa"
SAID = "Request blocked by policy. Rule: prompt_exfiltration."


def _refusal_facts(**over):
    return _facts(route="none", policy="block", rule="prompt_exfiltration", records=1, req="r-9",
                  pii="none", sandbox="none", **over)


class _Refusing:
    """A plaintext gateway that answers with `headers(payload)` and the streamed text `said`."""

    def __init__(self, headers, said=SAID):
        self.headers, self.said, self.captured, self.closed = headers, said, {}, False

    def post(self, url, json=None, headers=None, stream=False, timeout=None, **kw):
        self.captured.update(url=url, payload=json, headers=dict(headers or {}))
        outer = self

        class _R(_StreamResp):
            def close(self):
                outer.closed = True

        r = _R(self.headers(json) if callable(self.headers) else self.headers, words=self.said.split(" "))
        r.text = "\n\n".join(l.decode() for l in r.iter_lines() if l)
        return r


def _setup(gw, app_mod, monkeypatch, headers, *, required=False, said=SAID):
    configure, sk = gw
    configure(required=required)
    fake = _Refusing(headers(sk) if callable(headers) else headers, said)
    monkeypatch.setattr(app_mod, "requests", fake)
    return fake, sk


# --- a refusal answered as an answer (specs/10 §7) ------------------------------------------------

@pytest.mark.parametrize("name", ["OAA-Blocked", "X-Malgra-Blocked"])
def test_a_200_refusal_ends_the_turn_as_a_refusal_and_its_receipt_is_kept(app_mod, gw, monkeypatch, name):
    fake, _ = _setup(gw, app_mod, monkeypatch, lambda sk: lambda p: {
        name: "prompt_exfiltration",
        "OAA-Receipt": _receipt(sk, _bound(_refusal_facts(), p))})
    streamed = []
    with pytest.raises(malgra.GatewayRefused) as e:
        app_mod.call_openai_compatible(HI, "sys", stream_callback=streamed.append)
    assert streamed == [] and fake.closed                    # nothing of it is shown as the model's
    msg = str(e.value)
    assert msg.startswith("the gateway refused the request (rule: prompt_exfiltration)")
    assert SAID in msg                                       # the gateway's own words, as its words
    assert not is_transient_error(e.value)                   # not sent again
    assert malgra.last_receipt()["policy"] == "block"
    kept = audit.kept_receipts("gw.example.com")
    assert len(kept) == 1 and malgra._receipt_body(kept[0])["rule"] == "prompt_exfiltration"


def test_a_signed_block_without_the_header_is_a_refusal_too(app_mod, gw, monkeypatch):
    _setup(gw, app_mod, monkeypatch, lambda sk: lambda p: {
        "X-Malgra-Receipt": _receipt(sk, _bound(_refusal_facts(), p))})
    with pytest.raises(malgra.GatewayRefused, match=r"rule: prompt_exfiltration"):
        app_mod.call_openai_compatible(HI, "sys")


def test_the_signed_rule_wins_over_the_header(app_mod, gw, monkeypatch, caplog):
    _setup(gw, app_mod, monkeypatch, lambda sk: lambda p: {
        "OAA-Blocked": "something_else",
        "OAA-Receipt": _receipt(sk, _bound(_refusal_facts(), p))})
    with pytest.raises(malgra.GatewayRefused) as e:
        app_mod.call_openai_compatible(HI, "sys")
    assert e.value.rule == "prompt_exfiltration"
    assert "names rule 'something_else'" in caplog.text


def test_a_refusal_without_a_receipt_is_reported_with_require_receipt(app_mod, gw, monkeypatch):
    _setup(gw, app_mod, monkeypatch, {"OAA-Blocked": "pii_block"}, required=True)
    with pytest.raises(malgra.GatewayRefused) as e:
        app_mod.call_openai_compatible(HI, "sys")
    assert "rule: pii_block" in str(e.value)
    assert "receipt problem: the gateway sent no receipt; malgra_require_receipt = true" in str(e.value)


def test_a_refusal_with_a_rate_limit_text_is_still_not_retried():
    assert not is_transient_error(malgra.GatewayRefused("rate_limit", detail="rate limit 503 timeout"))
    assert not is_transient_error(oaa_headers.HeaderConflict("Receipt"))


def test_the_refusals_of_the_oaa_14_vectors_end_the_turn(app_mod):
    """The 1.4 refusal receipts, as a gateway would send them on a 200: each is a refusal."""
    r14 = json.loads((VEC / "receipt-1.4.json").read_text())
    for name, req in (("refusal", "request"), ("caller_refusal", "request"), ("pii_refusal", "pii_request")):
        with pytest.raises(malgra.GatewayRefused) as e:
            malgra.record_response_headers({"OAA-Blocked": "x", "OAA-Receipt": r14[name]},
                                           instance_pubkey=r14["instance_pubkey"], host="gw.example",
                                           request=r14[req], require_receipt=True)
        assert e.value.problem is None and e.value.rule == malgra._receipt_body(r14[name])["rule"]


@pytest.mark.parametrize("mode", ["stream", "unary"])
def test_a_refusal_on_the_encrypted_channel(channels, monkeypatch, mode):  # noqa: F811
    class _Blocking(_ReceiptGateway):
        def _serve(self, data, headers):
            r = super()._serve(data, headers)
            r.headers["OAA-Blocked"] = "prompt_exfiltration"
            return r

    gw_ = _Blocking(mode=mode, reply=SAID, facts=_refusal_facts())
    from tests.test_malgra_channel_v2 import _ask
    with pytest.raises(malgra.GatewayRefused) as e:
        _ask(gw_, monkeypatch, attestation="test.attestation.jwt")
    assert SAID in str(e.value) and gw_.closed
    # sent under both names with the same value: the session in the clear, the attestation sealed
    clear, sealed = gw_.clear_headers[-1], gw_.sealed_headers[-1]
    assert clear["OAA-Session"] == clear["X-Malgra-Session"]
    assert sealed["oaa-attestation"] == sealed["x-malgra-attestation"] == "test.attestation.jwt"


def test_refusal_text_reads_every_shape():
    assert malgra.refusal_text('{"choices":[{"message":{"content":"no.\\n  sorry"}}]}') == "no. sorry"
    assert malgra.refusal_text('{"error":{"type":"policy_blocked","code":"x","message":"blocked"}}') == "blocked"
    sse = 'data: {"choices":[{"delta":{"content":"a"}}]}\n\ndata: {"choices":[{"delta":{"content":" b"}}]}\n\ndata: [DONE]'
    assert malgra.refusal_text(sse) == "a b"
    assert malgra.refusal_text(b"not json") == "" and malgra.refusal_text("") == ""
    assert len(malgra.refusal_text('{"error":{"message":"' + "x" * 999 + '"}}')) == 300


# --- header names (specs/00 §2.1) -----------------------------------------------------------------

def test_an_answer_with_oaa_names_only_is_read(app_mod, gw, monkeypatch):
    fake, _ = _setup(gw, app_mod, monkeypatch, lambda sk: lambda p: {
        "OAA-Route": "local", "OAA-Tenant": "42", "OAA-Receipt": _receipt(sk, _bound(_facts(), p))},
        said="hello gateway")
    out = app_mod.call_openai_compatible(HI, "sys")
    assert out["content"][0]["text"] == "hello gateway"
    assert malgra.last_route() == "local" and malgra.last_tenant() == "42"
    assert malgra.last_receipt()["route"] == "local"
    # and the request carried the attestation under both names, the same value
    h = fake.captured["headers"]
    assert h["OAA-Attestation"] == h["X-Malgra-Attestation"]


def test_both_names_with_the_same_value_are_fine_and_different_values_refuse_the_answer(app_mod, gw, monkeypatch):
    def same(sk):
        return lambda p: {"OAA-Receipt": (r := _receipt(sk, _bound(_facts(), p))), "X-Malgra-Receipt": r}
    _setup(gw, app_mod, monkeypatch, same, said="hello gateway")
    assert app_mod.call_openai_compatible(HI, "sys")["content"][0]["text"] == "hello gateway"
    before = len(audit.kept_receipts("gw.example.com"))

    def differ(sk):
        return lambda p: {"OAA-Receipt": _receipt(sk, _bound(_facts(), p)),
                          "X-Malgra-Receipt": _receipt(sk, _bound(_facts(route="frontier"), p))}
    fake, _ = _setup(gw, app_mod, monkeypatch, differ, said="hello gateway")
    streamed = []
    with pytest.raises(oaa_headers.HeaderConflict, match="OAA-Receipt and X-Malgra-Receipt"):
        app_mod.call_openai_compatible(HI, "sys", stream_callback=streamed.append)
    assert streamed == [] and fake.closed
    assert len(audit.kept_receipts("gw.example.com")) == before and malgra.last_receipt() is None


def test_a_403_whose_receipt_names_conflict_reports_the_conflict():
    problem = malgra.check_refusal({"OAA-Receipt": "v1.a.b", "X-Malgra-Receipt": "v1.c.d"}, 403)
    assert "different values" in problem


def test_header_names_are_matched_without_case_and_values_byte_for_byte():
    assert oaa_headers.get({"oaa-receipt": " r "}, "Receipt") == "r"
    assert oaa_headers.get({"x-malgra-receipt": "r"}, "Receipt") == "r"
    assert oaa_headers.get({}, "Receipt") is None
    with pytest.raises(oaa_headers.HeaderConflict):
        oaa_headers.get({"OAA-Receipt": "r", "X-Malgra-Receipt": "r "}, "Receipt")


def test_the_guard_reads_the_gateways_signed_request_under_either_name():
    from wolfgang.guard import server
    v = json.loads((VEC / "customer-guard.json").read_text())
    r, now = v["request"], v["verify_at"]
    body = r["body"].encode("utf-8")
    renamed = {("oaa-" + k[len("x-malgra-"):] if k.startswith("x-malgra-") else k): val
               for k, val in r["headers"].items()}
    assert server.GatewayCheck([v["gateway_pubkey"]], started=now - 100).check(r["path"], renamed, body, now=now) is None
    clash = {**r["headers"], "oaa-tenant": "43"}
    why = server.GatewayCheck([v["gateway_pubkey"]], started=now - 100).check(r["path"], clash, body, now=now)
    assert "oaa-tenant" in why.lower() and "different values" in why


# --- key commitments pinned on first use (specs/01 §7.4) ------------------------------------------

KC = json.loads((VEC / "key-commitment" / "expected.json").read_text())


class _Doc:
    def __init__(self, name):
        self.status_code, self.text = 200, (VEC / "key-commitment" / name).read_text()

    def json(self):
        return json.loads(self.text)


def _serve_doc(monkeypatch, name):
    monkeypatch.setattr(malgra.requests, "get", lambda url, **kw: _Doc(name))


def test_a_commitment_pinned_on_first_use_refuses_a_thiefs_rotation(clean_state, monkeypatch):  # noqa: F811
    keys = KC["keys"]
    monkeypatch.setattr(malgra, "_COMMITMENT_ASKED", set())
    # without a pin, the thief's document (the first key, stolen, rotated to a key of the thief's,
    # with that key's possession signature) is followed: nothing says the first key was committed
    _serve_doc(monkeypatch, "thief-instance-keys.json")
    assert malgra.keys_after("https://gw.example", keys["first"]) == [keys["stranger"]]

    # the gateway's document while the first key was in use commits it to its successor: pinned
    _serve_doc(monkeypatch, "operator-keys-first.json")
    malgra.pin_commitment("https://gw.example", keys["first"])
    pin = malgra.pinned_commitment("gw.example")
    assert pin == (keys["first"], audit.key_commitment(keys["second"]))

    _serve_doc(monkeypatch, "thief-instance-keys.json")
    assert malgra.keys_after("https://gw.example", keys["first"]) == []

    # the real rotations fulfil it, and the commitment of the key now in use is pinned in its place
    _serve_doc(monkeypatch, "instance-keys.json")
    later, commits = malgra._key_walk("https://gw.example", keys["first"])
    assert later == [keys["second"], keys["third"]]
    malgra._remember_commitment("gw.example", keys["third"], commits)
    assert malgra.pinned_commitment("gw.example") == (keys["third"], KC["commitment_of_fourth"])


def test_a_document_that_commits_the_pinned_key_elsewhere_is_refused(clean_state, monkeypatch):  # noqa: F811
    keys = KC["keys"]
    malgra._save_keystore({"commit:gw.example": f"{keys['third']}:{'ab' * 32}"})
    _serve_doc(monkeypatch, "instance-keys.json")       # states fe6e… for the third key
    assert malgra._key_walk("https://gw.example", keys["first"]) == ([], {})


def test_the_handshake_pins_the_commitment_once_per_run(clean_state, monkeypatch):  # noqa: F811
    keys = KC["keys"]
    monkeypatch.setattr(malgra, "_COMMITMENT_ASKED", set())
    asked = []
    monkeypatch.setattr(malgra.requests, "get", lambda url, **kw: asked.append(url) or _Doc("instance-keys.json"))
    malgra.pin_commitment("https://gw.example/v1", keys["third"])
    malgra.pin_commitment("https://gw.example/v1", keys["third"])
    assert asked == ["https://gw.example/v1/instance-keys"]
    assert malgra.pinned_commitment("gw.example") == (keys["third"], KC["commitment_of_fourth"])


def test_a_gateway_that_commits_to_nothing_pins_nothing(clean_state, monkeypatch):  # noqa: F811
    monkeypatch.setattr(malgra, "_COMMITMENT_ASKED", set())
    _serve_doc(monkeypatch, "thief-instance-keys.json")
    malgra.pin_commitment("https://gw.example", KC["keys"]["stranger"])
    assert malgra.pinned_commitment("gw.example") is None
